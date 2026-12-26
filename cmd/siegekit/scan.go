package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/checks"
	"github.com/Gobbuwu/SiegeKit/internal/deps"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/hashcat"
	"github.com/Gobbuwu/SiegeKit/internal/login"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/ratelimit"
	"github.com/Gobbuwu/SiegeKit/internal/registry"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
	"github.com/Gobbuwu/SiegeKit/internal/store"
	"github.com/Gobbuwu/SiegeKit/internal/urlcheck"
	"github.com/Gobbuwu/SiegeKit/plugins"
)

// engine runs sandboxed tools and manages their images. *sandbox.Engine
// implements it.
type engine interface {
	runner.Executor
	deps.Engine
	HasAnyImage(ctx context.Context, ref string) (bool, error)
	PullRef(ctx context.Context, ref string) error
	SaveImage(ctx context.Context, ref, dstTar string) error
	// Left returns the containers the engine could not remove (sandbox.Engine.Left).
	Left() error
}

// opened are the engines this command found (prepare): leftBehind reads
// them once, as the command exits by any path.
var opened []engine

// Replaced in tests.
var (
	newEngine            = func(ctx context.Context) (engine, error) { return sandbox.Detect(ctx) }
	sizer     deps.Sizer = &registry.Client{}
	stdin     io.Reader  = os.Stdin
	// stdinIsTerminal reports whether someone can answer a question.
	stdinIsTerminal = func() bool { return isTerminal(os.Stdin) }
)

// scanUsage is the scan command's help. --profile's entry names the URL
// checks --profile quick leaves out, from their declarations (plan 02,
// Q18).
var scanUsage = strings.Replace(scanUsageText, "{{profile}}", profileHelp(), 1)

const scanUsageText = `Usage: siegekit scan [flags] DIR
       siegekit scan [flags] image REF_OR_TAR
       siegekit scan [flags] APP.(apk|aab|ipa)
       siegekit scan [flags] hashfile FILE
       siegekit scan [--deployed] [--authorized-host HOST] URL

Scans a source directory with the passive checks (no network, nothing is
executed from DIR). Reports are written to --report-dir.

With "image REF_OR_TAR", scans a local container image (or Docker/OCI .tar
archive) offline with trivy and gitleaks (OS and language packages plus secrets
across extracted layers; nothing from the image is executed).

With "APP.(apk|aab|ipa)", scans an Android .apk/.aab or iOS .ipa archive offline
with mobsf (manifest, Info.plist, permissions, certificates, mobile code and
binary hardening checks; nothing from the archive is executed). FairPlay-
encrypted App Store .ipa files are refused.

With "hashfile FILE", audits a password hash file offline on the CPU with
hashcat (hashcat + PoCL) against SiegeKit's bundled common-password list
(--outfile-format=1; no plaintext password leaves the container). Use
--hash-mode N to select a specific hashcat mode such as 1000 (NTLM) instead of
auto-detection.

A URL target is checked against the target rules (ADR 0005) first: this
machine is allowed, a private network address needs you to type its host
name (or pass it with --authorized-host), and public systems need --deployed
and proof that you control them. SiegeKit then prints the plan, records the
run in its audit log, checks with one GET that the target answers, and runs
the web tests: ZAP's crawler and passive checks, and on local targets only,
ZAP's attack scan, which can change data. On this machine the attack scan
asks you to type yes first (or pass --authorized-host with the target's
host); --yes does not count. Every request goes through SiegeKit's egress
proxy, which reaches only the target's own address. Web tests run on Linux
and macOS.

With --deployed, SiegeKit gives you a token for the host the first time and
checks it at the start of every run: publish it at
/.well-known/siegekit-verify.txt on the target's origin, or as a DNS TXT
record on _siegekit-verify.HOST. There is no flag to skip this check, and
the host name must then be typed in a terminal (--authorized-host is only
for private addresses), so a script or AI assistant cannot confirm a live
system on its own.

For a preview behind its host's login (such as Vercel Authentication),
set SIEGEKIT_EXTRA_HEADERS to the host's bypass header, one "Name: value"
per line, such as "x-vercel-protection-bypass: SECRET". SiegeKit sends it
on every request to the target, the proof-of-control fetch included, and
never to another host. Values are hidden in the reports and never printed.
It refuses, before any request, an empty value or one under 8 characters,
Host, User-Agent, Content-Type and the connection headers, Cookie,
Authorization and other login headers, and plain http with --deployed.
See docs/protected-previews.md.

Flags:
  --only a,b        run only these plugins or families (sast, sca,
                    secrets, iac, dast, fuzz), for example --only secrets,trivy
  --skip a,b        do not run these plugins or families
{{profile}}
                    ZAP's attack scan alone can take 30 minutes
  --fail-on LEVEL   exit 3 if a finding is at or above LEVEL
                    (critical, high, medium, low, info; default high)
  --report-dir DIR  where to write report.html, report.json, report.sarif
                    and, on URL scans, ledger.json (default ./siegekit-report)
  --no-save         do not keep a copy of the run for later comparison
  --update          refresh downloaded tool data first (network access)
  --yes             install missing dependencies without asking (for CI);
                    does not accept Commons Clause license terms
  --accept-commons-clause
                    accept the Commons Clause License Condition v1.0 for
                    opengrep-rules (LGPL-2.1 + Commons Clause) and enable the
                    opt-in opengrep-community plugin (persisted unless
                    --no-save; directory scans only)
  --fuzz            also run the opt-in fuzzing plugins (go-fuzz, atheris,
                    cargo-fuzz) against discovered harnesses in a disposable
                    workspace; compiles and runs target harness code offline
                    without network (directory scans only, not with --profile quick)
  --fuzz-time DURATION
                    how long to fuzz each target (1s to 24h, default 30s;
                    directory scans only)
  --hash-mode N     explicit hashcat hash mode for "hashfile FILE" scans
                    (default auto-detect; e.g. 0 MD5, 100 SHA-1, 500 md5crypt,
                    1000 NTLM, 1400 SHA-256, 1600 apr1, 1700 SHA-512,
                    1800 sha512crypt, 3200 bcrypt, 7400 sha256crypt,
                    10900 PBKDF2-HMAC-SHA256)
  --no-install      install nothing; tests that need a missing dependency
                    are skipped. The install question also offers the
                    target's Go modules for gosec, downloaded from
                    proxy.golang.org (which sees their names and versions)
                    in a container that gets only copies of the go.mod,
                    go.sum, go.work and go.work.sum files; modules matching
                    GOPRIVATE or GONOPROXY are never requested
  --ca-file FILE    a PEM file of extra CA certificates for the containers
                    that download (tool data, Go modules), for networks
                    with TLS inspection; default $SIEGEKIT_CA_FILE
  --proxy URL       http(s)://host:port of a proxy for those containers,
                    with no password; default $SIEGEKIT_PROXY. It must be
                    reachable from a container: not 127.0.0.1 on Linux
                    (under Colima, host.docker.internal reaches the Mac)
  --deployed        test a public system you control (proof required)
  --authorized-host HOST
                    confirm without a terminal that you are authorized to
                    test HOST; must match the URL's host exactly
                    (private addresses only, not --deployed)
  --require-all     treat tests skipped for a missing or declined dependency
                    as an incomplete run (exit code 4 unless there are
                    findings); tests left out by the mode, the profile, a
                    missing input or the target's files do not count
  --require-complete
                    treat files or items a check could not read (the "gaps"
                    each check names) as an incomplete run (exit code 4
                    unless there are findings); without it they are named
                    but do not change the exit code. A check cut short
                    always makes the run incomplete
  --openapi FILE_OR_URL
                    the API's OpenAPI or Swagger 2.0 spec (JSON or YAML) for
                    Schemathesis and access-control (on local targets every
                    GET route, filled with IDs from --har); a URL must be on
                    the target's origin. Without it, SiegeKit looks at
                    common spec paths on local targets (one GET each)
  --login-url URL   the app's login endpoint, on the target's origin, for
                    the login throttling check (local targets, or deployed
                    https targets after typing "lock test account")
  --login-page URL  instead of --login-url: the page with the login form
                    (a Next.js Server Action, or a form with a CSRF token).
                    Before each login SiegeKit reads the page and sends its
                    form as a browser without JavaScript does
  --login-user NAME a test account you own; the check may lock it. Its
                    password goes in SIEGEKIT_LOGIN_PASSWORD: one login with
                    it first shows that the check's logins reach the app
  --login-body TEMPLATE
                    the POST body, with {user} and {password}: JSON if it
                    starts with {, otherwise a form, for example
                    '{"email":"{user}","password":"{password}"}'. With
                    --login-page, the form's fields to fill in, such as
                    'email={user}&password={password}'
  --login-attempts N
                    logins to send with a random wrong password, one per
                    second (default 20, at most 50 locally or 20 with --deployed)
  --har FILE        a browser recording (HAR file) made while using the app
                    as test account A, for the access-control check: its
                    GET and HEAD requests are replayed as A, as account C
                    (an account outside every space A shares; session
                    headers in SIEGEKIT_SESSION_C), as account B (session
                    headers in SIEGEKIT_SESSION_B, one "Name: value" per
                    line) and with no login
  --har-user NAME   account A's login name, as it appears in the app's
                    answers; reports A's data readable with no login
  --replay-writes   also replay the HAR file's POST, PUT, PATCH and DELETE
                    requests as accounts C and B and with no login
                    (access-control-write, local targets only). It changes
                    data in the app: use a throwaway database or a
                    snapshot. A person types "change test data" first.
                    It also tries PUT, PATCH and DELETE on A's objects.
                    Record every kind of change the app has (create,
                    edit and delete each kind of object, send each form,
                    finish a purchase): what A never did is not tested
  --zap-browser     allow ZAP's attack scan (zap-active, local targets only)
                    to start headless Firefox for DOM-based cross-site
                    scripting (rule 40026); gives zap-active only an
                    executable /tmp, 2048 processes and 6144 MiB of memory
  --rate-limit-url URL
                    an expensive URL on the target's origin, such as a
                    search, for the rate-limit check (GET or POST locally;
                    GET only with --deployed); it may have a query
  --rate-limit-body BODY
                    send a POST with this body instead of a GET (local targets
                    only): JSON if it starts with { or [, otherwise a form
  --rate-limit-requests N
                    requests to send, one per second, stopping at the first
                    sign of a limit (default 20, at most 50 locally or 20
                    with --deployed)
  --reset-url URL, --reset-body BODY
  --signup-url URL, --signup-body BODY
  --code-url URL, --code-body BODY
                    a password-reset, sign-up or verification-code (second
                    factor) page, for the reset-limit, signup-limit and
                    code-limit checks (local targets only): 20 POSTs, one
                    per second. In the body, {wrong} is filled with a new
                    wrong answer or code each time (required on a code
                    page), and {new} with a new user name (required on a
                    sign-up page: up to 20 accounts are made). Without
                    these flags, the pages are taken from --har when the
                    recording used them
  --reset-page URL, --signup-page URL, --code-page URL
                    instead of --reset-url, --signup-url or --code-url: the
                    page with the form (a Next.js Server Action, or a form
                    with a CSRF token). Before each request SiegeKit reads the
                    page and sends its form as a browser without JavaScript
                    does; the body names the fields to fill in, such as
                    'email={new}%40example.com&password=...' or 'code={wrong}'.
                    For a second-factor page behind a first-factor login, set
                    SIEGEKIT_SESSION_CODE to that test account's session
                    headers ("Name: value", one per line)
  --setup-path PATH[,PATH...]
                    extra first-run setup or install paths on the target's
                    origin for the setup-page check (at most 20, GET only),
                    in addition to the 10 common paths it always checks
  --graphql-url URL the GraphQL endpoint URL or path on the target's origin for
                    the graphql check (GET __schema introspection with --deployed;
                    POST/GET introspection, bounded batching and HAR query replay
                    on local targets)
  --ws-url URL      the WebSocket endpoint URL or path on the target's origin for
                    the websocket check (GET upgrade CSWSH check with --deployed
                    or locally; plus HAR _webSocketMessages replay on local targets)
  --ai-url URL      the AI chat or generation endpoint URL or path on the target's
                    origin for the ai-endpoint check (POST canary probes for direct
                    prompt injection, system-prompt leakage and unescaped HTML output;
                    local targets only; asks you to type "spend ai credits")
  --ai-body BODY    the POST request body template for --ai-url containing {prompt}
                    (JSON if it starts with { or [, otherwise URL-encoded form)
  --mail-catcher URL
                    a local Mailpit (its web address, such as
                    http://127.0.0.1:8025/) that the app sends its mail
                    to: reset-limit and signup-limit count the emails that
                    arrive there for the addresses they sent, and a reset
                    that answers the same each time but sends fewer emails
                    than requests counts as limited. SiegeKit only reads
                    Mailpit's list of messages
  --backend-url URL the Supabase or Firebase Realtime Database URL the app
                    reads from the browser, for the backend-live check: one
                    GET per table or path with the app's own public key.
                    A backend that is not on this machine must appear in
                    the app's scripts, and you type its host name in a
                    terminal; no flag skips that. An app that calls
                    Supabase only from its server serves no key: set
                    SIEGEKIT_SUPABASE_KEY to the project's anon or
                    publishable key (never a secret or service_role key).
                    On a host not on this machine the project must accept
                    it (one GET of /auth/v1/settings first), and then the
                    scripts need not name the host
  --storage-url URL the app's file storage, for the storage-write test
                    (local targets only): the Supabase project URL, or
                    https://firebasestorage.googleapis.com or a local
                    emulator for Firebase. Uploads one 36-byte text file to
                    the root of each bucket named in the app's scripts and
                    to folders named there (at most 5 files), reads it back
                    and deletes it, with the app's public key. You type
                    "write test files" after reading the list, and the host
                    name (the bucket name for hosted Firebase) when the
                    storage is not on this machine; no flag skips that. A
                    file whose delete is refused stays and is listed.
                    SIEGEKIT_SUPABASE_KEY works as for --backend-url
  --source DIR      the app's repository: whether it uses Supabase (a
                    supabase/ directory) or Firebase (firebase.json or a
                    rules file) when the app's scripts do not say, table
                    names from its Supabase migrations, paths from
                    database.rules.json, and an
                    OpenAPI file for Schemathesis when the app serves none,
                    and on local targets the GET routes of its server code
                    (Go routers, Rocket.Chat REST API, Express) for the
                    access-control route sweep (read locally, nothing is
                    sent but the swept requests to the target)

Before installing a missing dependency (a tool's container image or its
data), SiegeKit lists it with its size and the tests that need it and asks.
Without a terminal and without --yes, nothing is installed. Declined
dependencies skip the tests that need them; the report lists them.
`

func scan(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("scan", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	only := fl.String("only", "", "")
	skip := fl.String("skip", "", "")
	failOn := fl.String("fail-on", "high", "")
	reportDir := fl.String("report-dir", "siegekit-report", "")
	noSave := fl.Bool("no-save", false, "")
	deployed := fl.Bool("deployed", false, "")
	authorizedHost := fl.String("authorized-host", "", "")
	doUpdate := fl.Bool("update", false, "")
	yes := fl.Bool("yes", false, "")
	acceptCommons := fl.Bool("accept-commons-clause", false, "")
	fuzzFlag := fl.Bool("fuzz", false, "")
	fuzzTime := fl.Duration("fuzz-time", 30*time.Second, "")
	hashMode := fl.Int("hash-mode", 0, "")
	noInstall := fl.Bool("no-install", false, "")
	requireAll := fl.Bool("require-all", false, "")
	requireComplete := fl.Bool("require-complete", false, "")
	openAPI := fl.String("openapi", "", "")
	profile := fl.String("profile", "full", "")
	var lf loginFlags
	fl.StringVar(&lf.url, "login-url", "", "")
	fl.StringVar(&lf.page, "login-page", "", "")
	fl.StringVar(&lf.user, "login-user", "", "")
	fl.StringVar(&lf.body, "login-body", "", "")
	fl.IntVar(&lf.attempts, "login-attempts", login.DefaultAttempts, "")
	var rl rateLimitFlags
	fl.StringVar(&rl.url, "rate-limit-url", "", "")
	fl.StringVar(&rl.body, "rate-limit-body", "", "")
	fl.IntVar(&rl.requests, "rate-limit-requests", ratelimit.DefaultRequests, "")
	pages := map[ratelimit.Page]*pageFlag{}
	for _, p := range ratelimit.Pages {
		f := &pageFlag{}
		fl.StringVar(&f.url, string(p)+"-url", "", "")
		fl.StringVar(&f.body, string(p)+"-body", "", "")
		fl.StringVar(&f.page, strings.TrimPrefix(p.PageFlag(), "--"), "", "")
		pages[p] = f
	}
	mailCatcher := fl.String("mail-catcher", "", "")
	setupPath := fl.String("setup-path", "", "")
	graphQLURL := fl.String("graphql-url", "", "")
	wsURL := fl.String("ws-url", "", "")
	aiURL := fl.String("ai-url", "", "")
	aiBody := fl.String("ai-body", "", "")
	har := fl.String("har", "", "")
	harUser := fl.String("har-user", "", "")
	replayWrites := fl.Bool("replay-writes", false, "")
	zapBrowser := fl.Bool("zap-browser", false, "")
	backendURL := fl.String("backend-url", "", "")
	storageURL := fl.String("storage-url", "", "")
	source := fl.String("source", "", "")
	caFile := fl.String("ca-file", "", "")
	proxy := fl.String("proxy", "", "")
	// Allow flags before and after DIR.
	var pos []string
	for {
		if err := fl.Parse(args); errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, scanUsage)
			return exitOK
		} else if err != nil {
			fmt.Fprintf(stderr, "siegekit scan: %v\n\n%s", err, scanUsage)
			return exitUsage
		}
		if fl.NArg() == 0 {
			break
		}
		pos = append(pos, fl.Arg(0))
		args = fl.Args()[1:]
	}
	if len(pos) == 0 || len(pos) > 2 || (len(pos) == 2 && pos[0] != "image" && pos[0] != "hashfile") {
		fmt.Fprint(stderr, scanUsage)
		return exitUsage
	}
	if *yes && *noInstall {
		fmt.Fprint(stderr, "siegekit scan: --yes and --no-install cannot be used together\n")
		return exitUsage
	}
	if !slices.Contains(runner.Profiles, *profile) {
		fmt.Fprintf(stderr, "siegekit scan: --profile must be one of %s\n", strings.Join(runner.Profiles, ", "))
		return exitUsage
	}
	attemptsSet, requestsSet, fuzzTimeSet, hashModeSet := false, false, false, false
	fl.Visit(func(f *flag.Flag) {
		attemptsSet = attemptsSet || f.Name == "login-attempts"
		requestsSet = requestsSet || f.Name == "rate-limit-requests"
		fuzzTimeSet = fuzzTimeSet || f.Name == "fuzz-time"
		hashModeSet = hashModeSet || f.Name == "hash-mode"
	})
	if hashModeSet && !(len(pos) == 2 && pos[0] == "hashfile") {
		fmt.Fprint(stderr, "siegekit scan: --hash-mode only applies to hashfile scans\n")
		return exitUsage
	}
	if fuzzTimeSet && (*fuzzTime < time.Second || *fuzzTime > 24*time.Hour) {
		fmt.Fprint(stderr, "siegekit scan: --fuzz-time must be between 1s and 24h\n")
		return exitUsage
	}
	if err := lf.check(attemptsSet); err != nil {
		fmt.Fprintf(stderr, "siegekit scan: %v\n", err)
		return exitUsage
	}
	if err := rl.check(requestsSet); err != nil {
		fmt.Fprintf(stderr, "siegekit scan: %v\n", err)
		return exitUsage
	}
	anyPage := false
	for _, p := range ratelimit.Pages {
		f := pages[p]
		switch {
		case f.url != "" && f.page != "":
			fmt.Fprintf(stderr, "siegekit scan: %s and %s cannot be used together: %s reads the URL from the page's form\n", p.Flag(), p.PageFlag(), p.PageFlag())
			return exitUsage
		case f.body != "" && f.url == "" && f.page == "":
			fmt.Fprintf(stderr, "siegekit scan: --%s-body needs %s or %s\n", p, p.Flag(), p.PageFlag())
			return exitUsage
		}
		anyPage = anyPage || f.url != "" || f.page != ""
	}
	threshold, err := findings.ParseSeverity(*failOn)
	if err != nil {
		fmt.Fprintf(stderr, "siegekit scan: --fail-on: %v\n", err)
		return exitUsage
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "siegekit scan: %v\n", err)
		return exitInvalid
	}

	if *harUser != "" && *har == "" {
		fmt.Fprint(stderr, "siegekit scan: --har-user needs --har\n")
		return exitUsage
	}
	// Write replay changes data, so it is local only (ADR 0049 item 1).
	switch {
	case *replayWrites && *har == "":
		fmt.Fprint(stderr, "siegekit scan: --replay-writes needs --har\n")
		return exitUsage
	case *replayWrites && *deployed:
		fmt.Fprint(stderr, "siegekit scan: --replay-writes changes data, so it runs only on local targets, not with --deployed\n")
		return exitUsage
	}
	// So does the storage write test (ADR 0058 item 1).
	if *storageURL != "" && *deployed {
		fmt.Fprint(stderr, "siegekit scan: --storage-url uploads files to the app's storage, so it runs only on local targets, not with --deployed\n")
		return exitUsage
	}
	// ZAP's attack scan (zap-active) is local-only (ADR 0106).
	if *zapBrowser && *deployed {
		fmt.Fprint(stderr, "siegekit scan: --zap-browser enables ZAP's attack-scan browser (zap-active), which runs only on local targets, not with --deployed\n")
		return exitUsage
	}
	// Deployed opt-in login-throttle and GET rate-limit are capped at 20 (ADR 0108).
	if *deployed && lf.attempts > login.DefaultAttempts {
		fmt.Fprintf(stderr, "siegekit scan: --login-attempts over %d is not allowed with --deployed (at most %d wrong-password attempts on deployed targets)\n", login.DefaultAttempts, login.DefaultAttempts)
		return exitUsage
	}
	if *deployed && rl.body != "" {
		fmt.Fprint(stderr, "siegekit scan: --rate-limit-body sends POST requests, which can change data, so it runs only on local targets, not with --deployed\n")
		return exitUsage
	}
	if *deployed && rl.requests > ratelimit.DefaultRequests {
		fmt.Fprintf(stderr, "siegekit scan: --rate-limit-requests over %d is not allowed with --deployed (at most %d GET requests on deployed targets)\n", ratelimit.DefaultRequests, ratelimit.DefaultRequests)
		return exitUsage
	}
	if len(pos) == 1 && pos[0] == "image" {
		st, statErr := os.Stat(pos[0])
		if statErr != nil || !st.IsDir() {
			fmt.Fprint(stderr, "siegekit scan: missing image reference or .tar path (usage: siegekit scan [flags] image REF_OR_TAR)\n")
			return exitUsage
		}
	}
	if len(pos) == 2 && pos[0] == "image" {
		egress, err := egressFrom(*caFile, *proxy)
		if err != nil {
			fmt.Fprintf(stderr, "siegekit scan: %v\n", err)
			return exitUsage
		}
		if *deployed || *authorizedHost != "" || *openAPI != "" || lf.url != "" || lf.page != "" || attemptsSet || *har != "" || *replayWrites || *zapBrowser || rl.url != "" || anyPage || *mailCatcher != "" || *setupPath != "" || *graphQLURL != "" || *wsURL != "" || *aiURL != "" || *aiBody != "" || *backendURL != "" || *storageURL != "" || *source != "" {
			fmt.Fprint(stderr, "siegekit scan: --deployed, --authorized-host, --openapi, --har, --replay-writes, --zap-browser, --graphql-url, --ws-url, --ai-url, --ai-body, --backend-url, --storage-url, --source, --setup-path, --mail-catcher, the --login flags, the --rate-limit flags and the --reset, --signup and --code flags only apply to URL targets\n")
			return exitUsage
		}
		if *fuzzFlag || fuzzTimeSet {
			fmt.Fprint(stderr, "siegekit scan: --fuzz and --fuzz-time only apply to directory scans\n")
			return exitUsage
		}
		if *acceptCommons {
			fmt.Fprint(stderr, "siegekit scan: --accept-commons-clause only applies to directory scans\n")
			return exitUsage
		}
		return scanImage(pos[1], imageScan{
			only: splitList(*only), skip: splitList(*skip), threshold: threshold,
			reportDir: *reportDir, noSave: *noSave, doUpdate: *doUpdate,
			yes: *yes, noInstall: *noInstall, requireAll: *requireAll, requireComplete: *requireComplete,
			egress: egress,
		}, stdout, stderr)
	}
	if len(pos) == 1 && pos[0] == "hashfile" {
		st, statErr := os.Stat(pos[0])
		if statErr != nil || !st.IsDir() {
			fmt.Fprint(stderr, "siegekit scan: missing hashfile path (usage: siegekit scan [flags] hashfile FILE)\n")
			return exitUsage
		}
	}
	if len(pos) == 2 && pos[0] == "hashfile" {
		egress, err := egressFrom(*caFile, *proxy)
		if err != nil {
			fmt.Fprintf(stderr, "siegekit scan: %v\n", err)
			return exitUsage
		}
		if *deployed || *authorizedHost != "" || *openAPI != "" || lf.url != "" || lf.page != "" || attemptsSet || *har != "" || *replayWrites || *zapBrowser || rl.url != "" || anyPage || *mailCatcher != "" || *setupPath != "" || *graphQLURL != "" || *wsURL != "" || *aiURL != "" || *aiBody != "" || *backendURL != "" || *storageURL != "" || *source != "" {
			fmt.Fprint(stderr, "siegekit scan: --deployed, --authorized-host, --openapi, --har, --replay-writes, --zap-browser, --graphql-url, --ws-url, --ai-url, --ai-body, --backend-url, --storage-url, --source, --setup-path, --mail-catcher, the --login flags, the --rate-limit flags and the --reset, --signup and --code flags only apply to URL targets\n")
			return exitUsage
		}
		if *fuzzFlag || fuzzTimeSet {
			fmt.Fprint(stderr, "siegekit scan: --fuzz and --fuzz-time only apply to directory scans\n")
			return exitUsage
		}
		if *doUpdate {
			fmt.Fprint(stderr, "siegekit scan: --update only applies to directory and container image scans\n")
			return exitUsage
		}
		if *acceptCommons {
			fmt.Fprint(stderr, "siegekit scan: --accept-commons-clause only applies to directory scans\n")
			return exitUsage
		}
		if *caFile != "" || *proxy != "" {
			fmt.Fprint(stderr, "siegekit scan: --ca-file and --proxy only apply to directory scans and siegekit update\n")
			return exitUsage
		}
		if hashModeSet {
			if _, ok := hashcat.SupportedMode(*hashMode); !ok {
				fmt.Fprintf(stderr, "siegekit scan: unsupported --hash-mode %d\n", *hashMode)
				return exitUsage
			}
		}
		return scanHashfile(pos[1], hashfileScan{
			only: splitList(*only), skip: splitList(*skip), threshold: threshold,
			reportDir: *reportDir, noSave: *noSave,
			yes: *yes, noInstall: *noInstall, requireAll: *requireAll, requireComplete: *requireComplete,
			hashMode: *hashMode, explicitMode: hashModeSet, egress: egress,
		}, stdout, stderr)
	}
	if sc := otherScheme(pos[0]); sc != "" {
		if _, err := os.Stat(pos[0]); err != nil {
			fmt.Fprintf(stderr, "siegekit scan: %s:// URLs cannot be scanned; give an http:// or https:// URL or a directory\n", sc)
			return exitUsage
		}
	}
	if isURL(pos[0]) {
		if *doUpdate {
			fmt.Fprint(stderr, "siegekit scan: --update only applies to directory scans\n")
			return exitUsage
		}
		if *acceptCommons {
			fmt.Fprint(stderr, "siegekit scan: --accept-commons-clause only applies to directory scans\n")
			return exitUsage
		}
		if *fuzzFlag || fuzzTimeSet {
			fmt.Fprint(stderr, "siegekit scan: --fuzz and --fuzz-time only apply to directory scans\n")
			return exitUsage
		}
		if *caFile != "" || *proxy != "" {
			fmt.Fprint(stderr, "siegekit scan: --ca-file and --proxy only apply to directory scans and siegekit update\n")
			return exitUsage
		}
		return scanURL(pos[0], urlScan{
			deployed: *deployed, authorizedHost: *authorizedHost,
			only: splitList(*only), skip: splitList(*skip), threshold: threshold,
			reportDir: *reportDir, noSave: *noSave, consent: consent{yes: *yes, none: *noInstall},
			requireAll: *requireAll, requireComplete: *requireComplete, openAPI: *openAPI, profile: *profile, login: lf,
			har: *har, harUser: *harUser, replayWrites: *replayWrites, zapBrowser: *zapBrowser, rateLimit: rl, pageFlags: pages,
			mailCatcher: *mailCatcher, setupPath: *setupPath, graphQLURL: *graphQLURL, wsURL: *wsURL, aiURL: *aiURL, aiBody: *aiBody, backendURL: *backendURL, storageURL: *storageURL, source: *source,
		}, stdout, stderr)
	}
	egress, err := egressFrom(*caFile, *proxy)
	if err != nil {
		fmt.Fprintf(stderr, "siegekit scan: %v\n", err)
		return exitUsage
	}
	if *deployed || *authorizedHost != "" || *openAPI != "" || lf.url != "" || lf.page != "" || attemptsSet || *har != "" || *replayWrites || *zapBrowser || rl.url != "" || anyPage || *mailCatcher != "" || *setupPath != "" || *graphQLURL != "" || *wsURL != "" || *aiURL != "" || *aiBody != "" || *backendURL != "" || *storageURL != "" || *source != "" {
		fmt.Fprint(stderr, "siegekit scan: --deployed, --authorized-host, --openapi, --har, --replay-writes, --zap-browser, --graphql-url, --ws-url, --ai-url, --ai-body, --backend-url, --storage-url, --source, --setup-path, --mail-catcher, the --login flags, the --rate-limit flags and the --reset, --signup and --code flags only apply to URL targets\n")
		return exitUsage
	}
	if hasMobileExt(pos[0]) {
		st, statErr := os.Stat(pos[0])
		if statErr != nil || !st.IsDir() {
			if *fuzzFlag || fuzzTimeSet {
				fmt.Fprint(stderr, "siegekit scan: --fuzz and --fuzz-time only apply to directory scans\n")
				return exitUsage
			}
			if *doUpdate {
				fmt.Fprint(stderr, "siegekit scan: --update only applies to directory and container image scans\n")
				return exitUsage
			}
			if *acceptCommons {
				fmt.Fprint(stderr, "siegekit scan: --accept-commons-clause only applies to directory scans\n")
				return exitUsage
			}
			if *caFile != "" || *proxy != "" {
				fmt.Fprint(stderr, "siegekit scan: --ca-file and --proxy only apply to directory scans and siegekit update\n")
				return exitUsage
			}
			return scanMobile(pos[0], mobileScan{
				only: splitList(*only), skip: splitList(*skip), threshold: threshold,
				reportDir: *reportDir, noSave: *noSave,
				yes: *yes, noInstall: *noInstall, requireAll: *requireAll, requireComplete: *requireComplete,
				egress: egress,
			}, stdout, stderr)
		}
	}
	target, err := resolveDir(pos[0])
	if err != nil {
		return fail(err)
	}
	all, err := plugins.Builtin()
	if err != nil {
		return fail(err)
	}
	var roots deps.Roots
	dir, dirErr := dataDir()
	if dirErr == nil {
		roots = rootsIn(dir)
	} else if !*noSave {
		return fail(fmt.Errorf("%w (or use --no-save)", dirErr))
	}
	roots.Target, roots.Egress = target, egress
	accepted := *acceptCommons || commonsClauseAccepted(dir)
	available := all
	if accepted || *fuzzFlag {
		available = slices.Clone(all)
		for i, m := range available {
			if (accepted && m.ID == commonsClausePluginID && m.OptIn) || (*fuzzFlag && m.Family == "fuzz" && m.OptIn) {
				clone := *m
				clone.OptIn = false
				available[i] = &clone
			}
		}
	}
	if *fuzzFlag && *only != "" {
		fmt.Fprint(stderr, "siegekit scan: --fuzz cannot be combined with --only; add fuzz to --only instead, such as --only sast,fuzz\n")
		return exitUsage
	}
	selected, builtins, err := runner.Select(available, checks.Builtin(), "repo", splitList(*only), splitList(*skip))
	if err != nil {
		return fail(err)
	}
	if *profile == "quick" && (*fuzzFlag || slices.ContainsFunc(selected, func(m *manifest.Manifest) bool { return m.Family == "fuzz" })) {
		fmt.Fprint(stderr, "siegekit scan: fuzzing does not run with --profile quick; use --profile full (the default)\n")
		return exitUsage
	}
	if *acceptCommons && !*noSave {
		if err := saveCommonsClauseAcceptance(dir); err != nil {
			return fail(fmt.Errorf("save Commons Clause acceptance: %w", err))
		}
	}
	in := bufio.NewReader(stdin)
	toPrepare := selected
	commonsSkipped := false
	if !accepted && slices.ContainsFunc(selected, func(m *manifest.Manifest) bool { return m.ID == commonsClausePluginID }) {
		if !*noInstall && stdinIsTerminal() && askCommonsClause(in, stdout) {
			if !*noSave {
				if err := saveCommonsClauseAcceptance(dir); err != nil {
					return fail(fmt.Errorf("save Commons Clause acceptance: %w", err))
				}
			}
		} else {
			commonsSkipped = true
			toPrepare = slices.DeleteFunc(slices.Clone(selected), func(m *manifest.Manifest) bool { return m.ID == commonsClausePluginID })
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	dataRoot := roots.Data
	ex, unavailable, fetched, notes, err := prepare(ctx, toPrepare, roots, consent{yes: *yes, none: *noInstall, in: in}, stdout)
	if err != nil {
		return fail(err)
	}
	if commonsSkipped {
		if unavailable == nil {
			unavailable = map[string]report.Unavailable{}
		}
		unavailable[commonsClausePluginID] = report.Skip(report.CauseNotConfirmed, "Commons Clause license not accepted (type \"accept commons clause\" in a terminal or pass --accept-commons-clause; --yes does not accept it)")
	}
	if *doUpdate && ex != nil {
		if err := refreshSelectedData(ctx, ex, selected, unavailable, fetched, dataRoot, egress, stdout); err != nil {
			return fail(err)
		}
	}
	env := runner.Environment(ctx, ex)
	fmt.Fprintf(stdout, "Environment: %s\n", env)
	fmt.Fprintf(stdout, "Scanning %s with %d check(s).\n", target, len(selected)+len(builtins))
	run, err := runner.Run(ctx, ex, selected, runner.Options{Version: version, TargetDir: target, DataRoot: dataRoot, FilesRoot: roots.Files, Checks: builtins, Unavailable: unavailable, Notes: notes, Environment: env, FuzzTime: *fuzzTime})
	if errors.Is(err, context.Canceled) {
		return fail(errors.New("interrupted; no report written"))
	}
	if err != nil {
		return fail(err)
	}

	return finish(run, *reportDir, *noSave, filepath.Base(target), threshold, *requireAll, *requireComplete, stdout, stderr)
}

func refreshSelectedData(ctx context.Context, ex engine, selected []*manifest.Manifest, unavailable map[string]report.Unavailable, fetched map[string]bool, dataRoot string, egress sandbox.Egress, stdout io.Writer) error {
	if dataRoot == "" {
		return errors.New("cannot find a directory for downloaded data")
	}
	var refresh []*manifest.Manifest
	for _, m := range selected {
		if _, ok := unavailable[m.ID]; !ok && m.Data != nil && !fetched[m.ID] {
			refresh = append(refresh, m)
		}
	}
	if len(refresh) == 0 {
		return nil
	}
	fmt.Fprintln(stdout, "Updating tool data (network access, none of your files).")
	results, err := runner.Update(ctx, ex, refresh, dataRoot, "", egress)
	if err != nil {
		return err
	}
	for _, r := range results {
		if r.Err != nil {
			// Keep going: the scan uses the older data.
			fmt.Fprintf(stdout, "  %-18s update failed - %v\n", r.ID, r.Err)
		}
	}
	return nil
}

// badCause is told which checks were skipped with no valid cause; the
// tests make it fail them, so every skip in every tested path has one.
var badCause = func([]string) {}

// finish writes the reports, prints the summary, saves the run unless
// noSave, and returns the exit code.
func finish(run *report.Run, reportDir string, noSave bool, name string, threshold findings.Severity, requireAll, requireComplete bool, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintf(stderr, "siegekit scan: %v\n", err)
		return exitInvalid
	}
	if bad := run.CheckCauses(); len(bad) > 0 {
		badCause(bad)
		fmt.Fprintf(stderr, "siegekit scan: SiegeKit bug: %s skipped with no valid cause; reported as failed\n", strings.Join(bad, ", "))
	}
	var st *store.Store
	dir, dirErr := dataDir()
	if !noSave && dirErr != nil {
		return fail(fmt.Errorf("%w (or use --no-save)", dirErr))
	}
	if dirErr == nil {
		// Compare with the last saved run of this target (ADR 0013), also
		// with --no-save, which only stops this run from being saved.
		runs := &store.Store{Dir: filepath.Join(dir, "runs")}
		if id, prev, err := runs.Latest(run.Target); err != nil {
			fmt.Fprintf(stderr, "siegekit scan: cannot compare with earlier runs: %v\n", err)
		} else if prev != nil {
			run.Comparison = store.Comparison(id, prev, run)
		}
		if !noSave {
			st = runs
		}
	}
	paths, err := writeReports(reportDir, run)
	if err != nil {
		return fail(err)
	}

	fmt.Fprintf(stdout, "\n%s\n", run.Headline())
	if v := run.VerdictSentence(); v != "" {
		fmt.Fprintln(stdout, v)
	}
	if ls := run.LedgerSummaryLine(); ls != "" {
		fmt.Fprintln(stdout, ls)
	}
	if ls := run.LanguagesSummaryLine(); ls != "" {
		fmt.Fprintln(stdout, ls)
	}
	if !run.Complete() {
		fmt.Fprintln(stdout, "This run is incomplete: at least one check failed, timed out or was cut short.")
	}
	if n := run.GapCount(); n > 0 {
		fmt.Fprintf(stdout, "%d file(s) or item(s) could not be checked; each check below names them", n)
		if requireComplete {
			fmt.Fprintln(stdout, " (--require-complete: the run counts as incomplete).")
		} else {
			fmt.Fprintln(stdout, " (use --require-complete to fail the run on them).")
		}
	}
	fmt.Fprintln(stdout)
	for _, p := range run.Plugins {
		line := fmt.Sprintf("  %-20s %-10s %d finding(s)", p.ID, p.Status(), run.FoundBy(p.ID))
		if n := run.MergedNote(p); n != "" {
			line += " (" + n + ")"
		}
		if p.Reason() != "" {
			line += " - " + p.Reason()
		}
		if n := p.IgnoreNote(); n != "" {
			line += " (repository ignores: " + n + ")"
		}
		if p.Input() != "" {
			line += " (tested from " + p.Input() + ")"
		}
		if p.Result() != "" {
			line += " (result: " + p.Result() + ")"
		}
		if p.Stop() != "" {
			line += " (cut short: " + string(p.Stop()) + ")"
		}
		if !p.Failures().Empty() {
			line += " (failures: " + p.Failures().String() + ")"
		}
		if n := p.GapNote(); n != "" {
			line += " (gaps: " + n + ")"
		}
		if n := p.CandidateNote(); n != "" {
			line += " (not reported: " + n + ")"
		}
		if p.Completeness() == report.NotProven {
			line += " (not proven complete)"
		}
		if p.Requests() > 0 || p.Refused() > 0 {
			line += fmt.Sprintf(" (%d request(s) answered by the target, %d refused by SiegeKit", p.Requests(), p.Refused())
			if len(p.RefusedTo()) > 0 {
				line += ": " + strings.Join(p.RefusedTo()[:min(3, len(p.RefusedTo()))], ", ")
				if len(p.RefusedTo()) > 3 {
					line += ", ... (all in report.json)"
				}
			}
			line += ")"
		}
		fmt.Fprintln(stdout, line)
	}
	if c := run.Comparison; c != nil {
		fmt.Fprintf(stdout, "\n%s\n", c.Summary())
		if n := c.VersionNote(run.SiegeKitVersion); n != "" {
			fmt.Fprintln(stdout, n)
		}
	}
	fmt.Fprintf(stdout, "\nReports: %s\n", strings.Join(paths, ", "))
	if st != nil {
		id, err := st.Save(run, name)
		if err != nil {
			return fail(fmt.Errorf("save run: %w", err))
		}
		fmt.Fprintf(stdout, "Saved run %s\n", id)
	}
	fmt.Fprintln(stdout, "Automated checks do not cover everything; see \"Not tested by SiegeKit\" in the HTML report.")
	code := run.ExitCode(threshold, requireComplete)
	if requireAll && code == report.ExitClean {
		// Only a missing or declined dependency counts (ADR 0016, ADR 0041):
		// a check left out by the target mode, the profile, a missing input
		// or the target's files is not a missing dependency.
		for _, p := range run.Plugins {
			if p.Status() == report.Skipped && p.Cause().MissingDependency() {
				fmt.Fprintln(stdout, "Incomplete (--require-all): tests were skipped for missing dependencies.")
				return report.ExitIncomplete
			}
		}
	}
	return code
}

// consent is the user's standing answer, if any, from the command line.
// data means downloading tool data needs no question ('siegekit update').
// in overrides stdin when a prior prompt already buffered it.
type consent struct {
	yes, none, data bool
	in              io.Reader
}

// prepare finds the container engine and each plugin's dependencies, asks
// before installing missing ones (ADR 0016), and returns the plugins that
// cannot run and those whose data was downloaded now. ex is nil when there
// is no working engine.
func prepare(ctx context.Context, selected []*manifest.Manifest, roots deps.Roots, c consent, out io.Writer) (ex engine, un map[string]report.Unavailable, fetched map[string]bool, notes map[string]string, err error) {
	if len(selected) == 0 {
		return nil, nil, nil, nil, nil
	}
	// An engine that is installed but does not work (it does not answer,
	// or SIEGEKIT_ENGINE is wrong) is said with its error, never as "none
	// found" (fresh review round 4, PR #102).
	broken := func(err error) (engine, map[string]report.Unavailable, map[string]bool, map[string]string, error) {
		if ctx.Err() != nil {
			return nil, nil, nil, nil, ctx.Err()
		}
		fmt.Fprintf(out, "The container engine is not working, so only built-in checks run: %v\n", err)
		un := deps.NoEngine(selected, err.Error())
		for id, u := range un {
			un[id] = u.Failed()
		}
		return nil, un, nil, nil, nil
	}
	eng, err := newEngine(ctx)
	if errors.Is(err, sandbox.ErrNoEngine) { // Detect returns it bare: its text is the reason
		fmt.Fprintln(out, deps.EngineHelp(runtime.GOOS))
		return nil, deps.NoEngine(selected, err.Error()), nil, nil, nil
	}
	if err != nil {
		return broken(err)
	}
	opened = append(opened, eng)
	if c.data {
		roots.Update = true
	}
	all, err := deps.Plan(ctx, eng, selected, roots)
	if err == nil {
		all, err = deps.PlanGo(ctx, eng, all, selected, roots)
	}
	if err != nil {
		return broken(err)
	}
	if c.data {
		// Asked for explicitly: data is downloaded without a question.
		for i := range all {
			if all[i].Kind == deps.Data {
				all[i].Installed = false
			}
		}
	}
	var auto []deps.Dep
	missing := deps.Missing(all)
	if len(missing) > 0 && !c.none {
		deps.AddSizes(ctx, sizer, all)
		missing = deps.Missing(all)
	}
	if c.data {
		var ask []deps.Dep
		for _, d := range missing {
			if d.Kind == deps.Data {
				auto = append(auto, d)
			} else {
				ask = append(ask, d)
			}
		}
		missing = ask
		deps.Describe(out, slices.DeleteFunc(slices.Clone(all), func(d deps.Dep) bool { return d.Kind == deps.Data }))
	} else {
		deps.Describe(out, all)
	}
	var chosen []deps.Dep
	notChosen := func(d deps.Dep) report.Unavailable {
		return report.Skip(report.CauseDeclined, "you declined "+d.Name())
	}
	switch {
	case len(missing) == 0:
	case c.yes:
		chosen = missing
	case c.none:
		fmt.Fprintln(out, "Not installing anything (--no-install).")
		notChosen = func(d deps.Dep) report.Unavailable {
			return report.Skip(report.CauseMissingDependency, d.Name()+" is not installed (--no-install)")
		}
	case !stdinIsTerminal():
		fmt.Fprintln(out, "Not installing anything: no terminal to ask in. Use --yes to install, or --no-install to silence this.")
		notChosen = func(d deps.Dep) report.Unavailable {
			return report.Skip(report.CauseMissingDependency, d.Name()+" is not installed (no terminal to ask; use --yes)")
		}
	default:
		askIn := c.in
		if askIn == nil {
			askIn = stdin
		}
		chosen = deps.Ask(askIn, out, missing)
	}
	chosen = append(chosen, auto...)
	un, notes, err = deps.Install(ctx, eng, eng, all, chosen, roots, notChosen, out)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	fetched = map[string]bool{}
	for _, d := range chosen {
		if _, failed := un[d.Plugin.ID]; d.Kind == deps.Data && !failed {
			fetched[d.Plugin.ID] = true
		}
	}
	var skipped []string
	for _, m := range selected {
		if u, ok := un[m.ID]; ok && u.Status() == report.Skipped {
			skipped = append(skipped, m.ID)
		}
	}
	if len(skipped) > 0 {
		fmt.Fprintf(out, "Skipped because a dependency is not installed: %s.\n", strings.Join(skipped, ", "))
	}
	return eng, un, fetched, notes, nil
}

// resolveDir returns the absolute, symlink-free path of an existing directory,
// so the path mounted into the container is the one that was checked.
func resolveDir(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	st, err := os.Stat(real)
	if err != nil {
		return "", err
	}
	if !st.IsDir() {
		return "", fmt.Errorf("%s is not a directory", p)
	}
	return real, nil
}

func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// rootsIn returns where downloaded data and pinned files are kept under
// SiegeKit's data directory dir.
func rootsIn(dir string) deps.Roots {
	return deps.Roots{Data: filepath.Join(dir, "data"), Files: filepath.Join(dir, "files")}
}

// dataDir is $XDG_DATA_HOME/siegekit, or ~/.local/share/siegekit.
func dataDir() (string, error) {
	if d := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(d) {
		return filepath.Join(d, "siegekit"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot find a directory to save runs: %w", err)
	}
	return filepath.Join(home, ".local", "share", "siegekit"), nil
}

const (
	commonsClausePluginID = "opengrep-community"
	commonsClausePhrase   = "accept commons clause"
)

func commonsClauseStampPath(dir string) string {
	return filepath.Join(dir, "consents", "opengrep-rules-commons-clause")
}

func commonsClauseAccepted(dir string) bool {
	if dir == "" {
		return false
	}
	p := commonsClauseStampPath(dir)
	rootSt, rootErr := os.Lstat(dir)
	dirSt, dirErr := os.Lstat(filepath.Dir(p))
	st, err := os.Lstat(p)
	return rootErr == nil && rootSt.IsDir() && dirErr == nil && dirSt.IsDir() && err == nil && st.Mode().IsRegular()
}

func saveCommonsClauseAcceptance(dir string) error {
	if dir == "" {
		return nil
	}
	p := commonsClauseStampPath(dir)
	parent := filepath.Dir(p)
	for _, d := range []string{dir, parent} {
		if st, err := os.Lstat(d); err == nil && !st.IsDir() {
			return fmt.Errorf("consent directory %s is not a regular directory", d)
		}
	}
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	for _, d := range []string{dir, parent} {
		if st, err := os.Lstat(d); err != nil {
			return err
		} else if !st.IsDir() {
			return fmt.Errorf("consent directory %s is not a regular directory", d)
		}
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600) // #nosec G304 -- private SiegeKit data dir; symlinks refused
	if err != nil {
		return err
	}
	err = f.Chmod(0o600)
	if err == nil {
		_, err = fmt.Fprintf(f, "acceptedAt: %s\nlicense: LGPL-2.1 AND LicenseRef-Commons-Clause-1.0\npackage: opengrep/opengrep-rules\n", time.Now().UTC().Format(time.RFC3339))
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func askCommonsClause(in *bufio.Reader, out io.Writer) bool {
	fmt.Fprintln(out, "opengrep-community uses opengrep-rules (LGPL-2.1 with Commons Clause License Condition v1.0), which prohibits selling a product or service whose value derives substantially from those rules. --yes does not accept this restriction.")
	fmt.Fprintf(out, "Type %q to accept and allow opengrep-community, or press Enter to skip: ", commonsClausePhrase)
	line, _ := in.ReadString('\n')
	if !strings.HasSuffix(line, "\n") {
		fmt.Fprintln(out)
	}
	return strings.TrimSpace(line) == commonsClausePhrase
}

// writeReports writes the three report formats into dir (mode 0700, files
// 0600, because findings can point at secrets).
func writeReports(dir string, run *report.Run) ([]string, error) {
	run.NotTested = report.NotTested(urlcheck.NotTested(), run.DOMXSSTested)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	writers := []struct {
		name  string
		write func(io.Writer, *report.Run) error
	}{
		{"report.html", report.WriteHTML},
		{"report.json", report.WriteJSON},
		{"report.sarif", report.WriteSARIF},
	}
	if run.Ledger != nil {
		writers = append(writers, struct {
			name  string
			write func(io.Writer, *report.Run) error
		}{"ledger.json", report.WriteLedger})
	}
	if len(run.SBOM) > 0 {
		writers = append(writers, struct {
			name  string
			write func(io.Writer, *report.Run) error
		}{"sbom.cdx.json", report.WriteSBOM})
	}
	var paths []string
	for _, r := range writers {
		p := filepath.Join(dir, r.name)
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600) // #nosec G304 -- the report directory the user chose; symlinks refused
		if err != nil {
			return nil, err
		}
		err = f.Chmod(0o600)
		if err == nil {
			err = r.write(f, run)
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return nil, fmt.Errorf("write %s: %w", p, err)
		}
		paths = append(paths, p)
	}
	return paths, nil
}

// quickPlugins are the attack-test plugins --profile quick leaves out.
var quickPlugins = []string{"zap-active", "nuclei-intrusive", "nuclei-default-login", "schemathesis"}

// profileHelp is --profile's entry in the help, wrapped like the others.
func profileHelp() string {
	const indent = "                    "
	words := strings.Fields("full (default) runs every check; quick leaves out the attack tests of URL scans (" +
		strings.Join(slices.Concat(quickPlugins, urlcheck.QuickLeavesOut()), ", ") + ");")
	lines := []string{"  --profile NAME    " + words[0]}
	for _, w := range words[1:] {
		if last := &lines[len(lines)-1]; len(*last)+1+len(w) <= 76 {
			*last += " " + w
		} else {
			lines = append(lines, indent+w)
		}
	}
	return strings.Join(lines, "\n")
}
