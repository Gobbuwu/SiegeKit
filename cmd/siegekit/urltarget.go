package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/aiendpoint"
	"github.com/Gobbuwu/SiegeKit/internal/audit"
	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/backend"
	"github.com/Gobbuwu/SiegeKit/internal/checks"
	"github.com/Gobbuwu/SiegeKit/internal/coderoutes"
	"github.com/Gobbuwu/SiegeKit/internal/deps"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/graphql"
	"github.com/Gobbuwu/SiegeKit/internal/login"
	"github.com/Gobbuwu/SiegeKit/internal/mailcatcher"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/openapi"
	"github.com/Gobbuwu/SiegeKit/internal/publicmaps"
	"github.com/Gobbuwu/SiegeKit/internal/ratelimit"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
	"github.com/Gobbuwu/SiegeKit/internal/served"
	"github.com/Gobbuwu/SiegeKit/internal/setuppage"
	"github.com/Gobbuwu/SiegeKit/internal/target"
	"github.com/Gobbuwu/SiegeKit/internal/urlcheck"
	"github.com/Gobbuwu/SiegeKit/internal/verify"
	"github.com/Gobbuwu/SiegeKit/internal/websocket"
	"github.com/Gobbuwu/SiegeKit/plugins"
)

// resolver looks up target host names; tests replace it.
var resolver target.Resolver

// hostOS is runtime.GOOS; tests replace it.
var hostOS = runtime.GOOS

// activeRunner runs active plugins when the engine is not a
// *sandbox.Engine; tests set it.
var activeRunner runner.ActiveRunner

// reachable checks that the target answers before the first plugin runs;
// tests replace it.
var reachable = egress.Reachable

// newWatch is egress.NewWatch; tests replace it.
var newWatch = egress.NewWatch

// specSend fetches an OpenAPI spec from the target, and is the spec
// probe's transport; tests replace it.
var specSend egress.Sender = egress.SendHeader

// checkSend is the transport of SiegeKit's own checks' sessions; tests
// replace it.
var checkSend egress.Sender = egress.SendHeader

// prover checks deployed-mode proof of control; tests replace it.
var prover interface {
	Check(ctx context.Context, u *target.URL, addrs []netip.Addr, token string, header http.Header) (string, error)
} = &verify.Checker{}

func isURL(s string) bool {
	l := strings.ToLower(s)
	return strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://")
}

// otherScheme returns the scheme of a URL that SiegeKit cannot scan, such
// as ftp://, or "" if s does not start with "scheme://".
func otherScheme(s string) string {
	scheme, _, ok := strings.Cut(s, "://")
	if !ok || scheme == "" || isURL(s) {
		return ""
	}
	for i, c := range scheme {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.')) {
			return ""
		}
	}
	return scheme
}

// urlScan holds the scan flags that apply to a URL target.
type urlScan struct {
	deployed        bool
	authorizedHost  string
	only, skip      []string
	threshold       findings.Severity
	reportDir       string
	noSave          bool
	consent         consent
	requireAll      bool
	requireComplete bool
	openAPI         string // --openapi: a file or a URL on the target's origin
	profile         string // --profile: full or quick
	login           loginFlags
	loginPassword   string // SIEGEKIT_LOGIN_PASSWORD (ADR 0062)
	har, harUser    string // --har and --har-user (ADR 0035)
	replayWrites    bool   // --replay-writes (ADR 0049)
	zapBrowser      bool   // --zap-browser (DoD 1.16, ADR 0106)
	rateLimit       rateLimitFlags
	pageFlags       map[ratelimit.Page]*pageFlag // --reset-url and the like (ADR 0055)
	mailCatcher     string                       // --mail-catcher (ADR 0056)
	setupPath       string                       // --setup-path (issue #132, ADR 0105)
	graphQLURL      string                       // --graphql-url (DoD 1.13, ADR 0112)
	wsURL           string                       // --ws-url (DoD 1.14, ADR 0113)
	aiURL           string                       // --ai-url (DoD 3, ADR 0118)
	aiBody          string                       // --ai-body (DoD 3, ADR 0118)
	backendURL      string                       // --backend-url (ADR 0037)
	storageURL      string                       // --storage-url (ADR 0058)
	source          string                       // --source: the app's repository (ADR 0037)

	// Read from --har, SIEGEKIT_SESSION_B, SIEGEKIT_SESSION_C and
	// SIEGEKIT_SESSION_CODE before any request.
	harRequests *authz.HAR
	graphQLHAR  *authz.GraphQLHAR
	graphQLPath string
	wsHAR       *authz.WebSocketHAR
	wsPath      string
	aiEndpoint  *aiendpoint.Endpoint
	sessionB    http.Header
	sessionC    http.Header   // an account outside A's shared spaces (ADR 0051)
	codeSession http.Header   // signed-in session for code-limit (issue #125, ADR 0105)
	setupPaths  []string      // validated --setup-path paths (issue #132, ADR 0105)
	writes      *authz.Writes // read only with --replay-writes
	// Read from --rate-limit-url and --rate-limit-body before any request.
	rateEndpoint *ratelimit.Endpoint
	// Read from the page flags, else from --har, before any request.
	pageEndpoints map[ratelimit.Page]*ratelimit.Endpoint
	harPages      ratelimit.HARPages
	// Read from --mail-catcher before any request.
	catcherURL *target.URL
	// Read from --backend-url and --source before any request.
	backend *backend.Backend
	storage *backend.Storage
	repo    *checks.Source
	// Read from SIEGEKIT_SUPABASE_KEY before any request, for an app whose
	// scripts have no Supabase key (ADR 0061).
	supabaseKey string
	// Read from --source on local targets: the routes of the app's
	// server code, for the route sweep (ADR 0053).
	code    *coderoutes.Result
	codeErr error
	// Read from SIEGEKIT_EXTRA_HEADERS before any request (ADR 0070): sent
	// on every request to the target's origin, never to another host.
	extraHeaders http.Header
	// in reads every typed answer, so one prompt cannot swallow the next.
	in *bufio.Reader
}

// rateLimitFlags are the --rate-limit flags of the rate-limit check
// (ADR 0036).
type rateLimitFlags struct {
	url, body string
	requests  int
}

// check accepts --rate-limit-body and --rate-limit-requests only with
// --rate-limit-url.
func (f rateLimitFlags) check(requestsSet bool) error {
	switch {
	case f.url == "" && (f.body != "" || requestsSet):
		return errors.New("--rate-limit-body and --rate-limit-requests need --rate-limit-url")
	case f.requests < ratelimit.MinRequests || f.requests > ratelimit.MaxRequests:
		return fmt.Errorf("--rate-limit-requests must be from %d to %d", ratelimit.MinRequests, ratelimit.MaxRequests)
	}
	return nil
}

// rateLimitCheck runs the rate-limit check and the page checks; tests
// replace it.
var rateLimitCheck = ratelimit.Check

// pageFlag is a page's URL, page and body flags, such as --reset-url,
// --reset-page and --reset-body (ADR 0055, ADR 0069).
type pageFlag struct{ url, page, body string }

// openCatcher opens the mail catcher; tests replace it.
var openCatcher = mailcatcher.Open

// sprayCheck runs the spraying check; tests replace it.
var sprayCheck = login.Spray

// loginFlags are the --login flags of the login throttling check
// (ADR 0030).
type loginFlags struct {
	url, page, user, body string
	attempts              int
}

// check accepts all three of --login-url (or --login-page), --login-user
// and --login-body or none, and --login-attempts only with them.
func (f loginFlags) check(attemptsSet bool) error {
	n := 0
	for _, v := range []string{f.url + f.page, f.user, f.body} {
		if v != "" {
			n++
		}
	}
	switch {
	case f.url != "" && f.page != "":
		return errors.New("--login-url and --login-page cannot be used together: --login-page reads the URL from the page's form")
	case n != 0 && n != 3:
		return errors.New("--login-url (or --login-page), --login-user and --login-body are needed together")
	case attemptsSet && n == 0:
		return errors.New("--login-attempts needs --login-url (or --login-page), --login-user and --login-body")
	case f.attempts < login.MinAttempts || f.attempts > login.MaxAttempts:
		return fmt.Errorf("--login-attempts must be from %d to %d", login.MinAttempts, login.MaxAttempts)
	}
	return nil
}

// loginCheck runs the login throttling check; tests replace it.
var loginCheck = login.Check

// scanURL applies the target rules of ADR 0005, then runs the active
// plugins (ADR 0023). Deployed mode checks proof of control (a GET of the
// well-known file from the pinned addresses, or a DNS TXT lookup) before
// asking for confirmation. No test traffic is sent before the target is
// allowed, the plan is printed and the run is in the audit log.
func scanURL(raw string, o urlScan, stdout, stderr io.Writer) int {
	deployed, authorizedHost := o.deployed, o.authorizedHost
	refuse := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "siegekit scan: refused: "+format+"\n", a...)
		return exitInvalid
	}
	// Refused before any DNS lookup or request: --deployed only ever accepts
	// a host name typed by the person (ADR 0005, owner decision 2026-11-19).
	if deployed && authorizedHost != "" {
		return refuse("--authorized-host is not accepted for deployed targets; the person running SiegeKit types the host name in a terminal")
	}
	u, err := target.Parse(raw)
	if err != nil {
		return refuse("%v", err)
	}
	o.in = bufio.NewReader(stdin)
	// A spec file is read now, so a wrong path is reported before any
	// request; a spec URL is fetched after the run is allowed.
	var spec specSource
	if o.openAPI != "" {
		if spec, err = openAPISource(o.openAPI, u); err != nil {
			return refuse("--openapi: %v", err)
		}
	}
	// The login is checked now too, so a mistake is reported before any
	// request.
	var lg *login.Login
	switch {
	case o.login.url != "":
		lg, err = login.Parse(o.login.url, o.login.user, o.login.body, u)
	case o.login.page != "":
		lg, err = login.ParsePage(o.login.page, o.login.user, o.login.body, u)
	}
	if err != nil {
		return refuse("%v", err)
	}
	// So is the test account's password (ADR 0062). It is kept in memory
	// only, and never written to the plan, the report or the audit log.
	if lg != nil {
		if deployed && u.Scheme != "https" {
			return refuse("%s runs on a deployed target only over https; %s would send %s unencrypted", login.ID, u.Origin(), login.PasswordEnv)
		}
		if p, ok := os.LookupEnv(login.PasswordEnv); ok {
			if err := login.CheckPassword(p); err != nil {
				return refuse("%v", err)
			}
			o.loginPassword = p
		}
	}
	// So is the rate-limit URL (ADR 0036).
	if o.rateLimit.url != "" {
		if o.rateEndpoint, err = ratelimit.Parse(o.rateLimit.url, o.rateLimit.body, u); err != nil {
			return refuse("%v", err)
		}
	}
	// So are the reset, sign-up and code pages (ADR 0055).
	o.pageEndpoints = map[ratelimit.Page]*ratelimit.Endpoint{}
	for _, p := range ratelimit.Pages {
		f := o.pageFlags[p]
		switch {
		case f == nil:
		case f.url != "":
			o.pageEndpoints[p], err = ratelimit.ParsePage(p, f.url, f.body, u)
		case f.page != "":
			o.pageEndpoints[p], err = ratelimit.ParsePageForm(p, f.page, f.body, u)
		}
		if err != nil {
			return refuse("%v", err)
		}
	}
	// So is the mail catcher (ADR 0056).
	if o.mailCatcher != "" {
		if o.catcherURL, err = mailcatcher.Parse(o.mailCatcher); err != nil {
			return refuse("%v", err)
		}
	}
	// So are any extra first-run setup/install paths (issue #132, ADR 0105).
	if o.setupPath != "" {
		if o.setupPaths, err = setuppage.ParsePaths(o.setupPath, u); err != nil {
			return refuse("%v", err)
		}
	}
	// So is the GraphQL endpoint URL (DoD 1.13, ADR 0112).
	if o.graphQLURL != "" {
		if o.graphQLPath, err = graphql.ParseURL(o.graphQLURL, u); err != nil {
			return refuse("%v", err)
		}
	}
	// So is the WebSocket endpoint URL (DoD 1.14, ADR 0113).
	if o.wsURL != "" {
		if o.wsPath, err = websocket.ParseURL(o.wsURL, u); err != nil {
			return refuse("%v", err)
		}
	}
	// So is the AI endpoint URL and body template (DoD 3, ADR 0118).
	if o.aiURL != "" || o.aiBody != "" {
		if o.aiEndpoint, err = aiendpoint.Parse(o.aiURL, o.aiBody, u); err != nil {
			return refuse("%v", err)
		}
	}
	// So are the backend URL and the repository (ADR 0037).
	if o.backendURL != "" {
		if o.backend, err = backend.Parse(o.backendURL); err != nil {
			return refuse("%v", err)
		}
	}
	if o.storageURL != "" {
		if o.storage, err = backend.ParseStorage(o.storageURL); err != nil {
			return refuse("%v", err)
		}
	}
	// So is the Supabase key for an app whose scripts have none (ADR 0061):
	// a secret or service key is refused here, before any request.
	if o.backend != nil || o.storage != nil {
		if k, ok := os.LookupEnv(backend.KeyEnv); ok {
			if o.supabaseKey, err = backend.ParseKey(k); err != nil {
				return refuse("%v", err)
			}
		}
	}
	if o.source != "" {
		var repoSpec *openapi.Spec
		if o.repo, repoSpec, err = readSource(o.source); err != nil {
			return refuse("--source: %v", err)
		}
		spec.repo = repoSpec
		if !o.deployed {
			r, err := coderoutes.FromPath(o.source)
			o.code, o.codeErr = &r, err
		}
	}
	// So are the HAR file and account B's session (ADR 0035).
	if o.har != "" {
		data, err := readHAR(o.har)
		if err != nil {
			return refuse("--har: %v", err)
		}
		harRequests, harErr := authz.ParseHAR(data, u)
		if harErr != nil && !authz.IsNoTargetRequests(harErr) {
			return refuse("--har: %v", harErr)
		}
		if o.graphQLHAR, err = authz.ParseGraphQLHAR(data, u); err != nil {
			return refuse("--har: %v", err)
		}
		if o.wsHAR, err = authz.ParseWebSocketHAR(data, u); err != nil {
			return refuse("--har: %v", err)
		}
		if harErr != nil {
			if len(o.wsHAR.Endpoints) == 0 {
				return refuse("--har: %v", harErr)
			}
			harRequests = authz.EmptyHAR()
		}
		o.harRequests = harRequests
		// A page given by its flags wins over the recorded one.
		if o.harPages, err = ratelimit.PagesFromHAR(data, u, filepath.Base(o.har)); err != nil {
			return refuse("--har: %v", err)
		}
		for p, e := range o.harPages.Pages {
			if o.pageEndpoints[p] == nil {
				o.pageEndpoints[p] = e
			}
		}
		if o.replayWrites {
			if o.writes, err = authz.ParseWrites(data, u); err != nil {
				return refuse("--har: %v", err)
			}
			if !deployed && spec.spec != nil {
				base, _ := openapi.BasePath(spec.spec.Data, spec.spec.Format)
				o.writes.AddSpecWrites(spec.spec.Data, spec.spec.Format, base)
			}
		}
		if s, ok := os.LookupEnv(authz.SessionEnv); ok {
			if o.sessionB, err = authz.ParseSession(s); err != nil {
				return refuse("%v", err)
			}
			if deployed && u.Scheme != "https" {
				return refuse("%s is sent to a deployed target only over https; %s would send it unencrypted", authz.SessionEnv, u.Origin())
			}
		}
	}
	// Outsider account C (SIEGEKIT_SESSION_C) is used by access-control and
	// setup-page, so read it even when --har is not given (ADR 0051, ADR 0105).
	if s, ok := os.LookupEnv(authz.SessionEnvC); ok {
		if o.sessionC, err = authz.ParseSessionFrom(authz.SessionEnvC, s); err != nil {
			return refuse("%v", err)
		}
		if deployed && u.Scheme != "https" {
			return refuse("%s is sent to a deployed target only over https; %s would send it unencrypted", authz.SessionEnvC, u.Origin())
		}
	}
	// Signed-in session for second-factor code-limit requests (issue #125, ADR 0105).
	if s, ok := os.LookupEnv(ratelimit.CodeSessionEnv); ok {
		if o.codeSession, err = authz.ParseSessionFrom(ratelimit.CodeSessionEnv, s); err != nil {
			return refuse("%v", err)
		}
	}
	// So are the extra headers (ADR 0070), after the sessions, whose
	// header names they may not set.
	if s, ok := os.LookupEnv(egress.ExtraHeadersEnv); ok {
		if o.extraHeaders, err = extraHeaders(s, u, deployed, o.sessionB, o.sessionC, o.codeSession); err != nil {
			return refuse("%v", err)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	addrs, err := target.Resolve(rctx, resolver, u)
	if err != nil {
		return refuse("%v", err)
	}
	mode := target.Local
	if deployed {
		mode = target.Deployed
	}
	d := target.Authorize(mode, addrs)
	fmt.Fprintf(stdout, "Target %s resolves to %s (%s mode).\n", u, joinAddrs(d), mode)
	if !d.Allowed {
		return refuse("%s", d.Reason)
	}
	verification := "loopback"
	proof := ""
	if d.NeedsProof {
		// ADR 0005: a person types the host name. A flag would let a script
		// or an AI assistant confirm a live system on its own.
		if authorizedHost != "" {
			return refuse("--authorized-host is not accepted for deployed targets; the person running SiegeKit types the host name in a terminal")
		}
		if !stdinIsTerminal() {
			return refuse("deployed targets need the host name typed in a terminal; run this command yourself in a terminal (an AI assistant should ask you to)")
		}
		dir, err := dataDir()
		if err != nil {
			return refuse("%v", err)
		}
		token, err := verify.Token(filepath.Join(dir, "verify"), u.Host)
		if err != nil {
			return refuse("%v", err)
		}
		method, err := prover.Check(ctx, u, d.Addrs, token, o.extraHeaders)
		if err != nil {
			fmt.Fprintf(stdout, "\n%s\n\n", verify.Instructions(u, token))
			return refuse("%v", err)
		}
		fmt.Fprintf(stdout, "Proof of control found: %s.\n", method)
		fmt.Fprint(stdout, "Before testing a deployed system, check your hosting provider's penetration-testing policy (some require notice or forbid some tests), and prefer a staging copy over production.\n")
		proof = method + " + "
	}
	if d.NeedsConfirmation {
		fmt.Fprintf(stdout, "%s. Only continue if you are authorized to test it.\n", d.Reason)
		verification = "typed confirmation"
		switch {
		case authorizedHost != "":
			if !target.Confirmed(u, authorizedHost) {
				return refuse("--authorized-host %q does not match the target host %q", authorizedHost, u.Host)
			}
			verification = "--authorized-host"
		case stdinIsTerminal():
			fmt.Fprintf(stdout, "Type the host name (%s) to confirm: ", u.Host)
			line, _ := o.in.ReadString('\n')
			if !target.Confirmed(u, line) {
				return refuse("the typed host name did not match %q", u.Host)
			}
		default:
			return refuse("confirmation needed and there is no terminal to ask in; run this command yourself in a terminal, or pass --authorized-host %s if you (the person, not an AI assistant on its own) authorize this host", u.Host)
		}
	} else if authorizedHost != "" && !target.Confirmed(u, authorizedHost) {
		return refuse("--authorized-host %q does not match the target host %q", authorizedHost, u.Host)
	}
	verification = proof + verification
	fmt.Fprintf(stdout, "Target allowed (%s).\n", verification)
	confirmed := ""
	if verification != "loopback" {
		confirmed = u.Host
	}
	return runURL(ctx, u, d.Addrs, mode, verification, confirmed, o, spec, lg, stdout, stderr)
}

// extraHeaders reads SIEGEKIT_EXTRA_HEADERS (ADR 0070). Besides what
// egress.ParseExtraHeaders refuses, it refuses session headers (they would
// sign in the access-control check's requests with no login and hide its
// findings) and a deployed target over plain http (the value would cross
// the internet unencrypted).
func extraHeaders(s string, u *target.URL, deployed bool, sessions ...http.Header) (http.Header, error) {
	h, err := egress.ParseExtraHeaders(s)
	if err != nil {
		return nil, err
	}
	for _, k := range slices.Sorted(maps.Keys(h)) {
		if authz.IsSessionHeader(k, sessions...) {
			return nil, fmt.Errorf("%s cannot set %s: it carries a login, and the access-control check's requests with no login would be signed in; give sessions in %s, %s and %s", egress.ExtraHeadersEnv, k, authz.SessionEnv, authz.SessionEnvC, ratelimit.CodeSessionEnv)
		}
	}
	if deployed && u.Scheme != "https" {
		return nil, fmt.Errorf("%s is sent to a deployed target only over https; %s would send it unencrypted", egress.ExtraHeadersEnv, u.Origin())
	}
	return h, nil
}

// hideableValues returns h's values long enough (>= egress.MinExtraValue) to
// pass to Run.Hide without clobbering short unrelated report text.
func hideableValues(h http.Header) []string {
	var v []string
	for _, vs := range h {
		for _, s := range vs {
			if len(s) >= egress.MinExtraValue {
				v = append(v, s)
			}
		}
	}
	return v
}

// hideableSessionValues returns session header values (>= egress.MinExtraValue)
// from hs, splitting Cookie headers into individual values and stripping
// Authorization scheme prefixes without clobbering short names or values.
func hideableSessionValues(hs ...http.Header) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if len(s) >= egress.MinExtraValue && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, h := range hs {
		for k, vs := range h {
			for _, s := range vs {
				switch {
				case strings.EqualFold(k, "Cookie"):
					hasLong := false
					for _, part := range strings.Split(s, ";") {
						part = strings.TrimSpace(part)
						if _, val, ok := strings.Cut(part, "="); ok {
							val = strings.TrimSpace(val)
							if len(val) >= egress.MinExtraValue {
								hasLong = true
								add(part)
								add(val)
							}
						} else if len(part) >= egress.MinExtraValue {
							hasLong = true
							add(part)
						}
					}
					if hasLong {
						add(s)
					}
				case strings.EqualFold(k, "Authorization"):
					add(s)
					if _, tok, ok := strings.Cut(strings.TrimSpace(s), " "); ok {
						add(strings.TrimSpace(tok))
					}
				default:
					add(s)
				}
			}
		}
	}
	return out
}

func hideableHARSessionValues(o urlScan) []string {
	var hs []http.Header
	collect := func(h http.Header) {
		if len(h) == 0 {
			return
		}
		filtered := http.Header{}
		for k, vs := range h {
			if authz.IsSessionHeader(k, o.sessionB, o.sessionC) {
				filtered[k] = vs
			}
		}
		if len(filtered) > 0 {
			hs = append(hs, filtered)
		}
	}
	if o.harRequests != nil {
		for _, r := range o.harRequests.Requests {
			collect(r.Header)
		}
		for _, r := range o.harRequests.Recorded {
			collect(r.Header)
		}
	}
	if o.graphQLHAR != nil {
		for _, q := range o.graphQLHAR.Queries {
			collect(q.Header)
		}
	}
	if o.wsHAR != nil {
		collect(o.wsHAR.Cookies)
		for _, r := range o.wsHAR.Reads {
			collect(r.Header)
		}
	}
	if o.writes != nil {
		for _, w := range o.writes.Writes {
			collect(w.Header)
			collect(w.PageReadHeader)
			collect(w.ParentHeader)
			if w.Create != nil {
				collect(w.Create.Header)
			}
			for _, st := range w.Steps {
				collect(st.Header)
			}
		}
		for _, pr := range o.writes.POSTReads {
			collect(pr.Header)
		}
		for _, fl := range o.writes.Flows {
			for _, st := range fl.Prereqs {
				collect(st.Header)
			}
			collect(fl.Skipped.Header)
			collect(fl.Final.Header)
			collect(fl.ReadHeader)
		}
	}
	return hideableSessionValues(hs...)
}

// headerNames lists h's names, sorted, for the plan and the audit log;
// the values are never printed.
func headerNames(h http.Header) []string { return slices.Sorted(maps.Keys(h)) }

// specSource is what --openapi named: a spec read from a file, or a path
// on the target's origin.
type specSource struct {
	spec *openapi.Spec
	path string
	repo *openapi.Spec // the first spec in --source (ADR 0037)
}

// openAPISource reads a spec file, or checks that a spec URL is on the
// target's origin: SiegeKit sends requests only to the target (ADR 0005).
func openAPISource(arg string, u *target.URL) (specSource, error) {
	if isURL(arg) {
		su, _, err := target.OnOrigin(u, arg, "--openapi", false)
		if err != nil {
			return specSource{}, fmt.Errorf("%w; to use another spec, download it and pass the file", err)
		}
		return specSource{path: su.Path}, nil
	}
	f, err := os.Open(arg) // #nosec G304 -- the spec file the user named
	if err != nil {
		return specSource{}, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, openapi.MaxSize+1))
	if err != nil {
		return specSource{}, err
	}
	format, err := openapi.Check(b)
	if err != nil {
		return specSource{}, fmt.Errorf("%s: %w", arg, err)
	}
	return specSource{spec: &openapi.Spec{Data: b, Format: format, Source: arg}}, nil
}

// specState is what findSpec came to. A spec that may be served but was
// not read (specUnknown) is its own state, not "none" (error-handling
// audit 2026-11-29; fresh review of PR #102: access-control was not told).
type specState int

const (
	specNone    specState = iota // no spec, and none can be served where SiegeKit looked
	specFound                    // a spec to use
	specUnknown                  // the named spec could not be used, or a spec path got no usable answer
	numSpecStates
)

// specResult is findSpec's result. Its consumers read it only through the
// methods below, each of which handles every state, so a consumer cannot
// read "unknown" as "none" (TestSpecResultConsumers,
// TestSpecResultReadInOnePlace).
type specResult struct {
	state  specState
	spec   *openapi.Spec
	reason string
}

// Spec is the spec to use, or nil.
func (r specResult) Spec() *openapi.Spec {
	switch r.state {
	case specFound:
		return r.spec
	case specNone, specUnknown:
	}
	return nil
}

// Failed is why the checks that need a spec fail, or "": a spec may be
// served but was not read.
func (r specResult) Failed() string {
	switch r.state {
	case specUnknown:
		return r.reason
	case specNone, specFound:
	}
	return ""
}

// Missing is why the checks that need a spec do not run (the report's
// noOpenAPI), or "".
func (r specResult) Missing(needSpec bool) string {
	switch r.state {
	case specNone:
		if needSpec {
			return r.reason
		}
	case specFound, specUnknown:
	}
	return ""
}

// AuthzNote is what access-control's input says when the spec's routes
// may exist but were not added, or "".
func (r specResult) AuthzNote() string {
	switch r.state {
	case specUnknown:
		return "; no routes from an OpenAPI spec: " + r.reason
	case specNone, specFound:
	}
	return ""
}

// Line is the plan's line on the spec.
func (r specResult) Line(needSpec bool) string {
	switch r.state {
	case specFound:
		return "OpenAPI spec: " + r.spec.Source + "."
	case specNone:
		if needSpec {
			return "OpenAPI spec: " + r.reason + "; tests that need one do not run."
		}
	case specUnknown:
	}
	return "OpenAPI spec: " + r.reason + "."
}

// findSpec returns the spec for plugins that use one (ADR 0025 item 4,
// ADR 0028): the --openapi file, the --openapi URL, the first spec in
// --source (ADR 0037), or on local targets the first valid spec that probe
// finds at publicmaps.Paths (ADR 0046). It is the one place that decides
// the spec's state.
func findSpec(ctx context.Context, cfg egress.Config, src specSource, deployed bool, probe func() (publicmaps.Probe, error)) specResult {
	if src.spec != nil {
		return specResult{state: specFound, spec: src.spec}
	}
	fetch := func(p string) (*openapi.Spec, error) {
		a, err := specSend(ctx, cfg, http.MethodGet, p, nil, nil, openapi.MaxSize)
		if err != nil {
			return nil, err
		}
		var status errkind.Status // a replaced Sender may give no answer and no error
		var b []byte
		if a != nil {
			status, b = a.Status, a.Body
		}
		if status != 200 {
			return nil, fmt.Errorf("answered %d", status)
		}
		format, err := openapi.Check(b)
		if err != nil {
			return nil, err
		}
		return &openapi.Spec{Data: b, Format: format, Source: cfg.Target.Origin() + p}, nil
	}
	if src.path != "" {
		s, err := fetch(src.path)
		if err != nil {
			return specResult{state: specUnknown, reason: fmt.Sprintf("the OpenAPI spec at %s could not be used: %v", cfg.Target.Origin()+src.path, err)}
		}
		return specResult{state: specFound, spec: s}
	}
	if src.repo != nil {
		return specResult{state: specFound, spec: src.repo}
	}
	if deployed {
		return specResult{state: specNone, reason: "no OpenAPI spec was given with --openapi (SiegeKit looks for one only on local targets)"}
	}
	p, err := probe()
	if err != nil {
		return specResult{state: specUnknown, reason: err.Error()}
	}
	if s := p.First(); s != nil {
		return specResult{state: specFound, spec: s}
	}
	if paths := p.Unknown(); len(paths) > 0 {
		// A path with no usable answer may serve a spec: not knowing is a
		// failure, not "none found" (error-handling audit 2026-11-29).
		return specResult{state: specUnknown, reason: fmt.Sprintf("no OpenAPI spec was given with --openapi, none was found, and %d of the %d spec paths got no usable answer or were not probed, so one may be served there: %s", len(paths), len(publicmaps.Paths()), strings.Join(paths, ", "))}
	}
	return specResult{state: specNone, reason: fmt.Sprintf("no OpenAPI spec was given with --openapi and none was found at %s", strings.Join(publicmaps.Paths(), ", "))}
}

// runURL selects the active plugins and URL checks, asks before installing
// their images (ADR 0016), prints the plan (ADR 0022), asks the person for
// the confirmations the plan needs, records the run in the audit log
// (ADR 0005) and runs it.
func runURL(ctx context.Context, u *target.URL, addrs []netip.Addr, mode target.Mode, verification, confirmed string, o urlScan, src specSource, lg *login.Login, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintf(stderr, "siegekit scan: %v\n", err)
		return exitInvalid
	}
	all, err := plugins.Builtin()
	if err != nil {
		return fail(err)
	}
	// SiegeKit's own URL checks are selected like plugins.
	selected, own, err := runner.Select(all, urlcheck.Selectable(), "url", o.only, o.skip)
	if err != nil {
		return fail(err)
	}
	ownSelected := func(id string) bool {
		return slices.ContainsFunc(own, func(c checks.Check) bool { return c.ID == id })
	}
	// The served-secrets check runs Gitleaks over the files it fetched
	// (ADR 0032).
	var gitleaks *manifest.Manifest
	if ownSelected(served.ID) {
		i := slices.IndexFunc(all, func(m *manifest.Manifest) bool { return m.ID == servedTool })
		if i < 0 {
			return fail(fmt.Errorf("built-in plugin %s is missing", servedTool))
		}
		gitleaks = all[i]
	}
	limits := runner.LocalLimits
	if o.deployed {
		limits = runner.DeployedLimits
	}
	pendingOpenAPI := !o.deployed && o.replayWrites && o.writes != nil && src.path != ""
	urls := urlcheck.New(urlcheck.Inputs{
		Target: u, Addrs: addrs, Mode: mode, Profile: o.profile, HostOS: hostOS, Version: version, Limits: limits, Header: o.extraHeaders,
		Login: lg, LoginAttempts: o.login.attempts, LoginPassword: o.loginPassword,
		RateEndpoint: o.rateEndpoint, RateRequests: o.rateLimit.requests, Pages: o.pageEndpoints, HARPages: o.harPages, CodeSession: o.codeSession, SetupPaths: o.setupPaths, CatcherURL: o.catcherURL,
		Backend: o.backend, Storage: o.storage, SupabaseKey: o.supabaseKey, Source: o.source, Repo: o.repo, Code: o.code, CodeErr: o.codeErr,
		HAR: o.har, HARUser: o.harUser, HARRequests: o.harRequests, SessionB: o.sessionB, SessionC: o.sessionC, ReplayWrites: o.replayWrites, PendingOpenAPI: pendingOpenAPI, Writes: o.writes,
		GraphQLURL: o.graphQLPath, GraphQLHAR: o.graphQLHAR,
		WebSocketURL: o.wsPath, WebSocketHAR: o.wsHAR,
		AIEndpoint: o.aiEndpoint,
		Gitleaks:   gitleaks,
	}, urlcheck.Deps{
		Resolver: resolver, LoginCheck: loginCheck, SprayCheck: sprayCheck, RateLimitCheck: rateLimitCheck, OpenCatcher: openCatcher,
		Collect: servedCollect, SpecSend: specSend, Send: checkSend, BackendCheck: backendCheck, KeyCheck: keyCheck, StorageWrite: storageWrite,
		AuthzCheck: authzCheck, IDGuessCheck: idGuessCheck, WriteCheck: writeCheck, POSTReadCheck: postReadCheck, FlowCheck: flowCheck, SetupCheck: setupCheck, GraphQLCheck: graphqlCheck, WebSocketCheck: websocketCheck, AICheck: aiCheck, ConfirmStorage: o.confirmStorage,
	}, ownSelected)
	if id := urls.QuickSkipped(o.only); id != "" {
		return fail(fmt.Errorf("--only names %s, which --profile %s does not run", id, o.profile))
	}
	dir, err := dataDir()
	if err != nil {
		// The audit log is required for every active run (ADR 0005).
		return fail(fmt.Errorf("%w; it holds the audit log of active runs", err))
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fail(err)
	}
	auditLog := filepath.Join(dir, "audit.log")
	urls.AuditLog = auditLog
	// Plugins that do not run in this mode or on this system are reported,
	// and their images are not offered for download.
	unavailable := map[string]report.Unavailable{}
	var runnable []*manifest.Manifest
	for _, m := range selected {
		if r := runner.ProfileReason(m, o.profile); r != "" && slices.Contains(o.only, m.ID) {
			return fail(fmt.Errorf("--only names %s, which --profile %s does not run", m.ID, o.profile))
		}
		switch r := runner.SkipReason(m, o.deployed); {
		case r != "":
			unavailable[m.ID] = report.Skip(runner.SkipCause(m), r)
		case runner.ProfileReason(m, o.profile) != "":
			unavailable[m.ID] = report.Skip(report.CauseProfile, runner.ProfileReason(m, o.profile))
		case hostOS != "linux" && hostOS != "darwin":
			unavailable[m.ID] = report.Fail(report.CausePlatform, "active tests run only on Linux and macOS (ADR 0119)")
		default:
			runnable = append(runnable, m)
		}
	}
	// Active plugins need no tool data, but some need pinned files. A URL
	// check that runs a tool needs its image.
	toPrepare := runnable
	tools := urls.Tools()
	for _, c := range urlcheck.Checks() {
		if m, ok := tools[c.ID]; ok {
			toPrepare = append(slices.Clip(toPrepare), m)
		}
	}
	ex, un, _, _, err := prepare(ctx, toPrepare, deps.Roots{Files: rootsIn(dir).Files}, o.consent, stdout)
	if err != nil {
		return fail(err)
	}
	env := runner.Environment(ctx, ex)
	fmt.Fprintf(stdout, "Environment: %s\n", env)
	toolsOff := map[string]report.Unavailable{}
	for id, m := range tools {
		if u, ok := un[m.ID]; ok {
			toolsOff[id] = u
			delete(un, m.ID)
		}
	}
	maps.Copy(unavailable, un)
	urls.Prepare(ctx, toolsOff)
	var planned []string
	var spec *openapi.Spec
	noSpec := ""
	var specRes specResult    // what findSpec came to, when it ran
	var specGaps []report.Gap // what --source could not show findSpec
	fmt.Fprintf(stdout, "\nPlan: %s, %s mode, addresses %s.\n", u, mode, joinList(addrs))
	if o.extraHeaders != nil {
		fmt.Fprintf(stdout, "Every request to %s carries %s from %s (values hidden here and in the reports).\n", u.Origin(), strings.Join(headerNames(o.extraHeaders), ", "), egress.ExtraHeadersEnv)
	}
	for _, m := range selected {
		if r, ok := unavailable[m.ID]; ok {
			fmt.Fprintf(stdout, "  %-20s not run - %s\n", m.ID, r.Reason())
			continue
		}
		planned = append(planned, m.ID)
		fmt.Fprintf(stdout, "  %-20s %s %s: %s\n", m.ID, m.Tool.Name, m.Tool.Version, m.Name)
		if runner.TestsOrigin(m) && !o.deployed {
			fmt.Fprintf(stdout, "  %-20s then SiegeKit posts each form it flags for no anti-CSRF token (at most %d) with another site's Origin and the app's own, when the run is confirmed for data changes (ADR 0088)\n", "", runner.MaxOriginForms)
		}
		if o.zapBrowser && m.ID == zapActive {
			fmt.Fprintf(stdout, "  %-20s with headless Firefox for DOM XSS (rule 40026; executable /tmp, %d processes, %d MiB memory)\n", "", runner.ZAPBrowserPidsLimit, runner.ZAPBrowserMemoryMiB)
		}
	}
	planned = append(planned, urls.Plan(stdout)...)
	reach := strings.TrimSuffix(u.String(), u.Path)
	for _, h := range urls.OtherHosts() {
		reach += " (and " + h.Origin + " for " + h.ID + ")"
	}
	fmt.Fprintf(stdout, "Limits: at most %.0f requests per second, stop after %d failed requests in a row; only %s is reachable, and every request is labeled \"SiegeKit/%s\".\n",
		limits.Rate, limits.MaxServerErrors, reach, version)
	if mode == "deployed" {
		if slices.Contains(planned, login.ID) && lg != nil {
			dest := lg.URL
			if lg.Page {
				dest = "the form on " + lg.URL
			}
			fmt.Fprintf(stdout, "Only GET and HEAD requests are allowed, except %s's POST logins to %s (after confirmation below). Some apps change data on a GET, so prefer a staging copy (ADR 0048, ADR 0108).\n", login.ID, dest)
		} else {
			fmt.Fprintln(stdout, "Only GET and HEAD requests are allowed. Some apps change data on a GET, so prefer a staging copy (ADR 0048).")
		}
	}
	// refuse stops a planned plugin or URL check the person did not
	// confirm.
	refuse := func(id, reason string) {
		if ownSelected(id) {
			urls.Refuse(id, reason)
		} else {
			unavailable[id] = report.Skip(report.CauseNotConfirmed, reason)
		}
		planned = slices.DeleteFunc(planned, func(p string) bool { return p == id })
		fmt.Fprintf(stdout, "  %-20s not run - %s\n", id, reason)
	}
	// needing lists the planned URL checks that need a confirmation of
	// kind k, with the needs.
	needing := func(k urlcheck.NeedKind) (ids []string, needs []urlcheck.Need) {
		for _, id := range urls.Planned() {
			for _, n := range urls.Needs(id) {
				if n.Kind == k {
					ids, needs = append(ids, id), append(needs, n)
				}
			}
		}
		return ids, needs
	}
	// ADR 0005: destructive checks run only after a person confirmed the
	// run. Private and deployed targets were confirmed above; a loopback
	// target was not, so ask now (owner decision, 2026-11-19). --yes does
	// not count.
	// The forms zap and zap-active flag are posted only under the same confirmation
	// (ADR 0088); without it zap still runs, and its alerts say why the
	// forms were not posted.
	// A deployed target gets no posts: the runner says why (ADR 0023).
	origin := runner.OriginTest{Allowed: !o.deployed}
	if verification == "loopback" {
		var destructive, posting []string
		for _, m := range selected {
			if !slices.Contains(planned, m.ID) {
				continue
			}
			if *m.Destructive {
				destructive = append(destructive, m.ID)
			}
			if runner.TestsOrigin(m) {
				posting = append(posting, m.ID)
			}
		}
		var warn []string
		if len(destructive) > 0 {
			warn = append(warn, fmt.Sprintf("%s send(s) attack payloads that can change or delete data in the app at %s.", strings.Join(destructive, ", "), u))
		}
		if len(posting) > 0 {
			warn = append(warn, fmt.Sprintf("SiegeKit posts each form %s flags for no anti-CSRF token with another site's Origin and the app's own, which runs the form's action.", strings.Join(posting, " or ")))
		}
		// URL checks that can lock an account, create data or send emails
		// (ADR 0010, ADR 0036, ADR 0055 item 8).
		ids, needs := needing(urlcheck.ChangesData)
		destructive = append(destructive, ids...)
		for _, n := range needs {
			warn = append(warn, n.Text)
		}
		reason := ""
		switch {
		case len(destructive) == 0 && len(posting) == 0:
		case o.authorizedHost != "": // matched the target above
			verification, confirmed = "loopback + --authorized-host", u.Host
		case stdinIsTerminal():
			fmt.Fprintf(stdout, "%s Type yes to run them: ", strings.Join(warn, " "))
			line, _ := o.in.ReadString('\n')
			if strings.TrimSpace(line) == "yes" {
				verification, confirmed = "loopback + typed yes", u.Host
			} else {
				reason = "not confirmed: \"yes\" was not typed"
			}
		default:
			reason = fmt.Sprintf("can change data, so it needs a person's confirmation: run this command in a terminal and type yes, or pass --authorized-host %s if you (the person, not an AI assistant on its own) authorize it", u.Host)
		}
		if reason != "" {
			for _, id := range destructive {
				refuse(id, reason)
			}
		}
		origin = runner.OriginTest{Allowed: len(posting) > 0 && reason == "", Why: reason}
	}
	// A URL check that reaches a host not on this machine, such as a
	// hosted backend, is someone's service: the person types its host
	// name, and no flag skips that (answer 2a).
	hostVerification := map[string][2]string{}
	ids, needs := needing(urlcheck.RemoteHost)
	for i, n := range needs {
		reason := ""
		switch {
		case stdinIsTerminal():
			fmt.Fprint(stdout, n.Text)
			line, _ := o.in.ReadString('\n')
			if target.Confirmed(n.Host, line) {
				hostVerification[ids[i]] = [2]string{"typed backend host", n.Host.Host}
				urls.BackendConfirmed = n.Host.Host
			} else {
				reason = fmt.Sprintf("the typed host name did not match %q", n.Host.Host)
			}
		default:
			reason = n.NoTerminal
		}
		if reason != "" {
			refuse(ids[i], reason)
		}
	}
	// The access checks replay account A's session and use account B's,
	// and zap-active attacks the HAR file's requests with A's session
	// (ADR 0047), so a person types that they are test accounts (owner Q5,
	// 2026-11-21, ADR 0035). No flag or environment variable skips this:
	// an AI assistant cannot confirm it for the person.
	ids, needs = needing(urlcheck.TestAccounts)
	recordedPlanned := slices.Contains(planned, zapActive) && o.harRequests != nil && len(o.harRequests.Recorded) > 0
	var recordedRequests []authz.RecordedRequest
	var recordedGaps []report.Gap
	if len(ids) > 0 || recordedPlanned {
		usesAuthz := slices.Contains(ids, authz.ID) || slices.Contains(ids, authz.WriteID) || slices.Contains(ids, graphql.ID) || slices.Contains(ids, websocket.ID)
		usesHAR := recordedPlanned || usesAuthz
		accounts := "account A (the HAR file's session)"
		if len(ids) > 0 {
			switch {
			case !usesHAR && o.sessionC != nil:
				accounts = "account C (" + authz.SessionEnvC + ")"
			case usesAuthz && o.sessionB != nil && o.sessionC != nil:
				accounts = "accounts A (the HAR file's session), B (" + authz.SessionEnv + ") and C (" + authz.SessionEnvC + ")"
			case usesAuthz && o.sessionB != nil:
				accounts = "accounts A (the HAR file's session) and B (" + authz.SessionEnv + ")"
			case o.sessionC != nil:
				accounts = "accounts A (the HAR file's session) and C (" + authz.SessionEnvC + ")"
			}
		}
		var who []string
		for _, n := range needs {
			who = append(who, n.Text)
		}
		if recordedPlanned {
			who = append(who, fmt.Sprintf("%s attacks %d recorded request(s)", zapActive, len(o.harRequests.Recorded)))
		}
		reason := ""
		switch {
		case stdinIsTerminal():
			fmt.Fprintf(stdout, "%s with the sessions of %s. Type %q to confirm they are test accounts you own, not a real person's: ", strings.Join(who, ", and "), accounts, testAccounts)
			line, _ := o.in.ReadString('\n')
			if strings.TrimSpace(line) != testAccounts {
				reason = fmt.Sprintf("not confirmed: %q was not typed", testAccounts)
			}
		default:
			reason = "it replays account sessions, so a person must type in a terminal that they are test accounts; run this command yourself (an AI assistant should ask you to). No flag skips this"
		}
		switch {
		case reason == "" && recordedPlanned:
			recordedRequests, recordedGaps = o.harRequests.Recorded, o.harRequests.RecordedGaps
		case reason != "" && recordedPlanned:
			fmt.Fprintf(stdout, "  %-20s runs without the recorded requests - %s\n", zapActive, reason)
		}
		if reason != "" {
			for _, id := range ids {
				refuse(id, reason)
			}
		}
	}
	// A check that sends writes shows them, and the person types a second
	// phrase (ADR 0049 item 3).
	ids, needs = needing(urlcheck.WriteList)
	for i, n := range needs {
		reason := ""
		switch {
		case stdinIsTerminal():
			fmt.Fprint(stdout, n.Text)
			line, _ := o.in.ReadString('\n')
			if strings.TrimSpace(line) != n.Phrase {
				reason = fmt.Sprintf("not confirmed: %q was not typed", n.Phrase)
			}
		default:
			reason = n.NoTerminal
		}
		if reason != "" {
			refuse(ids[i], reason)
		}
	}
	// The run's watch on the host (ADR 0071), set once the target answered.
	var watch *egress.Watch
	if len(planned) > 0 {
		if err := audit.Append(auditLog, audit.Entry{
			Time: time.Now().UTC(), Version: version, Target: u.String(), Addresses: addrStrings(addrs),
			Mode: string(mode), Verification: verification, Confirmed: confirmed, Plugins: planned, Environment: env.String(),
			ExtraHeaders: headerNames(o.extraHeaders),
		}); err != nil {
			return fail(fmt.Errorf("no test was sent: %w", err))
		}
		// Another host a URL check reaches gets its own entry (ADR 0037).
		for _, h := range urls.OtherHosts() {
			if !h.AuditFirst {
				continue
			}
			v, ok := hostVerification[h.ID]
			if !ok {
				v = [2]string{"loopback", ""}
			}
			if err := audit.Append(auditLog, audit.Entry{
				Time: time.Now().UTC(), Version: version, Target: h.Target, Addresses: addrStrings(h.Addrs),
				Mode: string(mode), Verification: v[0], Confirmed: v[1], Plugins: []string{h.ID}, Environment: env.String(),
			}); err != nil {
				return fail(fmt.Errorf("no test was sent: %w", err))
			}
		}
		// One GET first, so a target that is down is not sent a full scan.
		cfg := egress.Config{Target: u, Addrs: addrs, Header: o.extraHeaders, VerifyTLS: o.deployed, Version: version}
		if err := reachable(ctx, cfg); err != nil {
			return fail(fmt.Errorf("%s: %w; no test was sent. Check that the app is running at this address", u, err))
		}
		watch = newWatch(cfg)
		urls.Watch = watch
		needSpec := slices.ContainsFunc(selected, func(m *manifest.Manifest) bool {
			return slices.Contains(planned, m.ID) && runner.UsesOpenAPI(m)
		})
		needSpecWrites := pendingOpenAPI && slices.Contains(planned, authz.WriteID)
		// The access-control check adds the spec's routes when there is
		// one (ADR 0035), but runs without.
		if needSpec || slices.Contains(planned, authz.ID) || needSpecWrites {
			specRes = findSpec(ctx, cfg, src, o.deployed, urls.ProbeSpecs(ctx))
			fmt.Fprintln(stdout, specRes.Line(needSpec))
			spec, noSpec = specRes.Spec(), specRes.Missing(needSpec)
			if src.spec == nil && src.path == "" {
				// The spec was looked for in --source, if given.
				specGaps = urlcheck.SourceGaps(o.repo)
			}
			if reason := specRes.Failed(); reason != "" {
				for _, m := range selected {
					// Only checks that would run: one skipped for another
					// reason (a profile) stays skipped (fresh review round
					// 3, PR #102).
					if runner.UsesOpenAPI(m) && slices.Contains(planned, m.ID) {
						unavailable[m.ID] = report.Fail("", reason)
						if urls.ProbeBlock() != nil {
							unavailable[m.ID] = report.BlockedBefore(reason)
						}
					}
				}
			}
		}
		if needSpecWrites {
			if reason := specRes.Failed(); reason != "" {
				if len(o.writes.Writes) == 0 && len(o.writes.POSTReads) == 0 && len(o.writes.Flows) == 0 {
					urls.FailSpec(authz.WriteID, reason, urls.ProbeBlock() != nil)
					planned = slices.DeleteFunc(planned, func(p string) bool { return p == authz.WriteID })
				}
			} else if spec != nil {
				confirmedSpecWrites := false
				base, _ := openapi.BasePath(spec.Data, spec.Format)
				if added := o.writes.AddSpecWrites(spec.Data, spec.Format, base); len(added) > 0 {
					var reason string
					switch {
					case stdinIsTerminal():
						fmt.Fprint(stdout, urls.SpecWritePrompt(added))
						line, _ := o.in.ReadString('\n')
						if strings.TrimSpace(line) == urlcheck.ChangeTestData {
							confirmedSpecWrites = true
						} else {
							reason = fmt.Sprintf("not confirmed: %q was not typed", urlcheck.ChangeTestData)
						}
					default:
						reason = fmt.Sprintf("it changes data in the app, so a person must type %q in a terminal; run this command yourself (an AI assistant should ask you to). No flag skips this", urlcheck.ChangeTestData)
					}
					if !confirmedSpecWrites {
						o.writes.RemoveSpecWrites()
						if len(o.writes.Writes) == 0 && len(o.writes.POSTReads) == 0 && len(o.writes.Flows) == 0 {
							refuse(authz.WriteID, reason)
						} else {
							fmt.Fprintf(stdout, "  %-20s runs without OpenAPI spec writes - %s\n", authz.WriteID, reason)
						}
					}
				}
			}
			if specRes.Failed() == "" && len(o.writes.Writes) == 0 && len(o.writes.POSTReads) == 0 && len(o.writes.Flows) == 0 && slices.Contains(planned, authz.WriteID) {
				urls.SkipNoInput(authz.WriteID, "no OpenAPI spec writes found to replay")
				planned = slices.DeleteFunc(planned, func(p string) bool { return p == authz.WriteID })
			}
		}
	}
	// The URL checks run first, so other tests' traffic cannot trip a
	// limit they would then report (ADR 0030).
	started := time.Now().UTC()
	urls.Executor, urls.Env, urls.FilesRoot = ex, env.String(), rootsIn(dir).Files
	urls.Spec, urls.SpecNote, urls.SpecGaps = spec, specRes.AuthzNote(), specGaps
	if len(planned) > 0 {
		urls.WantSeedURLs = (o.harRequests == nil || len(o.harRequests.Recorded) == 0) && slices.ContainsFunc(selected, func(m *manifest.Manifest) bool {
			return slices.Contains(planned, m.ID) && runner.UsesSeedURLs(m)
		})
	}
	first, firstFindings, err := urls.Run(ctx, stdout)
	if err != nil {
		return fail(err)
	}
	seedURLs, seedGaps := urls.SeedURLs()
	var active runner.ActiveRunner
	var engineHung func() string
	if e, ok := ex.(*sandbox.Engine); ok {
		bin, err := os.Executable()
		if err != nil {
			return fail(err)
		}
		active = func(ctx context.Context, s sandbox.Spec, c egress.Config) (*runner.ActiveResult, error) {
			return runner.RunTargetOnly(ctx, e, s, c, "", bin)
		}
		engineHung = e.Hung
	} else if ex != nil {
		active = activeRunner // tests
	}
	run, err := runPlugins(ctx, active, selected, runner.URLOptions{
		Version: version, Target: u, Addrs: addrs, Deployed: o.deployed, Limits: limits, Unavailable: unavailable,
		FilesRoot: rootsIn(dir).Files, OpenAPI: spec, NoOpenAPI: noSpec, Environment: env,
		Recorded: recordedRequests, RecordedGaps: recordedGaps, RecordedFrom: filepath.Base(o.har), Header: o.extraHeaders, Watch: watch, OpenAPIGaps: specGaps,
		SeedURLs: seedURLs, SeedGaps: seedGaps,
		OriginTest: origin,
		EngineHung: engineHung,
		ZAPBrowser: o.zapBrowser,
	})
	if errors.Is(err, context.Canceled) {
		return fail(urlcheck.ErrInterrupted)
	}
	if err != nil {
		return fail(err)
	}
	if len(first) > 0 {
		run.Started = started
		run.Plugins = append(first, run.Plugins...)
		if run.Findings = findings.Dedupe(slices.Concat(firstFindings, run.Findings)); run.Findings == nil {
			run.Findings = []findings.Finding{}
		}
	}
	run.Ledger = report.BuildLedger(run, u.Origin(), urls.LedgerEvents())
	// An app that echoes request headers puts the value in tool output.
	run.Hide(hideableValues(o.extraHeaders), "[hidden: "+egress.ExtraHeadersEnv+" value]")
	run.Hide(hideableSessionValues(o.codeSession), "[hidden: "+ratelimit.CodeSessionEnv+" value]")
	run.Hide(hideableSessionValues(o.sessionB), "[hidden: "+authz.SessionEnv+" value]")
	run.Hide(hideableSessionValues(o.sessionC), "[hidden: "+authz.SessionEnvC+" value]")
	run.Hide(hideableHARSessionValues(o), "[hidden: HAR session value]")
	return finish(run, o.reportDir, o.noSave, u.Host, o.threshold, o.requireAll, o.requireComplete, stdout, stderr)
}

// runPlugins runs the active plugins; tests replace it.
var runPlugins = runner.RunURL

// zapActive is the plugin that attacks the HAR file's requests (ADR 0047).
const zapActive = "zap-active"

// servedTool is the plugin that reads the served files (ADR 0032).
const servedTool = "gitleaks"

// testAccounts is what a person types to confirm that the access checks'
// accounts are test accounts.
const testAccounts = "test accounts"

// authzCheck replays the HAR's requests; tests replace it.
var authzCheck = authz.Check

// idGuessCheck is authz.CheckIDGuesses; tests replace it.
var idGuessCheck = authz.CheckIDGuesses

// writeCheck is authz.WriteCheck; tests replace it.
var writeCheck = authz.WriteCheck

// postReadCheck is authz.CheckPOSTReads; tests replace it.
var postReadCheck = authz.CheckPOSTReads

// flowCheck is authz.CheckFlows; tests replace it.
var flowCheck = authz.CheckFlows

// setupCheck is setuppage.Check; tests replace it.
var setupCheck = setuppage.Check

// graphqlCheck is graphql.Check; tests replace it.
var graphqlCheck = graphql.Check

// websocketCheck is websocket.Check; tests replace it.
var websocketCheck = websocket.Check

// aiCheck is aiendpoint.Check; tests replace it.
var aiCheck = aiendpoint.Check

// readHAR reads the HAR file, refusing anything but a regular file of at
// most authz.MaxHARSize bytes.
func readHAR(name string) ([]byte, error) {
	f, err := os.Open(name) // #nosec G304 -- a file the person names on the command line
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	return io.ReadAll(io.LimitReader(f, authz.MaxHARSize+1))
}

// servedCollect fetches the served files; tests replace it.
var servedCollect = served.Collect

func joinList[T fmt.Stringer](xs []T) string {
	s := make([]string, len(xs))
	for i, x := range xs {
		s[i] = x.String()
	}
	return strings.Join(s, ", ")
}

func addrStrings(addrs []netip.Addr) []string {
	s := make([]string, len(addrs))
	for i, a := range addrs {
		s[i] = a.String()
	}
	return s
}

func joinAddrs(d target.Decision) string {
	s := make([]string, len(d.Addrs))
	for i, a := range d.Addrs {
		s[i] = a.String()
	}
	return strings.Join(s, ", ")
}
