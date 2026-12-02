package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/backend"
	"github.com/Gobbuwu/SiegeKit/internal/checks"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/openapi"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/served"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

// backendCheck runs the backend-live check, and keyCheck the one GET that
// shows a project accepts SIEGEKIT_SUPABASE_KEY; tests replace them.
var (
	backendCheck = backend.Check
	keyCheck     = backend.KeyAccepted
)

// backendPlan is a backend that passed the address rules (ADR 0037).
type backendPlan struct {
	b     *backend.Backend
	addrs []netip.Addr
	// remote is set when the backend is not on this machine: its host must
	// appear in the app's scripts and be typed in a terminal (answer 2a).
	remote bool
	public bool
}

// planBackend resolves the backend once and applies the address rules
// (planHost).
func planBackend(ctx context.Context, b *backend.Backend, mode target.Mode) (*backendPlan, string) {
	h, reason := planHost(ctx, b.URL, b.String(), "backend", mode)
	if h == nil {
		return nil, reason
	}
	return &backendPlan{b: b, addrs: h.addrs, remote: h.remote, public: h.public}, ""
}

// hostPlan is a backend or storage host that passed the address rules.
type hostPlan struct {
	addrs          []netip.Addr
	remote, public bool
}

// planHost resolves a host other than the target once and applies the
// address rules (ADR 0037 item 3): a host on this machine follows the
// local target rules; any other needs its name typed (asked later) and
// named in the app's scripts. It returns the reason the check cannot run,
// if any. what is "backend" or "storage", for messages.
func planHost(ctx context.Context, u *target.URL, label, what string, mode target.Mode) (*hostPlan, string) {
	addrs, err := target.Resolve(ctx, resolver, u)
	if err != nil {
		return nil, fmt.Sprintf("the %s %s could not be looked up: %v", what, label, err)
	}
	by := map[target.Class][]string{}
	for _, a := range addrs {
		c := target.Classify(a)
		by[c] = append(by[c], a.String())
	}
	p := &hostPlan{addrs: addrs}
	switch {
	case len(by[target.Blocked]) > 0:
		return nil, fmt.Sprintf("the %s %s resolves to %s, a range SiegeKit never tests", what, label, strings.Join(by[target.Blocked], ", "))
	case len(by[target.Public]) > 0 && len(by[target.Public]) < len(addrs):
		return nil, fmt.Sprintf("the %s %s resolves to both public and non-public addresses (%s); SiegeKit refuses names like that", what, label, joinStrings(addrs))
	case len(by[target.Public]) > 0:
		p.remote, p.public = true, true
	case mode == target.Deployed:
		return nil, fmt.Sprintf("the %s %s is not a public address; with a deployed target only a hosted %s is tested", what, label, what)
	case len(by[target.Private]) > 0:
		p.remote = true
	}
	return p, ""
}

func joinStrings(addrs []netip.Addr) string {
	return strings.Join(addrStrings(addrs), ", ")
}

// collected is the start page and the files it links, fetched once for the
// served-secrets and backend-live checks (ADR 0032, ADR 0037).
type collected struct {
	work, files string
	res         served.Result
	err         error
	// block is set when the host stopped serving the app while the files
	// were fetched (ADR 0071): every check that reads them is stopped.
	block *egress.Block
}

// collect fetches the served files into a private directory. cfg allows
// only GET and HEAD.
func collect(ctx context.Context, cfg egress.Config, rate float64) *collected {
	c := &collected{}
	if c.work, c.err = os.MkdirTemp("", "siegekit-served-"); c.err != nil {
		return c
	}
	// The tool runs as another user when SiegeKit runs as root (ADR 0021),
	// so the directory it reads must be readable by others.
	c.files = filepath.Join(c.work, "files")
	if c.err = os.Mkdir(c.files, 0o700); c.err != nil {
		return c
	}
	if c.err = os.Chmod(c.files, 0o755); c.err != nil { // #nosec G302 -- read by the tool's user; the parent is private
		return c
	}
	c.res, c.err = servedCollect(ctx, cfg, rate, c.files)
	return c
}

func (c *collected) cleanup() {
	if c != nil && c.work != "" {
		os.RemoveAll(c.work) // #nosec G104 -- best effort: a temporary copy of the served files
	}
}

// read returns the fetched files by name.
func (c *collected) read() (map[string][]byte, error) {
	out := map[string][]byte{}
	for _, f := range c.res.Files {
		b, err := os.ReadFile(filepath.Join(c.files, f.Name)) // #nosec G304 -- names chosen by served.Collect in SiegeKit's own directory
		if err != nil {
			return nil, err
		}
		out[f.Name] = b
	}
	return out, nil
}

// runBackend reads the backend's kind, public key and table names from the
// fetched files, adds the names from --source, and sends one GET per name
// (ADR 0037). Nothing is sent to the backend when its host is not on this
// machine and neither the app's files name it nor the project accepts the
// key from SIEGEKIT_SUPABASE_KEY (ADR 0061).
func runBackend(ctx context.Context, p *backendPlan, c *collected, src *checks.Source, envKey string, extraRequests int, pr *report.Finish) []findings.Finding {
	failed := func(format string, a ...any) []findings.Finding {
		pr.Fail("", fmt.Sprintf(format, a...))
		return nil
	}
	pr.AddRequests(extraRequests)
	pr.SetInput(p.b.String())
	for _, g := range sourceGaps(src) {
		pr.AddGap(g)
	}
	if c.err != nil {
		return failed("the app's start page and scripts could not be fetched: %v", c.err)
	}
	files, err := c.read()
	if err != nil {
		return failed("%v", err)
	}
	sc := backend.ReadScripts(p.b, files)
	kind, kindFrom := sc.Kind, ""
	if kind == "" {
		if kind = sourceKind(src); kind != "" {
			kindFrom = " (from --source)"
		}
	}
	var key publicKey
	if kind == backend.Supabase {
		key = supabaseKey(sc.Key, sc.KeyFile, !p.remote || sc.HostSeen, envKey)
	}
	if p.remote && !sc.HostSeen && key.from != backend.KeyEnv {
		return failed("%s does not appear in the app's start page or scripts (%d file(s) fetched), so SiegeKit cannot tell it is this app's backend; nothing was sent to it%s", p.b.URL.Host, len(files), keyHint(kind))
	}
	if kind == "" {
		return failed("cannot tell whether %s is Supabase or Firebase: the app's scripts name neither%s", p.b, sourceHint(src))
	}
	if key.from == backend.KeyEnv && !backend.KeyForHost(key.key, p.b.URL.Host) {
		return failed("the anon key in %s is another project's, not %s's; nothing was sent to it", backend.KeyEnv, p.b.URL.Host)
	}
	fromScripts, fromSource := sc.Tables, []string(nil)
	if kind == backend.Firebase {
		fromScripts = sc.Paths
	}
	if src != nil {
		fromSource = src.Tables
		if kind == backend.Firebase {
			fromSource = nil
			for _, s := range src.Paths {
				if fp := backend.FirebasePath(s); fp != "" {
					fromSource = append(fromSource, fp)
				}
			}
		}
	}
	names, over := backend.Names(fromScripts, fromSource)
	input := fmt.Sprintf("%s%s %s; %d name(s) from the app's scripts", kind, kindFrom, p.b, len(fromScripts))
	if src != nil {
		input += fmt.Sprintf(", %d from --source", len(fromSource))
	}
	pr.SetInput(input + key.input(envKey))
	cfg := egress.Config{Target: p.b.URL, Addrs: p.addrs, VerifyTLS: p.public, Version: version, ReadOnly: true}
	// A key the person gave is checked first on a host not on this
	// machine: there it is what ties a backend the scripts do not name
	// to the app, and a wrong key would read as every table refused.
	if key.from == backend.KeyEnv && p.remote {
		n, o, err := keyCheck(ctx, cfg, key.key)
		pr.AddRequests(n)
		pr.AddFailure(o)
		if err != nil {
			return failed("%v", err)
		}
	}
	res, err := backendCheck(ctx, cfg, p.b, kind, key.key, names, over)
	pr.AddRequests(res.Requests)
	// Noted before the error is read, so a check that failed because no
	// name got a usable answer keeps its gaps and failures (fresh review
	// round 7, PR #102), as public-maps does.
	res.Note(pr)
	if err != nil {
		return failed("%v", err)
	}
	fs := backend.Findings(p.b, res, key.from)
	pr.SetResult(res.Summary())
	pr.Ran(len(fs))
	return fs
}

// publicKey is the Supabase public key a check uses, and where it came
// from: a served file's name, or SIEGEKIT_SUPABASE_KEY.
type publicKey struct{ key, from string }

// supabaseKey picks the key (ADR 0061): the key in the app's scripts when
// the scripts are tied to this host (it is on this machine, or they name
// it), else the key from SIEGEKIT_SUPABASE_KEY, if any.
func supabaseKey(scriptKey, scriptFile string, tied bool, envKey string) publicKey {
	switch {
	case scriptKey != "" && tied:
		return publicKey{scriptKey, scriptFile}
	case envKey != "":
		return publicKey{envKey, backend.KeyEnv}
	}
	return publicKey{}
}

// input says where the key came from, for the report; never the key.
func (k publicKey) input(envKey string) string {
	switch {
	case k.from == "":
		return ""
	case k.from != backend.KeyEnv && envKey != "":
		return "; public key from " + k.from + " (" + backend.KeyEnv + " not used: the app's scripts have a key)"
	}
	return "; public key from " + k.from
}

// keyHint says how a Supabase backend the scripts do not name can still be
// tested.
func keyHint(kind backend.Kind) string {
	if kind != backend.Supabase {
		return ""
	}
	return fmt.Sprintf(". For an app that calls Supabase only from its server, set %s to the project's anon or publishable key: the project must accept it", backend.KeyEnv)
}

// sourceKind is the backend the repository is set up for (ADR 0061), or ""
// when it shows neither or both.
func sourceKind(src *checks.Source) backend.Kind {
	switch {
	case src == nil || src.Supabase == src.Firebase:
		return ""
	case src.Supabase:
		return backend.Supabase
	}
	return backend.Firebase
}

// sourceHint says what --source would have told.
func sourceHint(src *checks.Source) string {
	switch {
	case src == nil:
		return "; pass --source with the app's repository (a supabase/ directory or firebase.json tells)"
	case src.Supabase && src.Firebase:
		return ", and --source has both a supabase/ directory and Firebase files"
	}
	return ", and --source has neither a supabase/ directory nor Firebase files"
}

// sourceGaps is what --source could not show: files too large and folders
// too deep to read. Each check that reads the source carries them (ADR
// 0077, plan 01 Q5).
func sourceGaps(src *checks.Source) []report.Gap {
	if src == nil {
		return nil
	}
	out := make([]report.Gap, 0, len(src.Gaps))
	for _, g := range src.Gaps {
		g.Detail = strings.TrimSuffix("in --source: "+g.Detail, ": ")
		out = append(out, g)
	}
	return out
}

// readSource reads --source before any request (answers 1a and 6a). The
// first file that is a valid OpenAPI or Swagger spec is kept for
// Schemathesis.
func readSource(dir string) (*checks.Source, *openapi.Spec, error) {
	st, err := os.Stat(dir)
	if err != nil {
		return nil, nil, err
	}
	if !st.IsDir() {
		return nil, nil, fmt.Errorf("%s is not a directory", dir)
	}
	s, err := checks.ReadSource(context.Background(), dir)
	if err != nil {
		return nil, nil, err
	}
	for _, f := range s.Specs {
		if format, err := openapi.Check(f.Data); err == nil {
			return &s, &openapi.Spec{Data: f.Data, Format: format, Source: filepath.Join(dir, filepath.FromSlash(f.Rel))}, nil
		}
	}
	return &s, nil, nil
}
