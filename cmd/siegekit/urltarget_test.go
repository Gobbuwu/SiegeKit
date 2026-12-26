package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/aiendpoint"
	"github.com/Gobbuwu/SiegeKit/internal/audit"
	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/deps"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/files"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/graphql"
	"github.com/Gobbuwu/SiegeKit/internal/login"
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
	"github.com/Gobbuwu/SiegeKit/internal/verify"
	"github.com/Gobbuwu/SiegeKit/internal/websocket"
	"github.com/Gobbuwu/SiegeKit/plugins"
)

// fakeProver accepts a token when published[host] holds its value, the
// way a well-known file would.
type fakeProver struct {
	published map[string]string
	calls     [][]netip.Addr
	headers   []http.Header
}

func (f *fakeProver) Check(_ context.Context, u *target.URL, addrs []netip.Addr, token string, header http.Header) (string, error) {
	f.calls = append(f.calls, addrs)
	f.headers = append(f.headers, header)
	if f.published[u.Host] == verify.Value(token) {
		return "well-known file", nil
	}
	return "", errors.New("no proof of control found")
}

func useProver(t *testing.T, p *fakeProver) {
	old := prover
	prover = p
	t.Cleanup(func() { prover = old })
}

type fakeResolver map[string]string

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := f[host]; ok {
		return []netip.Addr{netip.MustParseAddr(a)}, nil
	}
	return nil, errors.New("no such host")
}

// zapSARIF is a minimal ZAP report with one alert.
const zapSARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"ZAP","rules":[{"id":"10020","name":"Missing Anti-clickjacking Header",
"properties":{"references":["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options"]},
"relationships":[{"target":{"id":"1021","toolComponent":{"name":"CWE"}}}]}]}},
"results":[{"ruleId":"10020","level":"warning","message":{"text":"no X-Frame-Options"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"TARGET"},"region":{"startLine":1}}}]}]}]}`

// fakeActive records active runs and writes an empty report for each
// tool: a ZAP report with one alert, and Nuclei's and ffuf's with none.
type fakeActive struct {
	specs []sandbox.Spec
	cfgs  []egress.Config
	// served maps paths on the target to the bodies specSend answers with;
	// other paths answer 404. got lists the paths asked for.
	served map[string]string
	got    []string
	// spec holds the files in the OpenAPI mount of the last run.
	spec map[string]string
	// collected is what the served-secrets check fetched; leaks is the
	// Gitleaks report it gets. scanned lists the files Gitleaks was given.
	collected served.Result
	leaks     string
	scanned   []string
	servedCfg []egress.Config
	// content holds the bodies of collected files by name; others are "x".
	content map[string]string
	// watch makes the run's watch on the host (ADR 0071); nil means none.
	// watchCfg lists the configs it was asked for.
	watch    func(egress.Config) *egress.Watch
	watchCfg []egress.Config
}

// noLeaks is an empty Gitleaks report.
const noLeaks = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks"}},"results":[]}]}`

const testSpec = `{"openapi":"3.0.3","info":{"title":"t","version":"1"},"servers":[{"url":"/api"}],"paths":{"/items":{"get":{"responses":{"200":{"description":"ok"}}}}}}`

func useActive(t *testing.T) *fakeActive {
	t.Helper()
	f := &fakeActive{}
	old := activeRunner
	activeRunner = func(_ context.Context, s sandbox.Spec, c egress.Config) (*runner.ActiveResult, error) {
		f.specs, f.cfgs = append(f.specs, s), append(f.cfgs, c)
		for _, m := range s.Files {
			if m.Mount == runner.OpenAPIMount {
				f.spec = map[string]string{}
				es, _ := os.ReadDir(m.Host)
				for _, e := range es {
					b, _ := os.ReadFile(filepath.Join(m.Host, e.Name()))
					f.spec[e.Name()] = string(b)
				}
			}
		}
		if err := os.WriteFile(filepath.Join(s.OutDir, "zap.json"), []byte(strings.Replace(zapSARIF, "TARGET", c.Target.String(), 1)), 0o600); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(s.OutDir, "zap-stats.json"), []byte(`{"statistics":{},"afPlanErrors":[]}`), 0o600); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(s.OutDir, "zap-out.txt"), nil, 0o600); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(s.OutDir, "nuclei.jsonl"), nil, 0o600); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(s.OutDir, "nuclei-stats.txt"), []byte(`{"requests":"10","total":"10"}`+"\n"), 0o600); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(s.OutDir, "ffuf.json"), []byte(`{"results":[]}`), 0o600); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(s.OutDir, "schemathesis.json"), []byte(`{"complete":true,"operations":{"selected":1,"tested":1},"failures":[],"errors":[]}`), 0o600); err != nil {
			return nil, err
		}
		reqs := 3
		if slices.Contains(s.Args, "/siegekit/files/ffuf/ffuf") {
			reqs = 4758
		}
		return &runner.ActiveResult{Result: &sandbox.Result{Status: sandbox.Completed}, Stats: egress.Stats{Requests: reqs}}, nil
	}
	f.collected = served.Result{Files: []served.File{{Name: "001-page.html", URL: "start", Kind: served.Page}}}
	f.leaks = noLeaks
	useEngine(t, &fakeEngine{run: fakeExec(func(s sandbox.Spec) (*sandbox.Result, error) {
		es, _ := os.ReadDir(s.TargetDir)
		for _, e := range es {
			f.scanned = append(f.scanned, e.Name())
		}
		if err := os.WriteFile(filepath.Join(s.OutDir, "gitleaks-log.txt"), nil, 0o644); err != nil {
			return nil, err
		}
		return &sandbox.Result{Status: sandbox.Completed}, os.WriteFile(filepath.Join(s.OutDir, "gitleaks.sarif"), []byte(f.leaks), 0o644)
	})}, nil)
	oldCollect := servedCollect
	servedCollect = func(_ context.Context, sess *egress.Session, _ float64, dir string, _ []string) (served.Result, error) {
		cfg := sess.Config()
		f.servedCfg = append(f.servedCfg, cfg)
		for _, file := range f.collected.Files {
			body, ok := f.content[file.Name]
			if !ok {
				body = "x"
			}
			if err := os.WriteFile(filepath.Join(dir, file.Name), []byte(body), 0o644); err != nil {
				return served.Result{}, err
			}
		}
		sendOn(sess, len(f.collected.Files)) // one GET per file
		return f.collected, nil
	}
	t.Cleanup(func() { servedCollect = oldCollect })
	oldSetup := setupCheck
	setupCheck = func(_ context.Context, sess *egress.Session, custom []string, sessionC http.Header, _ float64) (setuppage.Result, error) {
		n := len(setuppage.Paths(custom))
		res := setuppage.Result{Tried: n}
		reqs := n + 1
		if len(sessionC) > 0 {
			res.OutsiderTried = n
			reqs += n + 1
		}
		sendOn(sess, reqs)
		return res, nil
	}
	t.Cleanup(func() { setupCheck = oldSetup })
	// These tests check the Linux path on every host; macOS is refused
	// (TestScanURLNotRun).
	f.served = map[string]string{"/openapi.json": testSpec}
	oldReach, oldFetch, oldOS, oldGet, oldWatch := reachable, deps.FetchFile, hostOS, specSend, newWatch
	reachable, hostOS = func(context.Context, egress.Config) error { return nil }, "linux"
	// No watch on the host unless a test sets one (ADR 0071): the fake
	// target has no start page.
	newWatch = func(c egress.Config) *egress.Watch {
		f.watchCfg = append(f.watchCfg, c)
		if f.watch != nil {
			return f.watch(c)
		}
		return nil
	}
	specSend = func(_ context.Context, _ egress.Config, _, p string, _ http.Header, _ []byte, _ int64) (*egress.Answer, error) {
		f.got = append(f.got, p)
		if b, ok := f.served[p]; ok {
			if b == answer503 {
				return &egress.Answer{Status: 503, Body: []byte("busy")}, nil
			}
			return &egress.Answer{Status: 200, Body: []byte(b)}, nil
		}
		return &egress.Answer{Status: 404, Body: []byte("not found")}, nil
	}
	deps.FetchFile = func(context.Context, string, manifest.Artifact) error {
		return errors.New("tests download nothing")
	}
	t.Cleanup(func() {
		activeRunner, reachable, deps.FetchFile, hostOS, specSend, newWatch = old, oldReach, oldFetch, oldOS, oldGet, oldWatch
	})
	t.Chdir(t.TempDir()) // reports go to ./siegekit-report
	return f
}

// useData gives the test its own data directory with every pinned file of
// the built-in plugins already installed, so no test downloads anything.
func useData(t *testing.T) string {
	t.Helper()
	data := t.TempDir()
	t.Setenv("HOME", data)
	t.Setenv("XDG_DATA_HOME", data)
	all, err := plugins.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	root := rootsIn(filepath.Join(data, "siegekit")).Files
	for _, m := range all {
		for _, a := range runner.FilesFor(m) {
			if err := os.MkdirAll(files.Dir(root, a), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(files.Dir(root, a)+".ok", nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return data
}

func TestScanURL(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1", "nas.lan": "192.168.1.20", "shop.example": "93.184.215.14", "meta.example": "169.254.169.254"}
	t.Cleanup(func() { resolver = old })
	useActive(t)
	useProver(t, &fakeProver{})
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	for _, tc := range []struct {
		name  string
		args  []string
		tty   bool
		input string
		code  int
		want  string
	}{
		{"loopback", []string{"http://localhost:3000"}, false, "", exitOK, "Target allowed (loopback)"},
		{"private with flag", []string{"--authorized-host", "NAS.lan", "http://nas.lan"}, false, "", exitOK, "Target allowed (--authorized-host)"},
		{"private flag mismatch", []string{"--authorized-host", "other.lan", "http://nas.lan"}, false, "", exitInvalid, "does not match"},
		{"private no terminal", []string{"http://nas.lan"}, false, "", exitInvalid, "pass --authorized-host nas.lan"},
		{"private typed", []string{"http://nas.lan"}, true, "nas.lan\n", exitOK, "Target allowed (typed confirmation)"},
		{"private typed wrong", []string{"http://nas.lan"}, true, "nas\n", exitInvalid, "did not match"},
		{"loopback flag mismatch", []string{"--authorized-host", "x", "http://localhost"}, false, "", exitInvalid, "does not match"},
		{"public in local mode", []string{"https://shop.example"}, false, "", exitInvalid, "--deployed"},
		{"public deployed", []string{"--deployed", "https://shop.example"}, true, "", exitInvalid, "siegekit-verify="},
		{"metadata", []string{"http://meta.example"}, false, "", exitInvalid, "never tests"},
		{"bad url", []string{"http://user:pw@localhost"}, false, "", exitInvalid, "user name or password"},
		{"unresolvable", []string{"http://nowhere.example"}, false, "", exitInvalid, "no such host"},
		{"flag on directory", []string{"--deployed", "."}, false, "", exitUsage, "only apply to URL targets"},
		{"update on URL", []string{"--update", "http://localhost"}, false, "", exitUsage, "only applies to directory scans"},
		{"other scheme", []string{"ftp://localhost/"}, false, "", exitUsage, "ftp:// URLs cannot be scanned"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("XDG_DATA_HOME", t.TempDir()) // runs in the same second share an ID
			stdinIsTerminal = func() bool { return tc.tty }
			stdin = strings.NewReader(tc.input)
			var out, errb bytes.Buffer
			code := run(append([]string{"scan"}, tc.args...), &out, &errb)
			if code != tc.code || !strings.Contains(out.String()+errb.String(), tc.want) {
				t.Errorf("exit %d (want %d), output %q (want %q)", code, tc.code, out.String()+errb.String(), tc.want)
			}
		})
	}
}

func TestScanURLDeployed(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"shop.example": "93.184.215.14", "api.shop.example": "93.184.215.15", "rebind.example": "10.0.0.5"}
	t.Cleanup(func() { resolver = old })
	f := useActive(t)
	data := t.TempDir()
	t.Setenv("XDG_DATA_HOME", data)
	tokenOf := func(host string) string {
		tok, err := verify.Token(filepath.Join(data, "siegekit", "verify"), host)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	scan := func(tty bool, input string, args ...string) (int, string) {
		stdinIsTerminal = func() bool { return tty }
		stdin = strings.NewReader(input)
		var out, errb bytes.Buffer
		code := run(append([]string{"scan", "--deployed", "--no-save"}, args...), &out, &errb)
		return code, out.String() + errb.String()
	}
	p := &fakeProver{published: map[string]string{}}
	useProver(t, p)

	// No proof yet: refused, with instructions naming this host's token.
	code, out := scan(true, "shop.example\n", "https://shop.example")
	if code != exitInvalid || !strings.Contains(out, verify.Value(tokenOf("shop.example"))) || !strings.Contains(out, "_siegekit-verify.shop.example") {
		t.Fatalf("no proof: exit %d\n%s", code, out)
	}
	if !slices.Equal(p.calls[0], []netip.Addr{netip.MustParseAddr("93.184.215.14")}) {
		t.Errorf("checked addresses %v, want the pinned one", p.calls[0])
	}

	p.published["shop.example"] = verify.Value(tokenOf("shop.example"))
	for _, tc := range []struct {
		name  string
		tty   bool
		input string
		args  []string
		code  int
		want  string
	}{
		{"typed", true, "Shop.Example.\n", []string{"https://shop.example/app"}, exitOK, "Target allowed (well-known file + typed confirmation)"},
		// Checks left out on deployed targets, or for want of a login, are
		// not missing dependencies (ADR 0041).
		{"typed --require-all", true, "shop.example\n", []string{"--require-all", "--only", "zap,zap-active,login-throttle,rate-limit,backend-live,access-control", "https://shop.example/app"}, exitOK, "Target allowed"},
		{"typed wrong", true, "api.shop.example\n", []string{"https://shop.example"}, exitInvalid, "did not match"},
		{"no terminal", false, "", []string{"https://shop.example"}, exitInvalid, "typed in a terminal"},
		{"flag refused", true, "shop.example\n", []string{"--authorized-host", "shop.example", "https://shop.example"}, exitInvalid, "not accepted for deployed targets"},
		{"flag refused before lookup", true, "", []string{"--authorized-host", "nowhere.example", "https://nowhere.example"}, exitInvalid, "not accepted for deployed targets"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out := scan(tc.tty, tc.input, tc.args...)
			if code != tc.code || !strings.Contains(out, tc.want) {
				t.Errorf("exit %d (want %d)\n%s", code, tc.code, out)
			}
			if tc.code == exitOK && !strings.Contains(out, "penetration-testing policy") {
				t.Errorf("no hosting-policy reminder:\n%s", out)
			}
		})
	}

	// public-maps sends only GETs, so it runs on deployed targets: each
	// spec path is tried once. The spec it finds is reported, not given
	// to Schemathesis, which does not run there (ADR 0046, ADR 0028).
	f.got = nil
	code, out = scan(true, "shop.example\n", "--only", "public-maps,schemathesis", "--report-dir", t.TempDir(), "https://shop.example/")
	if code != exitOK && code != report.ExitFindings || !slices.Equal(f.got, publicmaps.Paths()) ||
		!strings.Contains(out, "public-maps          ran        1 finding(s)") || !strings.Contains(out, "schemathesis         skipped") {
		t.Errorf("deployed public-maps: exit %d, spec requests %v\n%s", code, f.got, out)
	}

	// Deployed opt-in GET rate-limit (<= 20 requests) runs under deployed
	// confirmation with ReadOnly=true and VerifyTLS=true (ADR 0108).
	rcalls := useRateLimit(t, ratelimit.Result{Requests: 20, Baseline: 200}, nil)
	code, out = scan(true, "shop.example\n", "--only", "rate-limit", "--rate-limit-url", "https://shop.example/search?q=apple", "--report-dir", t.TempDir(), "https://shop.example/")
	if code != exitOK || len(*rcalls) != 1 || !(*rcalls)[0].cfg.ReadOnly || !(*rcalls)[0].cfg.VerifyTLS || (*rcalls)[0].n != ratelimit.DefaultRequests ||
		!strings.Contains(out, "Limits: at most 10 requests per second, stop after 10 failed requests in a row") ||
		!strings.Contains(out, "rate-limit           ran") {
		t.Errorf("deployed GET rate-limit: exit %d, calls %+v\n%s", code, *rcalls, out)
	}

	// Deployed opt-in login-throttle (<= 20 attempts, HTTPS) requires typing
	// "lock test account" after seeing the plan (--yes never bypasses it);
	// login-spray stays local-only.
	depLoginArgs := []string{"--only", "login-throttle,login-spray", "--login-url", "https://shop.example/rest/user/login", "--login-user", "tester", "--login-body", `{"email":"{user}","password":"{password}"}`}
	lcalls := useLogin(t, login.Result{Attempts: 4, Limited: true, Signal: "answered 429", Baseline: 401, Right: "answered 200"}, 5, nil)
	code, out = scan(true, "shop.example\nno\n", append(slices.Clone(depLoginArgs), "--yes", "--report-dir", t.TempDir(), "https://shop.example/")...)
	if code != report.ExitIncomplete || len(*lcalls) != 0 ||
		!strings.Contains(out, "Only GET and HEAD requests are allowed, except login-throttle's POST logins to https://shop.example/rest/user/login (after confirmation below).") ||
		!strings.Contains(out, `not confirmed: "lock test account" was not typed`) ||
		!strings.Contains(out, "login-spray          skipped") {
		t.Errorf("deployed login-throttle declined: exit %d, calls %+v\n%s", code, *lcalls, out)
	}
	code, out = scan(true, "shop.example\nlock test account\n", append(slices.Clone(depLoginArgs), "--report-dir", t.TempDir(), "https://shop.example/")...)
	if code != exitOK || len(*lcalls) != 1 || (*lcalls)[0].ReadOnly || !(*lcalls)[0].VerifyTLS ||
		!strings.Contains(out, "Limits: at most 10 requests per second, stop after 10 failed requests in a row") ||
		!strings.Contains(out, "login-throttle       ran") || !strings.Contains(out, "login-spray          skipped") {
		t.Errorf("deployed login-throttle confirmed: exit %d, calls %+v\n%s", code, *lcalls, out)
	}
	// --login-page names the form on the page in both the deployed plan and prompt.
	depLoginPageArgs := []string{"--only", "login-throttle", "--login-page", "https://shop.example/login", "--login-user", "tester", "--login-body", "email={user}&password={password}"}
	*lcalls = nil
	code, out = scan(true, "shop.example\nno\n", append(slices.Clone(depLoginPageArgs), "--report-dir", t.TempDir(), "https://shop.example/")...)
	if code != report.ExitIncomplete || len(*lcalls) != 0 ||
		!strings.Contains(out, "Only GET and HEAD requests are allowed, except login-throttle's POST logins to the form on https://shop.example/login (after confirmation below).") ||
		!strings.Contains(out, "(the form on https://shop.example/login)") {
		t.Errorf("deployed login-page plan/prompt: exit %d, calls %+v\n%s", code, *lcalls, out)
	}

	// Deployed flag caps and plain-HTTP login-throttle refusal fire before any DNS lookup.
	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"login >20", []string{"--login-url", "https://nowhere.example/login", "--login-user", "tester", "--login-body", "u={user}&p={password}", "--login-attempts", "21", "https://nowhere.example/"}, exitUsage, "--login-attempts over 20"},
		{"rate POST", []string{"--rate-limit-url", "https://nowhere.example/search", "--rate-limit-body", "q=a", "https://nowhere.example/"}, exitUsage, "--rate-limit-body"},
		{"rate >20", []string{"--rate-limit-url", "https://nowhere.example/search", "--rate-limit-requests", "21", "https://nowhere.example/"}, exitUsage, "--rate-limit-requests over 20"},
		{"login plain http", []string{"--login-url", "http://nowhere.example/login", "--login-user", "tester", "--login-body", "u={user}&p={password}", "http://nowhere.example/"}, exitInvalid, "only over https"},
		{"login-page plain http", []string{"--login-page", "http://nowhere.example/login", "--login-user", "tester", "--login-body", "email={user}&password={password}", "http://nowhere.example/"}, exitInvalid, "only over https"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out := scan(false, "", tc.args...)
			if code != tc.code || !strings.Contains(out, tc.want) || strings.Contains(out, "no such host") || strings.Contains(out, testPassword) {
				t.Errorf("exit %d (want %d)\n%s", code, tc.code, out)
			}
		})
	}

	// Without a terminal, or with the flag, nothing is sent to the target.
	n0 := len(p.calls)
	scan(false, "", "https://shop.example")
	scan(true, "shop.example\n", "--authorized-host", "shop.example", "https://shop.example")
	if len(p.calls) != n0 {
		t.Errorf("proof checked although confirmation cannot be given")
	}

	// A subdomain has its own token: the parent's value does not prove it.
	p.published["api.shop.example"] = p.published["shop.example"]
	if code, out := scan(true, "api.shop.example\n", "https://api.shop.example"); code != exitInvalid {
		t.Errorf("parent's token accepted for a subdomain: %s", out)
	}

	// A stale token (the token file was replaced) no longer proves control.
	if err := os.Remove(filepath.Join(data, "siegekit", "verify", "shop.example.token")); err != nil {
		t.Fatal(err)
	}
	if code, out := scan(true, "shop.example\n", "https://shop.example"); code != exitInvalid || !strings.Contains(out, verify.Value(tokenOf("shop.example"))) {
		t.Errorf("stale token accepted: exit %d\n%s", code, out)
	}

	// A name that now resolves to a private address is refused before any
	// request, even with a valid-looking proof.
	p.published["rebind.example"] = verify.Value(tokenOf("rebind.example"))
	n := len(p.calls)
	if code, out := scan(true, "rebind.example\n", "https://rebind.example"); code != exitInvalid || !strings.Contains(out, "not a public address") || len(p.calls) != n {
		t.Errorf("private address in deployed mode: exit %d, %d checks\n%s", code, len(p.calls)-n, out)
	}
}

func TestScanURLRunsActivePlugins(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = old })
	f := useActive(t)
	data := useData(t)
	var out, errb bytes.Buffer
	code := run([]string{"scan", "--fail-on", "medium", "--authorized-host", "localhost", "http://localhost:3000/app"}, &out, &errb)
	if code != report.ExitFindings {
		t.Fatalf("exit %d\n%s%s", code, out.String(), errb.String())
	}
	for _, want := range []string{
		"Plan: http://localhost:3000/app, local mode, addresses 127.0.0.1.",
		"zap-active           zap 2.17.0: ZAP attack scan (local targets only)",
		"only http://localhost:3000 is reachable",
		"(3 request(s) answered by the target, 0 refused by SiegeKit)",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	// All seven plugins ran through the egress proxy with the local limits;
	// the ZAP plugins got their configuration naming the target as a JSON
	// string.
	if len(f.specs) != 7 {
		t.Fatalf("%d active runs", len(f.specs))
	}
	for i, s := range f.specs {
		c := f.cfgs[i]
		if c.Target.String() != "http://localhost:3000/app" || c.VerifyTLS || c.Rate != runner.LocalLimits.Rate || !slices.Equal(c.Addrs, []netip.Addr{netip.MustParseAddr("127.0.0.1")}) {
			t.Errorf("run %d egress config %+v", i, c)
		}
		if strings.HasPrefix(s.Image, "docker.io/zaproxy/") && (!slices.Contains(s.Args, sandbox.ConfigMount) || s.ConfigFile == "") {
			t.Errorf("run %d: config not passed: %v", i, s.Args)
		}
	}
	// The run is in the audit log before any traffic.
	b, err := os.ReadFile(filepath.Join(data, "siegekit", "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var e audit.Entry
	if err := json.Unmarshal(b, &e); err != nil || e.Target != "http://localhost:3000/app" || e.Mode != "local" || e.Verification != "loopback + --authorized-host" || e.Confirmed != "localhost" || !slices.Equal(e.Plugins, []string{"ffuf", "nuclei", "nuclei-default-login", "nuclei-intrusive", "schemathesis", "zap", "zap-active", "served-secrets", "public-maps", "setup-page"}) {
		t.Errorf("audit entry %+v %v", e, err)
	}
	// The report names the URL and the request counts.
	b, err = os.ReadFile(filepath.Join("siegekit-report", "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var r report.Run
	if err := json.Unmarshal(b, &r); err != nil || r.Target != "http://localhost:3000/app" || len(r.Findings) != 2 || r.Plugins[16].Requests() != 4758 ||
		r.Plugins[15].ID != "ai-endpoint" || r.Plugins[15].Status() != report.Skipped || r.Plugins[15].Cause() != report.CauseNoInput ||
		r.Plugins[13].ID != "graphql" || r.Plugins[13].Status() != report.Skipped || r.Plugins[13].Cause() != report.CauseNoInput ||
		r.Plugins[14].ID != "websocket" || r.Plugins[14].Status() != report.Skipped || r.Plugins[14].Cause() != report.CauseNoInput ||
		r.Plugins[11].ID != "access-control" || r.Plugins[11].Status() != report.Skipped ||
		r.Plugins[12].ID != "access-control-write" || r.Plugins[12].Status() != report.Skipped || r.Plugins[12].Cause() != report.CauseNoInput || !strings.Contains(r.Plugins[12].Reason(), "--replay-writes") ||
		r.Plugins[10].ID != "setup-page" || r.Plugins[10].Status() != report.Ran || r.Plugins[10].Requests() != len(setuppage.DefaultPaths)+1 || r.Plugins[10].Findings() != 0 ||
		r.Plugins[9].ID != "public-maps" || r.Plugins[9].Status() != report.Ran || r.Plugins[9].Requests() != len(publicmaps.Paths()) || r.Plugins[9].Findings() != 1 ||
		r.Plugins[8].ID != "storage-write" || r.Plugins[8].Status() != report.Skipped || r.Plugins[8].Cause() != report.CauseNoInput || !strings.Contains(r.Plugins[8].Reason(), "--storage-url") ||
		r.Plugins[7].ID != "backend-live" || r.Plugins[7].Status() != report.Skipped || !strings.Contains(r.Plugins[7].Reason(), "no backend URL was given") || r.Plugins[6].ID != "served-secrets" || r.Plugins[6].Status() != report.Ran ||
		r.Plugins[3].ID != "reset-limit" || r.Plugins[3].Status() != report.Skipped || r.Plugins[3].Cause() != report.CauseNoInput || !strings.Contains(r.Plugins[3].Reason(), "--reset-url (or --reset-page) and --reset-body") ||
		r.Plugins[4].ID != "signup-limit" || r.Plugins[4].Status() != report.Skipped || r.Plugins[5].ID != "code-limit" || r.Plugins[5].Status() != report.Skipped ||
		r.Plugins[1].ID != "login-spray" || r.Plugins[1].Status() != report.Skipped || r.Plugins[1].Cause() != report.CauseNoInput ||
		r.Plugins[2].ID != "rate-limit" || r.Plugins[2].Status() != report.Skipped || !strings.Contains(r.Plugins[2].Reason(), "no URL was given") || r.Plugins[0].ID != "login-throttle" || r.Plugins[0].Status() != report.Skipped || !strings.Contains(r.Plugins[0].Reason(), "no login was given") {
		t.Errorf("report %+v %v", r, err)
	}
	if f := r.Findings[0]; f.Location.URI != "http://localhost:3000/app" || !slices.Equal(f.CWEs, []string{"CWE-1021"}) || !strings.HasPrefix(f.HelpURI, "https://developer.mozilla.org/") {
		t.Errorf("finding %+v", f)
	}
	// The spec served at the first default path is an "attack map" (ADR 0046).
	if f := r.Findings[1]; f.RuleID != "public-api-spec" || f.Location.URI != "http://localhost:3000/openapi.json" || f.Severity != findings.Low {
		t.Errorf("finding %+v", f)
	}
	// URL scans also write ledger.json (mode 0600) passing ValidateLedger.
	lst, err := os.Stat(filepath.Join("siegekit-report", "ledger.json"))
	if err != nil || lst.Mode().Perm() != 0o600 {
		t.Fatalf("ledger.json stat: %v %v", lst, err)
	}
	lb, err := os.ReadFile(filepath.Join("siegekit-report", "ledger.json"))
	if err != nil {
		t.Fatal(err)
	}
	var ledger report.Ledger
	if err := json.Unmarshal(lb, &ledger); err != nil {
		t.Fatalf("decode ledger.json: %v", err)
	}
	if errs := report.ValidateLedger(&r, &ledger); len(errs) > 0 {
		t.Errorf("ValidateLedger: %v", errs)
	}
	if !strings.Contains(out.String(), "Route coverage ledger (ledger.json):") {
		t.Errorf("stdout missing ledger summary: %s", out.String())
	}
	hb, err := os.ReadFile(filepath.Join("siegekit-report", "report.html"))
	if err != nil || !strings.Contains(string(hb), "Route coverage ledger (ledger.json):") {
		t.Errorf("report.html missing ledger summary: %v", err)
	}
}

// TestScanURLDestructiveNeedsConfirmation checks that the attack scan on a
// loopback target runs only after a person typed yes or passed
// --authorized-host (ADR 0005, owner decision 2026-11-19); --yes does not
// count.
func TestScanURLDestructiveNeedsConfirmation(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = old })
	for _, tc := range []struct {
		name         string
		args         []string
		tty          bool
		input        string
		runs         int
		verification string
		want         string
	}{
		{"no terminal", nil, false, "", 3, "loopback", "pass --authorized-host localhost if you"},
		{"--yes does not count", []string{"--yes"}, false, "", 3, "loopback", "needs a person's confirmation"},
		{"typed yes", nil, true, "yes\n", 7, "loopback + typed yes", "Type yes to run them"},
		{"typed no", nil, true, "no\n", 3, "loopback", `"yes" was not typed`},
		{"flag", []string{"--authorized-host", "LOCALHOST"}, false, "", 7, "loopback + --authorized-host", "zap-active"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := useActive(t)
			data := useData(t)
			stdinIsTerminal = func() bool { return tc.tty }
			stdin = strings.NewReader(tc.input)
			t.Cleanup(func() { stdinIsTerminal = func() bool { return false } })
			var out, errb bytes.Buffer
			run(append(append([]string{"scan", "--no-save"}, tc.args...), "http://localhost:3000"), &out, &errb)
			if len(f.specs) != tc.runs || !strings.Contains(out.String(), tc.want) {
				t.Errorf("%d runs (want %d), output lacks %q:\n%s%s", len(f.specs), tc.runs, tc.want, out.String(), errb.String())
			}
			b, err := os.ReadFile(filepath.Join(data, "siegekit", "audit.log"))
			var e audit.Entry
			if err != nil || json.Unmarshal(b, &e) != nil || e.Verification != tc.verification || len(e.Plugins) != tc.runs+3 || e.Plugins[tc.runs] != "served-secrets" || e.Plugins[tc.runs+1] != "public-maps" || e.Plugins[tc.runs+2] != "setup-page" {
				t.Errorf("audit entry %+v %v", e, err)
			}
			if tc.runs == 3 { // the four destructive plugins were skipped
				b, err := os.ReadFile(filepath.Join("siegekit-report", "report.json"))
				var r report.Run
				if err != nil || json.Unmarshal(b, &r) != nil || len(r.Plugins) != 23 {
					t.Fatalf("report %+v %v", r.Plugins, err)
				}
				for _, p := range r.Plugins {
					destructive := slices.Contains([]string{"nuclei-default-login", "nuclei-intrusive", "schemathesis", "zap-active"}, p.ID)
					if destructive && (p.Status() != report.Skipped || p.Reason() == "") || !destructive && !slices.Contains([]string{"login-throttle", "login-spray", "rate-limit", "reset-limit", "signup-limit", "code-limit"}, p.ID) && p.ID != "access-control" && p.ID != "access-control-write" && p.ID != "backend-live" && p.ID != "storage-write" && p.ID != "graphql" && p.ID != "websocket" && p.ID != "ai-endpoint" && p.Status() != report.Ran {
						t.Errorf("plugin %+v", p)
					}
				}
				// When Schemathesis does not run, the spec paths are tried
				// only for public-maps, once each, after the plugins that
				// skip (ADR 0046).
				if !slices.Equal(f.got, publicmaps.Paths()) {
					t.Errorf("spec requests %v", f.got)
				}
			}
		})
	}
}

// TestScanURLUnreachable checks that a target that does not answer the
// first GET is sent no scan.
func TestScanURLUnreachable(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = old })
	f := useActive(t)
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	reachable = func(context.Context, egress.Config) error {
		return errors.New("the target did not answer: connection refused")
	}
	var out, errb bytes.Buffer
	code := run([]string{"scan", "--no-save", "http://localhost:3000"}, &out, &errb)
	if code != exitInvalid || len(f.specs) != 0 || !strings.Contains(errb.String(), "connection refused; no test was sent") {
		t.Errorf("exit %d, %d runs\n%s%s", code, len(f.specs), out.String(), errb.String())
	}
}

func TestScanURLNotRun(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = old })
	f := useActive(t)
	t.Setenv("XDG_DATA_HOME", t.TempDir())

	// Unsupported OS: nothing runs and the run is incomplete.
	hostOS = "windows"
	var out, errb bytes.Buffer
	code := run([]string{"scan", "--no-save", "http://localhost"}, &out, &errb)
	hostOS = "linux"
	if code != report.ExitIncomplete || len(f.specs) != 0 || !strings.Contains(out.String(), "only on Linux and macOS (ADR 0119)") {
		t.Errorf("windows: exit %d, %d runs\n%s", code, len(f.specs), out.String())
	}

	// macOS (darwin): active plugins and URL checks run (ADR 0119).
	useData(t)
	hostOS = "darwin"
	out.Reset()
	errb.Reset()
	code = run([]string{"scan", "--no-save", "--authorized-host", "localhost", "http://localhost:3000/app"}, &out, &errb)
	hostOS = "linux"
	if code != exitOK || len(f.specs) != 7 {
		t.Errorf("darwin: exit %d, %d runs\n%s%s", code, len(f.specs), out.String(), errb.String())
	}

	// The relay image missing and no terminal: nothing is installed and
	// every plugin is skipped. Only public-maps, which needs no image,
	// sends its GET requests (ADR 0046).
	f.specs = nil
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	e := &fakeEngine{have: map[string]bool{}}
	for _, id := range []string{"zap", "zap-active"} {
		img, _ := runner.ImageFor(builtinManifest(t, id))
		e.have[img] = true
	}
	useEngine(t, e, nil)
	out.Reset()
	code = run([]string{"scan", "--no-save", "http://localhost"}, &out, &errb)
	if code == report.ExitIncomplete || len(f.specs) != 0 || len(e.pulled) != 0 || !strings.Contains(out.String(), "is not installed (no terminal to ask; use --yes)") {
		t.Errorf("relay missing: exit %d, %d runs, pulled %v\n%s", code, len(f.specs), e.pulled, out.String())
	}
	b, err := os.ReadFile(filepath.Join(os.Getenv("XDG_DATA_HOME"), "siegekit", "audit.log"))
	var a audit.Entry
	if err != nil || json.Unmarshal(b, &a) != nil || !slices.Equal(a.Plugins, []string{"public-maps", "setup-page"}) {
		t.Errorf("audit entry %+v %v", a, err)
	}
}

func builtinManifest(t *testing.T, id string) *manifest.Manifest {
	t.Helper()
	all, err := plugins.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range all {
		if m.ID == id {
			return m
		}
	}
	t.Fatalf("no plugin %s", id)
	return nil
}

// TestScanURLOpenAPI checks how Schemathesis gets its spec (ADR 0025 item
// 4, ADR 0028): --openapi FILE is read before any request, --openapi URL
// must be on the target's origin, and without the flag the default paths
// are tried on local targets, after the run is in the audit log.
// answer503 in a fake site's served map answers 503 for that path.
const answer503 = "\x00503"

func TestScanURLOpenAPI(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = old })
	specFile := filepath.Join(t.TempDir(), "api.yaml")
	if err := os.WriteFile(specFile, []byte("openapi: 3.0.3\nservers:\n  - url: /v1\npaths: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		openapi string
		served  map[string]string
		code    int
		status  report.Status
		want    string // in the plugin's input or reason, or in stderr when refused
		gets    int
	}{
		{"file", specFile, nil, report.ExitClean, report.Ran, "OpenAPI spec " + specFile, 0},
		{"url", "http://localhost:3000/docs/spec.json", map[string]string{"/docs/spec.json": testSpec}, report.ExitClean, report.Ran, "OpenAPI spec http://localhost:3000/docs/spec.json", 1},
		{"url not served", "http://localhost:3000/docs/spec.json", nil, report.ExitIncomplete, report.Failed, "could not be used: answered 404", 1},
		{"url not a spec", "http://localhost:3000/docs", map[string]string{"/docs": "<html></html>"}, report.ExitIncomplete, report.Failed, "an HTML page", 1},
		// Every path is tried once, for public-maps too (ADR 0046); the first spec is used.
		{"default path", "", map[string]string{"/v3/api-docs": testSpec, "/api/openapi.json": testSpec}, report.ExitClean, report.Ran, "OpenAPI spec http://localhost:3000/v3/api-docs", len(publicmaps.Paths())},
		{"swagger ui", "", map[string]string{openapi.SwaggerUIInitPath: "var options = {\n  \"swaggerDoc\": " + testSpec + "\n};"}, report.ExitClean, report.Ran,
			"OpenAPI spec http://localhost:3000/api-docs/swagger-ui-init.js (the spec in the Swagger UI setup script)", len(publicmaps.Paths())},
		{"none found", "", map[string]string{}, report.ExitIncomplete, report.Skipped, "none was found at /openapi.json, /openapi.yaml", len(publicmaps.Paths())},
		// A path that answers 5xx may serve a spec: a failure, not "none found" (ADR 0076).
		{"path failed", "", map[string]string{"/swagger.json": answer503}, report.ExitIncomplete, report.Failed, "1 of the 11 spec paths got no usable answer or were not probed, so one may be served there: /swagger.json", len(publicmaps.Paths())},
		{"other origin", "http://localhost:3001/spec.json", nil, exitInvalid, "", "is not on the target's origin", 0},
		// F7 of the full project check (ADR 0042): refused here, not later by the proxy.
		{"double slash", "http://localhost:3000//x/openapi.json", nil, exitInvalid, "", "--openapi must have a path that starts with a single /", 0},
		{"query", "http://localhost:3000/spec.json?v=1", nil, exitInvalid, "", "--openapi must not have a query", 0},
		{"missing file", filepath.Join(t.TempDir(), "nope.json"), nil, exitInvalid, "", "no such file", 0},
		{"file not a spec", "/dev/null", nil, exitInvalid, "", "empty document", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := useActive(t)
			useData(t)
			if tc.served != nil {
				f.served = tc.served
			}
			args := []string{"scan", "--no-save", "--authorized-host", "localhost", "--only", "schemathesis"}
			if tc.openapi != "" {
				args = append(args, "--openapi", tc.openapi)
			}
			var out, errb bytes.Buffer
			code := run(append(args, "http://localhost:3000/"), &out, &errb)
			if code != tc.code || len(f.got) != tc.gets {
				t.Fatalf("exit %d (want %d), spec requests %v (want %d)\n%s%s", code, tc.code, f.got, tc.gets, out.String(), errb.String())
			}
			if tc.code == exitInvalid {
				if !strings.Contains(errb.String(), tc.want) || len(f.specs) != 0 {
					t.Errorf("stderr lacks %q or a test ran:\n%s", tc.want, errb.String())
				}
				return
			}
			b, err := os.ReadFile(filepath.Join("siegekit-report", "report.json"))
			var r report.Run
			if err != nil || json.Unmarshal(b, &r) != nil || len(r.Plugins) != 1 {
				t.Fatalf("report %+v %v", r, err)
			}
			p := r.Plugins[0]
			if p.Status() != tc.status || !strings.Contains(p.Input()+p.Reason(), tc.want) {
				t.Errorf("plugin %+v, want %s with %q", p, tc.status, tc.want)
			}
			if tc.status != report.Ran {
				if len(f.specs) != 0 {
					t.Errorf("%d runs", len(f.specs))
				}
				return
			}
			// The spec is mounted read-only, and Schemathesis gets the
			// target's origin so that the spec's base path applies.
			s := f.specs[0]
			name := "spec.json"
			if tc.name == "file" {
				name = "spec.yaml"
			}
			if joined := strings.Join(s.Args, " "); !strings.Contains(joined, "run /siegekit/files/openapi/"+name+" --origin http://localhost:3000 ") {
				t.Errorf("args %s", joined)
			}
			if len(f.spec) != 1 || !strings.Contains(f.spec[name], "openapi: 3.0.3") && f.spec[name] != testSpec {
				t.Errorf("spec mounted: %v", f.spec)
			}
		})
	}
	// --openapi is only for URL targets.
	var out, errb bytes.Buffer
	if code := run([]string{"scan", "--openapi", specFile, t.TempDir()}, &out, &errb); code != exitUsage {
		t.Errorf("directory scan with --openapi: exit %d", code)
	}
}

// TestScanURLProfile checks --profile (owner decision 2026-11-20): quick
// leaves out the attack tests and says so in the report, without asking
// for confirmation; full is the default; other names are usage errors.
func TestScanURLProfile(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = old })
	f := useActive(t)
	useData(t)
	var out, errb bytes.Buffer
	code := run([]string{"scan", "--no-save", "--profile", "quick", "http://localhost:3000/"}, &out, &errb)
	if code != report.ExitClean && code != report.ExitFindings || len(f.specs) != 3 || strings.Contains(out.String(), "Type yes") || len(f.got) != len(publicmaps.Paths()) {
		t.Fatalf("exit %d, %d runs, spec requests %v\n%s%s", code, len(f.specs), f.got, out.String(), errb.String())
	}
	b, err := os.ReadFile(filepath.Join("siegekit-report", "report.json"))
	var r report.Run
	if err != nil || json.Unmarshal(b, &r) != nil || len(r.Plugins) != 23 {
		t.Fatalf("report %+v %v", r.Plugins, err)
	}
	for _, p := range r.Plugins {
		if p.ID == "access-control" || p.ID == "backend-live" || p.ID == "graphql" || p.ID == "websocket" { // GET and HEAD only, so in the quick profile; skipped here for want of input
			if p.Status() != report.Skipped || !strings.Contains(p.Reason(), "no HAR file") && !strings.Contains(p.Reason(), "no backend URL") && !strings.Contains(p.Reason(), "no GraphQL endpoint") && !strings.Contains(p.Reason(), "no WebSocket endpoint") {
				t.Errorf("plugin %+v", p)
			}
			continue
		}
		quick := p.ID == "ffuf" || p.ID == "nuclei" || p.ID == "zap" || p.ID == "served-secrets" || p.ID == "public-maps" || p.ID == "setup-page"
		if quick && p.Status() != report.Ran || !quick && (p.Status() != report.Skipped || !strings.Contains(p.Reason(), "--profile quick")) {
			t.Errorf("plugin %+v", p)
		}
	}
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--profile", "fast"}, exitUsage, "--profile must be one of full, quick"},
		{[]string{"--profile", "quick", "--only", "zap-active"}, exitInvalid, "--only names zap-active, which --profile quick does not run"},
	} {
		f := useActive(t)
		var out, errb bytes.Buffer
		if code := run(append(append([]string{"scan", "--no-save"}, c.args...), "http://localhost:3000/"), &out, &errb); code != c.code || !strings.Contains(errb.String(), c.want) || len(f.specs) != 0 {
			t.Errorf("%v: exit %d, %d runs:\n%s", c.args, code, len(f.specs), errb.String())
		}
	}
}

// useLogin replaces the login throttling check with one that comes to res
// after n requests the target answered, and records its calls.
func useLogin(t *testing.T, res login.Result, n int, err error) *[]egress.Config {
	t.Helper()
	var calls []egress.Config
	old := loginCheck
	t.Setenv(login.PasswordEnv, testPassword)
	loginCheck = func(_ context.Context, sess *egress.Session, l *login.Login, attempts int, right string) (login.Result, error) {
		cfg := sess.Config()
		calls = append(calls, cfg)
		if l.User != "tester" || l.Path != "/rest/user/login" || attempts != 20 || right != testPassword {
			t.Errorf("login check %+v, %d attempts", l, attempts)
		}
		sendOn(sess, n)
		return res, err
	}
	t.Cleanup(func() { loginCheck = old })
	return &calls
}

// testPassword is the test account's password in SIEGEKIT_LOGIN_PASSWORD.
const testPassword = "Tester-pw-77"

var loginArgs = []string{"--login-url", "http://localhost:3000/rest/user/login", "--login-user", "tester", "--login-body", `{"email":"{user}","password":"{password}"}`, "--login-attempts", "20"}

func TestScanURLLogin(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1", "shop.example": "93.184.215.14"}
	t.Cleanup(func() { resolver = old })
	scan := func(tty bool, input string, args ...string) (int, string) {
		t.Helper()
		stdinIsTerminal = func() bool { return tty }
		stdin = strings.NewReader(input)
		var out, errb bytes.Buffer
		code := run(append([]string{"scan", "--no-save"}, args...), &out, &errb)
		return code, out.String() + errb.String()
	}
	readReport := func() report.Run {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("siegekit-report", "report.json"))
		var r report.Run
		if err != nil || json.Unmarshal(b, &r) != nil || r.Plugins[0].ID != "login-throttle" {
			t.Fatalf("report %+v %v", r.Plugins, err)
		}
		return r
	}

	// Mistakes are refused before any lookup, request or audit entry.
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--login-url", "http://localhost:3000/login", "http://localhost:3000/"}, exitUsage, "needed together"},
		{[]string{"--login-attempts", "5", "http://localhost:3000/"}, exitUsage, "--login-attempts needs"},
		{append(slices.Clone(loginArgs[:6]), "--login-attempts", "51", "http://localhost:3000/"), exitUsage, "from 2 to 50"},
		{append(slices.Clone(loginArgs[:6]), "--login-attempts", "1", "http://localhost:3000/"), exitUsage, "from 2 to 50"},
		{append(slices.Clone(loginArgs), t.TempDir()), exitUsage, "only apply to URL targets"},
		{[]string{"--login-url", "http://localhost:3001/login", "--login-user", "tester", "--login-body", "u={user}&p={password}", "http://localhost:3000/"}, exitInvalid, "not on the target's origin"},
		{[]string{"--login-url", "http://localhost:3000/login", "--login-user", "tester", "--login-body", "u={user}", "http://localhost:3000/"}, exitInvalid, "must contain {user} and {password}"},
	} {
		f := useActive(t)
		data := useData(t)
		calls := useLogin(t, login.Result{}, 0, nil)
		code, out := scan(false, "", c.args...)
		if code != c.code || !strings.Contains(out, c.want) || len(f.specs)+len(*calls) != 0 {
			t.Errorf("%v: exit %d, %d runs, %d login checks\n%s", c.args, code, len(f.specs), len(*calls), out)
		}
		if _, err := os.Stat(filepath.Join(data, "siegekit", "audit.log")); err == nil {
			t.Errorf("%v: audit entry written", c.args)
		}
	}

	// A confirmed local run is in the audit entry, and the password is
	// never written. What the check sends and reports is tested in
	// internal/urlcheck.
	f := useActive(t)
	data := useData(t)
	calls := useLogin(t, login.Result{Attempts: 20, Baseline: 401, Right: "answered 200"}, 8, nil)
	code, out := scan(false, "", append(slices.Clone(loginArgs), "--authorized-host", "localhost", "--only", "login-throttle,zap", "http://localhost:3000/")...)
	if code != report.ExitClean || len(*calls) != 1 || len(f.specs) != 1 {
		t.Fatalf("exit %d, %d checks, %d runs\n%s", code, len(*calls), len(f.specs), out)
	}
	b, err := os.ReadFile(filepath.Join(data, "siegekit", "audit.log"))
	var e audit.Entry
	if err != nil || json.Unmarshal(b, &e) != nil || !slices.Equal(e.Plugins, []string{"zap", "login-throttle"}) || e.Verification != "loopback + --authorized-host" {
		t.Errorf("audit entry %+v %v", e, err)
	}
	// The password is never written: not in the output, the report or the
	// audit log.
	rb, _ := os.ReadFile(filepath.Join("siegekit-report", "report.json"))
	if strings.Contains(out+string(b)+string(rb), testPassword) {
		t.Error("the password was written")
	}
	if r := readReport(); len(r.Findings) != 2 {
		t.Errorf("findings %+v", r.Findings)
	}
	// --fail-on medium makes it fail the run.
	useActive(t)
	useData(t)
	useLogin(t, login.Result{Attempts: 20, Baseline: 401}, 0, nil)
	if code, out := scan(false, "", append(slices.Clone(loginArgs), "--authorized-host", "localhost", "--only", "login-throttle", "--fail-on", "medium", "http://localhost:3000/")...); code != report.ExitFindings {
		t.Errorf("--fail-on medium: exit %d\n%s", code, out)
	}

	// A failed check makes the run incomplete.
	useActive(t)
	useData(t)
	useLogin(t, login.Result{}, 0, errors.New("the login URL answered 404 to a POST; check --login-url"))
	if code, _ := scan(false, "", append(slices.Clone(loginArgs), "--authorized-host", "localhost", "--only", "login-throttle", "http://localhost:3000/")...); code != report.ExitIncomplete || readReport().Plugins[0].Status() != report.Failed {
		t.Errorf("failed check: exit %d %+v", code, readReport().Plugins[0])
	}

	// Loopback needs a person's confirmation: typed yes runs it, anything
	// else skips it.
	for _, c := range []struct {
		name  string
		tty   bool
		input string
		extra []string
		runs  int
		want  string
	}{
		{"typed yes", true, "yes\n", nil, 1, `login-throttle can lock the test account "tester". Type yes`},
		{"typed no", true, "no\n", nil, 0, `not confirmed: "yes" was not typed`},
		{"no terminal", false, "", nil, 0, "needs a person's confirmation"},
	} {
		t.Run(c.name, func(t *testing.T) {
			useActive(t)
			useData(t)
			calls := useLogin(t, login.Result{Attempts: 20, Baseline: 401}, 0, nil)
			extra := c.extra
			if extra == nil {
				extra = []string{"--only", "login-throttle"}
			}
			args := append(append(slices.Clone(loginArgs), extra...), "http://localhost:3000/")
			code, out := scan(c.tty, c.input, args...)
			if len(*calls) != c.runs || !strings.Contains(out, c.want) {
				t.Errorf("exit %d, %d checks\n%s", code, len(*calls), out)
			}
		})
	}
	if code, out := scan(true, "yes\n", append(slices.Clone(loginArgs), "--profile", "quick", "--only", "zap,login-throttle", "http://localhost:3000/")...); code != exitInvalid || !strings.Contains(out, "--only names login-throttle, which --profile quick does not run") {
		t.Errorf("--only with quick: exit %d\n%s", code, out)
	}

	// No password reaches the check as none (ADR 0062); a bad one is
	// refused before any request.
	useActive(t)
	useData(t)
	calls = useLogin(t, login.Result{Attempts: 20, Baseline: 401}, 0, nil)
	os.Unsetenv(login.PasswordEnv)
	code, out = scan(false, "", append(slices.Clone(loginArgs), "--authorized-host", "localhost", "--only", "login-throttle", "http://localhost:3000/")...)
	if p := readReport().Plugins[0]; len(*calls) != 0 || p.Status() != report.Skipped {
		t.Errorf("no password: exit %d %+v\n%s", code, p, out)
	}
	for _, pw := range []string{"", "a\nb"} {
		f := useActive(t)
		useData(t)
		calls = useLogin(t, login.Result{}, 0, nil)
		t.Setenv(login.PasswordEnv, pw)
		code, out = scan(false, "", append(slices.Clone(loginArgs), "--authorized-host", "localhost", "--only", "login-throttle", "http://localhost:3000/")...)
		if code != exitInvalid || len(*calls)+len(f.specs) != 0 || !strings.Contains(out, "SIEGEKIT_LOGIN_PASSWORD") || strings.Contains(out, "a\nb") {
			t.Errorf("password %q: exit %d\n%s", pw, code, out)
		}
	}

	// --login-page reaches the check as a page; not with --login-url.
	useActive(t)
	useData(t)
	var pages []*login.Login
	old2 := loginCheck
	t.Cleanup(func() { loginCheck = old2 })
	t.Setenv(login.PasswordEnv, testPassword)
	loginCheck = func(_ context.Context, sess *egress.Session, l *login.Login, attempts int, right string) (login.Result, error) {
		pages = append(pages, l)
		sendOn(sess, 16)
		return login.Result{Attempts: 20, Baseline: 303, Redirect: "/error", Right: "answered 303 to /", URL: "http://localhost:3000/login", Form: `multipart/form-data, button "Log in"`}, nil
	}
	pageArgs := []string{"--login-page", "http://localhost:3000/login", "--login-user", "tester", "--login-body", "email={user}&password={password}", "--login-attempts", "20", "--authorized-host", "localhost", "--only", "login-throttle", "http://localhost:3000/"}
	code, out = scan(false, "", pageArgs...)
	if len(pages) != 1 || !pages[0].Page || pages[0].URL != "http://localhost:3000/login" {
		t.Errorf("--login-page: exit %d\n%s", code, out)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{append([]string{"--login-url", "http://localhost:3000/login"}, pageArgs...), "cannot be used together"},
		{[]string{"--login-page", "http://localhost:3000/login", "--login-user", "tester", "--login-body", `{"e":"{user}","p":"{password}"}`, "http://localhost:3000/"}, "as a form body"},
	} {
		if code, out := scan(false, "", c.args...); code == exitOK || !strings.Contains(out, c.want) || len(pages) != 1 {
			t.Errorf("%v: exit %d\n%s", c.args, code, out)
		}
	}
}

// A spec path that fails is named in public-maps' terminal row (ADR 0076);
// the row and headline are tested in internal/urlcheck.
func TestPublicMapsFailedPath(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = old })
	f := useActive(t)
	useData(t)
	f.served = map[string]string{"/swagger.json": answer503}
	var out, errb bytes.Buffer
	code := run([]string{"scan", "--no-save", "--authorized-host", "localhost", "--only", "public-maps", "http://localhost:3000/"}, &out, &errb)
	b, err := os.ReadFile(filepath.Join("siegekit-report", "report.json"))
	var r report.Run
	if err != nil || json.Unmarshal(b, &r) != nil || len(r.Plugins) != 1 {
		t.Fatalf("exit %d, report %+v %v\n%s%s", code, r, err, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), " (failures: requests: 1 answered with a server error (5xx)) (gaps: ") {
		t.Errorf("the terminal row does not name the failures:\n%s", out.String())
	}
}

// TestScanURLSharedZAPURLs checks ADR 0104: without --har, zap and zap-active
// share GET URLs extracted from the start page and its scripts once; with
// --har, neither gets the shared URL list even if "test accounts" is declined.
func TestScanURLSharedZAPURLs(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = old })

	f := useActive(t)
	useData(t)
	f.collected = served.Result{
		Files: []served.File{
			{Name: "001-page.html", URL: "http://localhost:3000/", Kind: served.Page},
			{Name: "002-about.html", URL: "http://localhost:3000/about", Kind: served.Page},
			{Name: "003-main.js", URL: "http://localhost:3000/main.js", Kind: served.Script},
		},
	}
	f.content = map[string]string{
		"001-page.html":  `<html><body><a href="/about">About</a></body></html>`,
		"002-about.html": `<html><body>About</body></html>`,
		"003-main.js":    "fetch(`/rest/products/search?q=${q}`); fetch(`/rest/user/logout`);",
	}
	var seenURLs []string
	var importKinds []string
	origActive := activeRunner
	activeRunner = func(ctx context.Context, s sandbox.Spec, c egress.Config) (*runner.ActiveResult, error) {
		var ulist string
		for _, m := range s.Files {
			if m.Mount == runner.URLListMount {
				b, _ := os.ReadFile(filepath.Join(m.Host, "urls.txt"))
				ulist = string(b)
			}
		}
		seenURLs = append(seenURLs, ulist)
		b, err := os.ReadFile(s.ConfigFile)
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct {
			Jobs []struct {
				Type       string         `json:"type"`
				Parameters map[string]any `json:"parameters"`
			} `json:"jobs"`
		}
		if err := json.Unmarshal(b, &cfg); err != nil {
			t.Fatal(err)
		}
		kind := ""
		for _, j := range cfg.Jobs {
			if j.Type == "import" {
				kind, _ = j.Parameters["type"].(string)
			}
		}
		importKinds = append(importKinds, kind)
		return origActive(ctx, s, c)
	}
	var out, errb bytes.Buffer
	code := run([]string{"scan", "--no-save", "--fail-on", "medium", "--authorized-host", "localhost", "--only", "zap,zap-active", "http://localhost:3000/"}, &out, &errb)
	if code != report.ExitFindings {
		t.Fatalf("exit %d\n%s%s", code, out.String(), errb.String())
	}
	if len(f.servedCfg) != 1 {
		t.Fatalf("servedCollect called %d times, want 1", len(f.servedCfg))
	}
	wantList := "http://localhost:3000/about\nhttp://localhost:3000/rest/products/search?q=\n"
	if !slices.Equal(seenURLs, []string{wantList, wantList}) || !slices.Equal(importKinds, []string{"url", "url"}) {
		t.Errorf("without --har: urls=%q kinds=%v", seenURLs, importKinds)
	}

	// With --har (even when "test accounts" is declined), no shared URL list.
	seenURLs, importKinds = nil, nil
	f.servedCfg = nil
	oldTTY, oldIn := stdinIsTerminal, stdin
	stdinIsTerminal = func() bool { return true }
	stdin = strings.NewReader("no\n")
	t.Cleanup(func() { stdinIsTerminal, stdin = oldTTY, oldIn })
	out.Reset()
	errb.Reset()
	har := writeHAR(t, "http://localhost:3000/rest/basket/1")
	code = run([]string{"scan", "--no-save", "--fail-on", "medium", "--authorized-host", "localhost", "--only", "zap,zap-active", "--har", har, "http://localhost:3000/"}, &out, &errb)
	if code != report.ExitFindings {
		t.Fatalf("with --har exit %d\n%s%s", code, out.String(), errb.String())
	}
	if len(f.servedCfg) != 0 || !slices.Equal(seenURLs, []string{"", ""}) || !slices.Equal(importKinds, []string{"", ""}) {
		t.Errorf("with --har: collects=%d urls=%q kinds=%v", len(f.servedCfg), seenURLs, importKinds)
	}
}

func TestScanURLSetupPage(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = old })

	// --setup-path is refused on directory targets and off-origin URLs before any request.
	var out, errb bytes.Buffer
	if code := run([]string{"scan", "--no-save", "--setup-path", "/wizard", t.TempDir()}, &out, &errb); code != exitUsage || !strings.Contains(errb.String(), "only apply to URL targets") {
		t.Errorf("dir with --setup-path: exit %d\n%s", code, errb.String())
	}
	useActive(t)
	useData(t)
	out.Reset()
	errb.Reset()
	if code := run([]string{"scan", "--no-save", "--setup-path", "http://localhost:3001/wizard", "--only", "setup-page", "http://localhost:3000/"}, &out, &errb); code != exitInvalid || !strings.Contains(errb.String(), "not on the target's origin") {
		t.Errorf("off-origin --setup-path: exit %d\n%s", code, errb.String())
	}

	// Custom --setup-path reaches setupCheck and writes a SourceFlag entry in ledger.json.
	useActive(t)
	useData(t)
	var gotCustom []string
	var gotSessionC http.Header
	setupCheck = func(_ context.Context, sess *egress.Session, custom []string, sessionC http.Header, _ float64) (setuppage.Result, error) {
		gotCustom = slices.Clone(custom)
		gotSessionC = sessionC.Clone()
		sendOn(sess, len(setuppage.Paths(custom))+1)
		return setuppage.Result{Tried: len(setuppage.Paths(custom))}, nil
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"scan", "--no-save", "--setup-path", "/wizard", "--only", "setup-page", "http://localhost:3000/"}, &out, &errb); code != report.ExitClean {
		t.Fatalf("custom --setup-path: exit %d\n%s%s", code, out.String(), errb.String())
	}
	if !slices.Equal(gotCustom, []string{"/wizard"}) || len(gotSessionC) != 0 {
		t.Errorf("custom=%v sessionC=%v", gotCustom, gotSessionC)
	}
	lb, err := os.ReadFile(filepath.Join("siegekit-report", "ledger.json"))
	if err != nil {
		t.Fatalf("read ledger.json: %v", err)
	}
	var ledger report.Ledger
	if err := json.Unmarshal(lb, &ledger); err != nil {
		t.Fatalf("decode ledger.json: %v", err)
	}
	var foundWizard bool
	for _, rt := range ledger.Routes {
		if rt.Method == http.MethodGet && rt.Path == "/wizard" {
			foundWizard = true
			if !slices.Equal(rt.Sources, []report.RouteSource{report.SourceFlag}) || rt.Status != report.RouteTested ||
				!slices.ContainsFunc(rt.Checks, func(c report.RouteCheckEntry) bool { return c.Check == setuppage.ID && c.Status == report.RouteTested }) {
				t.Errorf("unexpected ledger entry for /wizard: %+v", rt)
			}
		}
	}
	if !foundWizard {
		t.Errorf("ledger.json missing GET /wizard: %+v", ledger.Routes)
	}

	// SIEGEKIT_SESSION_C without --har prompts "test accounts" naming only account C
	// (never a nonexistent HAR file) and passes the session when confirmed.
	useActive(t)
	useData(t)
	gotSessionC = nil
	setupCheck = func(_ context.Context, sess *egress.Session, custom []string, sessionC http.Header, _ float64) (setuppage.Result, error) {
		gotSessionC = sessionC.Clone()
		sendOn(sess, 22)
		return setuppage.Result{Tried: 10, OutsiderTried: 10}, nil
	}
	t.Setenv(authz.SessionEnvC, "Authorization: Bearer token-c")
	stdinIsTerminal = func() bool { return true }
	stdin = strings.NewReader("test accounts\n")
	t.Cleanup(func() { stdinIsTerminal = func() bool { return false } })
	out.Reset()
	errb.Reset()
	if code := run([]string{"scan", "--no-save", "--only", "setup-page", "http://localhost:3000/"}, &out, &errb); code != report.ExitClean {
		t.Fatalf("setup-page with SessionC: exit %d\n%s%s", code, out.String(), errb.String())
	}
	wantPrompt := `setup-page checks setup routes with the sessions of account C (SIEGEKIT_SESSION_C). Type "test accounts" to confirm`
	if !strings.Contains(out.String(), wantPrompt) || strings.Contains(out.String(), "HAR") {
		t.Errorf("prompt:\n%s", out.String())
	}
	if gotSessionC.Get("Authorization") != "Bearer token-c" {
		t.Errorf("sessionC = %v", gotSessionC)
	}

	// Even when --har and SIEGEKIT_SESSION_B are also provided, --only setup-page
	// must name only account C in the "test accounts" prompt.
	useActive(t)
	useData(t)
	t.Setenv(authz.SessionEnv, "Authorization: Bearer token-b")
	t.Setenv(authz.SessionEnvC, "Authorization: Bearer token-c")
	stdinIsTerminal = func() bool { return true }
	stdin = strings.NewReader("test accounts\n")
	out.Reset()
	errb.Reset()
	if code := run([]string{"scan", "--no-save", "--har", writeHAR(t, "http://localhost:3000/rest/basket/1"), "--only", "setup-page", "http://localhost:3000/"}, &out, &errb); code != report.ExitClean {
		t.Fatalf("setup-page with --har and SessionC: exit %d\n%s%s", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), wantPrompt) || strings.Contains(out.String(), "HAR") || strings.Contains(out.String(), authz.SessionEnv) {
		t.Errorf("prompt with unused --har:\n%s", out.String())
	}

	// With --only zap-active,setup-page plus --har and both B and C set, only A
	// (zap-active) and C (setup-page) are used: account B must not be named.
	useActive(t)
	useData(t)
	t.Setenv(authz.SessionEnv, "Authorization: Bearer token-b")
	t.Setenv(authz.SessionEnvC, "Authorization: Bearer token-c")
	stdinIsTerminal = func() bool { return true }
	stdin = strings.NewReader("yes\ntest accounts\n")
	out.Reset()
	errb.Reset()
	if code := run([]string{"scan", "--no-save", "--har", writeHAR(t, "http://localhost:3000/rest/basket/1"), "--only", "zap-active,setup-page", "http://localhost:3000/"}, &out, &errb); code != report.ExitClean && code != report.ExitFindings {
		t.Fatalf("zap-active,setup-page with --har and B+C: exit %d\n%s%s", code, out.String(), errb.String())
	}
	wantAC := `with the sessions of accounts A (the HAR file's session) and C (SIEGEKIT_SESSION_C). Type "test accounts" to confirm`
	if !strings.Contains(out.String(), wantAC) || strings.Contains(out.String(), authz.SessionEnv) {
		t.Errorf("prompt with zap-active,setup-page:\n%s", out.String())
	}

	// SIEGEKIT_SESSION_C is refused on --deployed over plain http before any DNS lookup.
	useActive(t)
	useData(t)
	t.Setenv(authz.SessionEnvC, "Authorization: Bearer token-c")
	out.Reset()
	errb.Reset()
	if code := run([]string{"scan", "--no-save", "--deployed", "--only", "setup-page", "http://nowhere.example/"}, &out, &errb); code != exitInvalid || !strings.Contains(errb.String(), "only over https") || strings.Contains(errb.String(), "no such host") {
		t.Errorf("deployed http with SessionC: exit %d\n%s%s", code, out.String(), errb.String())
	}
}

func TestScanURLZAPBrowser(t *testing.T) {
	oldRes := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = oldRes })

	// Refused on directory targets and with --deployed before any lookup.
	var out, errb bytes.Buffer
	if code := run([]string{"scan", "--zap-browser", t.TempDir()}, &out, &errb); code != exitUsage || !strings.Contains(errb.String(), "--zap-browser") || !strings.Contains(errb.String(), "only apply to URL targets") {
		t.Errorf("dir with --zap-browser: exit %d\n%s%s", code, out.String(), errb.String())
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"scan", "--deployed", "--zap-browser", "https://nowhere.example/"}, &out, &errb); code != exitUsage || !strings.Contains(errb.String(), "--zap-browser") || !strings.Contains(errb.String(), "not with --deployed") {
		t.Errorf("--deployed with --zap-browser: exit %d\n%s%s", code, out.String(), errb.String())
	}

	readNotTested := func(t *testing.T, dir string) ([]string, string) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dir, "report.json"))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			NotTested []string `json:"notTested"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		htmlRaw, err := os.ReadFile(filepath.Join(dir, "report.html"))
		if err != nil {
			t.Fatal(err)
		}
		return doc.NotTested, string(htmlRaw)
	}

	runScan := func(t *testing.T, args []string, domTested, zapActiveFailed bool, wantExit int) (runner.URLOptions, string, []string, string) {
		t.Helper()
		useActive(t)
		useData(t)
		var gotOpt runner.URLOptions
		prev := runPlugins
		runPlugins = func(_ context.Context, _ runner.ActiveRunner, selected []*manifest.Manifest, opt runner.URLOptions) (*report.Run, error) {
			gotOpt = opt
			r := &report.Run{SiegeKitVersion: opt.Version, Target: opt.Target.String(), Mode: "local", DOMXSSTested: domTested}
			for _, m := range selected {
				f := report.NewFinish(m.ID, m.Family, m.Tool.Name, m.Tool.Version)
				f.AddRequests(3)
				if m.ID == zapActive && zapActiveFailed {
					f.Stop(report.StopToolLimit, "ZAP activeScan reached its 45-minute limit")
					f.Keep(0)
				} else {
					f.Ran(0)
				}
				r.Plugins = append(r.Plugins, f.Done())
			}
			return r, nil
		}
		t.Cleanup(func() { runPlugins = prev })
		rdir := t.TempDir()
		var o, e bytes.Buffer
		full := append([]string{"scan", "--no-save", "--authorized-host", "localhost", "--report-dir", rdir}, args...)
		full = append(full, "http://localhost:3000/")
		if code := run(full, &o, &e); code != wantExit {
			t.Fatalf("scan %v: exit %d, want %d\n%s%s", args, code, wantExit, o.String(), e.String())
		}
		nt, htmlDoc := readNotTested(t, rdir)
		return gotOpt, o.String(), nt, htmlDoc
	}

	t.Run("default lists DOM XSS as not tested", func(t *testing.T) {
		opt, stdout, nt, htmlDoc := runScan(t, []string{"--only", "zap,zap-active"}, false, false, report.ExitClean)
		if opt.ZAPBrowser {
			t.Error("opt.ZAPBrowser = true, want false")
		}
		if strings.Contains(stdout, "headless Firefox") {
			t.Errorf("default plan should not mention headless Firefox:\n%s", stdout)
		}
		if !slices.Contains(nt, report.DOMXSSNotTested) || !strings.Contains(htmlDoc, "rule 40026") {
			t.Errorf("default report should list DOM XSS as not tested: %v", nt)
		}
	})

	t.Run("opt-in passes flag, notes plan, and clears notTested when 40026 ran", func(t *testing.T) {
		opt, stdout, nt, htmlDoc := runScan(t, []string{"--zap-browser", "--only", "zap,zap-active"}, true, false, report.ExitClean)
		if !opt.ZAPBrowser {
			t.Error("opt.ZAPBrowser = false, want true")
		}
		wantPlan := "with headless Firefox for DOM XSS (rule 40026; executable /tmp, 2048 processes, 6144 MiB memory)"
		if !strings.Contains(stdout, wantPlan) {
			t.Errorf("plan missing %q:\n%s", wantPlan, stdout)
		}
		if strings.Contains(strings.Join(nt, "\n"), "40026") || strings.Contains(htmlDoc, "DOM XSS, ZAP rule 40026") {
			t.Errorf("report should omit DOM XSS from notTested when 40026 ran: %v", nt)
		}
	})

	t.Run("opt-in keeps DOM XSS in notTested if 40026 did not run", func(t *testing.T) {
		_, _, nt, _ := runScan(t, []string{"--zap-browser", "--only", "zap-active"}, false, false, report.ExitClean)
		if !slices.Contains(nt, report.DOMXSSNotTested) {
			t.Errorf("report should keep DOM XSS in notTested when DOMXSSTested is false: %v", nt)
		}
	})

	t.Run("opt-in keeps DOM XSS in notTested if zap-active stopped early", func(t *testing.T) {
		_, _, nt, htmlDoc := runScan(t, []string{"--zap-browser", "--only", "zap-active"}, false, true, report.ExitIncomplete)
		if !slices.Contains(nt, report.DOMXSSNotTested) || !strings.Contains(htmlDoc, "rule 40026") {
			t.Errorf("report should keep DOM XSS in notTested when zap-active stopped early: %v", nt)
		}
	})

	t.Run("opt-in keeps DOM XSS in notTested if zap-active was not selected", func(t *testing.T) {
		_, _, nt, _ := runScan(t, []string{"--zap-browser", "--only", "zap"}, false, false, report.ExitClean)
		if !slices.Contains(nt, report.DOMXSSNotTested) {
			t.Errorf("report should keep DOM XSS in notTested when zap-active did not run: %v", nt)
		}
	})
}

func TestScanURLGraphQL(t *testing.T) {
	oldRes := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = oldRes })

	// Refused on directory targets and cross-origin URLs before any lookup.
	var out, errb bytes.Buffer
	if code := run([]string{"scan", "--graphql-url", "/graphql", t.TempDir()}, &out, &errb); code != exitUsage || !strings.Contains(errb.String(), "--graphql-url") || !strings.Contains(errb.String(), "only apply to URL targets") {
		t.Errorf("dir with --graphql-url: exit %d\n%s%s", code, out.String(), errb.String())
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"scan", "--graphql-url", "https://evil.example/graphql", "http://localhost:3000/"}, &out, &errb); code != exitInvalid || !strings.Contains(errb.String(), "--graphql-url") {
		t.Errorf("cross-origin --graphql-url: exit %d\n%s%s", code, out.String(), errb.String())
	}

	// Local run with --graphql-url only needs no "test accounts" prompt.
	useActive(t)
	useData(t)
	oldGQL := graphqlCheck
	t.Cleanup(func() { graphqlCheck = oldGQL })
	called := false
	graphqlCheck = func(_ context.Context, sess *egress.Session, opts graphql.Options) (graphql.Result, error) {
		called = true
		if len(opts.Endpoints) != 1 || opts.Endpoints[0] != "/api/graphql" {
			t.Errorf("endpoints = %v", opts.Endpoints)
		}
		_, _, _ = sess.Send(context.Background(), http.MethodPost, "/api/graphql", nil, nil, 1024)
		return graphql.Result{Endpoints: opts.Endpoints, IntrospectionTried: 1, BatchingTried: 1}, nil
	}
	out.Reset()
	errb.Reset()
	stdinIsTerminal = func() bool { return false }
	t.Cleanup(func() { stdinIsTerminal = func() bool { return false } })
	if code := run([]string{"scan", "--no-save", "--only", "graphql", "--graphql-url", "http://localhost:3000/api/graphql", "http://localhost:3000/"}, &out, &errb); code != report.ExitClean || !called {
		t.Fatalf("graphql flag run: exit %d called=%v\n%s%s", code, called, out.String(), errb.String())
	}
	if strings.Contains(out.String(), "test accounts") {
		t.Errorf("unexpected test accounts prompt without HAR queries:\n%s", out.String())
	}

	// Local run with HAR GraphQL queries asks for "test accounts" naming A, B, and C.
	harPath := filepath.Join(t.TempDir(), "gql.har")
	harJSON := `{"log":{"entries":[{"request":{"method":"POST","url":"http://localhost:3000/graphql","headers":[{"name":"Authorization","value":"Bearer token-a"}],"postData":{"mimeType":"application/json","text":"{\"query\":\"query GetInv($id: ID!) { invoice(id: $id) { id } }\",\"variables\":{\"id\":1}}"}}}]}}`
	if err := os.WriteFile(harPath, []byte(harJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	useActive(t)
	useData(t)
	t.Setenv(authz.SessionEnv, "Authorization: Bearer token-b")
	t.Setenv(authz.SessionEnvC, "Authorization: Bearer token-c")
	called = false
	graphqlCheck = func(_ context.Context, sess *egress.Session, opts graphql.Options) (graphql.Result, error) {
		called = true
		if opts.HAR == nil || len(opts.HAR.Queries) != 1 || opts.Accounts.B == nil || opts.Accounts.C == nil {
			t.Errorf("unexpected opts: %+v", opts)
		}
		_, _, _ = sess.Send(context.Background(), http.MethodPost, "/graphql", nil, nil, 1024)
		return graphql.Result{Endpoints: opts.Endpoints, IntrospectionTried: 1, BatchingTried: 1, QueriesRan: true}, nil
	}
	out.Reset()
	errb.Reset()
	stdinIsTerminal = func() bool { return true }
	stdin = strings.NewReader("test accounts\n")
	if code := run([]string{"scan", "--no-save", "--only", "graphql", "--har", harPath, "http://localhost:3000/"}, &out, &errb); code != report.ExitClean || !called {
		t.Fatalf("graphql HAR run: exit %d called=%v\n%s%s", code, called, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "accounts A (the HAR file's session), B (SIEGEKIT_SESSION_B) and C (SIEGEKIT_SESSION_C)") {
		t.Errorf("prompt missing A, B, C:\n%s", out.String())
	}
}

func TestScanURLWebSocket(t *testing.T) {
	oldRes := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = oldRes })

	// Refused on directory targets, mismatched schemes, and cross-origin URLs before any lookup.
	var out, errb bytes.Buffer
	if code := run([]string{"scan", "--ws-url", "/ws", t.TempDir()}, &out, &errb); code != exitUsage || !strings.Contains(errb.String(), "--ws-url") || !strings.Contains(errb.String(), "only apply to URL targets") {
		t.Errorf("dir with --ws-url: exit %d\n%s%s", code, out.String(), errb.String())
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"scan", "--ws-url", "wss://evil.example/ws", "http://localhost:3000/"}, &out, &errb); code != exitInvalid || !strings.Contains(errb.String(), "--ws-url") {
		t.Errorf("cross-origin --ws-url: exit %d\n%s%s", code, out.String(), errb.String())
	}

	// Local run with --ws-url only needs no "test accounts" prompt.
	useActive(t)
	useData(t)
	oldWS := websocketCheck
	t.Cleanup(func() { websocketCheck = oldWS })
	called := false
	websocketCheck = func(_ context.Context, sess *egress.Session, opts websocket.Options) (websocket.Result, error) {
		called = true
		if len(opts.Endpoints) != 1 || opts.Endpoints[0] != "/realtime/ws" {
			t.Errorf("endpoints = %v", opts.Endpoints)
		}
		_, _, _ = sess.Send(context.Background(), http.MethodGet, "/realtime/ws", nil, nil, 1024)
		return websocket.Result{Endpoints: opts.Endpoints}, nil
	}
	out.Reset()
	errb.Reset()
	stdinIsTerminal = func() bool { return false }
	t.Cleanup(func() { stdinIsTerminal = func() bool { return false } })
	if code := run([]string{"scan", "--no-save", "--only", "websocket", "--ws-url", "ws://localhost:3000/realtime/ws", "http://localhost:3000/"}, &out, &errb); code != report.ExitClean || !called {
		t.Fatalf("websocket flag run: exit %d called=%v\n%s%s", code, called, out.String(), errb.String())
	}
	if strings.Contains(out.String(), "test accounts") {
		t.Errorf("unexpected test accounts prompt without HAR reads:\n%s", out.String())
	}

	// Local run with HAR WebSocket reads asks for "test accounts" naming A, B, and C.
	harPath := filepath.Join(t.TempDir(), "ws.har")
	harJSON := `{"log":{"entries":[{"request":{"method":"GET","url":"ws://localhost:3000/ws","headers":[{"name":"Authorization","value":"Bearer token-a"}]},"response":{"status":101},"_webSocketMessages":[{"type":"send","opcode":1,"data":"{\"msg\":\"method\",\"id\":\"1\",\"method\":\"loadNotes\",\"params\":[1]}"}]}]}}`
	if err := os.WriteFile(harPath, []byte(harJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	useActive(t)
	useData(t)
	t.Setenv(authz.SessionEnv, "Authorization: Bearer token-b")
	t.Setenv(authz.SessionEnvC, "Authorization: Bearer token-c")
	called = false
	websocketCheck = func(_ context.Context, sess *egress.Session, opts websocket.Options) (websocket.Result, error) {
		called = true
		if opts.HAR == nil || len(opts.HAR.Reads) != 1 || opts.Accounts.B == nil || opts.Accounts.C == nil {
			t.Errorf("unexpected opts: %+v", opts)
		}
		_, _, _ = sess.Send(context.Background(), http.MethodGet, "/ws", nil, nil, 1024)
		return websocket.Result{Endpoints: opts.Endpoints, ReadsRan: true}, nil
	}
	out.Reset()
	errb.Reset()
	stdinIsTerminal = func() bool { return true }
	stdin = strings.NewReader("test accounts\n")
	if code := run([]string{"scan", "--no-save", "--only", "websocket", "--har", harPath, "http://localhost:3000/"}, &out, &errb); code != report.ExitClean || !called {
		t.Fatalf("websocket HAR run: exit %d called=%v\n%s%s", code, called, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "accounts A (the HAR file's session), B (SIEGEKIT_SESSION_B) and C (SIEGEKIT_SESSION_C)") {
		t.Errorf("prompt missing A, B, C:\n%s", out.String())
	}

	// A HAR with only off-origin WebSocket entries and no HTTP requests is still refused.
	offOriginHAR := filepath.Join(t.TempDir(), "off-ws.har")
	if err := os.WriteFile(offOriginHAR, []byte(`{"log":{"entries":[{"request":{"method":"GET","url":"ws://evil.example/ws"},"response":{"status":101}}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"scan", "--no-save", "--only", "websocket", "--har", offOriginHAR, "http://localhost:3000/"}, &out, &errb); code != exitInvalid || !strings.Contains(errb.String(), "has no request to http://localhost:3000 other than static files") {
		t.Errorf("off-origin ws-only HAR: exit %d\n%s%s", code, out.String(), errb.String())
	}
}

func TestScanURLAIEndpoint(t *testing.T) {
	oldRes := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = oldRes })

	var out, errb bytes.Buffer
	if code := run([]string{"scan", "--ai-url", "/api/ai/chat", t.TempDir()}, &out, &errb); code != exitUsage || !strings.Contains(errb.String(), "--ai-url") || !strings.Contains(errb.String(), "only apply to URL targets") {
		t.Errorf("dir with --ai-url: exit %d\n%s%s", code, out.String(), errb.String())
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"scan", "--ai-url", "/api/ai/chat", "http://localhost:3000/"}, &out, &errb); code != exitInvalid || !strings.Contains(errb.String(), "--ai-body") {
		t.Errorf("--ai-url without --ai-body: exit %d\n%s%s", code, out.String(), errb.String())
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"scan", "--ai-url", "https://evil.example/ai", "--ai-body", `{"message":"{prompt}"}`, "http://localhost:3000/"}, &out, &errb); code != exitInvalid || !strings.Contains(errb.String(), "--ai-url") {
		t.Errorf("cross-origin --ai-url: exit %d\n%s%s", code, out.String(), errb.String())
	}

	useActive(t)
	useData(t)
	oldAI := aiCheck
	t.Cleanup(func() { aiCheck = oldAI })
	called := false
	aiCheck = func(_ context.Context, sess *egress.Session, ep *aiendpoint.Endpoint, _ aiendpoint.Options) (aiendpoint.Result, error) {
		called = true
		if ep.Path != "/api/ai/chat" {
			t.Errorf("ep.Path = %q, want /api/ai/chat", ep.Path)
		}
		_, _, _ = sess.Send(context.Background(), http.MethodPost, ep.Path, nil, nil, 1024)
		return aiendpoint.Result{
			Requests: 3,
			Injection: &aiendpoint.InjectionHit{
				WitnessA: "SK11111111-SK22222222",
				WitnessB: "SK33333333-SK44444444",
			},
		}, nil
	}

	// Non-terminal run skips ai-endpoint without calling aiCheck.
	out.Reset()
	errb.Reset()
	stdinIsTerminal = func() bool { return false }
	t.Cleanup(func() { stdinIsTerminal = func() bool { return false } })
	if code := run([]string{"scan", "--no-save", "--only", "ai-endpoint", "--ai-url", "/api/ai/chat", "--ai-body", `{"message":"{prompt}"}`, "http://localhost:3000/"}, &out, &errb); code != report.ExitIncomplete || called {
		t.Fatalf("non-tty ai-endpoint: exit %d called=%v\n%s%s", code, called, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), aiendpoint.ConfirmPhrase) {
		t.Errorf("missing %q reason in output:\n%s", aiendpoint.ConfirmPhrase, out.String())
	}

	// Wrong confirmation phrase on TTY skips ai-endpoint without calling aiCheck.
	useActive(t)
	useData(t)
	called = false
	out.Reset()
	errb.Reset()
	stdinIsTerminal = func() bool { return true }
	stdin = strings.NewReader("yes\n")
	if code := run([]string{"scan", "--no-save", "--only", "ai-endpoint", "--ai-url", "/api/ai/chat", "--ai-body", `{"message":"{prompt}"}`, "http://localhost:3000/"}, &out, &errb); code != report.ExitIncomplete || called {
		t.Fatalf("wrong phrase ai-endpoint: exit %d called=%v\n%s%s", code, called, out.String(), errb.String())
	}

	// Terminal run with typed "spend ai credits" runs aiCheck and exits with findings.
	useActive(t)
	useData(t)
	called = false
	out.Reset()
	errb.Reset()
	stdinIsTerminal = func() bool { return true }
	stdin = strings.NewReader(aiendpoint.ConfirmPhrase + "\n")
	if code := run([]string{"scan", "--no-save", "--only", "ai-endpoint", "--ai-url", "/api/ai/chat", "--ai-body", `{"message":"{prompt}"}`, "http://localhost:3000/"}, &out, &errb); code != report.ExitFindings || !called {
		t.Fatalf("tty ai-endpoint: exit %d called=%v\n%s%s", code, called, out.String(), errb.String())
	}
}

func TestScanURLHidesSessionSecrets(t *testing.T) {
	oldRes := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = oldRes })
	useActive(t)
	useData(t)

	const (
		sessBSecret   = "secretBValue1234"
		sessCSecret   = "secretCValue1234"
		codeSecret    = "secretCodeVal123"
		harCookieSec  = "secretHARCookie1"
		harBearerSec  = "secretHARBearer1"
		shortKeepText = "short"
	)

	harPath := filepath.Join(t.TempDir(), "sess.har")
	harJSON := `{"log":{"entries":[{"request":{"method":"GET","url":"http://localhost:3000/profile","headers":[{"name":"Cookie","value":"k=1; sid=` + harCookieSec + `"},{"name":"Authorization","value":"Bearer ` + harBearerSec + `"}]},"response":{"status":200}}]}}`
	if err := os.WriteFile(harPath, []byte(harJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv(authz.SessionEnv, "Cookie: x=1; sessB="+sessBSecret)
	t.Setenv(authz.SessionEnvC, "Authorization: Bearer "+sessCSecret)
	t.Setenv("SIEGEKIT_SESSION_CODE", "Cookie: k=1; code="+codeSecret)

	oldRun := runPlugins
	t.Cleanup(func() { runPlugins = oldRun })
	runPlugins = func(_ context.Context, _ runner.ActiveRunner, selected []*manifest.Manifest, _ runner.URLOptions) (*report.Run, error) {
		r := &report.Run{
			SiegeKitVersion: "test",
			Target:          "http://localhost:3000/",
			Mode:            "local",
			Findings: []findings.Finding{{
				RuleID:   "echo-headers",
				Title:    "Echoed headers",
				Severity: findings.Low,
				Family:   "dast",
				Message:  "B=" + sessBSecret + " C=" + sessCSecret + " CODE=" + codeSecret + " HC=" + harCookieSec + " HB=" + harBearerSec + " keep=" + shortKeepText + " x=1",
				Location: findings.Location{URI: "http://localhost:3000/"},
				Sources:  []findings.Source{{Plugin: "zap", RuleID: "echo-headers"}},
			}},
		}
		for _, m := range selected {
			f := report.NewFinish(m.ID, m.Family, m.Tool.Name, m.Tool.Version)
			f.AddRequests(1)
			f.Ran(1)
			r.Plugins = append(r.Plugins, f.Done())
		}
		return r, nil
	}

	rdir := t.TempDir()
	var out, errb bytes.Buffer
	code := run([]string{"scan", "--no-save", "--fail-on", "low", "--report-dir", rdir, "--only", "zap", "--har", harPath, "http://localhost:3000/"}, &out, &errb)
	if code != report.ExitFindings {
		t.Fatalf("scan exit %d\n%s%s", code, out.String(), errb.String())
	}
	b, err := os.ReadFile(filepath.Join(rdir, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	for _, secret := range []string{sessBSecret, sessCSecret, codeSecret, harCookieSec, harBearerSec} {
		if strings.Contains(got, secret) {
			t.Errorf("report.json leaked %q:\n%s", secret, got)
		}
	}
	for _, want := range []string{
		"[hidden: SIEGEKIT_SESSION_B value]",
		"[hidden: SIEGEKIT_SESSION_C value]",
		"[hidden: SIEGEKIT_SESSION_CODE value]",
		"[hidden: HAR session value]",
		"keep=" + shortKeepText,
		"x=1",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("report.json missing %q:\n%s", want, got)
		}
	}
}
