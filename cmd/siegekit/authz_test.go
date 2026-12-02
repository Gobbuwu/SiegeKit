package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/audit"
	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
	"github.com/Gobbuwu/SiegeKit/internal/verify"
)

type authzCall struct {
	cfg  egress.Config
	reqs []authz.Request
	b, c http.Header
	rate float64
}

// useAuthz replaces the access-control check and records its calls.
func useAuthz(t *testing.T, res authz.Result, err error) *[]authzCall {
	t.Helper()
	var calls []authzCall
	old := authzCheck
	authzCheck = func(_ context.Context, cfg egress.Config, reqs []authz.Request, acc authz.Accounts, rate float64) (authz.Result, error) {
		calls = append(calls, authzCall{cfg, reqs, acc.B, acc.C, rate})
		return res, err
	}
	t.Cleanup(func() { authzCheck = old })
	return &calls
}

func writeHAR(t *testing.T, urls ...string) string {
	t.Helper()
	var entries []map[string]any
	for _, u := range urls {
		entries = append(entries, map[string]any{"request": map[string]any{"method": "GET", "url": u, "headers": []map[string]string{{"name": "Authorization", "value": "Bearer A"}}}})
	}
	b, err := json.Marshal(map[string]any{"log": map[string]any{"entries": entries}})
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(t.TempDir(), "a.har")
	if err := os.WriteFile(name, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestScanURLAccessControl(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1", "shop.example": "93.184.215.14"}
	t.Cleanup(func() { resolver = old })
	// A person at a terminal types that the accounts are test accounts
	// (owner Q5, 2026-11-21); scanIn tests other answers.
	scanIn := func(tty bool, input string, args ...string) (int, string) {
		t.Helper()
		stdinIsTerminal = func() bool { return tty }
		stdin = strings.NewReader(input)
		var out, errb bytes.Buffer
		code := run(append([]string{"scan", "--no-save"}, args...), &out, &errb)
		return code, out.String() + errb.String()
	}
	t.Cleanup(func() { stdinIsTerminal = func() bool { return false } })
	scan := func(args ...string) (int, string) {
		t.Helper()
		return scanIn(true, "test accounts\n", args...)
	}
	readReport := func() report.Run {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("siegekit-report", "report.json"))
		var r report.Run
		if err != nil || json.Unmarshal(b, &r) != nil || r.Plugins[0].ID != authz.ID {
			t.Fatalf("report %+v %v", r.Plugins, err)
		}
		return r
	}
	harFile := writeHAR(t, "http://localhost:3000/rest/basket/1", "http://localhost:3000/main.js", "http://localhost:3000/api/Users")
	leak := authz.Result{ATried: 3, Requests: 7, BTested: true, Replays: []authz.Replay{{
		Request: authz.Request{Method: "GET", Path: "/rest/basket/1"},
		A:       authz.Answer{Status: 200, Body: []byte(`{"data":{"id":1}}`)},
		B:       authz.Answer{Status: 200, Body: []byte(`{"data":{"id":1}}`)},
		None:    authz.Answer{Status: 401}, BTested: true,
		Control: authz.Answer{Status: 404, Body: []byte(`{"error":"not found"}`)}, // ADR 0074 card 9
		Again:   authz.Answer{Status: 200, Body: []byte(`{"data":{"id":1}}`)},     // A's read after the control
	}}}

	// Mistakes are refused before any request or audit entry.
	t.Setenv(authz.SessionEnv, "Authorization: Bearer B")
	for _, c := range []struct {
		env  string
		args []string
		code int
		want string
	}{
		{"", []string{"--har-user", "a", "http://localhost:3000/"}, exitUsage, "--har-user needs --har"},
		{"", []string{"--har", harFile, t.TempDir()}, exitUsage, "only apply to URL targets"},
		{"", []string{"--har", filepath.Join(t.TempDir(), "missing.har"), "http://localhost:3000/"}, exitInvalid, "--har:"},
		{"", []string{"--har", t.TempDir(), "http://localhost:3000/"}, exitInvalid, "not a regular file"},
		{"", []string{"--har", writeHAR(t, "http://other.test/rest/basket/1"), "http://localhost:3000/"}, exitInvalid, "no request to http://localhost:3000"},
		{"Host: evil.test", []string{"--har", harFile, "http://localhost:3000/"}, exitInvalid, "cannot set Host"},
	} {
		if c.env != "" {
			t.Setenv(authz.SessionEnv, c.env)
		}
		f := useActive(t)
		data := useData(t)
		calls := useAuthz(t, leak, nil)
		code, out := scan(c.args...)
		if code != c.code || !strings.Contains(out, c.want) || len(f.specs)+len(*calls) != 0 {
			t.Errorf("%v: exit %d, %d runs, %d checks\n%s", c.args, code, len(f.specs), len(*calls), out)
		}
		if _, err := os.Stat(filepath.Join(data, "siegekit", "audit.log")); err == nil {
			t.Errorf("%v: audit entry written", c.args)
		}
		t.Setenv(authz.SessionEnv, "Authorization: Bearer B")
	}

	// Without the typed confirmation nothing is sent: no terminal (as for an
	// AI assistant, whatever flags it passes), or other words typed.
	for _, c := range []struct {
		tty         bool
		input, want string
		args        []string
	}{
		{false, "", "No flag skips this", nil},
		{false, "test accounts\n", "No flag skips this", []string{"--yes", "--authorized-host", "localhost"}},
		{true, "yes\n", `not confirmed: "test accounts" was not typed`, nil},
		{true, "", `not confirmed: "test accounts" was not typed`, nil},
	} {
		useActive(t)
		useData(t)
		calls := useAuthz(t, leak, nil)
		args := append(slices.Clone(c.args), "--har", harFile, "--only", "access-control,zap", "http://localhost:3000/")
		code, out := scanIn(c.tty, c.input, args...)
		p := readReport().Plugins[0]
		if len(*calls) != 0 || code != report.ExitClean || p.Status() != report.Skipped || p.Cause() != report.CauseNotConfirmed || !strings.Contains(p.Reason(), c.want) || !strings.Contains(out, "access-control       not run - ") {
			t.Errorf("%v %q: exit %d, %d checks, %+v\n%s", c.tty, c.input, code, len(*calls), p, out)
		}
	}

	// A local run: only the typed confirmation (GET and HEAD only, no "yes"),
	// read-only configuration, B's session passed, and the leak is a high
	// finding.
	f := useActive(t)
	data := useData(t)
	calls := useAuthz(t, leak, nil)
	code, out := scan("--har", harFile, "--har-user", "alice", "--only", "access-control,zap", "http://localhost:3000/")
	if code != report.ExitFindings || len(*calls) != 1 || len(f.specs) != 1 || strings.Contains(out, "Type yes") ||
		!strings.Contains(out, `access-control replays requests with the sessions of accounts A (the HAR file's session) and B (SIEGEKIT_SESSION_B). Type "test accounts"`) ||
		!strings.Contains(out, "access-control       siegekit 0.0.0-dev: replay 2 GET and HEAD request(s) from a.har as account A, as account B and with no login") ||
		!strings.Contains(out, "and every GET route of the OpenAPI spec, if one is given or found, filled with IDs from a.har (at most 500, ADR 0052)") {
		t.Fatalf("exit %d, %d checks, %d runs\n%s", code, len(*calls), len(f.specs), out)
	}
	c := (*calls)[0]
	if !c.cfg.ReadOnly || c.cfg.VerifyTLS || c.rate != 100 || c.b.Get("Authorization") != "Bearer B" || len(c.reqs) != 3 || c.reqs[1].Path != "/api/Users" || c.reqs[0].Header.Get("Authorization") != "Bearer A" ||
		c.reqs[2].Path != "/api/items" || c.reqs[2].Header.Get("Authorization") != "Bearer A" || len(c.reqs[2].Header) != 1 {
		t.Errorf("call %+v", c)
	}
	b, err := os.ReadFile(filepath.Join(data, "siegekit", "audit.log"))
	var e audit.Entry
	if err != nil || json.Unmarshal(b, &e) != nil || !slices.Equal(e.Plugins, []string{"zap", "access-control"}) {
		t.Errorf("audit entry %+v %v", e, err)
	}
	r := readReport()
	p := r.Plugins[0]
	if p.Status() != report.Ran || p.Requests() != 7 || p.Findings() != 1 || p.Input() != "a.har, 2 request(s) recorded as account A; 1 route(s) from the OpenAPI spec http://localhost:3000/openapi.json; account B from SIEGEKIT_SESSION_B" ||
		p.Result() != "replayed 3 request(s) (2 from the HAR file, 1 from the OpenAPI spec): 1 readable by account B; account C not tested (SIEGEKIT_SESSION_C not set), 0 readable with no login, 0 with secret fields for no login; 1 static files not replayed" {
		t.Errorf("plugin %+v", p)
	}
	var af *findings.Finding
	for i := range r.Findings {
		if r.Findings[i].RuleID == "cross-account-read" {
			af = &r.Findings[i]
		}
	}
	if af == nil || af.Severity != findings.High || af.Location.URI != "http://localhost:3000/rest/basket/1" || af.CWEs[0] != "CWE-639" {
		t.Errorf("findings %+v", r.Findings)
	}

	// Without B's session, only no login is tested; the plan says so.
	// Without a spec, only the HAR is replayed.
	os.Unsetenv(authz.SessionEnv)
	f = useActive(t)
	f.served = nil
	useData(t)
	calls = useAuthz(t, authz.Result{ATried: 2, Requests: 4}, nil)
	code, out = scan("--har", harFile, "--only", "access-control", "http://localhost:3000/")
	if code != report.ExitClean || len(*calls) != 1 || (*calls)[0].b != nil || len((*calls)[0].reqs) != 2 || !strings.Contains(out, "as account A and with no login (SIEGEKIT_SESSION_B and SIEGEKIT_SESSION_C not set: accounts B and C are not tested)") || !strings.Contains(out, "OpenAPI spec: no OpenAPI spec was given with --openapi and none was found at") || strings.Contains(out, "tests that need one do not run") {
		t.Errorf("no B: exit %d\n%s", code, out)
	}
	if p := readReport().Plugins[0]; p.Input() != "a.har, 2 request(s) recorded as account A" || !strings.Contains(p.Result(), "accounts B and C not tested") {
		t.Errorf("no B: %+v", p)
	}

	// Account C (ADR 0051): its session is passed, the question and the
	// plan name it, and a mistake in it is refused before any request.
	t.Setenv(authz.SessionEnv, "Authorization: Bearer B")
	t.Setenv(authz.SessionEnvC, "Authorization: Bearer C")
	useActive(t)
	useData(t)
	calls = useAuthz(t, authz.Result{ATried: 2, Requests: 8, BTested: true, CTested: true}, nil)
	code, out = scan("--har", harFile, "--only", "access-control", "http://localhost:3000/")
	if code != report.ExitClean || len(*calls) != 1 || (*calls)[0].b.Get("Authorization") != "Bearer B" || (*calls)[0].c.Get("Authorization") != "Bearer C" ||
		!strings.Contains(out, `with the sessions of accounts A (the HAR file's session), B (SIEGEKIT_SESSION_B) and C (SIEGEKIT_SESSION_C). Type "test accounts"`) ||
		!strings.Contains(out, "from a.har as account A, as account C, as account B and with no login\n") {
		t.Errorf("C: exit %d\n%s", code, out)
	}
	if p := readReport().Plugins[0]; !strings.HasSuffix(p.Input(), "; account B from SIEGEKIT_SESSION_B; account C from SIEGEKIT_SESSION_C") || !strings.Contains(p.Result(), "readable by account C or B") {
		t.Errorf("C: %+v", p)
	}
	t.Setenv(authz.SessionEnvC, "no colon")
	f = useActive(t)
	calls = useAuthz(t, authz.Result{}, nil)
	if code, out = scan("--har", harFile, "--only", "access-control", "http://localhost:3000/"); code != exitInvalid || !strings.Contains(out, "SIEGEKIT_SESSION_C must hold") || len(*calls)+len(f.specs) != 0 {
		t.Errorf("bad C: exit %d\n%s", code, out)
	}
	os.Unsetenv(authz.SessionEnvC)
	os.Unsetenv(authz.SessionEnv)

	// A failed check makes the run incomplete; --profile quick runs it.
	useActive(t)
	useData(t)
	useAuthz(t, authz.Result{}, errors.New("boom"))
	if code, _ := scan("--har", harFile, "--only", "access-control", "http://localhost:3000/"); code != report.ExitIncomplete || readReport().Plugins[0].Status() != report.Failed {
		t.Errorf("failed check: exit %d %+v", code, readReport().Plugins[0])
	}
	useActive(t)
	useData(t)
	calls = useAuthz(t, authz.Result{ATried: 2}, nil)
	if code, out := scan("--har", harFile, "--profile", "quick", "--only", "access-control", "http://localhost:3000/"); code != report.ExitClean || len(*calls) != 1 {
		t.Errorf("quick: exit %d\n%s", code, out)
	}

	// Not on Linux: failed, nothing sent.
	useActive(t)
	useData(t)
	calls = useAuthz(t, leak, nil)
	hostOS = "darwin"
	code, _ = scan("--har", harFile, "--only", "access-control", "http://localhost:3000/")
	hostOS = "linux"
	if len(*calls) != 0 || readReport().Plugins[0].Status() != report.Failed {
		t.Errorf("darwin: exit %d %+v", code, readReport().Plugins[0])
	}

	// Deployed targets run it too (answer 3a), with TLS checked.
	useActive(t)
	data = useData(t)
	calls = useAuthz(t, authz.Result{ATried: 1}, nil)
	tok, err := verify.Token(filepath.Join(data, "siegekit", "verify"), "shop.example")
	if err != nil {
		t.Fatal(err)
	}
	useProver(t, &fakeProver{published: map[string]string{"shop.example": verify.Value(tok)}})
	code, out = scanIn(true, "shop.example\ntest accounts\n", "--deployed", "--har", writeHAR(t, "https://shop.example/api/me"), "--only", "access-control", "https://shop.example/")
	if code != exitOK || len(*calls) != 1 || !(*calls)[0].cfg.VerifyTLS || !(*calls)[0].cfg.ReadOnly || (*calls)[0].rate != 10 ||
		strings.Contains(out, "every GET route of the OpenAPI spec") { // no sweep on deployed targets (ADR 0052)
		t.Errorf("deployed: exit %d %+v\n%s", code, *calls, out)
	}
	// A spec path that got no usable answer: the row says no spec routes
	// were added and why (fresh review, PR #102: the row said nothing).
	fs := useActive(t)
	useData(t)
	fs.served = map[string]string{"/openapi.json": answer503}
	useAuthz(t, leak, nil)
	if code, out := scan("--har", harFile, "--har-user", "alice", "--only", "access-control", "http://localhost:3000/"); code != report.ExitFindings ||
		!strings.Contains(readReport().Plugins[0].Input(), "; no routes from an OpenAPI spec: no OpenAPI spec was given with --openapi, none was found, and 1 of the 11 spec paths got no usable answer or were not probed, so one may be served there: /openapi.json") {
		t.Errorf("exit %d, input %q\n%s", code, readReport().Plugins[0].Input(), out)
	}
	// A check skipped by the profile stays skipped when the spec probe fails
	// (fresh review round 3, PR #102: it became failed, exit 4).
	fs = useActive(t)
	useData(t)
	fs.served = map[string]string{"/swagger.json": answer503}
	useAuthz(t, leak, nil)
	if code, out := scan("--har", harFile, "--har-user", "alice", "--profile", "quick", "http://localhost:3000/"); code == report.ExitIncomplete ||
		!strings.Contains(out, "schemathesis") {
		t.Errorf("exit %d\n%s", code, out)
	} else {
		b, _ := os.ReadFile(filepath.Join("siegekit-report", "report.json"))
		var r report.Run
		_ = json.Unmarshal(b, &r)
		for _, p := range r.Plugins {
			if p.ID == "schemathesis" && p.Status() != report.Skipped {
				t.Errorf("schemathesis %s: %s", p.Status(), p.Reason())
			}
		}
	}
}

// TestScanURLRecordedRequests checks ADR 0047: a recording's requests go to
// zap-active only after the person types "test accounts"; a recording with
// no GET request skips access-control.
func TestScanURLRecordedRequests(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = old })
	t.Cleanup(func() { stdinIsTerminal = func() bool { return false } })
	b, err := json.Marshal(map[string]any{"log": map[string]any{"entries": []map[string]any{{"request": map[string]any{
		"method": "POST", "url": "http://localhost:3000/api/order",
		"headers":  []map[string]string{{"name": "Cookie", "value": "s=A"}},
		"postData": map[string]string{"mimeType": "application/xml", "text": "<order/>"},
	}}}}})
	if err != nil {
		t.Fatal(err)
	}
	har := filepath.Join(t.TempDir(), "x.har")
	if err := os.WriteFile(har, b, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		tty      bool
		input    string
		recorded bool
		want     string
	}{
		{true, "test accounts\n", true, `zap-active attacks 1 recorded request(s) with the sessions of account A (the HAR file's session). Type "test accounts"`},
		{true, "yes\n", false, `zap-active           runs without the recorded requests - not confirmed: "test accounts" was not typed`},
		{false, "", false, "zap-active           runs without the recorded requests - it replays account sessions"},
	} {
		f := useActive(t)
		useData(t)
		calls := useAuthz(t, authz.Result{}, nil)
		stdinIsTerminal = func() bool { return c.tty }
		stdin = strings.NewReader(c.input)
		var out, errb bytes.Buffer
		code := run([]string{"scan", "--no-save", "--authorized-host", "localhost", "--har", har, "--only", "access-control,zap-active", "http://localhost:3000/"}, &out, &errb)
		if code != report.ExitClean && code != report.ExitFindings || len(f.specs) != 1 || len(*calls) != 0 || !strings.Contains(out.String(), c.want) {
			t.Fatalf("%q: exit %d, %d runs, %d checks\n%s%s", c.input, code, len(f.specs), len(*calls), out.String(), errb.String())
		}
		mounted := slices.ContainsFunc(f.specs[0].Files, func(m sandbox.FileMount) bool { return m.Mount == runner.RecordedMount })
		if mounted != c.recorded {
			t.Errorf("%q: recorded requests mounted %v", c.input, mounted)
		}
		bb, err := os.ReadFile(filepath.Join("siegekit-report", "report.json"))
		var r report.Run
		if err != nil || json.Unmarshal(bb, &r) != nil {
			t.Fatal(err)
		}
		for _, p := range r.Plugins {
			switch p.ID {
			case authz.ID:
				if p.Status() != report.Skipped || p.Cause() != report.CauseNoInput || !strings.Contains(p.Reason(), "x.har has no GET or HEAD request to replay (0 naming an action left out, ADR 0048); its 1 request(s) go to zap-active") {
					t.Errorf("%q: %+v", c.input, p)
				}
			case "zap-active":
				if want := map[bool]string{true: "1 recorded request(s) from x.har"}[c.recorded]; p.Input() != want {
					t.Errorf("%q: input %q", c.input, p.Input())
				}
			}
		}
	}
}
