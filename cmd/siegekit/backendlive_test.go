package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/checks"

	"github.com/Gobbuwu/SiegeKit/internal/audit"
	"github.com/Gobbuwu/SiegeKit/internal/backend"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/served"
)

type backendCall struct {
	cfg   egress.Config
	kind  backend.Kind
	key   string
	names []string
}

// useBackend replaces the backend check and records its calls.
func useBackend(t *testing.T, res backend.Result) *[]backendCall {
	t.Helper()
	var calls []backendCall
	old := backendCheck
	backendCheck = func(_ context.Context, sess *egress.Session, _ *backend.Backend, kind backend.Kind, key string, names []string, _ int) (backend.Result, error) {
		cfg := sess.Config()
		calls = append(calls, backendCall{cfg, kind, key, names})
		res.Kind = kind
		sendOn(sess, res.Requests)
		return res, nil
	}
	t.Cleanup(func() { backendCheck = old })
	return &calls
}

const hostedBackend = "https://abcdefghijklmnop.supabase.co"

func anonJWT() string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS256"}`)) + "." + enc([]byte(`{"role":"anon","ref":"abcdefghijklmnop"}`)) + "." + enc([]byte("not-a-real-signature"))
}

func TestScanURLBackend(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1", "abcdefghijklmnop.supabase.co": "104.18.38.10", "metadata.test": "169.254.169.254", "shop.example": "93.184.215.14"}
	t.Cleanup(func() { resolver = old })
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, "supabase", "migrations"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "supabase", "migrations", "1.sql"), []byte("create table private_notes (id int);"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "openapi.json"), []byte(testSpec), 0o644); err != nil {
		t.Fatal(err)
	}
	script := `const s=createClient("` + hostedBackend + `","` + anonJWT() + `");s.from("profiles").select()`
	scan := func(tty bool, input string, f *fakeActive, args ...string) (int, string) {
		t.Helper()
		stdinIsTerminal = func() bool { return tty }
		stdin = strings.NewReader(input)
		t.Cleanup(func() { stdinIsTerminal = func() bool { return false } })
		f.collected = served.Result{Files: []served.File{{Name: "001-page.html", URL: "http://localhost:3000/", Kind: served.Page}, {Name: "002-main.js", URL: "http://localhost:3000/main.js", Kind: served.Script}}}
		if f.content == nil {
			f.content = map[string]string{"002-main.js": script}
		}
		var out, errb bytes.Buffer
		code := run(append([]string{"scan", "--no-save"}, args...), &out, &errb)
		return code, out.String() + errb.String()
	}
	// Mistakes are refused before any lookup, request or audit entry.
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--backend-url", hostedBackend + "/rest/v1", "http://localhost:3000/"}, exitInvalid, "no path"},
		{[]string{"--backend-url", "http://abcdefghijklmnop.supabase.co", "http://localhost:3000/"}, exitInvalid, "use https"},
		{[]string{"--source", filepath.Join(repo, "openapi.json"), "http://localhost:3000/"}, exitInvalid, "not a directory"},
		{[]string{"--source", filepath.Join(repo, "missing"), "http://localhost:3000/"}, exitInvalid, "--source"},
		{[]string{"--backend-url", hostedBackend, t.TempDir()}, exitUsage, "only apply to URL targets"},
		{[]string{"--source", repo, t.TempDir()}, exitUsage, "only apply to URL targets"},
	} {
		f := useActive(t)
		data := useData(t)
		calls := useBackend(t, backend.Result{})
		code, out := scan(false, "", f, c.args...)
		if code != c.code || !strings.Contains(out, c.want) || len(f.specs)+len(*calls) != 0 {
			t.Errorf("%v: exit %d\n%s", c.args, code, out)
		}
		if _, err := os.Stat(filepath.Join(data, "siegekit", "audit.log")); err == nil {
			t.Errorf("%v: audit entry written", c.args)
		}
	}

	// A hosted backend named in the app's scripts, its host typed: one call
	// and two audit entries. What the check sends and reports is tested in
	// internal/urlcheck.
	f := useActive(t)
	data := useData(t)
	calls := useBackend(t, backend.Result{Tested: 2, Requests: 2, Readable: []backend.Readable{{Name: "profiles", Columns: []string{"email", "id"}}}})
	code, out := scan(true, "abcdefghijklmnop.supabase.co\n", f, "--backend-url", hostedBackend, "--source", repo, "--only", "backend-live", "http://localhost:3000/")
	if code != report.ExitFindings || len(*calls) != 1 || !strings.Contains(out, "Type its host name (abcdefghijklmnop.supabase.co)") ||
		!strings.Contains(out, "(and https://abcdefghijklmnop.supabase.co for backend-live) is reachable") {
		t.Fatalf("exit %d, %d calls\n%s", code, len(*calls), out)
	}
	b, err := os.ReadFile(filepath.Join(data, "siegekit", "audit.log"))
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	var e1, e2 audit.Entry
	if err != nil || len(lines) != 2 || json.Unmarshal([]byte(lines[0]), &e1) != nil || json.Unmarshal([]byte(lines[1]), &e2) != nil ||
		e1.Target != "http://localhost:3000/" || !slices.Equal(e1.Plugins, []string{"backend-live"}) ||
		e2.Target != "https://abcdefghijklmnop.supabase.co/" || e2.Verification != "typed backend host" || e2.Confirmed != "abcdefghijklmnop.supabase.co" || !slices.Equal(e2.Addresses, []string{"104.18.38.10"}) {
		t.Errorf("audit %s %v", b, err)
	}
	// Without a terminal, or with the wrong host typed, nothing is sent to
	// the backend; --authorized-host does not count.
	for _, c := range []struct {
		tty   bool
		input string
		extra []string
		want  string
	}{
		{false, "", nil, "No flag skips this"},
		{false, "", []string{"--authorized-host", "abcdefghijklmnop.supabase.co"}, "does not match the target host"},
		{false, "", []string{"--authorized-host", "localhost"}, "No flag skips this"},
		{true, "supabase.co\n", nil, "the typed host name did not match"},
	} {
		f := useActive(t)
		useData(t)
		calls := useBackend(t, backend.Result{})
		_, out := scan(c.tty, c.input, f, append(append([]string{"--backend-url", hostedBackend, "--only", "backend-live"}, c.extra...), "http://localhost:3000/")...)
		if len(*calls) != 0 || !strings.Contains(out, c.want) {
			t.Errorf("%+v: %d calls\n%s", c, len(*calls), out)
		}
	}

	// A backend on this machine needs no typing.
	f = useActive(t)
	useData(t)
	f.content = map[string]string{"002-main.js": `createClient("http://localhost:54321","` + anonJWT() + `");x.from("todos");supabase`}
	calls = useBackend(t, backend.Result{Tested: 1, Requests: 1, Empty: 1})
	code, out = scan(false, "", f, "--backend-url", "http://127.0.0.1:54321", "--only", "backend-live,served-secrets", "http://localhost:3000/")
	if code != report.ExitClean || len(*calls) != 1 || strings.Contains(out, "Type its host name") {
		t.Errorf("loopback: exit %d %+v\n%s", code, *calls, out)
	}

	// The repository's spec is used when the app serves none, without
	// probing the default paths.
	f = useActive(t)
	useData(t)
	f.served = map[string]string{}
	useBackend(t, backend.Result{})
	code, out = scan(false, "", f, "--source", repo, "--authorized-host", "localhost", "--only", "schemathesis", "http://localhost:3000/")
	if len(f.got) != 0 || !strings.Contains(out, "OpenAPI spec: "+filepath.Join(repo, "openapi.json")) || len(f.specs) != 1 {
		t.Errorf("source spec: exit %d, probes %v\n%s", code, f.got, out)
	}

	// What --source could not read is a gap of each check that read it:
	// backend-live (tested in internal/urlcheck), and the checks that looked
	// for their spec there (ADR 0077, plan 01 Q5).
	big := bytes.Repeat([]byte("-- x\n"), checks.MaxFileSize/5+1)
	if err := os.WriteFile(filepath.Join(repo, "supabase", "migrations", "big.sql"), big, 0o644); err != nil {
		t.Fatal(err)
	}
	f = useActive(t)
	useData(t)
	f.served = map[string]string{}
	useBackend(t, backend.Result{Tested: 2, Requests: 2})
	useAuthz(t, authz.Result{}, 1, nil)
	t.Setenv(authz.SessionEnv, "Authorization: Bearer B")
	code, out = scan(true, "abcdefghijklmnop.supabase.co\ntest accounts\n", f, "--backend-url", hostedBackend, "--source", repo, "--authorized-host", "localhost",
		"--har", writeHAR(t, "http://localhost:3000/rest/basket/1"), "--only", "backend-live,schemathesis,access-control", "http://localhost:3000/")
	r := readRun(t)
	for _, id := range []string{"schemathesis", authz.ID} {
		p := pluginByID(r, id)
		if p.Status() != report.Ran || p.GapCount() != 1 || p.Completeness() != report.WithGaps {
			t.Errorf("%s: exit %d, %+v\n%s", id, code, p, out)
			continue
		}
		if g := p.Gaps()[0]; g.Cause != report.GapTooLarge || g.Path != "supabase/migrations/big.sql" || !strings.HasPrefix(g.Detail, "in --source") {
			t.Errorf("%s: gap %+v", id, g)
		}
	}
}
