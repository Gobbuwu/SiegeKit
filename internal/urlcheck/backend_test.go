package urlcheck

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/backend"
	"github.com/Gobbuwu/SiegeKit/internal/checks"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/served"
)

type backendCall struct {
	cfg   egress.Config
	kind  backend.Kind
	key   string
	names []string
}

// backendFake returns a fake backend check that records its calls.
func backendFake(res backend.Result, err error, calls *[]backendCall) func(context.Context, *egress.Session, *backend.Backend, backend.Kind, string, []string, int) (backend.Result, error) {
	return func(_ context.Context, sess *egress.Session, _ *backend.Backend, kind backend.Kind, key string, names []string, _ int) (backend.Result, error) {
		cfg := sess.Config()
		*calls = append(*calls, backendCall{cfg, kind, key, names})
		res.Kind = kind
		n, failed := res.Requests, []errkind.Outcome{}
		for _, f := range res.Failed {
			failed = append(failed, f.Outcome)
			if f.Outcome.Answer() {
				n--
			}
		}
		sendOn(sess, n, failed...)
		return res, err
	}
}

const hostedBackend = "https://abcdefghijklmnop.supabase.co"

func anonJWT() string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS256"}`)) + "." + enc([]byte(`{"role":"anon","ref":"abcdefghijklmnop"}`)) + "." + enc([]byte("not-a-real-signature"))
}

// appFiles is a start page and one script, fetched with two requests.
var appFiles = served.Result{Files: []served.File{{Name: "001-page.html", URL: "http://localhost:3000/", Kind: served.Page}, {Name: "002-main.js", URL: "http://localhost:3000/main.js", Kind: served.Script}}}

var backendResolver = fakeResolver{"localhost": "127.0.0.1", "abcdefghijklmnop.supabase.co": "104.18.38.10", "metadata.test": "169.254.169.254"}

// sourceRepo is a --source repository with one Supabase table.
func sourceRepo(t *testing.T) (string, *checks.Source) {
	t.Helper()
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, "supabase", "migrations"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "supabase", "migrations", "1.sql"), []byte("create table private_notes (id int);"), 0o644); err != nil {
		t.Fatal(err)
	}
	return repo, readRepo(t, repo)
}

func readRepo(t *testing.T, dir string) *checks.Source {
	t.Helper()
	s, err := checks.ReadSource(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	return &s
}

func backendInputs(t *testing.T, raw string) Inputs {
	t.Helper()
	b, err := backend.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return Inputs{Backend: b}
}

func TestBackendLive(t *testing.T) {
	script := `const s=createClient("` + hostedBackend + `","` + anonJWT() + `");s.from("profiles").select()`

	// A hosted backend named in the app's scripts: one read-only call with
	// TLS verified, with the scripts' and the repository's tables; the
	// host is another host the person types.
	repo, src := sourceRepo(t)
	in := backendInputs(t, hostedBackend)
	in.Source, in.Repo = repo, src
	var calls []backendCall
	var fetches []egress.Config
	s := newScan(t, in, Deps{Resolver: backendResolver, Collect: collect(appFiles, map[string]string{"002-main.js": script}, &fetches),
		BackendCheck: backendFake(backend.Result{Tested: 2, Requests: 2, Readable: []backend.Readable{{Name: "profiles", Columns: []string{"email", "id"}}}}, nil, &calls)}, backend.ID)
	s.Prepare(t.Context(), nil)
	if hosts := s.OtherHosts(); len(hosts) != 1 || hosts[0].ID != backend.ID || hosts[0].Origin != hostedBackend || !hosts[0].AuditFirst || !slices.Equal(addrStrings(hosts[0].Addrs), []string{"104.18.38.10"}) {
		t.Errorf("other hosts %+v", hosts)
	}
	if n := s.Needs(backend.ID); len(n) != 1 || n[0].Kind != RemoteHost {
		t.Errorf("needs %+v", n)
	}
	s.BackendConfirmed = "abcdefghijklmnop.supabase.co"
	o := run(t, s)
	if o.err != nil || len(calls) != 1 ||
		!strings.Contains(o.out, "backend-live         siegekit 0.0.0-dev: one GET (at most one row) per table or path at https://abcdefghijklmnop.supabase.co/ (104.18.38.10), with the app's own public key;") {
		t.Fatalf("%v, %d calls\n%s", o.err, len(calls), o.out)
	}
	if c := calls[0]; !c.cfg.ReadOnly || !c.cfg.VerifyTLS || c.cfg.Target.Host != "abcdefghijklmnop.supabase.co" || c.kind != backend.Supabase || c.key != anonJWT() || !slices.Equal(c.names, []string{"private_notes", "profiles"}) {
		t.Errorf("call %+v", c)
	}
	if len(fetches) != 1 || !fetches[0].ReadOnly {
		t.Errorf("fetch %+v", fetches)
	}
	if p := o.get(t, backend.ID); p.Status() != report.Ran || p.Findings() != 1 || p.Requests() != 4 || p.Input() != "Supabase https://abcdefghijklmnop.supabase.co/; 1 name(s) from the app's scripts, 1 from --source; public key from 002-main.js" {
		t.Errorf("plugin %+v", p)
	}

	// A hosted backend the app's files do not name fails, with nothing sent.
	calls = nil
	s = newScan(t, backendInputs(t, hostedBackend), Deps{Resolver: backendResolver, Collect: collect(appFiles, map[string]string{"002-main.js": "no backend here"}, nil), BackendCheck: backendFake(backend.Result{}, nil, &calls)}, backend.ID)
	s.BackendConfirmed = "abcdefghijklmnop.supabase.co"
	if p := run(t, s).get(t, backend.ID); len(calls) != 0 || p.Status() != report.Failed || !strings.Contains(p.Reason(), "does not appear in the app's start page or scripts") {
		t.Errorf("not named: %d calls %+v", len(calls), p)
	}

	// A backend on this machine follows the local target rules: no host to
	// type, no TLS to verify, and it need not be named in the scripts. The
	// fetch's requests are served-secrets', first in run order.
	local := map[string]string{"002-main.js": `createClient("http://localhost:54321","` + anonJWT() + `");x.from("todos");supabase`}
	loopback := func(res backend.Result, err error) outcome {
		t.Helper()
		calls = nil
		s := newScan(t, backendInputs(t, "http://127.0.0.1:54321"), Deps{Resolver: backendResolver, Collect: collect(appFiles, local, nil), BackendCheck: backendFake(res, err, &calls)}, backend.ID, served.ID)
		gitleaks(t, s, noLeaks)
		s.Prepare(t.Context(), nil)
		if n := s.Needs(backend.ID); len(n) != 0 || len(s.OtherHosts()) != 1 {
			t.Errorf("loopback needs %+v, hosts %+v", n, s.OtherHosts())
		}
		return run(t, s)
	}
	o = loopback(backend.Result{Tested: 1, Requests: 1, Empty: 1}, nil)
	if len(calls) != 1 || calls[0].cfg.VerifyTLS || !slices.Equal(calls[0].names, []string{"todos"}) || !strings.Contains(o.out, "with the app's own public key for Supabase, with no login for Firebase;") {
		t.Errorf("loopback: %+v\n%s", calls, o.out)
	}
	if p := o.get(t, backend.ID); p.Status() != report.Ran || p.Requests() != 1 || p.Result() != "1 tables tested: 0 readable, 1 empty or protected by row-level security" {
		t.Errorf("loopback plugin %+v", p)
	}
	// A name with no usable answer is a gap, and a 5xx a failure, in the
	// check's row (ADR 0076; fresh review round 6, PR #102).
	failed := []backend.Failed{{Name: "todos", Path: "/rest/v1/todos?select=*&limit=1", Status: 503, Outcome: errkind.ServerError}}
	o = loopback(backend.Result{Tested: 2, Requests: 2, Empty: 1, Failed: failed}, nil)
	if p := o.get(t, backend.ID); p.Status() != report.Ran || p.Failures() == nil || p.Failures().ServerErrors != 1 || len(p.Gaps()) != 1 || p.Gaps()[0].Cause != report.GapNoAnswer || p.Gaps()[0].Path != "/rest/v1/todos" || !strings.Contains(p.Result(), "1 not tested (no usable answer)") {
		t.Errorf("failed name: %+v", p)
	}
	// When no name got a usable answer the check fails, and keeps its
	// gaps and failures (fresh review round 7, PR #102).
	o = loopback(backend.Result{Tested: 1, Requests: 1, Failed: failed}, errors.New("the backend gave no answer this check can read in 1 request(s)"))
	if p := o.get(t, backend.ID); p.Status() != report.Failed || p.Failures() == nil || p.Failures().ServerErrors != 1 || len(p.Gaps()) != 1 {
		t.Errorf("every name failed: %+v", p)
	}

	// Addresses SiegeKit never tests fail before any request.
	calls = nil
	o = run(t, newScan(t, backendInputs(t, "http://metadata.test"), Deps{Resolver: backendResolver, BackendCheck: backendFake(backend.Result{}, nil, &calls)}, backend.ID))
	if p := o.get(t, backend.ID); len(calls) != 0 || p.Status() != report.Failed || !strings.Contains(p.Reason(), "never tests") {
		t.Errorf("blocked: %+v", p)
	}

	// The host starts blocking while the app's scripts are fetched (ADR
	// 0071): the backend is not contacted and the check is stopped.
	calls = nil
	var h *hostPage
	fetch := collect(appFiles, map[string]string{"002-main.js": script}, nil)
	in = backendInputs(t, hostedBackend)
	in.Source, in.Repo = repo, src
	s = newScan(t, in, Deps{Resolver: backendResolver, BackendCheck: backendFake(backend.Result{Tested: 2, Requests: 2}, nil, &calls), Collect: func(ctx context.Context, sess *egress.Session, rate float64, dir string, named []string) (served.Result, error) {
		h.blocked.Store(true)
		return fetch(ctx, sess, rate, dir, named)
	}}, backend.ID)
	h = watchHost(t, s)
	s.BackendConfirmed = "abcdefghijklmnop.supabase.co"
	if p := run(t, s).get(t, backend.ID); len(calls) != 0 || p.Stop() != report.StopHostBlocked || p.Requests() != 2 {
		t.Errorf("blocked: %d calls, %+v", len(calls), p)
	}

	// What --source could not read is a gap of the check (ADR 0077, plan
	// 01 Q5).
	big := bytes.Repeat([]byte("-- x\n"), checks.MaxFileSize/5+1)
	if err := os.WriteFile(filepath.Join(repo, "supabase", "migrations", "big.sql"), big, 0o644); err != nil {
		t.Fatal(err)
	}
	in = backendInputs(t, hostedBackend)
	in.Source, in.Repo = repo, readRepo(t, repo)
	s = newScan(t, in, Deps{Resolver: backendResolver, Collect: collect(appFiles, map[string]string{"002-main.js": script}, nil), BackendCheck: backendFake(backend.Result{Tested: 2, Requests: 2}, nil, &calls)}, backend.ID)
	s.BackendConfirmed = "abcdefghijklmnop.supabase.co"
	p := run(t, s).get(t, backend.ID)
	if p.Status() != report.Ran || p.GapCount() != 1 || p.Completeness() != report.WithGaps {
		t.Fatalf("source gap: %+v", p)
	}
	if g := p.Gaps()[0]; g.Cause != report.GapTooLarge || g.Path != "supabase/migrations/big.sql" || !strings.HasPrefix(g.Detail, "in --source") {
		t.Errorf("gap %+v", g)
	}
}

// TestBackendNamesOverLimit: each name over backend.MaxNames is a gap of
// backend-live's (ADR 0087), and only MaxNames are sent.
func TestBackendNamesOverLimit(t *testing.T) {
	var b strings.Builder
	b.WriteString(`createClient("http://localhost:54321","` + anonJWT() + `");supabase;`)
	for i := range backend.MaxNames + 2 {
		fmt.Fprintf(&b, `x.from("t%03d");`, i)
	}
	var calls []backendCall
	s := newScan(t, backendInputs(t, "http://127.0.0.1:54321"), Deps{Resolver: backendResolver, Collect: collect(appFiles, map[string]string{"002-main.js": b.String()}, nil), BackendCheck: backendFake(backend.Result{Tested: 1, Requests: 1, Empty: 1}, nil, &calls)}, backend.ID)
	o := run(t, s)
	p := o.get(t, backend.ID)
	want := []report.Gap{
		{Cause: report.GapOverLimit, Path: "/rest/v1/t200", Detail: "not tested: over the 200-name limit"},
		{Cause: report.GapOverLimit, Path: "/rest/v1/t201", Detail: "not tested: over the 200-name limit"},
	}
	if len(calls) != 1 || len(calls[0].names) != backend.MaxNames || !slices.Equal(p.Gaps(), want) {
		t.Errorf("%d calls, gaps %+v\n%s", len(calls), p.Gaps(), o.out)
	}
}
