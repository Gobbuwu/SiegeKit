package urlcheck

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/backend"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/login"
	"github.com/Gobbuwu/SiegeKit/internal/ratelimit"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
	"github.com/Gobbuwu/SiegeKit/internal/served"
)

// startPage is one served file, the start page, fetched with one request.
var startPage = served.Result{Files: []served.File{{Name: "001-page.html", URL: "start", Kind: served.Page}}}

var timeLimit = &sandbox.Result{Status: sandbox.TimedOut, ExitCode: -1, Stop: sandbox.StopTimeLimit, StopReason: "stopped after 600 seconds, its time limit"}

// TestServedSecretsCutShort: served-secrets keeps what Gitleaks found
// before a stop, with the stop, as every check does (ADR 0067, ADR 0075).
func TestServedSecretsCutShort(t *testing.T) {
	const leaks = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks","rules":[{"id":"github-pat","shortDescription":{"text":"GitHub token"}}]}},"results":[
{"ruleId":"github-pat","message":{"text":"found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"001-page.html"},"region":{"startLine":1,"snippet":{"text":"ghp_0123456789abcdef"}}}}]}]}]}`
	for name, res := range map[string]*sandbox.Result{"ran": {Status: sandbox.Completed}, "time limit": timeLimit} {
		s := newScan(t, Inputs{}, Deps{Collect: collect(startPage, nil, nil)}, served.ID)
		gitleaksStops(t, s, leaks, res)
		o := run(t, s)
		p := o.get(t, served.ID)
		if p.Stop() != report.Stop(res.Stop) || p.Findings() != 1 || len(o.fs) != 1 || o.fs[0].Location.URI != "start" || strings.Contains(o.fs[0].Snippet, "0123456789") {
			t.Errorf("%s: %+v, findings %+v\n%s", name, p, o.fs, o.out)
		}
	}
}

// TestServedSecretsCountsWhatItReports: a Gitleaks run cut short after
// reporting two values of one rule on one line is one finding, and the
// reason says one was kept (ADR 0075).
func TestServedSecretsCountsWhatItReports(t *testing.T) {
	const leaks = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks","rules":[{"id":"generic-api-key","shortDescription":{"text":"key"}}]}},"results":[
{"ruleId":"generic-api-key","message":{"text":"found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"001-page.html"},"region":{"startLine":1,"snippet":{"text":"aaaaaaaaaaaaaaaa"}}}}]},
{"ruleId":"generic-api-key","message":{"text":"found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"001-page.html"},"region":{"startLine":1,"snippet":{"text":"bbbbbbbbbbbbbbbb"}}}}]}]}]}`
	s := newScan(t, Inputs{}, Deps{Collect: collect(startPage, nil, nil)}, served.ID)
	gitleaksStops(t, s, leaks, timeLimit)
	o := run(t, s)
	if p := o.get(t, served.ID); p.Findings() != 1 || len(o.fs) != 1 || !strings.Contains(p.Reason(), "the 1 finding(s) reported before the stop are kept") {
		t.Errorf("%+v, findings %+v\n%s", p, o.fs, o.out)
	}
}

// TestServedSecretsBlockSaidOnce: when the host blocks before
// served-secrets starts, its reason and public-maps' name the block once
// (ADR 0075).
func TestServedSecretsBlockSaidOnce(t *testing.T) {
	var h *hostPage
	var calls []rateCall
	stub := rateLimit(ratelimit.Result{}, nil, &calls)
	s := newScan(t, rateInputs(t), Deps{Collect: collect(startPage, nil, nil), RateLimitCheck: func(ctx context.Context, sess *egress.Session, e *ratelimit.Endpoint, n int) (ratelimit.Result, error) {
		h.blocked.Store(true) // the host blocks during rate-limit, before served-secrets
		return stub(ctx, sess, e, n)
	}}, ratelimit.ID, served.ID, "public-maps")
	gitleaks(t, s, noLeaks)
	h = watchHost(t, s)
	o := run(t, s)
	for _, id := range []string{served.ID, "public-maps"} {
		if p := o.get(t, id); p.Stop() != report.StopHostBlocked || strings.Count(p.Reason(), "the host stopped serving the app") != 1 {
			t.Errorf("%s: %+v\n%s", id, p, o.out)
		}
	}
}

// TestServedSecretsTakesTheWholeOutcome: served-secrets reports its
// Gitleaks run whole (ADR 0075): the ignore comments counted in the
// served files, and a Gitleaks stop that the host's block then follows
// (the block's stop, with Gitleaks' stop named).
func TestServedSecretsTakesTheWholeOutcome(t *testing.T) {
	const leaks = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks","rules":[{"id":"github-pat","shortDescription":{"text":"GitHub token"}}]}},"results":[
{"ruleId":"github-pat","message":{"text":"found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"001-page.html"},"region":{"startLine":1}}}]}]}]}`
	for name, blocked := range map[string]bool{"no block": false, "host blocked": true} {
		var h *hostPage
		fetch := collect(startPage, map[string]string{"001-page.html": "const k = 1 // gitleaks:allow\n"}, nil)
		s := newScan(t, Inputs{}, Deps{Collect: func(ctx context.Context, sess *egress.Session, rate float64, dir string, named []string) (served.Result, error) {
			h.blocked.Store(blocked)
			return fetch(ctx, sess, rate, dir, named)
		}}, served.ID)
		gitleaksStops(t, s, leaks, timeLimit)
		h = watchHost(t, s)
		o := run(t, s)
		p := o.get(t, served.ID)
		wantStop := report.StopTimeLimit
		if blocked {
			wantStop = report.StopHostBlocked
		}
		if p.Stop() != wantStop || p.IgnoreMarkers() != 1 || (blocked && !strings.Contains(p.Reason(), "the tool was also cut short: stopped after 600 seconds, its time limit")) {
			t.Errorf("%s: %+v\n%s", name, p, o.out)
		}
	}
}

// TestPublicMapsFailedPath: a spec path that fails is counted in
// public-maps' row and headline and listed as a gap, not passed over
// (error-handling audit 2026-11-29, ADR 0076).
func TestPublicMapsFailedPath(t *testing.T) {
	s := newScan(t, Inputs{}, Deps{Collect: collect(startPage, nil, nil), SpecSend: func(_ context.Context, _ egress.Config, _, p string, _ http.Header, _ []byte, _ int64) (*egress.Answer, error) {
		if p == "/swagger.json" {
			return &egress.Answer{Status: 503, Body: []byte("busy")}, nil
		}
		return &egress.Answer{Status: 404, Body: []byte("not found")}, nil
	}}, "public-maps")
	o := run(t, s)
	p := o.get(t, "public-maps")
	if p.Status() != report.Ran || p.Failures() == nil || p.Failures().ServerErrors != 1 || p.Failures().Requests() != 1 ||
		p.GapCount() != 1 || p.Gaps()[0] != (report.Gap{Cause: report.GapNoAnswer, Path: "/swagger.json", Detail: "the target answered 503"}) {
		t.Errorf("plugin %+v failures %+v", p, p.Failures())
	}
	r := report.Run{Plugins: []report.PluginResult{p}}
	if h := r.Headline(); !strings.Contains(h, "1 request(s) in 1 check(s) got a server error (5xx) from the target or its backend.") || strings.Contains(h, "got no answer") {
		t.Errorf("headline %q", h)
	}
}

// TestStartPageCapsAreGaps: a file the start-page fetch left out for one
// of its caps is a gap of every check that reads the fetched files, since
// each could have found something in it (ADR 0087).
func TestStartPageCapsAreGaps(t *testing.T) {
	gaps := []report.Gap{
		{Cause: report.GapOverLimit, Path: "/late.js", Detail: "not fetched: over the 200-request limit"},
		{Cause: report.GapTooLarge, Path: "/big.js", Detail: "an answer over 10 MiB, not scanned"},
	}
	res := appFiles
	res.Gaps = gaps
	local := map[string]string{"002-main.js": `createClient("http://localhost:54321","` + anonJWT() + `");x.from("todos");supabase.storage.from("avatars")`}
	var calls []backendCall
	s := newScan(t, backendInputs(t, "http://127.0.0.1:54321"), Deps{Resolver: backendResolver, Collect: collect(res, local, nil), BackendCheck: backendFake(backend.Result{Tested: 1, Requests: 1, Empty: 1}, nil, &calls)}, backend.ID, served.ID, "public-maps")
	gitleaks(t, s, noLeaks)
	o := run(t, s)
	for _, id := range []string{served.ID, "public-maps", backend.ID} {
		if p := o.get(t, id); p.Status() != report.Ran || !slices.Equal(p.Gaps(), gaps) || p.Completeness() != report.WithGaps {
			t.Errorf("%s: %+v gaps %+v\n%s", id, p, p.Gaps(), o.out)
		}
	}

	var scalls []storageCall
	var asks []StorageAsk
	fake := storageFake(&scalls)
	write := func(ctx context.Context, sess *egress.Session, kind backend.StorageKind, key string, locs []backend.Location, left int) (backend.StorageResult, error) {
		r, err := fake(ctx, sess, kind, key, locs, left)
		r.TooLarge = []string{"/storage/v1/object/avatars"}
		return r, err
	}
	s = newScan(t, storageInputs(t, "http://localhost:54321"), Deps{Resolver: storageResolver, Collect: collect(res, local, nil), StorageWrite: write, ConfirmStorage: confirmAs("typed phrase", "", "", &asks)}, backend.StorageID)
	o = run(t, s)
	want := append(slices.Clone(gaps), report.Gap{Cause: report.GapTooLarge, Path: "/storage/v1/object/avatars", Detail: "an answer over 64 KiB, not read"})
	if p := o.get(t, backend.StorageID); len(scalls) != 1 || !slices.Equal(p.Gaps(), want) {
		t.Errorf("storage: %d calls, %+v gaps %+v\n%s", len(scalls), p, p.Gaps(), o.out)
	}
}

// TestNamedPagesAreRead: served-secrets reads the pages the person named
// with --login-page, --reset-page and --signup-page (ADR 0088); a URL or
// endpoint flag names no page.
func TestNamedPagesAreRead(t *testing.T) {
	u := mustURL(t, site)
	lg, err := login.ParsePage("http://localhost:3000/login", "tester", "email={user}&password={password}", u)
	if err != nil {
		t.Fatal(err)
	}
	reset, err := ratelimit.ParsePageForm(ratelimit.Reset, "http://localhost:3000/forgot", "email=a@b.test", u)
	if err != nil {
		t.Fatal(err)
	}
	signup, err := ratelimit.ParsePage(ratelimit.SignUp, "http://localhost:3000/api/signup", `{"email":"{new}","password":"{new}"}`, u)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	fetch := collect(startPage, nil, nil)
	s := newScan(t, Inputs{Login: lg, Pages: map[ratelimit.Page]*ratelimit.Endpoint{ratelimit.Reset: reset, ratelimit.SignUp: signup}}, Deps{Collect: func(ctx context.Context, sess *egress.Session, rate float64, dir string, named []string) (served.Result, error) {
		got = named
		return fetch(ctx, sess, rate, dir, named)
	}}, served.ID)
	gitleaks(t, s, `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks"}},"results":[]}]}`)
	run(t, s)
	if want := []string{"http://localhost:3000/login", "http://localhost:3000/forgot"}; !slices.Equal(got, want) {
		t.Errorf("named %v, want %v", got, want)
	}
}

// TestServedSecretsCompletenessAndGapPaths checks ADR 0087 decision 4 and
// ADR 0102: served-secrets stays not-proven even when Gitleaks finishes with
// no gaps (including when linked fetches failed), and any file Gitleaks skips
// is mapped from its temp name back to its URL path for reports and ledger.json.
func TestServedSecretsCompletenessAndGapPaths(t *testing.T) {
	t.Run("clean run and failed linked fetches stay not-proven", func(t *testing.T) {
		for _, failed := range []int{0, 2} {
			res := served.Result{
				Files:  []served.File{{Name: "001-page.html", URL: "http://localhost:3000/", Kind: served.Page}},
				Failed: failed,
			}
			s := newScan(t, Inputs{}, Deps{Collect: collect(res, nil, nil)}, served.ID)
			gitleaks(t, s, noLeaks)
			o := run(t, s)
			p := o.get(t, served.ID)
			if p.Status() != report.Ran || p.Completeness() != report.NotProven {
				t.Errorf("failed=%d: status=%s completeness=%q, want ran/not-proven", failed, p.Status(), p.Completeness())
			}
		}
	})
	t.Run("binary-skipped served script maps to URL path", func(t *testing.T) {
		res := served.Result{Files: []served.File{
			{Name: "001-page.html", URL: "http://localhost:3000/", Kind: served.Page},
			{Name: "002-script.js", URL: "http://localhost:3000/assets/app.js?v=1", Kind: served.Script},
		}}
		s := newScan(t, Inputs{}, Deps{Collect: collect(res, nil, nil)}, served.ID)
		gitleaksStops(t, s, noLeaks, &sandbox.Result{Status: sandbox.Completed})
		inner := s.Executor
		s.Executor = execFunc(func(ctx context.Context, sp sandbox.Spec) (*sandbox.Result, error) {
			r, err := inner.Run(ctx, sp)
			if err != nil {
				return r, err
			}
			log := "10:00AM DBG skipping binary file mime_type=application/gzip path=/target/002-script.js\n"
			return r, os.WriteFile(filepath.Join(sp.OutDir, "gitleaks-log.txt"), []byte(log), 0o644)
		})
		o := run(t, s)
		p := o.get(t, served.ID)
		want := []report.Gap{{Cause: report.GapBinary, Path: "/assets/app.js", Detail: "application/gzip"}}
		if p.Status() != report.Ran || p.Completeness() != report.WithGaps || !slices.Equal(p.Gaps(), want) {
			t.Fatalf("status=%s comp=%q gaps=%+v, want %+v", p.Status(), p.Completeness(), p.Gaps(), want)
		}
		l := report.BuildLedger(&report.Run{Target: "http://localhost:3000", Plugins: []report.PluginResult{p}}, "http://localhost:3000", nil)
		if errs := report.ValidateLedger(&report.Run{Target: "http://localhost:3000", Plugins: []report.PluginResult{p}}, l); len(errs) > 0 {
			t.Fatalf("ValidateLedger errors: %v", errs)
		}
	})
}
