package urlcheck

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/ratelimit"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
	"github.com/Gobbuwu/SiegeKit/internal/served"
)

// startPage is one served file, the start page, fetched with one request.
var startPage = served.Result{Files: []served.File{{Name: "001-page.html", URL: "start", Kind: served.Page}}, Requests: 1}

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
		s := newScan(t, Inputs{}, Deps{Collect: func(ctx context.Context, sess *egress.Session, rate float64, dir string) (served.Result, error) {
			h.blocked.Store(blocked)
			return fetch(ctx, sess, rate, dir)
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
