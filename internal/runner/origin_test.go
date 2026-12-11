package runner

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
)

// originApp is a fake app for the Origin test (ADR 0088): its page holds
// forms, and each form's action answers by the Origin of the post, as
// measured on 2026-11-25: Next.js refuses another site's Server Action
// post with 500, SvelteKit with 403, a plain route handler accepts it.
type originApp struct {
	t     *testing.T
	sent  []string // method path origin cookie
	posts map[string]int
}

const originPage = `<form method="post" action="/next"><input name="email" value="a@b.test"><button>Go</button></form>
<form method="POST" action="/svelte"><button>Go</button></form>
<form method="post" action="/plain"><button>Go</button></form>
<form method="post" action="/both"><button>Go</button></form>
<form method="post" action="/flaky"><button>Go</button></form>
<form method="post" action="/busy"><button>Go</button></form>
<form method="post" action="/walled"><button>Go</button></form>
<form action="/search"><input name="q"></form>
<form method="post" action="/twice"><button>Go</button></form>
<form method="post" action="/twice"><input name="x" value="2"><button>Go</button></form>`

func (app *originApp) send(_ context.Context, cfg egress.Config, method, path string, h http.Header, body []byte, _ int64) (*egress.Answer, error) {
	if cfg.ReadOnly && method != http.MethodGet {
		app.t.Errorf("%s %s sent on a read-only session", method, path)
	}
	app.sent = append(app.sent, strings.TrimSpace(fmt.Sprintf("%s %s %s %s", method, path, h.Get("Origin"), h.Get("Cookie"))))
	answer := func(status int) (*egress.Answer, error) {
		return &egress.Answer{Status: errkind.Status(status), Header: http.Header{}}, nil
	}
	if method == http.MethodGet {
		switch path {
		case "/":
			a, _ := answer(200)
			a.Header.Set("Set-Cookie", "sid=1; Path=/")
			a.Body = []byte(originPage)
			return a, nil
		case "/gone":
			return answer(404)
		}
		if strings.HasPrefix(path, "/m/") { // one multipart form on many pages
			a, _ := answer(200)
			a.Body = []byte(`<form method="post" action="/up" enctype="multipart/form-data"><input name="t" value="1"><button>Go</button></form>`)
			return a, nil
		}
		if strings.HasPrefix(path, "/p") { // the cap's pages: one form each
			a, _ := answer(200)
			a.Body = []byte(`<form method="post" action="` + strings.TrimSuffix(path, "?x=1") + `/save"><button>Go</button></form>`)
			return a, nil
		}
		return answer(404)
	}
	foreign := h.Get("Origin") == ForeignOrigin
	app.posts[path]++
	switch path {
	case "/walled": // the host's block page from the first post on
		if foreign || app.posts[path] > 1 {
			return &egress.Answer{Status: 403, Header: http.Header{}}, &egress.BlockedError{Block: &egress.Block{Reason: "the host answered its block page"}}
		}
		return answer(303)
	case "/up":
		if foreign {
			return answer(403)
		}
		return answer(303)
	case "/next":
		if foreign {
			return answer(500)
		}
		if !strings.Contains(string(body), "email=a%40b.test") || h.Get("Cookie") != "sid=1" {
			app.t.Errorf("same-origin post %q cookie %q", body, h.Get("Cookie"))
		}
		return answer(303)
	case "/svelte":
		if foreign {
			return answer(403)
		}
		return answer(200)
	case "/plain":
		return answer(303)
	case "/both":
		return answer(500)
	case "/flaky":
		if foreign && app.posts[path] == 1 {
			return answer(502)
		}
		return answer(200)
	case "/busy":
		if foreign {
			return answer(429)
		}
		return answer(200)
	case "/twice":
		if foreign && app.posts[path] > 3 {
			return answer(200) // the second form of that tag is not protected
		}
		if foreign {
			return answer(500)
		}
		return answer(200)
	}
	return answer(404)
}

func csrfFinding(uri, tag string) findings.Finding {
	return findings.Finding{RuleID: CSRFRule, Severity: findings.Medium, Message: "No known Anti-CSRF token was found.", Location: findings.Location{URI: uri}, Snippet: tag}
}

func originSession(t *testing.T, app *originApp, readOnly bool) *egress.Session {
	cfg := urlOpts(t)
	return egress.NewSession(egress.Config{Target: cfg.Target, Version: "test", ReadOnly: readOnly}, egress.Hooks{Send: app.send, Sleep: func(context.Context, time.Duration) error { return nil }})
}

func TestOriginTest(t *testing.T) {
	const page = "http://app.test:8000/"
	for _, c := range []struct {
		name, uri, tag string
		severity       findings.Severity
		why            string
		sent           []string
	}{
		{"Next.js", page, `<form method="post" action="/next">`, findings.Info, "refused the other site's both times (500, 500) and accepted its own (303)",
			[]string{"GET /", "POST /next " + ForeignOrigin + " sid=1", "POST /next http://app.test:8000 sid=1", "POST /next " + ForeignOrigin + " sid=1"}},
		{"SvelteKit", page, `<form method="POST" action="/svelte">`, findings.Info, "(403, 403) and accepted its own (200)", nil},
		{"plain handler", page, `<form method="post" action="/plain">`, findings.Medium, "with another site's Origin (" + ForeignOrigin + ") and the app accepted it (303)",
			[]string{"GET /", "POST /plain " + ForeignOrigin + " sid=1"}},
		{"own refused too", page, `<form method="post" action="/both">`, findings.Medium, "could not tell whether the app checks the Origin header of this form instead (ADR 0088): the app refused the post to /both with its own Origin too (answered 500)", nil},
		{"server error once", page, `<form method="post" action="/flaky">`, findings.Medium, "the first answered 502 and the second was accepted (200)", nil},
		{"block page", page, `<form method="post" action="/walled">`, findings.Medium, "the post to /walled with another site's Origin answered 403, which SiegeKit took for the host's block page", nil},
		{"try again", page, `<form method="post" action="/busy">`, findings.Medium, "could not tell whether the app checks the Origin header of this form instead (ADR 0088): the post to /busy with another site's Origin answered 429", nil},
		{"GET form", page, `<form action="/search">`, findings.Medium, "the form is sent with GET", []string{"GET /"}},
		{"no such form", page, `<form method="post" action="/elsewhere">`, findings.Medium, "no form with the start tag", []string{"GET /"}},
		{"equal tags", page, `<form method="post" action="/twice">`, findings.Medium, "with another site's Origin (" + ForeignOrigin + ") and the app accepted it (200)", nil},
		{"page gone", "http://app.test:8000/gone", `<form method="post" action="/x">`, findings.Medium, "the page /gone answered 404", []string{"GET /gone"}},
		{"other origin", "http://other.test/", `<form method="post">`, findings.Medium, "is not on the target's origin", []string{}},
		{"no tag", page, "", findings.Medium, "ZAP named no form", []string{}},
	} {
		app := &originApp{t: t, posts: map[string]int{}}
		fs := []findings.Finding{csrfFinding(c.uri, c.tag), {RuleID: "10021", Severity: findings.Low, Message: "other"}}
		gaps := newOriginRun(OriginTest{Allowed: true}, false).apply(context.Background(), originSession(t, app, false), 0, fs)
		if len(gaps) != 0 || fs[0].Severity != c.severity || !strings.Contains(fs[0].Message, c.why) || !strings.HasPrefix(fs[0].Message, "No known Anti-CSRF token was found. ") {
			t.Errorf("%s: %v %q gaps %v", c.name, fs[0].Severity, fs[0].Message, gaps)
		}
		if fs[1].Severity != findings.Low || fs[1].Message != "other" {
			t.Errorf("%s: other rule changed: %+v", c.name, fs[1])
		}
		if c.sent != nil && strings.Join(app.sent, "|") != strings.Join(c.sent, "|") {
			t.Errorf("%s: sent %q, want %q", c.name, app.sent, c.sent)
		}
	}
}

// TestOriginTestNotAllowed: with no consent, or on a deployed target, no
// request is sent and the message says why (ADR 0088).
func TestOriginTestNotAllowed(t *testing.T) {
	app := &originApp{t: t, posts: map[string]int{}}
	fs := []findings.Finding{csrfFinding("http://app.test:8000/", `<form method="post" action="/next">`)}
	newOriginRun(OriginTest{Why: "the target is deployed, so only GET and HEAD requests are sent"}, false).apply(context.Background(), originSession(t, app, true), 0, fs)
	if len(app.sent) != 0 || fs[0].Severity != findings.Medium || !strings.HasSuffix(fs[0].Message, "SiegeKit did not test whether the app checks the Origin header of this form instead (ADR 0088): the target is deployed, so only GET and HEAD requests are sent.") {
		t.Errorf("sent %v, finding %+v", app.sent, fs[0])
	}
}

// TestOriginTestOncePerForm: a run posts each form once (ADR 0088): ZAP's
// alerts for two forms with the same start tag on one page, and zap's and
// zap-active's alerts for one form, all take the first posts' result, and
// count once toward the cap.
func TestOriginTestOncePerForm(t *testing.T) {
	app := &originApp{t: t, posts: map[string]int{}}
	sess := originSession(t, app, false)
	o := newOriginRun(OriginTest{Allowed: true}, false)
	zap := []findings.Finding{csrfFinding("http://app.test:8000/", `<form method="post" action="/twice">`), csrfFinding("http://app.test:8000/", `<form method="post" action="/twice">`)}
	active := []findings.Finding{csrfFinding("http://app.test:8000/", `<form method="post" action="/twice">`)}
	o.apply(context.Background(), sess, 0, zap)
	o.apply(context.Background(), sess, 0, active)
	// The two /twice forms posted once each, as for one alert ("equal
	// tags").
	want := []string{"GET /", "POST /twice " + ForeignOrigin + " sid=1", "POST /twice http://app.test:8000 sid=1", "POST /twice " + ForeignOrigin + " sid=1", "POST /twice " + ForeignOrigin + " sid=1"}
	if strings.Join(app.sent, "|") != strings.Join(want, "|") || o.tested != 2 {
		t.Errorf("sent %q, tested %d", app.sent, o.tested)
	}
	for _, f := range append(zap, active...) {
		if f.Severity != findings.Medium || !strings.Contains(f.Message, "the app accepted it (200)") {
			t.Errorf("finding %v %q", f.Severity, f.Message)
		}
	}
}

// TestOriginTestOncePerMultipartForm: a multipart form on many pages is
// posted once, though each body has its own random boundary.
func TestOriginTestOncePerMultipartForm(t *testing.T) {
	app := &originApp{t: t, posts: map[string]int{}}
	o := newOriginRun(OriginTest{Allowed: true}, false)
	tag := `<form method="post" action="/up" enctype="multipart/form-data">`
	fs := []findings.Finding{csrfFinding("http://app.test:8000/m/a", tag), csrfFinding("http://app.test:8000/m/b", tag), csrfFinding("http://app.test:8000/m/c", tag)}
	o.apply(context.Background(), originSession(t, app, false), 0, fs)
	if app.posts["/up"] != 3 || o.tested != 1 {
		t.Errorf("sent %q, tested %d", app.sent, o.tested)
	}
	for _, f := range fs {
		if f.Severity != findings.Info {
			t.Errorf("finding %v %q", f.Severity, f.Message)
		}
	}
}

// TestOriginTestNoReason: a test not allowed with no reason given still
// says why its forms were not posted.
func TestOriginTestNoReason(t *testing.T) {
	fs := []findings.Finding{csrfFinding("http://app.test:8000/", `<form method="post" action="/next">`)}
	newOriginRun(OriginTest{}, false).apply(context.Background(), nil, 0, fs)
	if !strings.HasSuffix(fs[0].Message, "(ADR 0088): the run was not confirmed for data changes.") {
		t.Errorf("message %q", fs[0].Message)
	}
}

// TestOriginTestCap: forms over MaxOriginForms are not posted and are
// named gaps, by path (ADR 0087); a page read to find its form is no form
// posted.
func TestOriginTestCap(t *testing.T) {
	app := &originApp{t: t, posts: map[string]int{}}
	fs := []findings.Finding{csrfFinding("http://app.test:8000/gone", `<form method="post" action="/x">`)}
	for i := range MaxOriginForms + 2 {
		fs = append(fs, csrfFinding(fmt.Sprintf("http://app.test:8000/p%d?x=1", i), fmt.Sprintf(`<form method="post" action="/p%d/save">`, i)))
	}
	gaps := newOriginRun(OriginTest{Allowed: true}, false).apply(context.Background(), originSession(t, app, false), 0, fs)
	// /gone: a GET. Each page: a GET and, for the first 20, 3 posts (their
	// action answers 404, so could not tell).
	if len(app.sent) != 1+(MaxOriginForms+2)+3*MaxOriginForms || len(gaps) != 2 {
		t.Fatalf("sent %d, gaps %v", len(app.sent), gaps)
	}
	for i, g := range gaps {
		if g.Cause != report.GapOverLimit || g.Path != fmt.Sprintf("/p%d", MaxOriginForms+i) || !strings.Contains(g.Detail, "over the 20-form limit") {
			t.Errorf("gap %+v", g)
		}
	}
	if !strings.Contains(fs[MaxOriginForms+1].Message, "over the 20-form limit") || strings.Contains(fs[MaxOriginForms].Message, "limit") {
		t.Errorf("messages %q, %q", fs[MaxOriginForms].Message, fs[MaxOriginForms+1].Message)
	}
}

// TestRunURLOriginTest: the zap plugin's 10202 findings are tested after
// ZAP, on a session of their own whose requests count in zap's row; a
// run that does not allow it sends nothing (ADR 0088).
func TestRunURLOriginTest(t *testing.T) {
	zap := builtin(t, "zap")
	sarifReport := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"ZAP","rules":[{"id":"10202","name":"Absence of Anti-CSRF Tokens","relationships":[{"target":{"id":"352","toolComponent":{"name":"CWE"}}}]}]}},
"results":[{"ruleId":"10202","level":"warning","message":{"text":"No known Anti-CSRF token"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"http://app.test:8000/"},"region":{"startLine":1,"snippet":{"text":"<form method=\"post\" action=\"/next\">"}}}}]}]}]}`
	run := func(_ context.Context, sp sandbox.Spec, _ egress.Config) (*ActiveResult, error) {
		os.WriteFile(filepath.Join(sp.OutDir, "zap.json"), []byte(sarifReport), 0o600)
		os.WriteFile(filepath.Join(sp.OutDir, "zap-stats.json"), []byte(`{"statistics":{},"afPlanErrors":[]}`), 0o600)
		os.WriteFile(filepath.Join(sp.OutDir, "zap-out.txt"), nil, 0o600)
		return &ActiveResult{Result: &sandbox.Result{Status: sandbox.Completed}, Stats: egress.Stats{Requests: 5}}, nil
	}
	for name, allowed := range map[string]bool{"allowed": true, "not allowed": false, "deployed": false, "cut short": false} {
		app := &originApp{t: t, posts: map[string]int{}}
		opt := urlOpts(t)
		opt.OriginTest, opt.originSend = OriginTest{Allowed: allowed, Why: "not confirmed"}, app.send
		if name == "deployed" {
			opt.Deployed, opt.OriginTest.Allowed = true, true // never posted there
		}
		runner := run
		if name == "cut short" {
			opt.OriginTest.Allowed = true // allowed, but ZAP stopped at its time limit
			runner = func(ctx context.Context, sp sandbox.Spec, cfg egress.Config) (*ActiveResult, error) {
				res, err := run(ctx, sp, cfg)
				res.Result = &sandbox.Result{Status: sandbox.TimedOut, ExitCode: -1, Stop: sandbox.StopTimeLimit, StopReason: "stopped after 600 seconds, its time limit"}
				return res, err
			}
		}
		r, err := RunURL(context.Background(), runner, []*manifest.Manifest{zap}, opt)
		if err != nil {
			t.Fatal(err)
		}
		p, f := r.Plugins[0], r.Findings[0]
		wantSent, wantSev, wantReq, wantFail := 4, findings.Info, 9, 2 // 2 of the 4 answered 500
		if !allowed {
			wantSent, wantSev, wantReq, wantFail = 0, findings.Medium, 5, 0
		}
		wantStatus, why := report.Status("ran"), "not confirmed"
		switch name {
		case "allowed":
			why = "refused the other site's both times"
		case "deployed":
			why = "the target is deployed"
		case "cut short":
			wantStatus, why = "timed-out", "(ADR 0088): zap was cut short: stopped after 600 seconds, its time limit."
		}
		if len(app.sent) != wantSent || f.Severity != wantSev || p.Status() != wantStatus || !strings.Contains(f.Message, why) || p.Findings() != 1 || p.Requests() != wantReq || serverErrors(p) != wantFail {
			t.Errorf("%s: sent %v, finding %v %q, row %+v", name, app.sent, f.Severity, f.Message, p)
		}
	}
}

func serverErrors(p report.PluginResult) int {
	if f := p.Failures(); f != nil {
		return f.ServerErrors
	}
	return 0
}
