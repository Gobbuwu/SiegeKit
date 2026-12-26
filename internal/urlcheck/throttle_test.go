package urlcheck

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/login"
	"github.com/Gobbuwu/SiegeKit/internal/ratelimit"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

type rateCall struct {
	cfg egress.Config
	e   *ratelimit.Endpoint
	n   int
}

// rateLimit returns a fake rate-limit check that records its calls.
func rateLimit(res ratelimit.Result, err error, calls *[]rateCall) func(context.Context, *egress.Session, *ratelimit.Endpoint, int) (ratelimit.Result, error) {
	return func(_ context.Context, sess *egress.Session, e *ratelimit.Endpoint, n int) (ratelimit.Result, error) {
		cfg := sess.Config()
		*calls = append(*calls, rateCall{cfg, e, n})
		sendOn(sess, res.Requests)
		return res, err
	}
}

func rateInputs(t *testing.T) Inputs {
	t.Helper()
	e, err := ratelimit.Parse("http://localhost:3000/rest/products/search?q=apple", "", mustURL(t, site))
	if err != nil {
		t.Fatal(err)
	}
	return Inputs{RateEndpoint: e, RateRequests: 20}
}

func TestRateLimit(t *testing.T) {
	// No limit seen is a low finding; the request goes as configured.
	var calls []rateCall
	o := run(t, newScan(t, rateInputs(t), Deps{RateLimitCheck: rateLimit(ratelimit.Result{Requests: 20, Baseline: 200}, nil, &calls)}, ratelimit.ID))
	if o.err != nil || len(calls) != 1 || !strings.Contains(o.out, "rate-limit           siegekit 0.0.0-dev: up to 20 requests GET http://localhost:3000/rest/products/search?q=apple, one per second, stopping at the first sign of a limit") {
		t.Fatalf("%v, %d checks\n%s", o.err, len(calls), o.out)
	}
	if c := calls[0]; c.cfg.ReadOnly || c.cfg.VerifyTLS || c.n != 20 || c.e.Path != "/rest/products/search?q=apple" || c.e.Method != "GET" {
		t.Errorf("call %+v", c)
	}
	p := o.get(t, ratelimit.ID)
	if p.Status() != report.Ran || p.Requests() != 20 || p.Findings() != 1 || p.Input() != "GET http://localhost:3000/rest/products/search?q=apple" || p.Result() != "no limit seen in 20 requests, all answered 200 with no rate-limit header" {
		t.Errorf("plugin %+v", p)
	}
	if len(o.fs) != 1 || o.fs[0].RuleID != "rate-not-limited" || o.fs[0].Severity != findings.Low || o.fs[0].Location.URI != "http://localhost:3000/rest/products/search" || o.fs[0].CWEs[0] != "CWE-770" {
		t.Errorf("findings %+v", o.fs)
	}

	// A limit seen is a result, not a finding.
	calls = nil
	o = run(t, newScan(t, rateInputs(t), Deps{RateLimitCheck: rateLimit(ratelimit.Result{Requests: 1, Limited: true, Signal: "answered with a X-Ratelimit-Limit header, already at the first request"}, nil, &calls)}, ratelimit.ID))
	if p := o.get(t, ratelimit.ID); p.Status() != report.Ran || p.Findings() != 0 || !strings.HasPrefix(p.Result(), "limit seen after 1 of 20 requests: ") {
		t.Errorf("limited: %+v", p)
	}
	// A failed check fails.
	o = run(t, newScan(t, rateInputs(t), Deps{RateLimitCheck: rateLimit(ratelimit.Result{}, errors.New("the URL answered 404 to a GET"), &calls)}, ratelimit.ID))
	if p := o.get(t, ratelimit.ID); p.Status() != report.Failed {
		t.Errorf("failed check: %+v", p)
	}

	// Deployed target: GET up to 20 requests runs read-only with VerifyTLS (ADR 0108).
	calls = nil
	depURL := mustURL(t, "https://shop.example/")
	depGET, err := ratelimit.Parse("https://shop.example/search?q=a", "", depURL)
	if err != nil {
		t.Fatal(err)
	}
	o = run(t, newScan(t, Inputs{Target: depURL, Mode: target.Deployed, RateEndpoint: depGET, RateRequests: 20}, Deps{RateLimitCheck: rateLimit(ratelimit.Result{Requests: 20, Baseline: 200}, nil, &calls)}, ratelimit.ID))
	if o.err != nil || len(calls) != 1 || !calls[0].cfg.ReadOnly || !calls[0].cfg.VerifyTLS || calls[0].n != 20 {
		t.Errorf("deployed GET rate-limit: err=%v calls=%+v\n%s", o.err, calls, o.out)
	}
	if p := o.get(t, ratelimit.ID); p.Status() != report.Ran || p.Requests() != 20 {
		t.Errorf("deployed GET plugin %+v", p)
	}

	// macOS (darwin) runs rate-limit (ADR 0119).
	calls = nil
	din := rateInputs(t)
	din.HostOS = "darwin"
	o = run(t, newScan(t, din, Deps{RateLimitCheck: rateLimit(ratelimit.Result{Requests: 20, Baseline: 200}, nil, &calls)}, ratelimit.ID))
	if len(calls) != 1 || o.get(t, ratelimit.ID).Status() != report.Ran {
		t.Errorf("darwin rate-limit: calls=%d %+v", len(calls), o.get(t, ratelimit.ID))
	}

	// Nothing is sent: --profile quick leaves it out, unsupported OS fails it, and a
	// deployed target skips POST or >20 requests (ADR 0108).
	for _, c := range []struct {
		name   string
		in     func(*Inputs)
		status report.Status
		want   string
	}{
		{"quick", func(in *Inputs) { in.Profile = "quick" }, report.Skipped, "rate-limit           not run - not run with --profile quick"},
		{"windows", func(in *Inputs) { in.HostOS = "windows" }, report.Failed, "rate-limit           not run - active tests run only on Linux and macOS (ADR 0119)"},
		{"deployed POST", func(in *Inputs) {
			in.Mode, in.Target = target.Deployed, depURL
			in.RateEndpoint, _ = ratelimit.Parse("https://shop.example/search", `{"q":"a"}`, depURL)
		}, report.Skipped, "rate-limit           not run - POST rate-limit requests can change data"},
		{"deployed >20", func(in *Inputs) {
			in.Mode, in.Target = target.Deployed, depURL
			in.RateEndpoint = depGET
			in.RateRequests = 25
		}, report.Skipped, "rate-limit           not run - deployed targets allow at most 20"},
	} {
		calls = nil
		in := rateInputs(t)
		c.in(&in)
		o := run(t, newScan(t, in, Deps{RateLimitCheck: rateLimit(ratelimit.Result{}, nil, &calls)}, ratelimit.ID))
		if p := o.get(t, ratelimit.ID); len(calls) != 0 || p.Status() != c.status || p.Requests() != 0 || !strings.Contains(o.out, c.want) {
			t.Errorf("%s: %d checks %+v\n%s", c.name, len(calls), p, o.out)
		}
	}
}

// pageInputs are the three pages from flags, as the CLI parses them.
func pageInputs(t *testing.T) Inputs {
	t.Helper()
	u := mustURL(t, site)
	in := Inputs{Pages: map[ratelimit.Page]*ratelimit.Endpoint{}}
	for p, f := range map[ratelimit.Page][2]string{
		ratelimit.Reset:  {"http://localhost:3000/rest/user/reset-password", `{"email":"tester@shop.test","answer":"{wrong}"}`},
		ratelimit.SignUp: {"http://localhost:3000/api/Users", `{"email":"{new}@example.com","password":"p"}`},
		ratelimit.Code:   {"http://localhost:3000/rest/2fa/verify", `{"tmpToken":"t","totpToken":"{wrong}"}`},
	} {
		e, err := ratelimit.ParsePage(p, f[0], f[1], u)
		if err != nil {
			t.Fatal(err)
		}
		in.Pages[p] = e
	}
	return in
}

var pageIDs = []string{"reset-limit", "signup-limit", "code-limit"}

func TestPages(t *testing.T) {
	// Pages from flags: the plan names each, and each is sent as given.
	var calls []rateCall
	o := run(t, newScan(t, pageInputs(t), Deps{RateLimitCheck: rateLimit(ratelimit.Result{Requests: 20, Baseline: 201, Accepted: 20, Reached: "an answer (answered 201) differed from the page's own answer to a GET (answered 401)"}, nil, &calls)}, pageIDs...))
	for _, want := range []string{
		"reset-limit          siegekit 0.0.0-dev: up to 20 requests POST http://localhost:3000/rest/user/reset-password (from --reset-url), with wrong answers, one per second",
		"signup-limit         siegekit 0.0.0-dev: up to 20 requests POST http://localhost:3000/api/Users (from --signup-url), each with a new user name (siegekit-new-...)",
		"code-limit           siegekit 0.0.0-dev: up to 20 requests POST http://localhost:3000/rest/2fa/verify (from --code-url), with wrong codes",
	} {
		if !strings.Contains(o.out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	if o.err != nil || len(calls) != 3 {
		t.Fatalf("%v, %d checks\n%s", o.err, len(calls), o.out)
	}
	for i, p := range ratelimit.Pages {
		if c := calls[i]; c.e.Page != p || c.n != ratelimit.DefaultRequests || c.cfg.ReadOnly || c.e.From != p.Flag() {
			t.Errorf("call %d %+v", i, c)
		}
	}
	if p := o.get(t, "signup-limit"); p.Status() != report.Ran || p.Input() != "POST http://localhost:3000/api/Users (from --signup-url)" ||
		p.Result() != "no limit seen in 20 requests, all answered 201 with no rate-limit header; 20 answered below 400, so up to 20 accounts may have been made, named siegekit-new-..." {
		t.Errorf("sign-up %+v", p)
	}
	if p := o.get(t, "reset-limit"); !strings.HasSuffix(p.Result(), "so the app may have sent up to 20 emails or texts") {
		t.Errorf("reset %+v", p)
	}
	rules := map[string]findings.Severity{}
	for _, f := range o.fs {
		rules[f.RuleID] = f.Severity
	}
	if rules["reset-not-limited"] != findings.Low || rules["signup-not-limited"] != findings.Low || rules["code-not-limited"] != findings.Medium {
		t.Errorf("findings %v", rules)
	}

	// Pages from a HAR file: the input names the recording, and a recorded
	// page that cannot be tested says why.
	har, err := ratelimit.PagesFromHAR([]byte(`{"log":{"entries":[
		{"request":{"method":"POST","url":"http://localhost:3000/rest/user/reset-password","headers":[],"postData":{"mimeType":"application/json","text":"{\"email\":\"a@shop.test\",\"answer\":\"blue\"}"}}},
		{"request":{"method":"POST","url":"http://localhost:3000/register","headers":[],"postData":{"mimeType":"application/json","text":"{\"password\":\"p\"}"}}}
	]}}`), mustURL(t, site), "a.har")
	if err != nil {
		t.Fatal(err)
	}
	in := Inputs{HAR: filepath.Join(t.TempDir(), "a.har"), HARPages: har, Pages: map[ratelimit.Page]*ratelimit.Endpoint{}}
	for p, e := range har.Pages {
		in.Pages[p] = e // the CLI's merge: a flag wins over the recording
	}
	calls = nil
	o = run(t, newScan(t, in, Deps{RateLimitCheck: rateLimit(ratelimit.Result{Requests: 1, Limited: true, Signal: "answered 429, already at the first request"}, nil, &calls)}, "reset-limit", "signup-limit"))
	if len(calls) != 1 || calls[0].e.From != "a.har" {
		t.Fatalf("%d checks\n%s", len(calls), o.out)
	}
	if p := o.get(t, "reset-limit"); p.Input() != "POST http://localhost:3000/rest/user/reset-password (recorded in a.har)" || p.Findings() != 0 {
		t.Errorf("reset %+v", p)
	}
	if p := o.get(t, "signup-limit"); p.Status() != report.Skipped || p.Cause() != report.CauseNoInput ||
		!strings.Contains(p.Reason(), "the sign-up page recorded in a.har cannot be tested (POST http://localhost:3000/register: no field of its body holds a user name or an email address") {
		t.Errorf("sign-up %+v", p)
	}

	// Pages given as their forms (ADR 0069): the plan and the report name
	// the form, and the report counts the page reads.
	u := mustURL(t, site)
	signup, err := ratelimit.ParsePageForm(ratelimit.SignUp, "http://localhost:3000/signup", "email={new}@example.com&password=p", u)
	if err != nil {
		t.Fatal(err)
	}
	reset, err := ratelimit.ParsePageForm(ratelimit.Reset, "http://localhost:3000/forgot", "email=tester@shop.test", u)
	if err != nil {
		t.Fatal(err)
	}
	calls = nil
	forms := rateLimit(ratelimit.Result{Requests: 11, Accepted: 11, Limited: true,
		Signal: "redirected to /signup?error=too-many-attempts instead of /signup?notice=check-email", Form: `sent to http://localhost:3000/signup as multipart/form-data, button "Sign up"`}, nil, &calls)
	o = run(t, newScan(t, Inputs{Pages: map[ratelimit.Page]*ratelimit.Endpoint{ratelimit.SignUp: signup, ratelimit.Reset: reset}}, Deps{RateLimitCheck: func(ctx context.Context, sess *egress.Session, e *ratelimit.Endpoint, n int) (ratelimit.Result, error) {
		sendOn(sess, 22) // the form page reads and the redirects followed
		return forms(ctx, sess, e, n)
	}}, "reset-limit", "signup-limit"))
	if len(calls) != 2 || !calls[0].e.Form || calls[0].e.From != "--reset-page" || calls[1].e.From != "--signup-page" ||
		!strings.Contains(o.out, "signup-limit         siegekit 0.0.0-dev: up to 20 requests POST of the form on http://localhost:3000/signup (from --signup-page), each with a new user name") {
		t.Fatalf("pages: %d checks\n%s", len(calls), o.out)
	}
	if p := o.get(t, "signup-limit"); p.Requests() != 33 || p.Findings() != 0 ||
		p.Input() != `POST of the form on http://localhost:3000/signup (from --signup-page), sent to http://localhost:3000/signup as multipart/form-data, button "Sign up"` {
		t.Errorf("pages: %+v", p)
	}

	// A failed page check still says what it may have made.
	o = run(t, newScan(t, pageInputs(t), Deps{RateLimitCheck: rateLimit(ratelimit.Result{Requests: 3, Accepted: 3}, errors.New("the URL answered 500 (a server error) after 2 request(s)"), &calls)}, pageIDs...))
	if p := o.get(t, "signup-limit"); p.Status() != report.Failed || !strings.HasSuffix(p.Reason(), "so up to 3 accounts may have been made, named siegekit-new-...") {
		t.Errorf("failed: %+v", p)
	}

	// --profile quick leaves them out; deployed targets never run them.
	calls = nil
	in = pageInputs(t)
	in.Profile = "quick"
	o = run(t, newScan(t, in, Deps{RateLimitCheck: rateLimit(ratelimit.Result{}, nil, &calls)}, pageIDs...))
	if len(calls) != 0 || !strings.Contains(o.out, "code-limit           not run - not run with --profile quick") {
		t.Errorf("quick:\n%s", o.out)
	}
	dep := mustURL(t, "https://shop.example/")
	e, err := ratelimit.ParsePage(ratelimit.Reset, "https://shop.example/reset", "email=a", dep)
	if err != nil {
		t.Fatal(err)
	}
	o = run(t, newScan(t, Inputs{Target: dep, Mode: target.Deployed, Pages: map[ratelimit.Page]*ratelimit.Endpoint{ratelimit.Reset: e}}, Deps{RateLimitCheck: rateLimit(ratelimit.Result{}, nil, &calls)}, "reset-limit"))
	if len(calls) != 0 || !strings.Contains(o.out, "reset-limit          not run - runs only on local targets") {
		t.Errorf("deployed: %d checks\n%s", len(calls), o.out)
	}
}

func loginInputs(t *testing.T) Inputs {
	t.Helper()
	l, err := login.Parse("http://localhost:3000/rest/user/login", "tester", `{"email":"{user}","password":"{password}"}`, mustURL(t, site))
	if err != nil {
		t.Fatal(err)
	}
	return Inputs{Login: l, LoginAttempts: 20, LoginPassword: "right-password"}
}

func loginFake(res login.Result, err error) func(context.Context, *egress.Session, *login.Login, int, string) (login.Result, error) {
	return func(context.Context, *egress.Session, *login.Login, int, string) (login.Result, error) {
		return res, err
	}
}

// spray returns a fake spraying check that counts its calls and checks
// what it was given.
func spray(t *testing.T, res login.Result, n *int) func(context.Context, *egress.Session, *login.Login, int, login.Result) (login.Result, error) {
	return func(_ context.Context, sess *egress.Session, l *login.Login, attempts int, _ login.Result) (login.Result, error) {
		cfg := sess.Config()
		*n++
		if cfg.ReadOnly || l.Path != "/rest/user/login" || attempts != 20 {
			t.Errorf("spray %+v %+v %d", cfg, l, attempts)
		}
		return res, nil
	}
}

func TestSpray(t *testing.T) {
	// After a limit on one account: spraying runs, and no limit across
	// invented names is a medium finding.
	n := 0
	o := run(t, newScan(t, loginInputs(t), Deps{LoginCheck: loginFake(login.Result{Attempts: 3, Limited: true, Signal: "answered 423"}, nil), SprayCheck: spray(t, login.Result{Attempts: 20, Baseline: 401}, &n)}, login.ID, login.SprayID))
	if p := o.get(t, login.SprayID); o.err != nil || n != 1 || len(o.ids) != 2 || o.ids[1] != login.SprayID || p.Status() != report.Ran ||
		p.Input() != "POST http://localhost:3000/rest/user/login as siegekit-nobody-1 and on" ||
		!strings.Contains(o.out, "login-spray          siegekit 0.0.0-dev: only if login-throttle sees a limit, 20 logins for invented user names (siegekit-nobody-1 and on)") {
		t.Fatalf("%v, %d sprays %v %+v\n%s", o.err, n, o.ids, p, o.out)
	}
	if len(o.fs) != 1 || o.fs[0].RuleID != "spray-not-limited" || o.fs[0].Severity != findings.Medium {
		t.Errorf("findings %+v", o.fs)
	}
	for _, c := range []struct {
		name   string
		in     Inputs
		res    login.Result
		err    error
		ids    []string
		status report.Status
		want   string
	}{
		// No limit on one account: nothing to add.
		{"no limit", loginInputs(t), login.Result{Attempts: 20, Baseline: 401}, nil, []string{login.ID, login.SprayID}, report.Skipped, "login-throttle saw no limit on one account"},
		// login-throttle failed: not known.
		{"login failed", loginInputs(t), login.Result{}, errors.New("the login URL answered 404 to a POST"), []string{login.ID, login.SprayID}, report.Skipped, "login-throttle did not finish"},
		// Without a login, or without login-throttle, it cannot run.
		{"no login", Inputs{}, login.Result{}, nil, []string{login.ID, login.SprayID}, report.Skipped, "no login was given"},
		{"alone", loginInputs(t), login.Result{}, nil, []string{login.SprayID}, report.Skipped, "login-throttle does not run"},
	} {
		n := 0
		d := Deps{LoginCheck: loginFake(c.res, c.err), SprayCheck: spray(t, login.Result{}, &n)}
		if c.in.Login == nil || len(c.ids) == 1 {
			d.LoginCheck = nil // not called
		}
		o := run(t, newScan(t, c.in, d, c.ids...))
		p := o.get(t, login.SprayID)
		if n != 0 || p.Status() != c.status || !strings.Contains(p.Reason(), c.want) {
			t.Errorf("%s: %d sprays %+v", c.name, n, p)
		}
		if c.name == "no limit" && p.Cause() != report.CauseNoInput {
			t.Errorf("no limit: cause %q", p.Cause())
		}
	}
}

func TestLogin(t *testing.T) {
	// A local run: POST allowed, and a login without a limit is a medium
	// finding.
	var cfgs []egress.Config
	check := func(res login.Result, n int, err error) func(context.Context, *egress.Session, *login.Login, int, string) (login.Result, error) {
		return func(_ context.Context, sess *egress.Session, l *login.Login, attempts int, right string) (login.Result, error) {
			cfg := sess.Config()
			cfgs = append(cfgs, cfg)
			if l.User != "tester" || l.Path != "/rest/user/login" || attempts != 20 || right != "right-password" {
				t.Errorf("login check %+v, %d attempts", l, attempts)
			}
			sendOn(sess, n)
			return res, err
		}
	}
	o := run(t, newScan(t, loginInputs(t), Deps{LoginCheck: check(login.Result{Attempts: 20, Baseline: 401, Right: "answered 200"}, 8, nil)}, login.ID))
	if o.err != nil || len(cfgs) != 1 || cfgs[0].ReadOnly ||
		!strings.Contains(o.out, `login-throttle       siegekit 0.0.0-dev: 1 login for "tester" with its password from SIEGEKIT_LOGIN_PASSWORD, then 20 with a random wrong password, POST http://localhost:3000/rest/user/login, one per second; the account may be locked`) {
		t.Fatalf("%v, %d checks\n%s", o.err, len(cfgs), o.out)
	}
	p := o.get(t, login.ID)
	if p.Status() != report.Ran || p.Requests() != 8 || p.Findings() != 1 || p.Input() != `POST http://localhost:3000/rest/user/login as "tester"` || p.Result() != "no limit seen in 20 attempts, all answered 401; the right password answered 200" {
		t.Errorf("plugin %+v", p)
	}
	if len(o.fs) != 1 || o.fs[0].RuleID != "login-not-limited" || o.fs[0].Severity != findings.Medium || o.fs[0].Location.URI != "http://localhost:3000/rest/user/login" {
		t.Errorf("findings %+v", o.fs)
	}

	// A limit seen is a result, not a finding; a failed check fails.
	o = run(t, newScan(t, loginInputs(t), Deps{LoginCheck: check(login.Result{Attempts: 4, Limited: true, Signal: "answered 429", Baseline: 401}, 0, nil)}, login.ID))
	if p := o.get(t, login.ID); p.Status() != report.Ran || p.Findings() != 0 || p.Result() != "limited after 4 of 20 attempts: answered 429" {
		t.Errorf("limited: %+v", p)
	}
	o = run(t, newScan(t, loginInputs(t), Deps{LoginCheck: check(login.Result{}, 0, errors.New("the login URL answered 404 to a POST; check --login-url"))}, login.ID))
	if p := o.get(t, login.ID); p.Status() != report.Failed {
		t.Errorf("failed check: %+v", p)
	}

	// Deployed HTTPS with <=20 attempts runs login-throttle (ReadOnly=false, VerifyTLS=true)
	// while login-spray stays local-only (ADR 0108).
	cfgs = nil
	depURL := mustURL(t, "https://shop.example/")
	depLogin, err := login.Parse("https://shop.example/rest/user/login", "tester", "u={user}&p={password}", depURL)
	if err != nil {
		t.Fatal(err)
	}
	depIn := Inputs{Target: depURL, Mode: target.Deployed, Login: depLogin, LoginAttempts: 20, LoginPassword: "right-password"}
	o = run(t, newScan(t, depIn, Deps{LoginCheck: check(login.Result{Attempts: 4, Limited: true, Signal: "answered 429", Baseline: 401}, 5, nil)}, login.ID, login.SprayID))
	if o.err != nil || len(cfgs) != 1 || cfgs[0].ReadOnly || !cfgs[0].VerifyTLS {
		t.Errorf("deployed login-throttle: err=%v cfgs=%+v\n%s", o.err, cfgs, o.out)
	}
	if p := o.get(t, login.ID); p.Status() != report.Ran || p.Requests() != 5 {
		t.Errorf("deployed login-throttle plugin: %+v", p)
	}
	if p := o.get(t, login.SprayID); p.Status() != report.Skipped || p.Cause() != report.CauseTargetMode || !strings.Contains(p.Reason(), "ADR 0108") {
		t.Errorf("deployed login-spray plugin: %+v", p)
	}

	// Nothing is sent: --profile quick, deployed over plain http, deployed >20
	// attempts, and no password (ADR 0062, ADR 0108).
	for _, c := range []struct {
		name  string
		in    func(*Inputs)
		cause report.Cause
		want  string
	}{
		{"quick", func(in *Inputs) { in.Profile = "quick" }, report.CauseProfile, "not run with --profile quick"},
		{"deployed http", func(in *Inputs) {
			in.Mode, in.Target = target.Deployed, mustURL(t, "http://shop.example/")
			in.Login, _ = login.Parse("http://shop.example/rest/user/login", "tester", "u={user}&p={password}", in.Target)
		}, report.CauseTargetMode, "only over https"},
		{"deployed >20", func(in *Inputs) {
			in.Mode, in.Target = target.Deployed, depURL
			in.Login = depLogin
			in.LoginAttempts = 21
		}, report.CauseTargetMode, "at most 20"},
		{"no password", func(in *Inputs) { in.LoginPassword = "" }, report.CauseNoInput, "set SIEGEKIT_LOGIN_PASSWORD"},
	} {
		cfgs = nil
		in := loginInputs(t)
		c.in(&in)
		o := run(t, newScan(t, in, Deps{LoginCheck: check(login.Result{}, 0, nil)}, login.ID))
		if p := o.get(t, login.ID); len(cfgs) != 0 || p.Status() != report.Skipped || p.Cause() != c.cause || p.Requests() != 0 || !strings.Contains(p.Reason(), c.want) {
			t.Errorf("%s: %d checks %+v", c.name, len(cfgs), p)
		}
	}

	// A login page: the form on it (ADR 0069).
	l, err := login.ParsePage("http://localhost:3000/login", "tester", "email={user}&password={password}", mustURL(t, site))
	if err != nil {
		t.Fatal(err)
	}
	in := loginInputs(t)
	in.Login = l
	o = run(t, newScan(t, in, Deps{LoginCheck: func(_ context.Context, sess *egress.Session, _ *login.Login, _ int, _ string) (login.Result, error) {
		sendOn(sess, 16)
		return login.Result{Attempts: 20, Baseline: 303, Redirect: "/error", Right: "answered 303 to /", URL: "http://localhost:3000/login", Form: `multipart/form-data, button "Log in"`}, nil
	}}, login.ID))
	if p := o.get(t, login.ID); p.Requests() != 16 ||
		p.Input() != `the form on http://localhost:3000/login (POST http://localhost:3000/login, multipart/form-data, button "Log in") as "tester"` ||
		!strings.Contains(o.out, "then 20 with a random wrong password, the form on http://localhost:3000/login, one per second") {
		t.Errorf("login page: %+v\n%s", p, o.out)
	}
}

// TestRateLimitTooLargeIsGap: rate-limit lists the answers whose text it
// could not read (ADR 0087).
func TestRateLimitTooLargeIsGap(t *testing.T) {
	var calls []rateCall
	s := newScan(t, rateInputs(t), Deps{RateLimitCheck: rateLimit(ratelimit.Result{Requests: 20, Baseline: 200, TooLarge: []string{"/search"}}, nil, &calls)}, ratelimit.ID)
	o := run(t, s)
	want := []report.Gap{{Cause: report.GapTooLarge, Path: "/search", Detail: "an answer over 2 MiB: its status was read, not its text, so a limit message in it was not seen"}}
	if p := o.get(t, ratelimit.ID); len(calls) != 1 || !slices.Equal(p.Gaps(), want) {
		t.Errorf("gaps %+v\n%s", p.Gaps(), o.out)
	}
}

func TestCodePageWithSession(t *testing.T) {
	u := mustURL(t, site)
	// No-input skip reason names --code-page alongside --code-url.
	o := run(t, newScan(t, Inputs{}, Deps{}, ratelimit.CodeID))
	if p := o.get(t, ratelimit.CodeID); p.Status() != report.Skipped || !strings.Contains(p.Reason(), "pass --code-url (or --code-page) and --code-body") {
		t.Errorf("no input reason: %+v", p)
	}

	codePage, err := ratelimit.ParsePageForm(ratelimit.Code, "http://localhost:3000/2fa", "code={wrong}", u)
	if err != nil {
		t.Fatal(err)
	}
	const secretCookie = "aal1=super-secret-2fa-cookie"
	in := Inputs{
		Pages:       map[ratelimit.Page]*ratelimit.Endpoint{ratelimit.Code: codePage},
		CodeSession: http.Header{"Cookie": {secretCookie}},
	}
	var calls []rateCall
	s := newScan(t, in, Deps{RateLimitCheck: rateLimit(ratelimit.Result{
		Requests: 20, Baseline: 303, Accepted: 20,
		Form: `sent to http://localhost:3000/2fa as multipart/form-data, button "Verify"`,
	}, nil, &calls)}, ratelimit.CodeID)
	s.Prepare(t.Context(), nil)
	needs := s.Needs(ratelimit.CodeID)
	if len(needs) != 1 || needs[0].Kind != ChangesData || !strings.Contains(needs[0].Text, ratelimit.CodeSessionEnv) || strings.Contains(needs[0].Text, secretCookie) {
		t.Fatalf("needs = %+v", needs)
	}
	// namedPages omits an authenticated --code-page so served-secrets does not
	// send an unauthenticated GET to an auth-gated 2FA form.
	if got := s.namedPages(); len(got) != 0 {
		t.Errorf("namedPages with CodeSession = %v, want empty", got)
	}
	// Without CodeSession, an unauthenticated --code-page is included.
	sNoSess := newScan(t, Inputs{Pages: map[ratelimit.Page]*ratelimit.Endpoint{ratelimit.Code: codePage}}, Deps{}, ratelimit.CodeID)
	if got := sNoSess.namedPages(); !slices.Equal(got, []string{"http://localhost:3000/2fa"}) {
		t.Errorf("namedPages without CodeSession = %v, want [http://localhost:3000/2fa]", got)
	}

	o = run(t, s)
	if o.err != nil || len(calls) != 1 {
		t.Fatalf("run: %v, %d calls\n%s", o.err, len(calls), o.out)
	}
	if calls[0].e.Session.Get("Cookie") != secretCookie {
		t.Errorf("Endpoint.Session = %v, want Cookie %q", calls[0].e.Session, secretCookie)
	}
	if codePage.Session != nil {
		t.Errorf("original codePage.Session was mutated: %v", codePage.Session)
	}
	if !strings.Contains(o.out, ratelimit.CodeSessionEnv) || strings.Contains(o.out, secretCookie) {
		t.Errorf("plan output should name %s and hide value:\n%s", ratelimit.CodeSessionEnv, o.out)
	}
	if p := o.get(t, ratelimit.CodeID); p.Status() != report.Ran || !strings.Contains(p.Input(), ratelimit.CodeSessionEnv) || strings.Contains(p.Input(), secretCookie) {
		t.Errorf("plugin = %+v", p)
	}
}
