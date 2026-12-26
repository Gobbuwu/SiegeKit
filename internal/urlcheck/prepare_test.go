package urlcheck

import (
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/backend"
	"github.com/Gobbuwu/SiegeKit/internal/login"
	"github.com/Gobbuwu/SiegeKit/internal/ratelimit"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/served"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

// TestNeeds checks what each check asks the person before it runs: the
// checks that can change data or lock an account say so, and the replay
// needs test accounts (ADR 0010, ADR 0035, ADR 0036, ADR 0055).
func TestNeeds(t *testing.T) {
	post, err := ratelimit.Parse("http://localhost:3000/api/ask", `{"q":"hi"}`, mustURL(t, site))
	if err != nil {
		t.Fatal(err)
	}
	pages := pageInputs(t)
	depURL := mustURL(t, "https://shop.example/")
	depLogin, err := login.Parse("https://shop.example/rest/user/login", "tester", `{"email":"{user}","password":"{password}"}`, depURL)
	if err != nil {
		t.Fatal(err)
	}
	depLoginIn := Inputs{Target: depURL, Mode: target.Deployed, Login: depLogin, LoginAttempts: 20, LoginPassword: "right-password"}
	depLoginPage, err := login.ParsePage("https://shop.example/login", "tester", "email={user}&password={password}", depURL)
	if err != nil {
		t.Fatal(err)
	}
	depLoginPageIn := Inputs{Target: depURL, Mode: target.Deployed, Login: depLoginPage, LoginAttempts: 20, LoginPassword: "right-password"}
	depRateGET, err := ratelimit.Parse("https://shop.example/search?q=apple", "", depURL)
	if err != nil {
		t.Fatal(err)
	}
	depRateIn := Inputs{Target: depURL, Mode: target.Deployed, RateEndpoint: depRateGET, RateRequests: 20}
	for _, c := range []struct {
		id     string
		in     Inputs
		also   []string
		kind   NeedKind
		phrase string
		want   string // "" for no need
	}{
		{login.ID, loginInputs(t), nil, ChangesData, "", `login-throttle can lock the test account "tester".`},
		{login.ID, depLoginIn, nil, WriteList, login.DeployedPhrase, `login-throttle sends 1 login with the password from SIEGEKIT_LOGIN_PASSWORD and up to 20 wrong-password logins for "tester" (POST https://shop.example/rest/user/login)`},
		{login.ID, depLoginPageIn, nil, WriteList, login.DeployedPhrase, `login-throttle sends 1 login with the password from SIEGEKIT_LOGIN_PASSWORD and up to 20 wrong-password logins for "tester" (the form on https://shop.example/login)`},
		{login.SprayID, loginInputs(t), []string{login.ID}, ChangesData, "", "login-spray may send up to 20 logins for invented user names."},
		{ratelimit.ID, Inputs{RateEndpoint: post, RateRequests: 20}, nil, ChangesData, "", "rate-limit sends up to 20 POST requests to http://localhost:3000/api/ask, which can change data."},
		{ratelimit.ID, rateInputs(t), nil, 0, "", ""},
		{ratelimit.ID, depRateIn, nil, 0, "", ""},
		{"reset-limit", pages, nil, ChangesData, "", "reset-limit sends up to 20 password-reset requests to http://localhost:3000/rest/user/reset-password, so the app may send up to 20 emails or texts"},
		{"signup-limit", pages, nil, ChangesData, "", "signup-limit creates up to 20 accounts at http://localhost:3000/api/Users and may send up to 20 emails or texts."},
		{"code-limit", pages, nil, ChangesData, "", "code-limit sends up to 20 wrong codes to http://localhost:3000/rest/2fa/verify."},
		{authz.ID, basketInputs(t), nil, TestAccounts, "", "access-control replays requests"},
	} {
		s := newScan(t, c.in, Deps{}, append(c.also, c.id)...)
		s.Prepare(t.Context(), nil)
		needs := s.Needs(c.id)
		if c.want == "" && len(needs) != 0 || c.want != "" && (len(needs) != 1 || needs[0].Kind != c.kind || needs[0].Phrase != c.phrase || !strings.Contains(needs[0].Text, c.want)) {
			t.Errorf("%s: %+v", c.id, needs)
		}
	}
}

// TestSkips checks why a check does not run: an input it needs is missing,
// the target mode or the profile leaves it out, a tool it uses cannot run,
// or the person did not confirm it.
func TestSkips(t *testing.T) {
	deployed := func(in Inputs) Inputs { in.Mode = target.Deployed; return in }
	quick := func(in Inputs) Inputs { in.Profile = "quick"; return in }
	depURL := mustURL(t, "https://shop.example/")
	depHTTP := mustURL(t, "http://shop.example/")
	depLoginHTTPS, _ := login.Parse("https://shop.example/rest/user/login", "tester", "u={user}&p={password}", depURL)
	depLoginHTTP, _ := login.Parse("http://shop.example/rest/user/login", "tester", "u={user}&p={password}", depHTTP)
	depRateGET, _ := ratelimit.Parse("https://shop.example/search?q=a", "", depURL)
	depRatePOST, _ := ratelimit.Parse("https://shop.example/search", `{"q":"a"}`, depURL)
	depPages := pageInputs(t)
	depPages.Target, depPages.Mode = depURL, target.Deployed
	for _, c := range []struct {
		id    string
		in    Inputs
		cause report.Cause
		want  string
	}{
		{authz.ID, Inputs{}, report.CauseNoInput, "no HAR file was given"},
		{backend.ID, Inputs{}, report.CauseNoInput, "no backend URL was given"},
		{ratelimit.ID, Inputs{}, report.CauseNoInput, "no URL was given: pass --rate-limit-url"},
		{ratelimit.ID, quick(rateInputs(t)), report.CauseProfile, "not run with --profile quick"},
		{ratelimit.ID, Inputs{Target: depURL, Mode: target.Deployed, RateEndpoint: depRatePOST, RateRequests: 20}, report.CauseTargetMode, "POST rate-limit requests can change data"},
		{ratelimit.ID, Inputs{Target: depURL, Mode: target.Deployed, RateEndpoint: depRateGET, RateRequests: 21}, report.CauseTargetMode, "at most 20"},
		{login.ID, Inputs{Target: depHTTP, Mode: target.Deployed, Login: depLoginHTTP, LoginAttempts: 20, LoginPassword: "pw"}, report.CauseTargetMode, "only over https"},
		{login.ID, Inputs{Target: depURL, Mode: target.Deployed, Login: depLoginHTTPS, LoginAttempts: 21, LoginPassword: "pw"}, report.CauseTargetMode, "at most 20"},
		{login.SprayID, deployed(loginInputs(t)), report.CauseTargetMode, "ADR 0108"},
		{login.SprayID, quick(loginInputs(t)), report.CauseProfile, "not run with --profile quick"},
		{ratelimit.ResetID, depPages, report.CauseTargetMode, "ADR 0108"},
		{ratelimit.SignUpID, depPages, report.CauseTargetMode, "ADR 0108"},
		{ratelimit.CodeID, depPages, report.CauseTargetMode, "ADR 0108"},
		{authz.WriteID, deployed(func() Inputs { in := writesInputs(t); in.ReplayWrites = true; return in }()), report.CauseTargetMode, "changes data, so it runs only on local targets"},
	} {
		o := run(t, newScan(t, c.in, Deps{}, c.id))
		if p := o.get(t, c.id); p.Status() != report.Skipped || p.Cause() != c.cause || !strings.Contains(p.Reason(), c.want) {
			t.Errorf("%s: %+v", c.id, p)
		}
	}

	// Deployed login-throttle with nil Target fails closed as CauseTargetMode.
	nilTargetScan := newScan(t, Inputs{Mode: target.Deployed, Login: depLoginHTTPS, LoginAttempts: 20, LoginPassword: "pw"}, Deps{}, login.ID)
	nilTargetScan.Target = nil
	if p := run(t, nilTargetScan).get(t, login.ID); p.Status() != report.Skipped || p.Cause() != report.CauseTargetMode || !strings.Contains(p.Reason(), "only over https") {
		t.Errorf("deployed nil target: %+v", p)
	}

	// A tool that cannot run, and a check the person did not confirm.
	s := newScan(t, Inputs{}, Deps{}, served.ID, ratelimit.ID)
	gitleaks(t, s, noLeaks)
	s.Prepare(t.Context(), map[string]report.Unavailable{served.ID: report.Skip(report.CauseNoInput, "gitleaks is not installed")})
	s.Refuse(ratelimit.ID, `not confirmed: "yes" was not typed`)
	rs, _, err := s.Run(t.Context(), &strings.Builder{})
	if err != nil || len(rs) != 2 || rs[0].Cause() != report.CauseNotConfirmed || rs[1].Reason() != "gitleaks is not installed" {
		t.Errorf("%v %+v", err, rs)
	}
}

// TestCatalog checks what the module tells the CLI about its checks.
func TestCatalog(t *testing.T) {
	var ids []string
	for _, c := range Selectable() {
		ids = append(ids, c.ID)
		if !slices.Equal(c.Targets, []string{"url"}) {
			t.Errorf("%s targets %v", c.ID, c.Targets)
		}
	}
	if len(ids) != len(Checks()) || len(NotTested()) == 0 || !slices.Contains(QuickLeavesOut(), ratelimit.ID) || slices.Contains(QuickLeavesOut(), authz.ID) {
		t.Errorf("selectable %v, quick leaves out %v", ids, QuickLeavesOut())
	}
	s := newScan(t, Inputs{Profile: "quick"}, Deps{}, ratelimit.ID, authz.ID, served.ID)
	if got := s.QuickSkipped([]string{authz.ID, ratelimit.ID}); got != ratelimit.ID {
		t.Errorf("quick skipped %q", got)
	}
	if got := s.QuickSkipped([]string{authz.ID}); got != "" {
		t.Errorf("quick skipped %q", got)
	}
	gitleaks(t, s, noLeaks)
	if tools := s.Tools(); len(tools) != 1 || tools[served.ID] != s.Gitleaks {
		t.Errorf("tools %v", tools)
	}
	s.HostOS = "darwin" // active URL checks run on Linux and macOS (ADR 0119)
	if tools := s.Tools(); len(tools) != 1 || tools[served.ID] != s.Gitleaks {
		t.Errorf("tools on macOS %v", tools)
	}
	s.HostOS = "windows"
	if tools := s.Tools(); len(tools) != 0 {
		t.Errorf("tools on windows %v", tools)
	}
}
