package urlcheck

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/login"
	"github.com/Gobbuwu/SiegeKit/internal/mailcatcher"
	"github.com/Gobbuwu/SiegeKit/internal/ratelimit"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
)

// The throttle checks: login-throttle, login-spray, rate-limit and the
// reset, sign-up and code pages. Each runs only with its input and sends many
// requests, so --profile quick leaves it out. On deployed targets only capped
// (<= 20) HTTPS login-throttle (with typed confirmation) and capped (<= 20)
// GET rate-limit run; the other checks stay local-only (ADR 0108).

// localOnly is why a data-changing or multi-account throttle check does not
// run on a deployed target.
const localOnly = "runs only on local targets: data-changing and multi-account checks do not run on deployed targets (ADR 0108)"

// throttleSession is a throttle check's session on the target: writes
// are allowed on local targets only (GET rate-limit stays ReadOnly on deployed).
func (s *Scan) throttleSession() *egress.Session {
	c := s.config()
	c.ReadOnly = s.deployed()
	return s.newSession(c)
}

// loginSession is login-throttle's session on the target: it sends POST logins
// (and GETs for --login-page and redirects) to the target's origin, allowed on
// deployed HTTPS targets up to login.DefaultAttempts after confirmation (ADR 0108).
func (s *Scan) loginSession() *egress.Session {
	c := s.config()
	c.ReadOnly = false
	return s.newSession(c)
}

var loginCheck = &Check{
	ID: login.ID, Name: login.Name, Family: login.Family, Attack: true, Watch: BeforeOnly,
	NotTested: "The login throttling check runs only with a login given by --login-url (or --login-page), --login-user, --login-body and SIEGEKIT_LOGIN_PASSWORD (up to 50 wrong-password attempts on local targets, at most 20 over https on deployed targets after confirmation); it does not see a limit set above the number of attempts it sends (20 by default), one per IP address, or one across many accounts.",
	unavailable: func(_ context.Context, s *Scan) (report.Unavailable, bool) {
		switch {
		case runner.ProfileSkip(true, s.Profile) != "":
			return report.Skip(report.CauseProfile, runner.ProfileSkip(true, s.Profile)), true
		case s.Login == nil:
			return report.Skip(report.CauseNoInput, "no login was given: pass --login-url (or --login-page), --login-user and --login-body to test whether failed logins are limited"), true
		case s.LoginPassword == "":
			return report.Skip(report.CauseNoInput, "no password was given: set "+login.PasswordEnv+" to the test account's password; one login with it first shows that the check's logins reach the app's login code (ADR 0062)"), true
		case s.deployed() && (s.Target == nil || s.Target.Scheme != "https"):
			return report.Skip(report.CauseTargetMode, "runs on deployed targets only over https so "+login.PasswordEnv+" is not sent unencrypted (ADR 0108)"), true
		case s.deployed() && s.LoginAttempts > login.DefaultAttempts:
			return report.Skip(report.CauseTargetMode, fmt.Sprintf("deployed targets allow at most %d wrong-password login attempts (ADR 0108)", login.DefaultAttempts)), true
		}
		return s.platform()
	},
	plan: func(s *Scan, w io.Writer) {
		fmt.Fprintf(w, "  %-20s siegekit %s: 1 login for %q with its password from %s, then %d with a random wrong password, %s, one per second; the account may be locked\n",
			login.ID, s.Version, s.Login.User, login.PasswordEnv, s.LoginAttempts, loginTarget(s.Login))
	},
	// The login check can lock the test account (ADR 0010, ADR 0108).
	needs: func(s *Scan) []Need {
		if s.deployed() {
			return []Need{{
				Kind:   WriteList,
				Phrase: login.DeployedPhrase,
				Text: fmt.Sprintf("%s sends 1 login with the password from %s and up to %d wrong-password logins for %q (%s), which can lock that account on this deployed target. Type %q to run %s: ",
					login.ID, login.PasswordEnv, s.LoginAttempts, s.Login.User, loginTarget(s.Login), login.DeployedPhrase, login.ID),
				NoTerminal: "sends POST logins that can lock the test account on a deployed target, so a person must confirm it in a terminal; no flag skips this",
			}}
		}
		return []Need{{Kind: ChangesData, Text: fmt.Sprintf("%s can lock the test account %q.", login.ID, s.Login.User)}}
	},
	run: func(ctx context.Context, s *Scan, f *report.Finish, w io.Writer) (*report.Finish, []findings.Finding, error) {
		if s.before(ctx, f) {
			return f, nil, nil
		}
		lg := s.Login
		f.SetInput(fmt.Sprintf("%s as %q", loginTarget(lg), lg.User))
		fmt.Fprintf(w, "%s: sending 1 login with the right password, then %d with a wrong one, one per second.\n", login.ID, s.LoginAttempts)
		res, err := s.LoginCheck(ctx, s.loginSession(), lg, s.LoginAttempts, s.LoginPassword)
		if ctx.Err() != nil {
			return nil, nil, ErrInterrupted
		}
		if res.Form != "" {
			f.SetInput(fmt.Sprintf("the form on %s (POST %s, %s) as %q", lg.URL, res.URL, res.Form, lg.User))
		}
		if err != nil {
			f.Fail("", err.Error())
			return f, nil, nil
		}
		fs := login.Findings(lg, res, s.LoginAttempts)
		s.loginRes = res
		f.SetResult(res.Summary(s.LoginAttempts))
		f.Ran(len(fs))
		return f, fs, nil
	},
}

// Spraying runs right after login-throttle, on the same login, and only
// when login-throttle saw a limit on one account (ADR 0055 item 6).
var sprayCheck = &Check{
	ID: login.SprayID, Name: login.SprayName, Family: login.Family, Attack: true, Watch: BeforeOnly,
	unavailable: func(_ context.Context, s *Scan) (report.Unavailable, bool) {
		_, loginOff := s.unavailable[login.ID]
		switch {
		case s.deployed():
			return report.Skip(report.CauseTargetMode, localOnly), true
		case runner.ProfileSkip(true, s.Profile) != "":
			return report.Skip(report.CauseProfile, runner.ProfileSkip(true, s.Profile)), true
		case s.Login == nil:
			return report.Skip(report.CauseNoInput, "no login was given: pass --login-url (or --login-page), --login-user and --login-body; spraying runs when login-throttle sees a limit on that account"), true
		case !s.selected[login.ID] || loginOff:
			return report.Skip(report.CauseNoInput, "runs only after login-throttle sees a limit on one account, and login-throttle does not run"), true
		}
		return s.platform()
	},
	plan: func(s *Scan, w io.Writer) {
		fmt.Fprintf(w, "  %-20s siegekit %s: only if login-throttle sees a limit, %d logins for invented user names (%s and on) with one wrong password, %s, one per second\n",
			login.SprayID, s.Version, s.LoginAttempts, login.SprayUser(s.Login, 1), loginTarget(s.Login))
	},
	needs: func(s *Scan) []Need {
		return []Need{{Kind: ChangesData, Text: fmt.Sprintf("%s may send up to %d logins for invented user names.", login.SprayID, s.LoginAttempts)}}
	},
	run: func(ctx context.Context, s *Scan, f *report.Finish, w io.Writer) (*report.Finish, []findings.Finding, error) {
		switch {
		case s.results[login.ID].Status() != report.Ran:
			f.Skip(report.CauseNoInput, "runs only after login-throttle sees a limit on one account, and login-throttle did not finish")
			return f, nil, nil
		case !s.loginRes.Limited:
			f.Skip(report.CauseNoInput, "login-throttle saw no limit on one account, so many accounts from the same address cannot be limited either; nothing to add")
			return f, nil, nil
		}
		if s.before(ctx, f) {
			return f, nil, nil
		}
		lg := s.Login
		f.SetInput(fmt.Sprintf("%s as %s and on", loginTarget(lg), login.SprayUser(lg, 1)))
		fmt.Fprintf(w, "%s: sending %d logins for invented user names, one per second.\n", login.SprayID, s.LoginAttempts)
		res, err := s.SprayCheck(ctx, s.throttleSession(), lg, s.LoginAttempts, s.loginRes)
		if ctx.Err() != nil {
			return nil, nil, ErrInterrupted
		}
		if err != nil {
			f.Fail("", err.Error())
			return f, nil, nil
		}
		fs := login.SprayFindings(lg, res, s.LoginAttempts)
		f.SetResult(res.Summary(s.LoginAttempts))
		f.Ran(len(fs))
		return f, fs, nil
	},
}

// loginTarget says where the logins go, for plans and reports.
func loginTarget(lg *login.Login) string {
	if lg.Page {
		return "the form on " + lg.URL
	}
	return "POST " + lg.URL
}

var rateCheck = &Check{
	ID: ratelimit.ID, Name: ratelimit.Name, Family: ratelimit.Family, Attack: true, Watch: BeforeOnly,
	NotTested: "The rate-limit check runs only on one URL given by --rate-limit-url that answers without a login (GET or POST up to 50 requests on local targets; GET only, at most 20 requests, on deployed targets); it does not see a limit set above the number of requests it sends (20 by default), one per IP address, one that only slows answers, or one that shows no 429 or 503 and no rate-limit header.",
	unavailable: func(_ context.Context, s *Scan) (report.Unavailable, bool) {
		switch {
		case runner.ProfileSkip(true, s.Profile) != "":
			return report.Skip(report.CauseProfile, runner.ProfileSkip(true, s.Profile)), true
		case s.RateEndpoint == nil:
			return report.Skip(report.CauseNoInput, "no URL was given: pass --rate-limit-url (an expensive URL such as a search) to test whether its requests are limited"), true
		case s.deployed() && s.RateEndpoint.Method != http.MethodGet:
			return report.Skip(report.CauseTargetMode, "POST rate-limit requests can change data, so they run only on local targets (ADR 0108)"), true
		case s.deployed() && s.RateRequests > ratelimit.DefaultRequests:
			return report.Skip(report.CauseTargetMode, fmt.Sprintf("deployed targets allow at most %d rate-limit requests (ADR 0108)", ratelimit.DefaultRequests)), true
		}
		return s.platform()
	},
	plan: func(s *Scan, w io.Writer) {
		fmt.Fprintf(w, "  %-20s siegekit %s: up to %d requests %s %s, one per second, stopping at the first sign of a limit\n",
			ratelimit.ID, s.Version, s.RateRequests, s.RateEndpoint.Method, s.RateEndpoint.URL)
	},
	// A POST can create data each time it is sent (ADR 0036).
	needs: func(s *Scan) []Need {
		if s.RateEndpoint.Method == http.MethodGet {
			return nil
		}
		return []Need{{Kind: ChangesData, Text: fmt.Sprintf("%s sends up to %d POST requests to %s, which can change data.", ratelimit.ID, s.RateRequests, s.RateEndpoint.URL)}}
	},
	run: func(ctx context.Context, s *Scan, f *report.Finish, w io.Writer) (*report.Finish, []findings.Finding, error) {
		if s.before(ctx, f) {
			return f, nil, nil
		}
		e := s.RateEndpoint
		f.SetInput(e.Method + " " + e.URL)
		fmt.Fprintf(w, "%s: sending up to %d requests, one per second.\n", ratelimit.ID, s.RateRequests)
		res, err := s.RateLimitCheck(ctx, s.throttleSession(), e, s.RateRequests)
		if ctx.Err() != nil {
			return nil, nil, ErrInterrupted
		}
		f.AddGaps(res.Gaps()...)
		if err != nil {
			f.Fail("", err.Error())
			return f, nil, nil
		}
		fs := ratelimit.Findings(e, res, s.RateRequests)
		f.SetResult(res.Summary(s.RateRequests))
		f.Ran(len(fs))
		return f, fs, nil
	},
}

// pageChecks are the reset, sign-up and code pages (ADR 0055), in
// ratelimit.Pages order.
var pageChecks = []*Check{pageCheck(ratelimit.Reset), pageCheck(ratelimit.SignUp), pageCheck(ratelimit.Code)}

func pageCheck(p ratelimit.Page) *Check {
	return &Check{
		ID: p.ID(), Name: p.Name(), Family: ratelimit.Family, Attack: true, Watch: BeforeOnly,
		unavailable: func(_ context.Context, s *Scan) (report.Unavailable, bool) {
			switch {
			case s.deployed():
				return report.Skip(report.CauseTargetMode, localOnly), true
			case runner.ProfileSkip(true, s.Profile) != "":
				return report.Skip(report.CauseProfile, runner.ProfileSkip(true, s.Profile)), true
			case s.Pages[p] == nil:
				return report.Skip(report.CauseNoInput, s.pageReason(p)), true
			}
			return s.platform()
		},
		plan: func(s *Scan, w io.Writer) {
			e := s.Pages[p]
			what := map[ratelimit.Page]string{ratelimit.Reset: "with wrong answers", ratelimit.SignUp: "each with a new user name (siegekit-new-...)", ratelimit.Code: "with wrong codes"}[p]
			if p == ratelimit.Code && len(s.CodeSession) > 0 {
				what = "with wrong codes and the session from " + ratelimit.CodeSessionEnv
			}
			fmt.Fprintf(w, "  %-20s siegekit %s: up to %d requests %s, %s, one per second, stopping at the first sign of a limit\n",
				p.ID(), s.Version, ratelimit.DefaultRequests, pageInput(e), what)
			if s.catcher != nil && p != ratelimit.Code {
				fmt.Fprintf(w, "  %-20s then counts the emails that arrive at %s, waiting up to %s\n", "", s.catcher, mailcatcher.Max)
			}
			if n := s.HARPages.More[p]; n > 0 && !strings.HasPrefix(e.From, "--") {
				fmt.Fprintf(w, "  %-20s only the first of the %d %ss recorded is tested\n", "", n+1, p.What())
			}
		},
		// The page checks make accounts and can send real emails or texts
		// (ADR 0055 item 8).
		needs: func(s *Scan) []Need {
			n, to := ratelimit.DefaultRequests, s.Pages[p].URL
			var warn string
			switch p {
			case ratelimit.Reset:
				warn = fmt.Sprintf("%s sends up to %d password-reset requests to %s, so the app may send up to %d emails or texts to the address in them.", p.ID(), n, to, n)
			case ratelimit.SignUp:
				warn = fmt.Sprintf("%s creates up to %d accounts at %s and may send up to %d emails or texts.", p.ID(), n, to, n)
			case ratelimit.Code:
				if len(s.CodeSession) > 0 {
					warn = fmt.Sprintf("%s sends up to %d wrong codes to %s with the session from %s.", p.ID(), n, to, ratelimit.CodeSessionEnv)
				} else {
					warn = fmt.Sprintf("%s sends up to %d wrong codes to %s.", p.ID(), n, to)
				}
			}
			return []Need{{Kind: ChangesData, Text: warn}}
		},
		run: func(ctx context.Context, s *Scan, f *report.Finish, w io.Writer) (*report.Finish, []findings.Finding, error) {
			if s.before(ctx, f) {
				return f, nil, nil
			}
			e, n := s.Pages[p], ratelimit.DefaultRequests
			input := pageInput(e)
			if p == ratelimit.Code && len(s.CodeSession) > 0 {
				ep := *e
				ep.Session = s.CodeSession.Clone()
				e = &ep
				input += "; session from " + ratelimit.CodeSessionEnv
			}
			fmt.Fprintf(w, "%s: sending up to %d requests to the %s, one per second.\n", p.ID(), n, p.What())
			counted := s.catcher != nil && p != ratelimit.Code
			var mark mailcatcher.Mark
			var markErr error
			if counted {
				mark, markErr = s.catcher.Mark(ctx)
			}
			var res ratelimit.Result
			var err error
			if markErr != nil {
				err = fmt.Errorf("%v; no request was sent to the %s", markErr, p.What())
			} else {
				res, err = s.RateLimitCheck(ctx, s.throttleSession(), e, n)
			}
			if err == nil && counted && res.Accepted > 0 {
				fmt.Fprintf(w, "%s: counting the emails at %s.\n", p.ID(), s.catcher)
				t, cerr := s.catcher.Settle(ctx, mark, res.To)
				if cerr != nil {
					err = fmt.Errorf("the requests were sent, but %v", cerr)
				} else {
					res.Mail = &ratelimit.Mail{Catcher: s.catcher.URL.String(), Emails: t.Emails, Settled: t.Settled, Any: len(res.To) == 0}
				}
			}
			if ctx.Err() != nil {
				return nil, nil, ErrInterrupted
			}
			if res.Form != "" {
				input += ", " + res.Form
			}
			if counted {
				input += "; emails counted at " + s.catcher.String()
			}
			f.SetInput(input)
			f.AddGaps(res.Gaps()...)
			if err != nil {
				f.Fail("", err.Error()+pageMade(p, res))
				return f, nil, nil
			}
			fs := ratelimit.Findings(e, res, n)
			f.SetResult(res.Summary(n) + pageMade(p, res))
			f.Ran(len(fs))
			return f, fs, nil
		},
	}
}

// openCatcher opens the mail catcher (one GET of Mailpit's version) only
// when a reset or sign-up check will run; one that does not answer fails
// them before they send anything (ADR 0056 item 2).
func (s *Scan) openCatcher(ctx context.Context) {
	if s.CatcherURL == nil {
		return
	}
	var mailPages []ratelimit.Page
	for _, p := range []ratelimit.Page{ratelimit.Reset, ratelimit.SignUp} {
		if _, off := s.unavailable[p.ID()]; s.selected[p.ID()] && !off {
			mailPages = append(mailPages, p)
		}
	}
	if len(mailPages) == 0 {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	c, err := s.OpenCatcher(rctx, s.Resolver, s.CatcherURL, s.Version)
	cancel()
	if err != nil {
		for _, p := range mailPages {
			s.unavailable[p.ID()] = report.Fail("", fmt.Sprintf("%v; no request was sent to the %s", err, p.What()))
		}
	}
	s.catcher = c
}

// pageReason says why a page check has no page to test.
func (s *Scan) pageReason(p ratelimit.Page) string {
	flags := fmt.Sprintf("pass %s (or %s) and --%s-body", p.Flag(), p.PageFlag(), p)
	switch {
	case s.HARPages.Unusable[p] != "":
		return fmt.Sprintf("the %s recorded in %s cannot be tested (%s); %s", p.What(), filepath.Base(s.HAR), s.HARPages.Unusable[p], flags)
	case s.HAR != "":
		return fmt.Sprintf("no %s was given or found in %s: %s, or use that page while recording", p.What(), filepath.Base(s.HAR), flags)
	}
	return fmt.Sprintf("no %s was given: %s, or --har with a recording that uses it", p.What(), flags)
}

// pageInput says which page a check tested and where it came from.
func pageInput(e *ratelimit.Endpoint) string {
	if e.Form {
		return fmt.Sprintf("POST of the form on %s (from %s)", e.URL, e.From)
	}
	if strings.HasPrefix(e.From, "--") {
		return fmt.Sprintf("POST %s (from %s)", e.URL, e.From)
	}
	return fmt.Sprintf("POST %s (recorded in %s)", e.URL, e.From)
}

// pageMade says what a page check's requests may have made, so the person
// knows what to clean up (design safety rule 6).
func pageMade(p ratelimit.Page, r ratelimit.Result) string {
	switch {
	case r.Accepted == 0:
		return ""
	case p == ratelimit.SignUp:
		return fmt.Sprintf("; %d answered below 400, so up to %d accounts may have been made, named siegekit-new-...", r.Accepted, r.Accepted)
	case p == ratelimit.Reset && r.Mail == nil:
		return fmt.Sprintf("; %d answered below 400, so the app may have sent up to %d emails or texts", r.Accepted, r.Accepted)
	}
	return ""
}
