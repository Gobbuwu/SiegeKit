package urlcheck

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/setuppage"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

type setupCall struct {
	cfg      egress.Config
	custom   []string
	sessionC http.Header
	rate     float64
}

func fakeSetup(res setuppage.Result, reqs int, err error, calls *[]setupCall) func(context.Context, *egress.Session, []string, http.Header, float64) (setuppage.Result, error) {
	return func(_ context.Context, sess *egress.Session, custom []string, sessionC http.Header, rate float64) (setuppage.Result, error) {
		*calls = append(*calls, setupCall{cfg: sess.Config(), custom: slices.Clone(custom), sessionC: sessionC.Clone(), rate: rate})
		sendOn(sess, reqs)
		return res, err
	}
}

func TestSetupPage(t *testing.T) {
	// Runs on local targets and --profile quick, GET-only, no confirmation needed
	// when SIEGEKIT_SESSION_C is not set.
	var calls []setupCall
	res := setuppage.Result{
		Tried: 10,
		Hits: []setuppage.Hit{{
			URL: "http://localhost:3000/_setup", Path: "/_setup",
			HasForm: true, Status: 200, Length: 420,
		}},
		Missed: []setuppage.Missed{{Path: "/admin/setup", Err: errors.New("timeout"), Outcome: errkind.Timeout}},
	}
	s := newScan(t, Inputs{Profile: "quick"}, Deps{SetupCheck: fakeSetup(res, 11, nil, &calls)}, setuppage.ID)
	s.Prepare(t.Context(), nil)
	if needs := s.Needs(setuppage.ID); len(needs) != 0 {
		t.Fatalf("needs without SessionC = %+v, want empty", needs)
	}
	o := run(t, s)
	if o.err != nil || len(calls) != 1 || !calls[0].cfg.ReadOnly || calls[0].cfg.VerifyTLS {
		t.Fatalf("local: %v, calls=%+v\n%s", o.err, calls, o.out)
	}
	if !strings.Contains(o.out, "setup-page           siegekit 0.0.0-dev: GET 10 first-run setup/install path(s); report any still reachable") {
		t.Errorf("plan:\n%s", o.out)
	}
	p := o.get(t, setuppage.ID)
	if p.Status() != report.Ran || p.Requests() != 11 || p.Findings() != 1 || p.GapCount() != 1 ||
		p.Input() != "10 setup/install path(s) on http://localhost:3000" ||
		p.Result() != "checked 10 setup/install path(s): 1 open" {
		t.Errorf("plugin = %+v", p)
	}
	if len(o.fs) != 1 || o.fs[0].RuleID != "open-setup-page" || o.fs[0].Severity != findings.High {
		t.Errorf("findings = %+v", o.fs)
	}
	// Without --setup-path, LedgerEvents adds no extra routes for the default list.
	if evs := s.LedgerEvents(); len(evs) != 0 {
		t.Errorf("LedgerEvents without SetupPaths = %+v, want empty", evs)
	}

	// Deployed mode runs with ReadOnly + VerifyTLS; macOS (darwin) also runs; unsupported OS fails with CausePlatform.
	calls = nil
	dep := mustURL(t, "https://shop.example/")
	o = run(t, newScan(t, Inputs{Target: dep, Mode: target.Deployed}, Deps{SetupCheck: fakeSetup(setuppage.Result{Tried: 10}, 11, nil, &calls)}, setuppage.ID))
	if len(calls) != 1 || !calls[0].cfg.ReadOnly || !calls[0].cfg.VerifyTLS || o.get(t, setuppage.ID).Status() != report.Ran {
		t.Errorf("deployed: calls=%+v, p=%+v", calls, o.get(t, setuppage.ID))
	}
	calls = nil
	o = run(t, newScan(t, Inputs{HostOS: "darwin"}, Deps{SetupCheck: fakeSetup(setuppage.Result{Tried: 10}, 11, nil, &calls)}, setuppage.ID))
	if len(calls) != 1 || o.get(t, setuppage.ID).Status() != report.Ran {
		t.Errorf("darwin: calls=%d, p=%+v", len(calls), o.get(t, setuppage.ID))
	}
	calls = nil
	o = run(t, newScan(t, Inputs{HostOS: "windows"}, Deps{SetupCheck: fakeSetup(setuppage.Result{}, 0, nil, &calls)}, setuppage.ID))
	if len(calls) != 0 || o.get(t, setuppage.ID).Cause() != report.CausePlatform {
		t.Errorf("windows: calls=%d, p=%+v", len(calls), o.get(t, setuppage.ID))
	}

	// Custom --setup-path + SIEGEKIT_SESSION_C: emits TestAccounts need, hides value,
	// and records SourceFlag ledger events with query stripped.
	calls = nil
	const secretC = "Bearer outsider-secret-token"
	sCustom := newScan(t, Inputs{
		SetupPaths: []string{"/wizard?step=1"},
		SessionC:   http.Header{"Authorization": {secretC}},
	}, Deps{SetupCheck: fakeSetup(setuppage.Result{Tried: 11, OutsiderTried: 11}, 24, nil, &calls)}, setuppage.ID)
	sCustom.Prepare(t.Context(), nil)
	needs := sCustom.Needs(setuppage.ID)
	if len(needs) != 1 || needs[0].Kind != TestAccounts || needs[0].Text != "setup-page checks setup routes" {
		t.Fatalf("needs with SessionC = %+v", needs)
	}
	o = run(t, sCustom)
	if len(calls) != 1 || !slices.Equal(calls[0].custom, []string{"/wizard?step=1"}) || calls[0].sessionC.Get("Authorization") != secretC {
		t.Fatalf("custom call = %+v", calls)
	}
	if !strings.Contains(o.out, "11 first-run setup/install path(s) (including 1 from --setup-path), and again as account C ("+authz.SessionEnvC+")") || strings.Contains(o.out, secretC) {
		t.Errorf("custom plan:\n%s", o.out)
	}
	if p := o.get(t, setuppage.ID); !strings.Contains(p.Input(), "1 from --setup-path") || !strings.Contains(p.Input(), authz.SessionEnvC) || strings.Contains(p.Input(), secretC) {
		t.Errorf("custom input: %+v", p)
	}
	evs := sCustom.LedgerEvents()
	if len(evs) != 1 || evs[0].Method != http.MethodGet || evs[0].Path != "/wizard" || evs[0].Source != report.SourceFlag || evs[0].Check != setuppage.ID || evs[0].Status != report.RouteTested {
		t.Errorf("custom LedgerEvents = %+v", evs)
	}
}

func TestSetupPageHostBlock(t *testing.T) {
	// Blocked during the run: findings matching the block page are dropped and
	// the check is marked StopHostBlocked.
	var calls []setupCall
	var h *hostPage
	s := newScan(t, Inputs{}, Deps{SetupCheck: func(_ context.Context, sess *egress.Session, custom []string, sessionC http.Header, rate float64) (setuppage.Result, error) {
		calls = append(calls, setupCall{cfg: sess.Config()})
		sendOn(sess, 2)
		h.blocked.Store(true)
		return setuppage.Result{
			Tried: 2,
			Hits: []setuppage.Hit{{
				URL: "http://localhost:3000/_setup", Path: "/_setup",
				HasForm: true, Status: 403, Length: 25000,
			}},
		}, nil
	}}, setuppage.ID)
	h = watchHost(t, s)
	o := run(t, s)
	if p := o.get(t, setuppage.ID); len(calls) != 1 || p.Status() != report.Failed || p.Stop() != report.StopHostBlocked || len(o.fs) != 0 {
		t.Errorf("host blocked during: p=%+v, fs=%+v", p, o.fs)
	}
}
