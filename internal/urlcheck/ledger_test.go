package urlcheck

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/checks"
	"github.com/Gobbuwu/SiegeKit/internal/coderoutes"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/login"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/openapi"
	"github.com/Gobbuwu/SiegeKit/internal/ratelimit"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
	"github.com/Gobbuwu/SiegeKit/internal/served"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

func TestScanLedgerEventsEnumeratesSourcesAndStatuses(t *testing.T) {
	u, err := target.Parse("http://127.0.0.1:3000/")
	if err != nil {
		t.Fatal(err)
	}
	h := &authz.HAR{
		Requests: []authz.Request{
			{Method: http.MethodGet, Path: "/api/orders/42?secret=1", Route: "/api/orders/{id}"},
			{Method: http.MethodGet, Path: "/profile"},
		},
		Skipped: []authz.SkippedRoute{
			{Method: http.MethodGet, Path: "/logout", Cause: report.UntestedActionGet},
		},
	}
	w := &authz.Writes{
		Writes: []authz.Write{{Method: http.MethodPost, Path: "/api/orders"}},
		Skipped: []authz.SkippedRoute{
			{Method: http.MethodPost, Path: "/login", Cause: report.UntestedLockoutWrite},
		},
	}
	spec := &openapi.Spec{
		Format: "json",
		Data:   []byte(`{"openapi":"3.0.0","paths":{"/api/orders/{id}":{"get":{},"delete":{}}}}`),
		Source: "http://127.0.0.1:3000/openapi.json",
	}
	code := &coderoutes.Result{
		Routes: []authz.SpecRoute{{Path: "/internal/admin"}},
	}
	gl := &manifest.Manifest{ID: "gitleaks", Family: "secrets", Tool: &manifest.Tool{Name: "gitleaks", Version: "8.0.0"}}

	s := New(Inputs{
		Target:        u,
		Addrs:         []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Mode:          target.Local,
		HostOS:        "linux",
		Version:       "1.0.0",
		Limits:        runner.LocalLimits,
		Login:         &login.Login{URL: "http://127.0.0.1:3000/login", User: "alice"},
		LoginAttempts: 20,
		LoginPassword: "pw",
		RateEndpoint:  &ratelimit.Endpoint{Method: http.MethodGet, URL: "http://127.0.0.1:3000/search?q=a"},
		RateRequests:  20,
		HAR:           "a.har",
		HARRequests:   h,
		ReplayWrites:  true,
		Writes:        w,
		Code:          code,
		Gitleaks:      gl,
	}, Deps{
		LoginCheck: func(context.Context, *egress.Session, *login.Login, int, string) (login.Result, error) {
			return login.Result{Limited: true, Attempts: 3}, nil
		},
		RateLimitCheck: func(context.Context, *egress.Session, *ratelimit.Endpoint, int) (ratelimit.Result, error) {
			return ratelimit.Result{Limited: true, Requests: 5}, nil
		},
		AuthzCheck: func(context.Context, *egress.Session, []authz.Request, authz.Accounts, float64) (authz.Result, error) {
			return authz.Result{}, nil
		},
		WriteCheck: func(context.Context, *egress.Session, []authz.Write, authz.Accounts, string, float64, target.Mode) (authz.WriteResult, error) {
			return authz.WriteResult{}, nil
		},
		Collect: func(context.Context, *egress.Session, float64, string, []string) (served.Result, error) {
			return served.Result{Files: []served.File{{URL: "http://127.0.0.1:3000/", Kind: served.Page}}}, nil
		},
		Send: fakeSend,
	}, func(id string) bool {
		return id == login.ID || id == ratelimit.ID || id == authz.ID || id == authz.WriteID
	})
	s.Spec = spec
	watchHost(t, s)
	s.Prepare(context.Background(), nil)

	results, fs, err := s.Run(context.Background(), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{login.ID, ratelimit.ID, authz.ID, authz.WriteID} {
		var found bool
		for _, r := range results {
			if r.ID == id {
				found = true
				if r.Status() != report.Ran {
					t.Fatalf("check %s status = %s (%s), want ran", id, r.Status(), r.Reason())
				}
			}
		}
		if !found {
			t.Fatalf("check %s missing from results", id)
		}
	}
	run := &report.Run{Target: u.String(), Plugins: results, Findings: fs}
	l := report.BuildLedger(run, u.Origin(), s.LedgerEvents())

	byKey := map[string]report.RouteEntry{}
	for _, r := range l.Routes {
		byKey[r.Method+" "+r.Path] = r
	}

	if r, ok := byKey["GET /api/orders/{id}"]; !ok || r.Status != report.RouteTested {
		t.Errorf("GET /api/orders/{id} = %#v, want tested", r)
	}
	if r, ok := byKey["DELETE /api/orders/{id}"]; !ok || r.Status != report.RouteUntested {
		t.Errorf("DELETE /api/orders/{id} = %#v, want untested", r)
	}
	if r, ok := byKey["GET /internal/admin"]; !ok || r.Sources[0] != report.SourceCode {
		t.Errorf("GET /internal/admin = %#v, want source code", r)
	}
	if r, ok := byKey["GET /logout"]; !ok || r.Status != report.RouteUntested || r.Checks[0].Cause != string(report.UntestedActionGet) {
		t.Errorf("GET /logout = %#v, want untested action-get", r)
	}
	if r, ok := byKey["POST /login"]; !ok || r.Status != report.RouteTested {
		t.Errorf("POST /login = %#v, want tested (login-throttle ran)", r)
	}
	if r, ok := byKey["GET /search"]; !ok || r.Status != report.RouteTested {
		t.Errorf("GET /search = %#v, want tested (rate-limit ran)", r)
	}
	_ = checks.Check{}
}

func TestCheckDispositionUsesStopReasonAndStartPageUsesTargetPath(t *testing.T) {
	fin := report.NewFinish(served.ID, "dast", "siegekit", "1.0.0")
	fin.Stop(report.StopHostBlocked, "host blocked")
	st, cause := checkDisposition(fin.Done())
	if st != report.RouteUntested || cause != string(report.StopHostBlocked) {
		t.Fatalf("checkDisposition(stopped) = (%q, %q), want (untested, %q)", st, cause, report.StopHostBlocked)
	}

	u, err := target.Parse("http://127.0.0.1:3000/app")
	if err != nil {
		t.Fatal(err)
	}
	s := newScan(t, Inputs{Target: u}, Deps{}, "served-secrets")
	s.results = map[string]report.PluginResult{served.ID: fin.Done()}
	evs := s.LedgerEvents()
	if len(evs) != 1 || evs[0].Path != "/app" {
		t.Fatalf("startPageLedgerEvents fallback = %#v, want path /app", evs)
	}
}
