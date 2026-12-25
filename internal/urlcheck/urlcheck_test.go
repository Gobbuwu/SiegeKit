package urlcheck

import (
	"context"
	"io"
	"slices"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
)

// TestOrders pins the two visible orders (plan 02, Q15): the run order,
// which is also the report's, and the plan order, which is also the order
// of the warnings before "Type yes". Both name every check once.
func TestOrders(t *testing.T) {
	var run []string
	for _, c := range Checks() {
		run = append(run, c.ID)
	}
	want := []string{"login-throttle", "login-spray", "rate-limit", "reset-limit", "signup-limit", "code-limit",
		"served-secrets", "backend-live", "storage-write", "public-maps", "setup-page", "access-control", "access-control-write", "graphql", "websocket", "ai-endpoint"}
	if !slices.Equal(run, want) {
		t.Errorf("run order %v, want %v", run, want)
	}
	wantPlan := []string{"login-throttle", "rate-limit", "login-spray", "reset-limit", "signup-limit", "code-limit",
		"served-secrets", "public-maps", "setup-page", "backend-live", "storage-write", "access-control", "access-control-write", "graphql", "websocket", "ai-endpoint"}
	if !slices.Equal(planOrder, wantPlan) {
		t.Errorf("plan order %v, want %v", planOrder, wantPlan)
	}
	sorted := func(s []string) []string { s = slices.Clone(s); slices.Sort(s); return s }
	if !slices.Equal(sorted(run), sorted(planOrder)) || len(slices.Compact(sorted(run))) != len(run) {
		t.Errorf("the orders do not name the same checks once each: %v, %v", run, planOrder)
	}
	// The orderings the checks depend on (ADR 0030, 0049, 0055 item 6).
	before := func(a, b string) {
		if slices.Index(run, a) > slices.Index(run, b) {
			t.Errorf("%s must run before %s", a, b)
		}
	}
	before("login-throttle", "login-spray")
	before("backend-live", "storage-write")
	before("access-control", "access-control-write")
}

// TestDeclarations checks that every check declares what the scan and the
// CLI read, and pins the declared host-watch variants (ADR 0071) and the
// checks --profile quick leaves out.
func TestDeclarations(t *testing.T) {
	watch := map[string]Watch{}
	for _, c := range checkList {
		if c.Name == "" || c.Family == "" || c.unavailable == nil || c.plan == nil || c.run == nil {
			t.Errorf("%s: incomplete declaration", c.ID)
		}
		watch[c.ID] = c.Watch
	}
	for id, w := range map[string]Watch{
		"login-throttle": BeforeOnly, "login-spray": BeforeOnly, "rate-limit": BeforeOnly,
		"reset-limit": BeforeOnly, "signup-limit": BeforeOnly, "code-limit": BeforeOnly,
		"served-secrets": StartPage, "backend-live": StartPage, "storage-write": StartPage, "public-maps": StartPage,
		"setup-page": WholeRun, "access-control": WholeRun, "access-control-write": WholeRun, "graphql": WholeRun, "websocket": WholeRun, "ai-endpoint": WholeRun,
	} {
		if watch[id] != w {
			t.Errorf("%s watch variant %d, want %d", id, watch[id], w)
		}
	}
	want := []string{"login-throttle", "login-spray", "rate-limit", "reset-limit", "signup-limit", "code-limit", "storage-write", "access-control-write", "ai-endpoint"}
	if got := QuickLeavesOut(); !slices.Equal(got, want) {
		t.Errorf("quick leaves out %v, want %v", got, want)
	}
}

// Every request of every session a check made with newSession counts in
// its row whichever way the check ended: 5xx and unanswered requests as
// failures by kind, a request never sent or one the tool gave up on not at
// all (plan 03b). An interrupt returns no rows.
func TestRunCountsSessions(t *testing.T) {
	fail := []errkind.Outcome{errkind.ServerError, errkind.Timeout, errkind.Refused, errkind.Reset, errkind.NoAnswer, errkind.NotSent, errkind.ToolGaveUp}
	for _, c := range []struct {
		name string
		end  func(f *report.Finish) (*report.Finish, error)
	}{
		{"ran", func(f *report.Finish) (*report.Finish, error) { return f, nil }},
		{"failed", func(f *report.Finish) (*report.Finish, error) { f.Fail("", "stopped"); return f, nil }},
		{"interrupted", func(*report.Finish) (*report.Finish, error) { return nil, ErrInterrupted }},
	} {
		t.Run(c.name, func(t *testing.T) {
			old := checkList
			t.Cleanup(func() { checkList = old })
			checkList = []*Check{{ID: "count", run: func(_ context.Context, s *Scan, f *report.Finish, _ io.Writer) (*report.Finish, []findings.Finding, error) {
				sendOn(s.newSession(s.config()), 2, fail...)
				sendOn(s.newSession(s.config()), 1, errkind.ServerError)
				f, err := c.end(f)
				return f, nil, err
			}}}
			s := newScan(t, Inputs{}, Deps{}, "count")
			rs, _, err := s.Run(t.Context(), io.Discard)
			if c.name == "interrupted" {
				if err != ErrInterrupted || rs != nil {
					t.Fatalf("results %v, %v", rs, err)
				}
				return
			}
			if err != nil || len(rs) != 1 {
				t.Fatalf("results %v, %v", rs, err)
			}
			want := report.Failures{ServerErrors: 2, Timeout: 1, ConnRefused: 1, Reset: 1, Other: 1}
			if p := rs[0]; p.Requests() != 5 || p.Failures() == nil || *p.Failures() != want {
				t.Errorf("requests %d, failures %+v", p.Requests(), p.Failures())
			}
		})
	}
}
