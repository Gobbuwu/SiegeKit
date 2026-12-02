package urlcheck

import (
	"slices"
	"testing"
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
		"served-secrets", "backend-live", "storage-write", "public-maps", "access-control", "access-control-write"}
	if !slices.Equal(run, want) {
		t.Errorf("run order %v, want %v", run, want)
	}
	wantPlan := []string{"login-throttle", "rate-limit", "login-spray", "reset-limit", "signup-limit", "code-limit",
		"served-secrets", "public-maps", "backend-live", "storage-write", "access-control", "access-control-write"}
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
		"access-control": WholeRun, "access-control-write": WholeRun,
	} {
		if watch[id] != w {
			t.Errorf("%s watch variant %d, want %d", id, watch[id], w)
		}
	}
	want := []string{"login-throttle", "login-spray", "rate-limit", "reset-limit", "signup-limit", "code-limit", "storage-write", "access-control-write"}
	if got := QuickLeavesOut(); !slices.Equal(got, want) {
		t.Errorf("quick leaves out %v, want %v", got, want)
	}
}
