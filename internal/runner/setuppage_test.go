package runner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/setuppage"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

// TestSetupPageFindsPlantedIssues runs setup-page against the vulnerable test
// app with outsider account C and verifies every planted setup route (and no
// others) is reported (issue #132, ADR 0105).
func TestSetupPageFindsPlantedIssues(t *testing.T) {
	srv := httptest.NewServer(vulnApp())
	defer srv.Close()
	tu, err := target.Parse(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, ReadOnly: true, Version: "test"}
	sess := egress.NewSession(cfg, egress.Hooks{})
	res, err := setuppage.Check(context.Background(), sess, nil, http.Header{"Authorization": {"Bearer token-c"}}, 0)
	if err != nil {
		t.Fatalf("setuppage.Check: %v", err)
	}
	fs := setuppage.Findings(res)
	found := map[string]bool{}
	for _, f := range fs {
		u, _ := url.Parse(f.Location.URI)
		found[f.RuleID+" "+u.Path] = true
	}
	for rule, issue := range vulnAppIssues[setuppage.ID] {
		if !found[rule] {
			t.Errorf("missed %s (rule %s); found %v", issue, rule, found)
		}
	}
	if len(fs) != len(vulnAppIssues[setuppage.ID]) {
		t.Errorf("%d findings, want %d: %v", len(fs), len(vulnAppIssues[setuppage.ID]), found)
	}
}
