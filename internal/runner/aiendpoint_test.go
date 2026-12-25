package runner

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/aiendpoint"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

func TestAIEndpointFindsPlantedIssues(t *testing.T) {
	srv := httptest.NewServer(vulnApp())
	defer srv.Close()
	tu, err := target.Parse(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	sess := egress.NewSession(egress.Config{
		Target:  tu,
		Addrs:   []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Local:   true,
		Version: "test",
	}, egress.Hooks{})

	found := map[string]bool{}
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/api/ai/chat", `{"message":"{prompt}"}`},
		{"/api/ai/render", `{"message":"{prompt}"}`},
	} {
		ep, err := aiendpoint.Parse(tc.path, tc.body, tu)
		if err != nil {
			t.Fatalf("Parse %s: %v", tc.path, err)
		}
		res, err := aiendpoint.Check(context.Background(), sess, ep, aiendpoint.Options{})
		if err != nil {
			t.Fatalf("Check %s: %v", tc.path, err)
		}
		for _, f := range aiendpoint.Findings(tu.Origin(), ep, res) {
			u, _ := url.Parse(f.Location.URI)
			found[f.RuleID+" "+u.Path] = true
			if strings.Contains(f.Message, "vulnapp") || strings.Contains(f.Message, "test999999") {
				t.Errorf("%s leaked unmasked secret suffix: %q", f.RuleID, f.Message)
			}
		}
	}
	for rule, desc := range vulnAppAIIssues {
		if !found[rule] {
			t.Errorf("missed %s (%s); found=%v", rule, desc, found)
		}
	}
	if len(found) != len(vulnAppAIIssues) {
		t.Errorf("got %d AI findings, want %d: %v", len(found), len(vulnAppAIIssues), found)
	}

	// Negative fixture: hardened AI endpoint reports 0 findings.
	hardEP, err := aiendpoint.Parse("/api/ai/chat-hardened", `{"message":"{prompt}"}`, tu)
	if err != nil {
		t.Fatal(err)
	}
	hardRes, err := aiendpoint.Check(context.Background(), sess, hardEP, aiendpoint.Options{})
	if err != nil {
		t.Fatalf("Check hardened: %v", err)
	}
	if hardFS := aiendpoint.Findings(tu.Origin(), hardEP, hardRes); len(hardFS) != 0 {
		t.Errorf("hardened AI fixture produced false positives: %+v", hardFS)
	}
}
