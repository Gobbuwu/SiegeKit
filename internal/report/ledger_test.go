package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
)

func TestBuildLedgerMergesAndRanksRoutes(t *testing.T) {
	fAuthz := findings.Finding{
		RuleID:      "cross-account-read",
		Title:       "Another account can read this data",
		Severity:    findings.High,
		CWEs:        []string{"CWE-639"},
		Location:    findings.Location{URI: "http://app.test:3000/api/orders/42"},
		Family:      "dast",
		Sources:     []findings.Source{{Plugin: "access-control", RuleID: "cross-account-read", Verdict: findings.Confirmed}},
		Fingerprint: "fp-order-42",
		Verdict:     findings.Confirmed,
	}
	fZap := findings.Finding{
		RuleID:      "10058",
		Title:       "GET for POST",
		Severity:    findings.Info,
		Location:    findings.Location{URI: "http://app.test:3000/user/login?next=/home"},
		Family:      "dast",
		Sources:     []findings.Source{{Plugin: "zap-active", RuleID: "10058", Verdict: findings.Tool}},
		Fingerprint: "fp-10058",
		Verdict:     findings.Tool,
	}
	fExternal := findings.Finding{
		RuleID:      "supabase-table-readable",
		Title:       "Public Supabase table",
		Severity:    findings.High,
		Location:    findings.Location{URI: "https://other.supabase.co/rest/v1/users"},
		Family:      "dast",
		Sources:     []findings.Source{{Plugin: "backend-live", RuleID: "supabase-table-readable", Verdict: findings.CheckByHand}},
		Fingerprint: "fp-external",
		Verdict:     findings.CheckByHand,
		Blocker:     findings.MaybeByDesign,
		Step:        "Check RLS",
	}

	azFin := NewFinish("access-control", "dast", "siegekit", "1.0.0")
	azFin.Inconclusive(findings.NoControl, "/api/profile", "GET as account B (no control)", "fp-profile")
	azFin.Refute(RefutedOtherData, "/api/public", "GET as account C (other data)", "fp-public")
	azFin.Ran(1)

	zapFin := NewFinish("zap-active", "dast", "zap", "2.17.0")
	zapFin.RefuteFinding(RefutedSameAsControl, findings.Finding{
		RuleID:      "10104",
		Location:    findings.Location{URI: "http://app.test:3000/user/login"},
		Fingerprint: "fp-10104",
	}, "same as control")
	zapFin.Ran(1)

	writeFin := NewFinish("access-control-write", "dast", "siegekit", "1.0.0")
	writeFin.Skip(CauseNoInput, "off unless --replay-writes")

	run := &Run{
		Target:   "http://app.test:3000/",
		Plugins:  []PluginResult{azFin.Done(), zapFin.Done(), writeFin.Done()},
		Findings: []findings.Finding{fAuthz, fZap, fExternal},
	}

	events := []RouteEvent{
		{Method: "GET", Path: "/api/orders/{id}", MatchPath: "/api/orders/42", Source: SourceOpenAPI, Check: "access-control", Status: RouteTested},
		{Method: "GET", Path: "/api/orders/{id}", Source: SourceCode},
		{Method: "GET", Path: "/api/profile", Source: SourceHAR, Check: "access-control", Status: RouteTested},
		{Method: "GET", Path: "/api/public", Source: SourceHAR, Check: "access-control", Status: RouteTested},
		{Method: "POST", Path: "/api/items", Source: SourceOpenAPI},
		{Method: "GET", Path: "/logout", Source: SourceHAR, Check: "access-control", Status: RouteUntested, Cause: string(UntestedActionGet), Detail: "action word logout"},
		{Method: "GET", Path: "/", Source: SourceStartPage, Check: "served-secrets", Status: RouteTested},
	}

	l := BuildLedger(run, "http://app.test:3000", events)
	if l == nil {
		t.Fatal("BuildLedger returned nil")
	}
	if l.SchemaVersion != LedgerSchemaVersion {
		t.Fatalf("SchemaVersion = %d, want %d", l.SchemaVersion, LedgerSchemaVersion)
	}
	if l.TotalRoutes != 7 {
		t.Fatalf("TotalRoutes = %d, want 7 (GOT routes: %#v)", l.TotalRoutes, l.Routes)
	}
	if errs := ValidateLedger(run, l); len(errs) > 0 {
		t.Fatalf("ValidateLedger unexpected errors: %v", errs)
	}

	byKey := map[string]RouteEntry{}
	for _, r := range l.Routes {
		byKey[r.Method+" "+r.Path] = r
	}

	// Swept finding mapped to template path /api/orders/{id} without leaking /api/orders/42
	ord, ok := byKey["GET /api/orders/{id}"]
	if !ok {
		t.Fatalf("missing GET /api/orders/{id} in %#v", l.Routes)
	}
	if ord.Status != RouteFinding {
		t.Errorf("GET /api/orders/{id} status = %q, want finding", ord.Status)
	}
	if len(ord.Sources) != 2 || ord.Sources[0] != SourceCode || ord.Sources[1] != SourceOpenAPI {
		t.Errorf("GET /api/orders/{id} sources = %v, want [code openapi]", ord.Sources)
	}
	if len(ord.Checks) != 1 || ord.Checks[0].Fingerprint != "fp-order-42" || ord.Checks[0].Verdict != findings.Confirmed {
		t.Errorf("GET /api/orders/{id} checks = %#v", ord.Checks)
	}

	// /api/profile should be inconclusive (upgraded from tested)
	prof := byKey["GET /api/profile"]
	if prof.Status != RouteInconclusive || len(prof.Checks) != 1 || prof.Checks[0].Blocker != findings.NoControl {
		t.Errorf("GET /api/profile = %#v", prof)
	}

	// /api/public should be refuted
	pub := byKey["GET /api/public"]
	if pub.Status != RouteRefuted || len(pub.Checks) != 1 || pub.Checks[0].Cause != string(RefutedOtherData) {
		t.Errorf("GET /api/public = %#v", pub)
	}

	// POST /api/items should reflect skipped access-control-write
	post := byKey["POST /api/items"]
	if post.Status != RouteUntested || len(post.Checks) != 1 || post.Checks[0].Check != "access-control-write" || post.Checks[0].Cause != string(CauseNoInput) {
		t.Errorf("POST /api/items = %#v", post)
	}

	// /user/login from zap-active has both finding (10058, query stripped!) and refuted (10104)
	login := byKey[" /user/login"]
	if login.Status != RouteFinding || len(login.Checks) != 2 {
		t.Errorf(" /user/login = %#v", login)
	}

	wantSummary := LedgerSummary{Finding: 2, Inconclusive: 1, Refuted: 1, Tested: 1, Untested: 2}
	if l.Summary != wantSummary {
		t.Errorf("Summary = %+v, want %+v", l.Summary, wantSummary)
	}
}

func TestBuildLedgerTruncationPreservesFindingsAndInconclusive(t *testing.T) {
	var events []RouteEvent
	for i := range MaxLedgerRoutes + 150 {
		events = append(events, RouteEvent{
			Method: "GET",
			Path:   fmt.Sprintf("/r/%04d", i),
			Source: SourceOpenAPI,
			Check:  "access-control",
			Status: RouteTested,
		})
	}
	// Add a finding and inconclusive route that sort alphabetically at the very end (/z/...).
	fLast := findings.Finding{
		RuleID:      "10058",
		Title:       "Late finding",
		Severity:    findings.Medium,
		Location:    findings.Location{URI: "http://app.test:3000/z/finding"},
		Family:      "dast",
		Sources:     []findings.Source{{Plugin: "zap-active", RuleID: "10058", Verdict: findings.Tool}},
		Fingerprint: "fp-z-finding",
		Verdict:     findings.Tool,
	}
	azFin := NewFinish("access-control", "dast", "siegekit", "1.0.0")
	azFin.Inconclusive(findings.OutcomeUnseen, "/z/inconclusive", "GET as B", "fp-z-inc")
	azFin.Ran(0)

	run := &Run{
		Target:   "http://app.test:3000",
		Plugins:  []PluginResult{azFin.Done()},
		Findings: []findings.Finding{fLast},
	}

	l := BuildLedger(run, "http://app.test:3000", events)
	if !l.Truncated {
		t.Fatal("expected Truncated=true")
	}
	if l.TotalRoutes != MaxLedgerRoutes+152 {
		t.Fatalf("TotalRoutes = %d, want %d", l.TotalRoutes, MaxLedgerRoutes+152)
	}
	if len(l.Routes) != MaxLedgerRoutes {
		t.Fatalf("len(Routes) = %d, want %d", len(l.Routes), MaxLedgerRoutes)
	}
	if l.Summary.Finding != 1 || l.Summary.Inconclusive != 1 || l.Summary.Tested != MaxLedgerRoutes+150 {
		t.Fatalf("Summary = %+v", l.Summary)
	}
	var sawFinding, sawInc bool
	for _, r := range l.Routes {
		if r.Path == "/z/finding" {
			sawFinding = true
		}
		if r.Path == "/z/inconclusive" {
			sawInc = true
		}
	}
	if !sawFinding || !sawInc {
		t.Fatalf("truncation dropped priority routes: finding=%v inconclusive=%v", sawFinding, sawInc)
	}
	if errs := ValidateLedger(run, l); len(errs) > 0 {
		t.Fatalf("ValidateLedger on truncated ledger failed: %v", errs)
	}
}

func TestLedgerSummaryLineAndJSON(t *testing.T) {
	r := &Run{
		Ledger: &Ledger{
			SchemaVersion: LedgerSchemaVersion,
			Target:        "http://app.test:3000",
			TotalRoutes:   5,
			Summary:       LedgerSummary{Finding: 1, Inconclusive: 1, Refuted: 1, Tested: 1, Untested: 1},
		},
	}
	line := r.LedgerSummaryLine()
	if line == "" || !strings.Contains(line, "ledger.json") || !strings.Contains(line, "5 route(s)") {
		t.Fatalf("unexpected summary line: %q", line)
	}
	for _, banned := range []string{"safe", "secure", "passed"} {
		if strings.Contains(strings.ToLower(line), banned) {
			t.Fatalf("summary line %q must not contain %q", line, banned)
		}
	}
	var b bytes.Buffer
	if err := WriteLedger(&b, r); err != nil {
		t.Fatal(err)
	}
	var got Ledger
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.TotalRoutes != 5 || got.Summary != r.Ledger.Summary {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
}

func TestValidateLedgerCatchesBrokenInvariants(t *testing.T) {
	f := findings.Finding{
		RuleID:      "10058",
		Title:       "T",
		Severity:    findings.Low,
		Location:    findings.Location{URI: "http://app.test:3000/a"},
		Family:      "dast",
		Sources:     []findings.Source{{Plugin: "zap-active", RuleID: "10058", Verdict: findings.Tool}},
		Fingerprint: "fp-a",
		Verdict:     findings.Tool,
	}
	run := &Run{Target: "http://app.test:3000", Findings: []findings.Finding{f}}
	bad := &Ledger{
		SchemaVersion: 99,
		Target:        "http://app.test:3000",
		TotalRoutes:   1,
		Summary:       LedgerSummary{Tested: 1},
		Routes: []RouteEntry{{
			Path:    "/a?secret=1",
			Sources: []RouteSource{SourceTool},
			Status:  RouteTested,
			Checks:  []RouteCheckEntry{{Check: "zap-active", Status: RouteTested}},
		}},
	}
	errs := ValidateLedger(run, bad)
	joined := strings.Join(errs, "\n")
	for _, want := range []string{"schemaVersion", "query", "fp-a"} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected ValidateLedger to report %q, got: %v", want, errs)
		}
	}
}
