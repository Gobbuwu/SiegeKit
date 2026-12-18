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

func TestBuildLedgerReplacesPlaceholderTestedWithGaps(t *testing.T) {
	azFin := NewFinish("access-control", "dast", "siegekit", "1.0.0")
	azFin.AddGap(Gap{Cause: GapTooLarge, Path: "/api/big", Detail: "answer over limit"})
	azFin.Ran(0)

	awFin := NewFinish("access-control-write", "dast", "siegekit", "1.0.0")
	awFin.AddGap(Gap{Cause: GapObjectGone, Path: "/api/gone", Detail: "POST as no login (object gone)", Fingerprint: "fp-gone"})
	awFin.Ran(0)

	// Finding on a route must still keep Status=finding even if another gap exists.
	fFin := findings.Finding{
		RuleID:      "cross-account-read",
		Title:       "Another account can read this data",
		Severity:    findings.High,
		Location:    findings.Location{URI: "http://app.test:3000/api/keep"},
		Family:      "dast",
		Sources:     []findings.Source{{Plugin: "access-control", RuleID: "cross-account-read", Verdict: findings.Confirmed}},
		Fingerprint: "fp-keep",
		Verdict:     findings.Confirmed,
	}
	azFin.AddGap(Gap{Cause: GapNoAnswer, Path: "/api/keep", Detail: "GET no answer"})

	run := &Run{
		Target:   "http://app.test:3000",
		Plugins:  []PluginResult{azFin.Done(), awFin.Done()},
		Findings: []findings.Finding{fFin},
	}
	events := []RouteEvent{
		{Method: "GET", Path: "/api/big", Source: SourceHAR, Check: "access-control", Status: RouteTested},
		{Method: "POST", Path: "/api/gone", Source: SourceHAR, Check: "access-control-write", Status: RouteTested},
		{Method: "GET", Path: "/api/keep", Source: SourceHAR, Check: "access-control", Status: RouteTested},
	}
	l := BuildLedger(run, "http://app.test:3000", events)
	byKey := map[string]RouteEntry{}
	for _, r := range l.Routes {
		byKey[r.Method+" "+r.Path] = r
	}
	if r := byKey["GET /api/big"]; r.Status != RouteUntested || len(r.Checks) != 1 || r.Checks[0].Cause != string(GapTooLarge) {
		t.Errorf("GET /api/big = %#v, want untested (too-large)", r)
	}
	if r := byKey["POST /api/gone"]; r.Status != RouteUntested || len(r.Checks) != 1 || r.Checks[0].Cause != string(GapObjectGone) || r.Checks[0].Fingerprint != "fp-gone" {
		t.Errorf("POST /api/gone = %#v, want untested (object-gone + fp-gone)", r)
	}
	if r := byKey["GET /api/keep"]; r.Status != RouteFinding {
		t.Errorf("GET /api/keep = %#v, want finding", r)
	}
	if errs := ValidateLedger(run, l); len(errs) > 0 {
		t.Errorf("ValidateLedger errors: %v", errs)
	}
}

func TestBuildLedgerResolvesMethodlessAndSweptGapsWithoutDuplicates(t *testing.T) {
	azFin := NewFinish("access-control", "dast", "siegekit", "1.0.0")
	azFin.AddGap(Gap{Cause: GapOverLimit, Path: "/api/extra", Detail: "a route from the OpenAPI spec, not replayed: over the 100-request limit"})
	azFin.Inconclusive(findings.NoControl, "/api/orders/42", "no control", "fp-ord-42")
	azFin.Ran(0)

	run := &Run{
		Target:  "http://app.test:3000",
		Plugins: []PluginResult{azFin.Done()},
	}
	events := []RouteEvent{
		{Method: "GET", Path: "/api/extra", Source: SourceOpenAPI},
		{Method: "GET", Path: "/api/orders/{id}", MatchPath: "/api/orders/42", Source: SourceOpenAPI, Check: "access-control", Status: RouteTested},
	}
	l := BuildLedger(run, "http://app.test:3000", events)
	if len(l.Routes) != 2 {
		t.Fatalf("len(Routes) = %d, want 2 (no methodless duplicates): %#v", len(l.Routes), l.Routes)
	}
	byKey := map[string]RouteEntry{}
	for _, r := range l.Routes {
		byKey[r.Method+" "+r.Path] = r
	}
	if r, ok := byKey["GET /api/extra"]; !ok || r.Status != RouteUntested || len(r.Checks) != 1 || r.Checks[0].Cause != string(GapOverLimit) {
		t.Errorf("GET /api/extra = %#v, want untested over-limit", r)
	}
	if r, ok := byKey["GET /api/orders/{id}"]; !ok || r.Status != RouteInconclusive || len(r.Checks) != 1 || r.Checks[0].Fingerprint != "fp-ord-42" {
		t.Errorf("GET /api/orders/{id} = %#v, want inconclusive fp-ord-42", r)
	}
	if errs := ValidateLedger(run, l); len(errs) > 0 {
		t.Errorf("ValidateLedger errors: %v", errs)
	}
}

func TestBuildLedgerSanitizesMalformedAndControlPaths(t *testing.T) {
	azFin := NewFinish("access-control", "dast", "siegekit", "1.0.0")
	azFin.Stop(StopHostBlocked, "host blocked")

	run := &Run{
		Target:  "http://app.test:3000",
		Plugins: []PluginResult{azFin.Done()},
	}
	events := []RouteEvent{
		{Method: "GET", Path: "HTTP://user:secret@evil.com/admin?tok=1", Source: SourceHAR},
		{Method: "GET", Path: "http://user:secret@evil.com/admin\x07", Source: SourceHAR},
		{Method: "GET", Path: "//user:secret@evil.com/admin", Source: SourceHAR},
		{Method: "GET", Path: "/api/\x1b[31mclean", Source: SourceHAR},
		{Method: "POST", Path: "/ok", Source: SourceFlag},
	}
	l := BuildLedger(run, "http://app.test:3000", events)
	var b bytes.Buffer
	if err := WriteLedger(&b, &Run{Ledger: l}); err != nil {
		t.Fatal(err)
	}
	raw := b.String()
	for _, bad := range []string{"user:secret", "evil.com", "tok=1", "\x1b", "\x07", `\u001b`, `\u0007`} {
		if strings.Contains(raw, bad) {
			t.Errorf("ledger JSON contains forbidden substring %q:\n%s", bad, raw)
		}
	}
	for _, r := range l.Routes {
		if strings.HasPrefix(r.Path, "//") || strings.Contains(r.Path, "://") {
			t.Errorf("route path %q contains scheme-relative prefix or URL scheme", r.Path)
		}
	}
	// StopHostBlocked from unrunCause
	lStop := BuildLedger(&Run{
		Target:  "http://app.test:3000",
		Plugins: []PluginResult{azFin.Done()},
	}, "http://app.test:3000", []RouteEvent{{Method: "GET", Path: "/x", Source: SourceOpenAPI}})
	if len(lStop.Routes) != 1 || len(lStop.Routes[0].Checks) != 1 || lStop.Routes[0].Checks[0].Cause != string(StopHostBlocked) {
		t.Errorf("stopped route = %#v, want cause %q", lStop.Routes, StopHostBlocked)
	}

	// ValidateLedger catches // and control chars
	bad := &Ledger{
		SchemaVersion: LedgerSchemaVersion,
		Target:        "http://app.test:3000",
		TotalRoutes:   2,
		Summary:       LedgerSummary{Untested: 2},
		Routes: []RouteEntry{
			{Path: "//evil.com/a", Sources: []RouteSource{SourceHAR}, Status: RouteUntested, Checks: []RouteCheckEntry{}},
			{Path: "/a\x1b", Sources: []RouteSource{SourceHAR}, Status: RouteUntested, Checks: []RouteCheckEntry{}},
		},
	}
	errs := strings.Join(ValidateLedger(&Run{Target: "http://app.test:3000"}, bad), "\n")
	if !strings.Contains(errs, "//") || !strings.Contains(errs, "control") {
		t.Errorf("ValidateLedger missed scheme-relative or control chars: %s", errs)
	}
}

func TestBuildLedgerEnrichesAllOpenAPIAndCodeRoutesWithNotRecorded(t *testing.T) {
	azFin := NewFinish("access-control", "dast", "siegekit", "1.0.0")
	azFin.Ran(0)
	run := &Run{
		Target:  "http://app.test:3000",
		Plugins: []PluginResult{azFin.Done()},
	}
	events := []RouteEvent{
		{Method: "GET", Path: "/internal/admin", Source: SourceCode},
		{Method: "HEAD", Path: "/api/health", Source: SourceOpenAPI},
		{Method: "GET", Path: "/api/static", Source: SourceOpenAPI},
	}
	l := BuildLedger(run, "http://app.test:3000", events)
	for _, r := range l.Routes {
		if len(r.Checks) != 1 || r.Checks[0].Check != "access-control" || r.Checks[0].Cause != string(UntestedNotRecorded) {
			t.Errorf("%s %s checks = %#v, want access-control untested (not-recorded)", r.Method, r.Path, r.Checks)
		}
	}
}

func TestValidateLedgerAcceptsAllStopsAndGapCauses(t *testing.T) {
	for _, s := range Stops {
		if !stopValid(s) {
			t.Errorf("stopValid(%q) = false, want true", s)
		}
	}
	for _, c := range GapCauses {
		if !gapCauseValid(c) {
			t.Errorf("gapCauseValid(%q) = false, want true", c)
		}
	}
	l := &Ledger{
		SchemaVersion: LedgerSchemaVersion,
		Target:        "http://app.test:3000",
		TotalRoutes:   1,
		Summary:       LedgerSummary{Untested: 1},
		Routes: []RouteEntry{{
			Method:  "GET",
			Path:    "/a",
			Sources: []RouteSource{SourceOpenAPI},
			Status:  RouteUntested,
			Checks: []RouteCheckEntry{
				{Check: "zap", Status: RouteUntested, Cause: string(StopToolLimit)},
				{Check: "gitleaks", Status: RouteUntested, Cause: string(GapBinary)},
				{Check: "gitleaks", Status: RouteUntested, Cause: string(GapSymlink)},
			},
		}},
	}
	if errs := ValidateLedger(&Run{Target: "http://app.test:3000"}, l); len(errs) > 0 {
		t.Fatalf("ValidateLedger rejected valid stops/gaps: %v", errs)
	}
}

func TestFinishUnprovenAndMapGaps(t *testing.T) {
	f := NewFinish("served-secrets", "secrets", "gitleaks", "8.30.1")
	f.Ran(0)
	f.MarkComplete()
	f.Unproven()
	if got := f.Done().Completeness(); got != NotProven {
		t.Fatalf("Completeness after Unproven = %q, want %q", got, NotProven)
	}
	f.AddGap(Gap{Cause: GapBinary, Path: "002-script.js", Detail: "application/gzip"})
	f.AddGap(Gap{Cause: GapBinary, Path: "unknown.js", Detail: "application/gzip"})
	f.MapGaps(func(p string) (string, bool) {
		if p == "002-script.js" {
			return "/assets/app.js", true
		}
		return "", false
	})
	p := f.Done()
	if p.Completeness() != WithGaps || p.GapCount() != 1 || len(p.Gaps()) != 1 || p.Gaps()[0].Path != "/assets/app.js" {
		t.Fatalf("after MapGaps: comp=%q count=%d gaps=%+v", p.Completeness(), p.GapCount(), p.Gaps())
	}

	// Dropping every gap (even when earlier duplicates pushed GapCount > len(Gaps))
	// must leave GapCount == 0 and Completeness == NotProven.
	fDrop := NewFinish("served-secrets", "secrets", "gitleaks", "8.30.1")
	fDrop.Ran(0)
	fDrop.AddGap(Gap{Cause: GapBinary, Path: "dup.bin"})
	fDrop.AddGap(Gap{Cause: GapBinary, Path: "dup.bin"})
	fDrop.MapGaps(func(string) (string, bool) { return "", false })
	pd := fDrop.Done()
	if pd.Completeness() != NotProven || pd.GapCount() != 0 || len(pd.Gaps()) != 0 {
		t.Fatalf("all dropped: comp=%q count=%d gaps=%+v", pd.Completeness(), pd.GapCount(), pd.Gaps())
	}
}

func TestBuildLedgerWebSocketRoutes(t *testing.T) {
	fin := NewFinish("websocket", "dast", "siegekit", "0.0.0-dev")
	fin.Ran(2)
	fin.Inconclusive(findings.NoControl, "/ws", "WS /ws (method loadNote) as account C: no control read", "fp-ws-inc")
	fin.Refute(RefutedOtherData, "/ws", "WS /ws (method strictNote) as account C", "fp-ws-ref")
	pr := fin.Done()

	run := &Run{
		Target:  "http://localhost:3000/",
		Plugins: []PluginResult{pr},
		Findings: []findings.Finding{
			{
				RuleID:   "websocket-cross-origin",
				Severity: findings.High,
				Verdict:  findings.Confirmed,
				Location: findings.Location{URI: "http://localhost:3000/ws"},
				Sources:  []findings.Source{{Plugin: "websocket", RuleID: "websocket-cross-origin"}},
			},
			{
				RuleID:   "cross-account-read",
				Severity: findings.High,
				Verdict:  findings.Confirmed,
				Location: findings.Location{URI: "http://localhost:3000/ws"},
				Variant:  "method loadRoomNotes",
				Sources:  []findings.Source{{Plugin: "websocket", RuleID: "cross-account-read"}},
			},
		},
	}
	events := []RouteEvent{
		{Method: "GET", Path: "/ws", MatchPath: "/ws", Source: SourceHAR, Check: "websocket", Status: RouteTested},
		{Method: "WS", Path: "/ws", Source: SourceHAR, Check: "websocket", Status: RouteTested},
	}
	l := BuildLedger(run, "http://localhost:3000/", events)
	if len(l.Routes) != 2 {
		t.Fatalf("routes = %+v, want 2 (GET /ws and WS /ws)", l.Routes)
	}
	for _, rt := range l.Routes {
		if rt.Status != RouteFinding {
			t.Errorf("route %s %s status = %q, want finding", rt.Method, rt.Path, rt.Status)
		}
		if rt.Method == "" {
			t.Errorf("unexpected methodless route: %+v", rt)
		}
		if rt.Method == "WS" {
			var hasInc, hasRef bool
			for _, ck := range rt.Checks {
				if ck.Status == RouteInconclusive {
					hasInc = true
				}
				if ck.Status == RouteRefuted {
					hasRef = true
				}
			}
			if !hasInc || !hasRef {
				t.Errorf("WS route missing inconclusive/refuted candidate: %+v", rt.Checks)
			}
		}
	}
}
