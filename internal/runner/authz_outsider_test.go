package runner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

// TestAuthzOutsiderFindsPlantedIssues replays alice's recording against the
// vulnerable app as carol (C, outside team 3), as bob (B, a member) and
// with no login (ADR 0051): the leaks any account can use are C's
// findings, at the tier they had for B; what only the member gets is low.
func TestAuthzOutsiderFindsPlantedIssues(t *testing.T) {
	srv := httptest.NewServer(vulnApp())
	defer srv.Close()
	tu, err := target.Parse(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	acc := authz.Accounts{B: http.Header{"Authorization": {"Bearer token-b"}}, C: http.Header{"Authorization": {"Bearer token-c"}}}
	a := []map[string]string{{"name": "Authorization", "value": "Bearer token-a"}, {"name": "Accept", "value": "application/json"}}
	var entries []any
	for _, p := range []string{"/", "/api/orders/7", "/api/own-orders/7", "/api/my/orders", "/account/profile", "/api/members", "/api/teams/3", "/api/teams/3/deleted"} {
		entries = append(entries, map[string]any{"request": map[string]any{"method": "GET", "url": srv.URL + p, "headers": a}})
	}
	data, err := json.Marshal(map[string]any{"log": map[string]any{"entries": entries}})
	if err != nil {
		t.Fatal(err)
	}
	h, err := authz.ParseHAR(data, tu)
	if err != nil || len(h.Requests) != 8 {
		t.Fatalf("%+v %v", h, err)
	}
	cfg := egress.Config{Local: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test", ReadOnly: true}
	sess := egress.NewSession(cfg, egress.Hooks{})
	res, err := authz.Check(context.Background(), sess, h.Requests, acc, 100)
	// 32, A's /api/my/orders again (issue #95), and the control of
	// /api/orders/7, /api/teams/3 and /api/teams/3/deleted, the paths with
	// an ID whose answers match A's (ADR 0074 card 9), each with A read
	// again after it (fresh review round 1 of PR #105).
	if err != nil || sess.Tally().Answered() != 39 || !res.CWorks() {
		t.Fatalf("%+v %v", res, err)
	}
	checkPlanted(t, srv.URL, authz.Findings(srv.URL, res, "alice@shop.test"), vulnAppOutsiderIssues[authz.ID])
}

// TestAuthzWriteOutsiderFindsPlantedIssues: carol changes alice's cart
// (any logged-in account can), bob renames the team he shares with alice
// and carol cannot (low).
func TestAuthzWriteOutsiderFindsPlantedIssues(t *testing.T) {
	srv := httptest.NewServer(vulnApp())
	defer srv.Close()
	tu, err := target.Parse(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	acc := authz.Accounts{B: http.Header{"Authorization": {"Bearer token-b"}}, C: http.Header{"Authorization": {"Bearer token-c"}}}
	a := []map[string]string{{"name": "Authorization", "value": "Bearer token-a"}, {"name": "Content-Type", "value": "application/json"}}
	entry := func(method, path, body string, status int, answer string) map[string]any {
		e := map[string]any{"request": map[string]any{"method": method, "url": srv.URL + path, "headers": a}, "response": map[string]any{"status": status, "content": map[string]any{"text": answer}}}
		if body != "" {
			e["request"].(map[string]any)["postData"] = map[string]any{"mimeType": "application/json", "text": body}
		}
		return e
	}
	data, err := json.Marshal(map[string]any{"log": map[string]any{"entries": []any{
		entry("POST", "/api/carts/", "{}", 201, `{"status":"success","data":{"id":1}}`),
		entry("PUT", "/api/carts/1", `{"qty":2}`, 200, `{"status":"success"}`),
		entry("GET", "/api/teams/3", "", 200, `{"id":3}`),
		entry("PUT", "/api/teams/3", `{"name":"x"}`, 200, `{"status":"success"}`),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	cfg := egress.Config{Local: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	if ans, err := egress.SendHeader(context.Background(), cfg, "POST", "/api/carts/", http.Header{"Authorization": {"Bearer token-a"}}, []byte("{}"), 1<<10); err != nil || ans.Status != 201 {
		t.Fatal(ans, err)
	}
	w, err := authz.ParseWrites(data, tu)
	if err != nil {
		t.Fatal(err)
	}
	res, err := authz.WriteCheck(context.Background(), egress.NewSession(cfg, egress.Hooks{}), w.Writes, acc, "alice@shop.test", 100, target.Local)
	if err != nil || !res.CWorks() {
		t.Fatalf("%+v %v", res, err)
	}
	fs := authz.WriteFindings(srv.URL, res)
	checkPlanted(t, srv.URL, fs, vulnAppOutsiderIssues[authz.WriteID])
	for _, f := range fs {
		if want := map[string]findings.Severity{"cross-account-write": findings.High, "b-only-write": findings.Low}[f.RuleID]; f.Severity != want {
			t.Errorf("%s: %s, want %s", f.RuleID, f.Severity, want)
		}
	}
}

// TestAuthzOutsiderPOSTReadsFindsPlantedIssues replays alice's recorded DDP and
// JSON-RPC read-named POST method calls against vulnApp as carol (C), bob (B)
// and with no login (DoD 1.18, ADR 0109): both planted outsider leaks are
// reported High+Confirmed, both member-only reads are Low b-only-read, shared
// JSON-RPC paths stay distinct through Dedupe, and deployed mode is refused.
func TestAuthzOutsiderPOSTReadsFindsPlantedIssues(t *testing.T) {
	srv := httptest.NewServer(vulnApp())
	defer srv.Close()
	tu, err := target.Parse(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	acc := authz.Accounts{B: http.Header{"Authorization": {"Bearer token-b"}}, C: http.Header{"Authorization": {"Bearer token-c"}}}
	a := []map[string]string{{"name": "Authorization", "value": "Bearer token-a"}, {"name": "Content-Type", "value": "application/json"}}
	entry := func(path, body string) map[string]any {
		return map[string]any{
			"request": map[string]any{
				"method":   "POST",
				"url":      srv.URL + path,
				"headers":  a,
				"postData": map[string]any{"mimeType": "application/json", "text": body},
			},
			"response": map[string]any{"status": 200, "content": map[string]any{"text": `{}`}},
		}
	}
	ddp := func(id, method, params string) string {
		b, _ := json.Marshal(map[string]string{"message": `{"msg":"method","id":"` + id + `","method":"` + method + `","params":` + params + `}`})
		return string(b)
	}
	data, err := json.Marshal(map[string]any{"log": map[string]any{"entries": []any{
		entry("/api/teams/rpc", `{"jsonrpc":"2.0","method":"getTeamAuditNotes","params":{"team_id":3},"id":1}`),
		entry("/api/teams/rpc", `{"jsonrpc":"2.0","method":"getTeamRoster","params":{"team_id":3},"id":2}`),
		entry("/api/v1/method.call/loadRoomNotes", ddp("3", "loadRoomNotes", `["team3room9a",null,50]`)),
		entry("/api/v1/method.call/loadHistory", ddp("4", "loadHistory", `["team3room9a",null,50]`)),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	w, err := authz.ParseWrites(data, tu)
	if err != nil || len(w.POSTReads) != 4 {
		t.Fatalf("ParseWrites: %+v %v", w, err)
	}
	cfg := egress.Config{Local: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	// Negative test: deployed mode is refused before any request.
	if _, err := authz.CheckPOSTReads(context.Background(), egress.NewSession(cfg, egress.Hooks{}), w.POSTReads, acc, 100, target.Deployed); err == nil {
		t.Fatal("expected deployed mode refusal")
	}
	res, err := authz.CheckPOSTReads(context.Background(), egress.NewSession(cfg, egress.Hooks{}), w.POSTReads, acc, 100, target.Local)
	if err != nil || !res.CWorks() {
		t.Fatalf("%+v %v", res, err)
	}
	fs := findings.Dedupe(authz.POSTReadFindings(srv.URL, res, res.CWorks(), "alice@shop.test"))
	checkPlanted(t, srv.URL, fs, vulnAppOutsiderPOSTReadIssues)
	for _, f := range fs {
		switch f.RuleID {
		case "cross-account-read":
			if f.Severity != findings.High || f.Verdict != findings.Confirmed {
				t.Errorf("%s %s: sev=%s verdict=%s", f.RuleID, f.Location.URI, f.Severity, f.Verdict)
			}
		case "b-only-read":
			if f.Severity != findings.Low || f.Verdict != findings.CheckByHand || f.Blocker != findings.MaybeByDesign {
				t.Errorf("%s %s: sev=%s verdict=%s blocker=%s", f.RuleID, f.Location.URI, f.Severity, f.Verdict, f.Blocker)
			}
		}
	}
}

// TestAuthzOutsiderIDGuessingFindsPlantedIssues records only GET /api/rooms/room-102
// (which carol cannot read) and verifies that CheckIDGuesses finds the planted
// unrecorded neighbor leak at GET /api/rooms/room-101 as High+Confirmed CWE-639
// within MaxIDGuessRequests, while refusing target.Deployed (DoD 1.19, ADR 0110).
func TestAuthzOutsiderIDGuessingFindsPlantedIssues(t *testing.T) {
	srv := httptest.NewServer(vulnApp())
	defer srv.Close()
	tu, err := target.Parse(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	acc := authz.Accounts{B: http.Header{"Authorization": {"Bearer token-b"}}, C: http.Header{"Authorization": {"Bearer token-c"}}}
	a := []map[string]string{{"name": "Authorization", "value": "Bearer token-a"}, {"name": "Accept", "value": "application/json"}}
	data, err := json.Marshal(map[string]any{"log": map[string]any{"entries": []any{
		map[string]any{"request": map[string]any{"method": "GET", "url": srv.URL + "/api/rooms/room-102", "headers": a}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	h, err := authz.ParseHAR(data, tu)
	if err != nil || len(h.Requests) != 1 {
		t.Fatalf("%+v %v", h, err)
	}
	cfg := egress.Config{Local: true, ReadOnly: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	baseRes, err := authz.Check(context.Background(), egress.NewSession(cfg, egress.Hooks{}), h.Requests, acc, 100)
	if err != nil {
		t.Fatal(err)
	}
	// Negative test: deployed mode is refused before any request.
	if _, err := authz.CheckIDGuesses(context.Background(), egress.NewSession(cfg, egress.Hooks{}), h.Requests, baseRes, acc, "alice@shop.test", 100, target.Deployed); err == nil {
		t.Fatal("expected deployed mode refusal")
	}
	guessSess := egress.NewSession(cfg, egress.Hooks{})
	gRes, err := authz.CheckIDGuesses(context.Background(), guessSess, h.Requests, baseRes, acc, "alice@shop.test", 100, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	if gRes.Requests == 0 || gRes.Requests > authz.MaxIDGuessRequests || !gRes.CWorks() {
		t.Fatalf("unexpected guess result: reqs=%d cworks=%v", gRes.Requests, gRes.CWorks())
	}
	fs := authz.IDGuessFindings(srv.URL, gRes, "alice@shop.test")
	checkPlanted(t, srv.URL, fs, vulnAppOutsiderIDGuessIssues)
	for _, f := range fs {
		if f.Severity != findings.High || f.Verdict != findings.Confirmed {
			t.Errorf("%s %s: sev=%s verdict=%s", f.RuleID, f.Location.URI, f.Severity, f.Verdict)
		}
	}
}

// TestAuthzUnrecordedSpecWritesFindsPlantedIssue records only alice creating and
// reading invoice 1, adds unrecorded writes from /api/invoices/openapi.json,
// and verifies WriteCheck finds /void as High+Confirmed CWE-639 while refuting
// the 200 no-op /star endpoint via A's read-back (DoD 1.11, ADR 0111).
func TestAuthzUnrecordedSpecWritesFindsPlantedIssue(t *testing.T) {
	srv := httptest.NewServer(vulnApp())
	defer srv.Close()
	tu, err := target.Parse(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	cfg := egress.Config{Local: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	if ans, err := egress.SendHeader(context.Background(), cfg, http.MethodPost, "/api/invoices", http.Header{"Authorization": {"Bearer token-a"}}, []byte(`{}`), 1<<10); err != nil || ans.Status != 201 {
		t.Fatal(ans, err)
	}
	specAns, err := egress.SendHeader(context.Background(), cfg, http.MethodGet, "/api/invoices/openapi.json", nil, nil, 1<<16)
	if err != nil || specAns.Status != 200 {
		t.Fatal(specAns, err)
	}
	a := []map[string]string{{"name": "Authorization", "value": "Bearer token-a"}, {"name": "Content-Type", "value": "application/json"}}
	data, _ := json.Marshal(map[string]any{"log": map[string]any{"entries": []any{
		map[string]any{"request": map[string]any{"method": "POST", "url": srv.URL + "/api/invoices", "headers": a, "postData": map[string]any{"mimeType": "application/json", "text": `{}`}}, "response": map[string]any{"status": 201, "content": map[string]any{"text": `{"id":"1","status":"open"}`}}},
		map[string]any{"request": map[string]any{"method": "GET", "url": srv.URL + "/api/invoices/1", "headers": a}, "response": map[string]any{"status": 200, "content": map[string]any{"text": `{"id":"1","status":"open","starred":false}`}}},
	}}})
	w, err := authz.ParseWrites(data, tu)
	if err != nil {
		t.Fatal(err)
	}
	w.Writes = nil
	added := w.AddSpecWrites(specAns.Body, "json", "")
	if len(added) != 2 {
		t.Fatalf("added %d spec writes, want 2: %+v", len(added), added)
	}
	acc := authz.Accounts{B: http.Header{"Authorization": {"Bearer token-b"}}, C: http.Header{"Authorization": {"Bearer token-c"}}}
	// Negative test: WriteCheck refuses deployed mode.
	if _, err := authz.WriteCheck(context.Background(), egress.NewSession(cfg, egress.Hooks{}), w.Writes, acc, "alice@shop.test", 100, target.Deployed); err == nil {
		t.Fatal("expected deployed mode refusal")
	}
	res, err := authz.WriteCheck(context.Background(), egress.NewSession(cfg, egress.Hooks{}), w.Writes, acc, "alice@shop.test", 100, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	fs := authz.WriteFindings(srv.URL, res)
	checkPlanted(t, srv.URL, fs, vulnAppUnrecordedSpecWriteIssues)
	if len(fs) == 1 && (fs[0].Severity != findings.High || fs[0].Verdict != findings.Confirmed) {
		t.Errorf("unexpected spec-write finding: %+v", fs[0])
	}
}

// TestAuthzMultiStepFlowSkipFindsPlantedIssue records checkout and strict-checkout
// flows and verifies CheckFlows reports only the flawed CWE-841 checkout as
// High+Confirmed while refusing deployed mode (DoD 1.12, ADR 0111).
func TestAuthzMultiStepFlowSkipFindsPlantedIssue(t *testing.T) {
	srv := httptest.NewServer(vulnApp())
	defer srv.Close()
	tu, err := target.Parse(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	a := []map[string]string{{"name": "Authorization", "value": "Bearer token-a"}, {"name": "Content-Type", "value": "application/json"}}
	entry := func(method, p string, status int, ans string) map[string]any {
		return map[string]any{
			"request":  map[string]any{"method": method, "url": srv.URL + p, "headers": a, "postData": map[string]any{"mimeType": "application/json", "text": `{}`}},
			"response": map[string]any{"status": status, "content": map[string]any{"text": ans}},
		}
	}
	data, _ := json.Marshal(map[string]any{"log": map[string]any{"entries": []any{
		entry("POST", "/api/checkouts", 201, `{"id":"1"}`),
		entry("GET", "/api/checkouts/1", 200, `{"id":"1","paid":false,"status":"pending"}`),
		entry("POST", "/api/checkouts/1/pay", 200, `{"ok":true}`),
		entry("POST", "/api/checkouts/1/complete", 200, `{"status":"completed"}`),
		entry("POST", "/api/strict-checkouts", 201, `{"id":"2"}`),
		entry("GET", "/api/strict-checkouts/2", 200, `{"id":"2","paid":false,"status":"pending"}`),
		entry("POST", "/api/strict-checkouts/2/pay", 200, `{"ok":true}`),
		entry("POST", "/api/strict-checkouts/2/complete", 200, `{"status":"completed"}`),
	}}})
	w, err := authz.ParseWrites(data, tu)
	if err != nil || len(w.Flows) != 2 {
		t.Fatalf("ParseWrites: flows=%+v err=%v", w, err)
	}
	cfg := egress.Config{Local: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	for _, seedPath := range []string{"/api/checkouts", "/api/strict-checkouts"} {
		if ans, err := egress.SendHeader(context.Background(), cfg, http.MethodPost, seedPath, http.Header{"Authorization": {"Bearer token-a"}}, []byte(`{}`), 1<<10); err != nil || ans.Status != 201 {
			t.Fatal(seedPath, ans, err)
		}
	}
	if _, err := authz.CheckFlows(context.Background(), egress.NewSession(cfg, egress.Hooks{}), w.Flows, 100, target.Deployed); err == nil {
		t.Fatal("expected deployed mode refusal")
	}
	fRes, err := authz.CheckFlows(context.Background(), egress.NewSession(cfg, egress.Hooks{}), w.Flows, 100, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	fs := authz.FlowFindings(srv.URL, fRes)
	checkPlanted(t, srv.URL, fs, vulnAppFlowSkipIssues)
	if len(fs) == 1 && (fs[0].Severity != findings.High || fs[0].Verdict != findings.Confirmed) {
		t.Errorf("unexpected flow finding: %+v", fs[0])
	}
}

func checkPlanted(t *testing.T, origin string, fs []findings.Finding, want map[string]string) {
	t.Helper()
	found := map[string]bool{}
	for _, f := range fs {
		u, _ := url.Parse(f.Location.URI)
		found[f.RuleID+" "+u.Path] = true
	}
	for rule, issue := range want {
		if !found[rule] {
			t.Errorf("missed %s (rule %s)", issue, rule)
		}
	}
	if len(fs) != len(want) {
		t.Errorf("%d findings, want %d: %+v", len(fs), len(want), fs)
	}
}
