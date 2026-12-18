package authz

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

func TestParseFlowsExtractionGateAndFinal(t *testing.T) {
	tu := mustTarget(t, "http://localhost:3000/")
	aHeaders := []map[string]string{{"name": "Authorization", "value": "Bearer A"}}
	entry := func(method, p string, status int, ans string) map[string]any {
		e := map[string]any{
			"request":  map[string]any{"method": method, "url": "http://localhost:3000" + p, "headers": aHeaders},
			"response": map[string]any{"status": status, "content": map[string]any{"text": ans}},
		}
		if writeMethods[method] {
			e["request"].(map[string]any)["postData"] = map[string]any{"mimeType": "application/json", "text": `{}`}
		}
		return e
	}

	// Checkout flow with 2 gates (shipping, pay) and final complete, plus
	// Gitea-shaped sibling POSTs on issue 2 (comments + title) which must NOT form a flow.
	entries := []any{
		entry("POST", "/api/checkouts", 201, `{"id":"10"}`),
		entry("GET", "/api/checkouts/10", 200, `{"id":"10","status":"pending"}`),
		entry("POST", "/api/checkouts/10/shipping", 200, `{"ok":true}`),
		entry("POST", "/api/checkouts/10/pay", 200, `{"ok":true}`),
		entry("POST", "/api/checkouts/10/complete", 200, `{"status":"completed"}`),
		entry("POST", "/api/issues", 201, `{"id":"2"}`),
		entry("GET", "/api/issues/2", 200, `{"id":"2","title":"t"}`),
		entry("POST", "/api/issues/2/comments", 201, `{"id":"99"}`),
		entry("POST", "/api/issues/2/title", 200, `{"title":"t2"}`),
	}
	b, _ := json.Marshal(map[string]any{"log": map[string]any{"entries": entries}})
	w, err := ParseWrites(b, tu)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Flows) != 2 {
		t.Fatalf("flows %d, want 2: %+v", len(w.Flows), w.Flows)
	}
	// Immediate gate (/pay) tested first with /shipping kept as Prereq.
	if w.Flows[0].Skipped.Path != "/api/checkouts/10/pay" || len(w.Flows[0].Prereqs) != 1 || w.Flows[0].Prereqs[0].Path != "/api/checkouts/10/shipping" || w.Flows[0].Final.Path != "/api/checkouts/10/complete" {
		t.Errorf("unexpected first flow: %+v", w.Flows[0])
	}
	if w.Flows[1].Skipped.Path != "/api/checkouts/10/shipping" || len(w.Flows[1].Prereqs) != 1 || w.Flows[1].Prereqs[0].Path != "/api/checkouts/10/pay" {
		t.Errorf("unexpected second flow: %+v", w.Flows[1])
	}

	// Test MaxFlows = 10 cap and GapOverLimit reporting.
	var capEntries []any
	for i := 0; i < MaxFlows+3; i++ {
		id := fmt.Sprintf("%d", i+1)
		capEntries = append(capEntries,
			entry("POST", fmt.Sprintf("/api/f%02d", i), 201, fmt.Sprintf(`{"id":%q}`, id)),
			entry("GET", fmt.Sprintf("/api/f%02d/%s", i, id), 200, `{"status":"pending"}`),
			entry("POST", fmt.Sprintf("/api/f%02d/%s/pay", i, id), 200, `{"ok":true}`),
			entry("POST", fmt.Sprintf("/api/f%02d/%s/complete", i, id), 200, `{"ok":true}`),
		)
	}
	cb, _ := json.Marshal(map[string]any{"log": map[string]any{"entries": capEntries}})
	cw, err := ParseWrites(cb, tu)
	if err != nil {
		t.Fatal(err)
	}
	if len(cw.Flows) != MaxFlows || cw.FlowsOverLimit != 3 {
		t.Fatalf("flows=%d over=%d, want %d/3", len(cw.Flows), cw.FlowsOverLimit, MaxFlows)
	}
	gapFound := false
	for _, g := range cw.Gaps {
		if g.Cause == report.GapOverLimit && strings.Contains(g.Detail, "workflow step-skip check") {
			gapFound = true
		}
	}
	if !gapFound {
		t.Errorf("missing GapOverLimit for flows: %+v", cw.Gaps)
	}
}

func TestCheckFlowsStepSkippingAndZeroFP(t *testing.T) {
	noSleep(t)
	var mu sync.Mutex
	type inst struct {
		kind   string
		paid   bool
		status string
	}
	items := map[string]*inst{"1": {kind: "flawed", paid: true, status: "completed"}, "2": {kind: "strict", paid: true, status: "completed"}, "3": {kind: "noop", paid: true, status: "completed"}}
	nextID := 100

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer A" {
			http.Error(w, "login required", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		var kind string
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/checkouts"):
			kind = "flawed"
		case strings.HasPrefix(r.URL.Path, "/api/strict-checkouts"):
			kind = "strict"
		case strings.HasPrefix(r.URL.Path, "/api/noop-checkouts"):
			kind = "noop"
		default:
			http.NotFound(w, r)
			return
		}
		base := "/api/" + map[string]string{"flawed": "checkouts", "strict": "strict-checkouts", "noop": "noop-checkouts"}[kind]
		rest := strings.TrimPrefix(r.URL.Path, base)
		if r.Method == http.MethodPost && (rest == "" || rest == "/") {
			id := fmt.Sprintf("%d", nextID)
			nextID++
			items[id] = &inst{kind: kind, status: "pending"}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"id":%q,"status":"pending"}`, id)
			return
		}
		rest = strings.TrimPrefix(rest, "/")
		id, action, _ := strings.Cut(rest, "/")
		it := items[id]
		if it == nil || it.kind != kind {
			http.NotFound(w, r)
			return
		}
		switch {
		case r.Method == http.MethodGet && action == "":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"id":%q,"paid":%t,"status":%q}`, id, it.paid, it.status)
		case r.Method == http.MethodPost && action == "pay":
			it.paid, it.status = true, "paid"
			fmt.Fprint(w, `{"ok":true}`)
		case r.Method == http.MethodPost && action == "complete":
			switch it.kind {
			case "flawed":
				// Vulnerable CWE-841: skips paid check and marks completed.
				it.status = "completed"
				fmt.Fprint(w, `{"status":"completed"}`)
			case "strict":
				if !it.paid {
					http.Error(w, `{"error":"payment required"}`, http.StatusConflict)
					return
				}
				it.status = "completed"
				fmt.Fprint(w, `{"status":"completed"}`)
			case "noop":
				// Returns 200 ok without transitioning state.
				fmt.Fprint(w, `{"ok":true}`)
			}
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	tu := mustTarget(t, srv.URL+"/")
	cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	aHeaders := []map[string]string{{"name": "Authorization", "value": "Bearer A"}}
	entry := func(method, p string, status int, ans string) map[string]any {
		e := map[string]any{
			"request":  map[string]any{"method": method, "url": srv.URL + p, "headers": aHeaders},
			"response": map[string]any{"status": status, "content": map[string]any{"text": ans}},
		}
		if writeMethods[method] {
			e["request"].(map[string]any)["postData"] = map[string]any{"mimeType": "application/json", "text": `{}`}
		}
		return e
	}
	harBytes, _ := json.Marshal(map[string]any{"log": map[string]any{"entries": []any{
		entry("POST", "/api/checkouts", 201, `{"id":"1"}`),
		entry("GET", "/api/checkouts/1", 200, `{"id":"1","paid":false,"status":"pending"}`),
		entry("POST", "/api/checkouts/1/pay", 200, `{"ok":true}`),
		entry("POST", "/api/checkouts/1/complete", 200, `{"status":"completed"}`),
		entry("POST", "/api/strict-checkouts", 201, `{"id":"2"}`),
		entry("GET", "/api/strict-checkouts/2", 200, `{"id":"2","paid":false,"status":"pending"}`),
		entry("POST", "/api/strict-checkouts/2/pay", 200, `{"ok":true}`),
		entry("POST", "/api/strict-checkouts/2/complete", 200, `{"status":"completed"}`),
		entry("POST", "/api/noop-checkouts", 201, `{"id":"3"}`),
		entry("GET", "/api/noop-checkouts/3", 200, `{"id":"3","paid":false,"status":"pending"}`),
		entry("POST", "/api/noop-checkouts/3/pay", 200, `{"ok":true}`),
		entry("POST", "/api/noop-checkouts/3/complete", 200, `{"status":"completed"}`),
	}}})
	w, err := ParseWrites(harBytes, tu)
	if err != nil || len(w.Flows) != 3 {
		t.Fatalf("ParseWrites: flows=%d err=%v", len(w.Flows), err)
	}

	// Negative tests: deployed mode and read-only session refused before any request.
	if _, err := CheckFlows(context.Background(), sess(cfg), w.Flows, 100, target.Deployed); err == nil {
		t.Fatal("expected error in deployed mode")
	}
	roCfg := cfg
	roCfg.ReadOnly = true
	if _, err := CheckFlows(context.Background(), sess(roCfg), w.Flows, 100, target.Local); err == nil {
		t.Fatal("expected error in read-only mode")
	}

	res, err := CheckFlows(context.Background(), sess(cfg), w.Flows, 100, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	fs := FlowFindings(srv.URL, res)
	if len(fs) != 1 {
		t.Fatalf("findings %d, want 1: %+v", len(fs), fs)
	}
	f := fs[0]
	if f.RuleID != "workflow-step-skipped" || f.Severity != findings.High || f.Verdict != findings.Confirmed ||
		f.Location.URI != srv.URL+"/api/checkouts/1/complete" || !slices.Contains(f.CWEs, "CWE-841") ||
		!strings.Contains(f.Message, "POST /api/checkouts/1/pay") {
		t.Errorf("unexpected finding: %+v", f)
	}

	// noop-checkouts must be refuted via RefutedByRead with matching fingerprint;
	// strict-checkouts returns 409 and is a normal negative (no candidate).
	fin := report.NewFinish(WriteID, Family, "siegekit", "test")
	RecordFlowCandidates(fin, srv.URL, res)
	fin.Ran(len(fs))
	ref := fin.Done().Refuted()
	if len(ref) != 1 || ref[0].Path != "/api/noop-checkouts/3/complete" || ref[0].Cause != string(report.RefutedByRead) {
		t.Errorf("refuted candidates %+v, want 1 RefutedByRead for /api/noop-checkouts/3/complete", ref)
	}
	if sum := res.summary(w); !strings.Contains(sum, "1 workflow step-skipping") || !strings.Contains(sum, "3 object(s) made for account A") {
		t.Errorf("unexpected flow summary: %q", sum)
	}
}

func TestFlowsHardeningGraphQLMatrix429NoisyAndGaps(t *testing.T) {
	noSleep(t)
	tu := mustTarget(t, "http://localhost:3000/")
	aHeaders := []map[string]string{{"name": "Authorization", "value": "Bearer A"}}
	entry := func(method, p, body string, status int, ans string) map[string]any {
		e := map[string]any{
			"request":  map[string]any{"method": method, "url": "http://localhost:3000" + p, "headers": aHeaders},
			"response": map[string]any{"status": status, "content": map[string]any{"text": ans}},
		}
		if body != "" {
			e["request"].(map[string]any)["postData"] = map[string]any{"mimeType": "application/json", "text": body}
		}
		return e
	}

	// GraphQL creates must be excluded from flowsFor; matrix params (;jsessionid=secret)
	// must be stripped by report.URLGapPath from Label, finding URI, and candidates.
	harBytes, _ := json.Marshal(map[string]any{"log": map[string]any{"entries": []any{
		entry("POST", "/graphql", `{"query":"mutation createOrder { createOrder { id } }"}`, 200, `{"data":{"createOrder":{"id":"7"}}}`),
		entry("GET", "/graphql/7", "", 200, `{"id":"7"}`),
		entry("POST", "/graphql/7/pay", `{}`, 200, `{"ok":true}`),
		entry("POST", "/graphql/7/complete", `{}`, 200, `{"ok":true}`),
		entry("POST", "/api/flows", `{}`, 201, `{"id":"9"}`),
		entry("GET", "/api/flows/9", "", 200, `{"id":"9","status":"pending"}`),
		entry("POST", "/api/flows/9/pay;jsessionid=secret", `{}`, 200, `{"ok":true}`),
		entry("POST", "/api/flows/9/complete;jsessionid=secret", `{}`, 200, `{"ok":true}`),
	}}})
	w, err := ParseWrites(harBytes, tu)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Flows) != 1 {
		t.Fatalf("flows=%d, want 1 (GraphQL create excluded): %+v", len(w.Flows), w.Flows)
	}
	if lbl := w.Flows[0].Label(); strings.Contains(lbl, "jsessionid") || strings.Contains(lbl, "secret") {
		t.Fatalf("matrix param leaked into Flow.Label: %q", lbl)
	}

	// Server triggers: (1) noisy/inconclusive read-back + 429 on second GET -> Medium CheckByHand + Rate429=1;
	// (2) prereq failure -> GapNoAnswer; (3) recreate failure -> GapNoAnswer.
	var createCount, getCount int
	srv := httptest.NewServer(http.HandlerFunc(func(resp http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/flows":
			createCount++
			if createCount > 1 {
				http.Error(resp, "fail create", http.StatusBadRequest)
				return
			}
			resp.WriteHeader(http.StatusCreated)
			fmt.Fprint(resp, `{"id":"20"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/flows/20":
			getCount++
			// Differing status on Again triggers Noisy -> readInconclusive and increments Rate429.
			if getCount == 2 {
				http.Error(resp, "slow down", http.StatusTooManyRequests)
				return
			}
			fmt.Fprint(resp, `{"id":"20","status":"pending"}`)
		case strings.HasPrefix(r.URL.Path, "/api/flows/20/complete"):
			fmt.Fprint(resp, `{"ok":true}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/bad-prereq":
			resp.WriteHeader(http.StatusCreated)
			fmt.Fprint(resp, `{"id":"30"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/bad-prereq/30/shipping":
			http.Error(resp, "prereq failed", http.StatusBadRequest)
		default:
			http.NotFound(resp, r)
		}
	}))
	defer srv.Close()

	srvTarget := mustTarget(t, srv.URL+"/")
	cfg := egress.Config{Target: srvTarget, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	noisyFlow := w.Flows[0]
	noisyFlow.Final.Header = http.Header{"Authorization": {"Bearer A"}}
	recreateFailFlow := w.Flows[0]
	recreateFailFlow.Final.Header = http.Header{"Authorization": {"Bearer A"}}
	prereqFailFlow := Flow{
		Create:   Create{Path: "/api/bad-prereq", Field: []string{"id"}, OldID: "1"},
		Prereqs:  []Step{{Method: http.MethodPost, Path: "/api/bad-prereq/1/shipping", Body: []byte(`{}`)}},
		Skipped:  Step{Method: http.MethodPost, Path: "/api/bad-prereq/1/pay", Body: []byte(`{}`)},
		Final:    Write{Method: http.MethodPost, Path: "/api/bad-prereq/1/complete", Body: []byte(`{}`), RecordedStatus: 200},
		ReadPath: "/api/bad-prereq/1",
	}

	res, err := CheckFlows(context.Background(), sess(cfg), []Flow{noisyFlow, prereqFailFlow, recreateFailFlow}, 100, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	if res.Rate429 != 1 {
		t.Errorf("Rate429 = %d, want 1", res.Rate429)
	}
	fs := FlowFindings(srv.URL, res)
	if len(fs) != 1 || fs[0].Severity != findings.Medium || fs[0].Verdict != findings.CheckByHand || fs[0].Blocker != findings.OutcomeUnseen ||
		strings.Contains(fs[0].Location.URI, "jsessionid") || strings.Contains(fs[0].Message, "secret") {
		t.Errorf("unexpected noisy flow finding: %+v", fs)
	}
	if gaps := res.Gaps(); len(gaps) != 2 || gaps[0].Cause != report.GapNoAnswer || gaps[1].Cause != report.GapNoAnswer {
		t.Errorf("expected 2 GapNoAnswer gaps for prereq/recreate failures, got %+v", gaps)
	}
}

func TestFlowsSharedIDResourceAttributionCopyReadNounAndVerifyTLS(t *testing.T) {
	noSleep(t)
	tu := mustTarget(t, "http://localhost:3000/")
	aHeaders := []map[string]string{{"name": "Authorization", "value": "Bearer A"}}
	entry := func(method, p string, status int, ans string) map[string]any {
		e := map[string]any{
			"request":  map[string]any{"method": method, "url": "http://localhost:3000" + p, "headers": aHeaders},
			"response": map[string]any{"status": status, "content": map[string]any{"mimeType": "application/json", "text": ans}},
		}
		if method != http.MethodGet {
			e["request"].(map[string]any)["postData"] = map[string]any{"mimeType": "application/json", "text": `{}`}
		}
		return e
	}
	// Finding 1: POST /api/users returns {"id":"1"} BEFORE POST /api/checkouts returns {"id":"1"}.
	// Even with only GET /api/checkouts/1 recorded, flowsFor must bind /api/checkouts/1/pay -> complete
	// to POST /api/checkouts (not POST /api/users).
	harData, _ := json.Marshal(map[string]any{"log": map[string]any{"entries": []any{
		entry(http.MethodPost, "/api/users", 201, `{"id":"1"}`),
		entry(http.MethodGet, "/api/users/1", 200, `{"id":"1","name":"alice"}`),
		entry(http.MethodPost, "/api/checkouts", 201, `{"id":"1"}`),
		entry(http.MethodGet, "/api/checkouts/1", 200, `{"id":"1","status":"draft"}`),
		entry(http.MethodPost, "/api/checkouts/1/pay", 200, `{"ok":true}`),
		entry(http.MethodPost, "/api/checkouts/1/complete", 200, `{"status":"done"}`),
	}}})
	w, err := ParseWrites(harData, tu)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Flows) != 1 || w.Flows[0].Create.Path != "/api/checkouts" || w.Flows[0].ReadPath != "/api/checkouts/1" {
		t.Fatalf("flowsFor misattributed shared auto-increment ID flow: %+v", w.Flows)
	}

	// Finding 2: CheckFlows reading fl.ReadPath whose noun does not match copy's noun (/api/order-summary/1
	// vs Create /api/orders) must NOT refute as RefutedByRead; must treat read as inconclusive (Medium CheckByHand).
	srv := httptest.NewServer(http.HandlerFunc(func(resp http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/orders":
			resp.WriteHeader(http.StatusCreated)
			fmt.Fprint(resp, `{"id":"2"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/order-summary/1":
			// Unchanged original order #1 (because copy ID "2" was not substituted for mismatched noun "order-summary").
			fmt.Fprint(resp, `{"id":"1","status":"completed"}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/order-summary/987654"):
			http.NotFound(resp, r)
		case r.Method == http.MethodPost && r.URL.Path == "/api/orders/2/complete":
			fmt.Fprint(resp, `{"status":"completed"}`)
		default:
			http.NotFound(resp, r)
		}
	}))
	defer srv.Close()

	srvTarget := mustTarget(t, srv.URL+"/")
	fl := Flow{
		Create:   Create{Path: "/api/orders", Field: []string{"id"}, OldID: "1"},
		Skipped:  Step{Method: http.MethodPost, Path: "/api/orders/1/pay", Body: []byte(`{}`)},
		Final:    Write{Method: http.MethodPost, Path: "/api/orders/1/complete", Header: http.Header{"Authorization": {"Bearer A"}}, Body: []byte(`{}`), RecordedStatus: 200},
		ReadPath: "/api/order-summary/1",
	}
	res, err := CheckFlows(context.Background(), sess(egress.Config{Local: true, Target: srvTarget, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}), []Flow{fl}, 100, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	if res.Replays[0].ReadNamesCopy {
		t.Errorf("ReadNamesCopy = true for non-copy read /api/order-summary/1")
	}
	fs := FlowFindings(srv.URL, res)
	if len(fs) != 1 || fs[0].Severity != findings.Medium || fs[0].Verdict != findings.CheckByHand {
		t.Errorf("expected 1 Medium CheckByHand when ReadNamesCopy is false, got %+v", fs)
	}
	if c := res.Replays[0].refutedBy(); c != "" {
		t.Errorf("expected empty refutedBy when ReadNamesCopy is false, got %q", c)
	}

	// Finding 5: CheckFlows must refuse VerifyTLS: true even if target.Local is passed.
	if _, err := CheckFlows(context.Background(), sess(egress.Config{Local: true, VerifyTLS: true, Target: srvTarget, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}), []Flow{fl}, 100, target.Local); err == nil {
		t.Error("CheckFlows accepted VerifyTLS: true")
	}
}
