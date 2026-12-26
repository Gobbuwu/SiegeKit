package authz

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

func TestParseGraphQLHAR(t *testing.T) {
	u := mustTarget(t, "http://127.0.0.1:3000/")
	orig := "http://127.0.0.1:3000"
	har := writeHAR(t, []writeEntry{
		// Valid POST query with operationName.
		{method: "POST", url: orig + "/graphql", mime: "application/json", body: `{"operationName":"GetInvoice","query":"query GetInvoice($id: ID!) { invoice(id: $id) { id owner } }","variables":{"id":101}}`},
		// Valid GET query.
		{method: "GET", url: orig + "/api/graphql?query=" + url.QueryEscape(`query GetProfile($id: ID!) { profile(id: $id) { email } }`) + "&variables=" + url.QueryEscape(`{"id":7}`)},
		// Duplicate POST query -> deduplicated.
		{method: "POST", url: orig + "/graphql", mime: "application/json", body: `{"operationName":"GetInvoice","query":"query GetInvoice($id: ID!) { invoice(id: $id) { id owner } }","variables":{"id":101}}`},
		// Mutation & subscription -> skipped from query replay, but endpoint recorded.
		{method: "POST", url: orig + "/v2/graphql", mime: "application/json", body: `{"query":"mutation EditNote { editNote(id: 1) { ok } }"}`},
		{method: "POST", url: orig + "/graphql", mime: "application/json", body: `{"query":"subscription OnMsg { messageAdded { id } }"}`},
		// Lockout-named query -> never replayed.
		{method: "POST", url: orig + "/graphql", mime: "application/json", body: `{"query":"query verifyToken { verifyToken(code: \"123\") { ok } }"}`},
		// Fragment named query before mutation -> classified as mutation, not query.
		{method: "POST", url: orig + "/graphql", mime: "application/json", body: `{"query":"fragment query on User { id } mutation { deleteUser(id: 1) { ok } }"}`},
		// Comma-separated mutation -> classified as mutation, not query.
		{method: "POST", url: orig + "/graphql", mime: "application/json", body: `{"query":",mutation m { deleteItem { ok } }"}`},
		// String literal containing "mutation" inside a shorthand query -> kept as query.
		{method: "POST", url: orig + "/graphql", mime: "application/json", body: `{"query":"{ searchNotes(term: \"mutation { deleteUser }\") { id } }"}`},
		// Non-GraphQL REST GET & different origin -> ignored.
		{method: "GET", url: orig + "/api/items/1"},
		{method: "POST", url: "https://other.example/graphql", mime: "application/json", body: `{"query":"{ me { id } }"}`},
	})
	g, err := ParseGraphQLHAR(har, u)
	if err != nil {
		t.Fatalf("ParseGraphQLHAR: %v", err)
	}
	wantEndpoints := []string{"/graphql", "/api/graphql", "/v2/graphql"}
	if !slices.Equal(g.Endpoints, wantEndpoints) {
		t.Fatalf("Endpoints = %v, want %v", g.Endpoints, wantEndpoints)
	}
	if len(g.Queries) != 3 {
		t.Fatalf("len(Queries) = %d, want 3: %+v", len(g.Queries), g.Queries)
	}
	if g.Queries[0].Method != http.MethodPost || g.Queries[0].MethodName != "GetInvoice" {
		t.Errorf("Query[0] = %+v", g.Queries[0])
	}
	if g.Queries[1].Method != http.MethodGet || g.Queries[1].MethodName != "GetProfile" {
		t.Errorf("Query[1] = %+v", g.Queries[1])
	}
	if g.Queries[2].Method != http.MethodPost || g.Queries[2].MethodName != "searchNotes" {
		t.Errorf("Query[2] = %+v", g.Queries[2])
	}
	if g.Duplicate != 1 || g.SkippedMutations != 3 || g.SkippedSubscriptions != 1 || g.Lockout != 1 {
		t.Errorf("counts dup=%d mut=%d sub=%d lock=%d", g.Duplicate, g.SkippedMutations, g.SkippedSubscriptions, g.Lockout)
	}

	// Verify query and endpoint caps produce GapOverLimit.
	var many []writeEntry
	for i := range MaxGraphQLQueries + 5 {
		ep := "/graphql"
		if i < MaxGraphQLEndpoints+3 {
			ep = "/gql-" + strconv.Itoa(i)
		}
		many = append(many, writeEntry{
			method: "POST",
			url:    orig + ep,
			mime:   "application/json",
			body:   `{"query":"{ item` + strconv.Itoa(i) + `(id: ` + strconv.Itoa(i+1) + `) { id } }"}`,
		})
	}
	capped, err := ParseGraphQLHAR(writeHAR(t, many), u)
	if err != nil {
		t.Fatalf("capped ParseGraphQLHAR: %v", err)
	}
	if len(capped.Queries) != MaxGraphQLQueries || capped.OverLimit != 5 {
		t.Errorf("queries=%d over=%d, want %d/5", len(capped.Queries), capped.OverLimit, MaxGraphQLQueries)
	}
	if len(capped.Endpoints) != MaxGraphQLEndpoints || capped.EndpointsOverLimit != 4 {
		t.Errorf("endpoints=%d over=%d, want %d/4", len(capped.Endpoints), capped.EndpointsOverLimit, MaxGraphQLEndpoints)
	}
	if len(capped.EndpointGaps) != 4 || capped.EndpointGaps[0].Cause != report.GapOverLimit {
		t.Errorf("expected 4 EndpointGaps in %+v", capped.EndpointGaps)
	}
	if len(capped.QueryGaps) != 5 || capped.QueryGaps[0].Cause != report.GapOverLimit {
		t.Errorf("expected 5 QueryGaps in %+v", capped.QueryGaps)
	}
}

func TestGraphQLControlSwap(t *testing.T) {
	// 1. JSON variables + inline query args, preserving variable definitions and pagination args.
	body := []byte(`{"operationName":"GetInvoice","query":"query GetInvoice($id: ID!, $limit: Int = 10) { invoice(id: $id, tenantId: 42, limit: 20) { total } note(noteId: \"550e8400-e29b-41d4-a716-446655440000\") { text } }","variables":{"id":101,"limit":20}}`)
	if !hasRequestID("/graphql", body) {
		t.Fatal("hasRequestID = false, want true")
	}
	_, cBody, swaps, ok := controlRequestSwap("/graphql", body)
	if !ok {
		t.Fatal("controlRequestSwap ok = false")
	}
	var decoded map[string]any
	if err := decodeJSONUseNumber(cBody, &decoded); err != nil {
		t.Fatalf("cBody invalid JSON: %v\n%s", err, cBody)
	}
	vars := decoded["variables"].(map[string]any)
	if vars["id"] == json.Number("101") {
		t.Errorf("variables.id was not swapped: %v", vars["id"])
	}
	if vars["limit"] != json.Number("20") {
		t.Errorf("pagination arg limit mutated: %v", vars["limit"])
	}
	cq := decoded["query"].(string)
	if !strings.Contains(cq, "query GetInvoice($id: ID!, $limit: Int = 10)") {
		t.Errorf("variable definitions mutated: %s", cq)
	}
	if strings.Contains(cq, "tenantId: 42") || strings.Contains(cq, "550e8400-e29b-41d4-a716-446655440000") {
		t.Errorf("inline args not swapped: %s", cq)
	}
	if !strings.Contains(cq, "limit: 20") {
		t.Errorf("inline pagination arg limit mutated: %s", cq)
	}
	if len(swaps) != 3 {
		t.Errorf("swaps = %v, want 3 entries", swaps)
	}

	// 2. GET GraphQL URL query parameter (?query=...&variables=...).
	getPath := "/graphql?query=" + url.QueryEscape(`{ invoice(id: 101) { owner } }`) + "&variables=" + url.QueryEscape(`{"invoiceId":77}`)
	if !hasRequestID(getPath, nil) {
		t.Fatal("GET GraphQL hasRequestID = false")
	}
	cPath, _, getSwaps, ok := controlRequestSwap(getPath, nil)
	if !ok || len(getSwaps) != 2 {
		t.Fatalf("GET controlRequestSwap ok=%v swaps=%v path=%s", ok, getSwaps, cPath)
	}
	pu, err := url.Parse("http://localhost:3000" + cPath)
	if err != nil {
		t.Fatalf("invalid swapped path %q: %v", cPath, err)
	}
	if strings.Contains(pu.Query().Get("query"), "101") || strings.Contains(pu.Query().Get("variables"), "77") {
		t.Errorf("GET query/variables still hold original IDs: %s", cPath)
	}

	// 3. Ordinary REST URL with non-GraphQL ?query= must remain untouched.
	restPath := "/search?query=101"
	restControl, _, _, restOK := controlRequestSwap(restPath, nil)
	if !restOK || restControl != "/search?query=987654321" {
		t.Errorf("REST swap changed unexpectedly: ok=%v path=%q", restOK, restControl)
	}
}

func TestCheckGraphQLQueries(t *testing.T) {
	const (
		tokA = "Bearer gql-tok-a"
		tokB = "Bearer gql-tok-b"
		tokC = "Bearer gql-tok-c"
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		var queryStr string
		var vars map[string]any
		switch r.Method {
		case http.MethodGet:
			queryStr = r.URL.Query().Get("query")
			if v := r.URL.Query().Get("variables"); v != "" {
				_ = decodeJSONUseNumber([]byte(v), &vars)
			}
		case http.MethodPost:
			b, _ := io.ReadAll(r.Body)
			var req map[string]any
			_ = decodeJSONUseNumber(b, &req)
			queryStr, _ = req["query"].(string)
			if vm, ok := req["variables"].(map[string]any); ok {
				vars = vm
			}
		}
		w.Header().Set("Content-Type", "application/json")
		id := ""
		if vars != nil {
			if n, ok := vars["id"].(json.Number); ok {
				id = n.String()
			} else if s, ok := vars["id"].(string); ok {
				id = s
			}
		}
		switch {
		case strings.Contains(queryStr, "strictNote"):
			// Owner-enforced: Alice gets 200 data; C, B, no-login get 200 with GraphQL errors and null data.
			if auth != tokA {
				_, _ = io.WriteString(w, `{"data":{"strictNote":null},"errors":[{"message":"forbidden"}]}`)
				return
			}
			_, _ = io.WriteString(w, `{"data":{"strictNote":{"id":"55","body":"alice private note"}},"extensions":{"timingMs":12}}`)
		case strings.Contains(queryStr, "invoice"):
			// Vulnerable BOLA: no-login refused in HTTP 200 errors, C and B can read Alice's invoice 101.
			if auth == "" {
				_, _ = io.WriteString(w, `{"data":{"invoice":null},"errors":[{"message":"authentication required"}]}`)
				return
			}
			if id != "" && id != "101" {
				_, _ = io.WriteString(w, `{"data":{"invoice":null},"errors":[{"message":"not found"}]}`)
				return
			}
			_, _ = io.WriteString(w, `{"data":{"invoice":{"id":"101","owner":"alice@example.test","amount":4200}}}`)
		default:
			_, _ = io.WriteString(w, `{"data":{"me":{"email":"`+auth+`"}}}`)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	u := mustTarget(t, srv.URL+"/")
	har := writeHAR(t, []writeEntry{
		{method: "POST", url: srv.URL + "/graphql", mime: "application/json",
			headers: map[string]string{"Authorization": tokA},
			body:    `{"operationName":"GetInvoice","query":"query GetInvoice($id: ID!) { invoice(id: $id) { id owner amount } }","variables":{"id":101}}`},
		{method: "POST", url: srv.URL + "/graphql", mime: "application/json",
			headers: map[string]string{"Authorization": tokA},
			body:    `{"operationName":"StrictNote","query":"query StrictNote($id: ID!) { strictNote(id: $id) { id body } }","variables":{"id":55}}`},
	})
	g, err := ParseGraphQLHAR(har, u)
	if err != nil {
		t.Fatalf("ParseGraphQLHAR: %v", err)
	}
	sess := egress.NewSession(egress.Config{
		Target: u, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Local: true,
	}, egress.Hooks{})
	acc := Accounts{B: http.Header{"Authorization": {tokB}}, C: http.Header{"Authorization": {tokC}}}

	// Deployed / ReadOnly must refuse.
	if _, err := CheckGraphQLQueries(context.Background(), sess, g.Queries, acc, 0, target.Deployed); err == nil {
		t.Fatal("expected error in Deployed mode")
	}

	res, err := CheckGraphQLQueries(context.Background(), sess, g.Queries, acc, 0, target.Local)
	if err != nil {
		t.Fatalf("CheckGraphQLQueries: %v", err)
	}
	cWorks := res.CWorks()
	if !cWorks {
		t.Fatalf("expected CWorks=true (GET/POST 200 GraphQL error distinction)")
	}
	fs := GraphQLQueryFindings(u.Origin(), res, cWorks, "alice@example.test")
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1 (zero FP on strictNote): %+v", len(fs), fs)
	}
	f := fs[0]
	if f.RuleID != "cross-account-read" || f.Severity != findings.High || f.Verdict != findings.Confirmed {
		t.Errorf("unexpected finding %+v", f)
	}
	if !slices.Contains(f.CWEs, "CWE-639") || f.Variant != "operation GetInvoice" {
		t.Errorf("unexpected CWEs=%v Variant=%q", f.CWEs, f.Variant)
	}
	if len(f.Sources) != 1 || f.Sources[0].Plugin != "graphql" {
		t.Errorf("unexpected Sources = %+v", f.Sources)
	}
	sum := GraphQLQuerySummary(res, g, cWorks, "alice@example.test")
	if !strings.Contains(sum, "replayed 2 GraphQL query request(s)") || !strings.Contains(sum, "1 readable by account C or B") {
		t.Errorf("unexpected summary: %q", sum)
	}
	withLockout := *g
	withLockout.Lockout = 1
	if lsum := GraphQLQuerySummary(res, &withLockout, cWorks, "alice@example.test"); !strings.Contains(lsum, "1 GraphQL query(s) not replayed because their names match lockout") {
		t.Errorf("summary missing lockout note: %q", lsum)
	}
}
