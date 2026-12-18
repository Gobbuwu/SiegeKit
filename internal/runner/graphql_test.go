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
	"github.com/Gobbuwu/SiegeKit/internal/graphql"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

func TestGraphQLFindsPlantedIssues(t *testing.T) {
	srv := httptest.NewServer(vulnApp())
	defer srv.Close()
	tu, err := target.Parse(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	aHdr := []map[string]string{
		{"name": "Authorization", "value": "Bearer token-a"},
		{"name": "Content-Type", "value": "application/json"},
	}
	entries := []any{
		map[string]any{
			"request": map[string]any{
				"method":   "POST",
				"url":      srv.URL + "/graphql",
				"headers":  aHdr,
				"postData": map[string]any{"mimeType": "application/json", "text": `{"operationName":"GetInvoice","query":"query GetInvoice($id: ID!) { invoice(id: $id) { id owner amount } }","variables":{"id":101}}`},
			},
		},
		map[string]any{
			"request": map[string]any{
				"method":   "POST",
				"url":      srv.URL + "/graphql",
				"headers":  aHdr,
				"postData": map[string]any{"mimeType": "application/json", "text": `{"operationName":"StrictNote","query":"query StrictNote($id: ID!) { strictNote(id: $id) { id text } }","variables":{"id":55}}`},
			},
		},
	}
	harBytes, err := json.Marshal(map[string]any{"log": map[string]any{"entries": entries}})
	if err != nil {
		t.Fatal(err)
	}
	gqlHAR, err := authz.ParseGraphQLHAR(harBytes, tu)
	if err != nil {
		t.Fatalf("ParseGraphQLHAR: %v", err)
	}

	// Local run: introspection + batching + HAR query BOLA with zero FP on strictNote.
	sessLocal := egress.NewSession(egress.Config{
		Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Local: true, Version: "test",
	}, egress.Hooks{})
	acc := authz.Accounts{
		B: http.Header{"Authorization": {"Bearer token-b"}},
		C: http.Header{"Authorization": {"Bearer token-c"}},
	}
	resLocal, err := graphql.Check(context.Background(), sessLocal, graphql.Options{
		Mode:      target.Local,
		Profile:   "full",
		Endpoints: []string{"/graphql"},
		HAR:       gqlHAR,
		Accounts:  acc,
		HARUser:   "alice@shop.test",
	})
	if err != nil {
		t.Fatalf("local graphql.Check: %v", err)
	}
	fs := graphql.Findings(srv.URL, resLocal, resLocal.Queries.CWorks(), "alice@shop.test")
	found := map[string]bool{}
	for _, f := range fs {
		u, _ := url.Parse(f.Location.URI)
		found[f.RuleID+" "+u.Path] = true
	}
	for rule, desc := range vulnAppGraphQLIssues {
		if !found[rule] {
			t.Errorf("missed %s (%s); found=%v", rule, desc, found)
		}
	}
	if len(fs) != len(vulnAppGraphQLIssues) {
		t.Errorf("got %d findings, want %d: %+v", len(fs), len(vulnAppGraphQLIssues), fs)
	}

	// Deployed run: GET-only introspection (no batching, no HAR replay).
	sessDep := egress.NewSession(egress.Config{
		Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, ReadOnly: true, VerifyTLS: true, Version: "test",
	}, egress.Hooks{})
	resDep, err := graphql.Check(context.Background(), sessDep, graphql.Options{
		Mode:      target.Deployed,
		Profile:   "full",
		Endpoints: []string{"/graphql"},
		HAR:       gqlHAR,
		Accounts:  acc,
	})
	if err != nil {
		t.Fatalf("deployed graphql.Check: %v", err)
	}
	depFS := graphql.Findings(srv.URL, resDep, false, "")
	if len(depFS) != 1 || depFS[0].RuleID != "graphql-introspection" {
		t.Errorf("deployed findings = %+v, want only graphql-introspection", depFS)
	}
}
