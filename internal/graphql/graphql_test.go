package graphql

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

func mustTarget(t *testing.T, raw string) *target.URL {
	t.Helper()
	u, err := target.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestParseURL(t *testing.T) {
	base := mustTarget(t, "http://localhost:3000/")
	for _, tc := range []struct {
		raw     string
		want    string
		wantErr bool
	}{
		{"/graphql", "/graphql", false},
		{"http://localhost:3000/api/graphql", "/api/graphql", false},
		{"http://localhost:3000", "/", false},
		{"", "", true},
		{"//evil.example/graphql", "", true},
		{"graphql", "", true},
		{"https://evil.example/graphql", "", true},
		{"/graphql?foo=bar", "", true},
		{"/graphql#frag", "", true},
	} {
		got, err := ParseURL(tc.raw, base)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseURL(%q): want error, got %q", tc.raw, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("ParseURL(%q) = (%q, %v), want (%q, nil)", tc.raw, got, err, tc.want)
		}
	}
}

func TestCollectEndpoints(t *testing.T) {
	har := &authz.GraphQLHAR{
		Endpoints: []string{"/graphql", "/v2/graphql"},
	}
	eps, gaps := CollectEndpoints("/graphql", har)
	want := []string{"/graphql", "/v2/graphql"}
	if !slices.Equal(eps, want) || len(gaps) != 0 {
		t.Fatalf("got (%v, %v), want (%v, nil)", eps, gaps, want)
	}

	var many []string
	for i := range MaxEndpoints + 2 {
		many = append(many, fmt.Sprintf("/gql-%d", i))
	}
	eps, gaps = CollectEndpoints("/flag-gql", &authz.GraphQLHAR{Endpoints: many})
	if len(eps) != MaxEndpoints || eps[0] != "/flag-gql" {
		t.Fatalf("capped eps = %v", eps)
	}
	if len(gaps) != 3 || gaps[0].Cause != report.GapOverLimit {
		t.Fatalf("gaps = %+v", gaps)
	}
}

func TestCheckDeployedGETOnly(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/graphql":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query"},{"name":"User"}]}}}`)
		case "/disabled":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"data":null,"errors":[{"message":"introspection disabled"}]}`)
		case "/spa":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<!doctype html><html><body>SPA shell</body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	u := mustTarget(t, srv.URL+"/")
	sess := egress.NewSession(egress.Config{
		Target:    u,
		Addrs:     []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		ReadOnly:  true,
		VerifyTLS: true,
	}, egress.Hooks{})

	res, err := Check(context.Background(), sess, Options{
		Mode:      target.Deployed,
		Endpoints: []string{"/graphql", "/disabled", "/spa"},
		HAR: &authz.GraphQLHAR{
			Queries: []authz.POSTRead{{Method: http.MethodPost, Path: "/graphql", Body: []byte(`{"query":"{ me { id } }"}`), RPCKind: "GraphQL", MethodName: "me"}},
		},
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if len(methods) != 3 {
		t.Fatalf("methods = %v (paths=%v), want 3 GET requests only", methods, paths)
	}
	for _, m := range methods {
		if m != http.MethodGet {
			t.Fatalf("deployed mode sent non-GET method %q", m)
		}
	}
	if res.IntrospectionTried != 3 || res.BatchingTried != 0 || res.QueriesRan {
		t.Fatalf("unexpected counts %+v", res)
	}
	fs := Findings(u.Origin(), res, false, "")
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(fs), fs)
	}
	f := fs[0]
	if f.RuleID != "graphql-introspection" || f.Severity != findings.Low || f.Verdict != findings.Confirmed {
		t.Errorf("unexpected finding %+v", f)
	}
	if !slices.Contains(f.CWEs, "CWE-200") || f.Location.URI != u.Origin()+"/graphql" {
		t.Errorf("unexpected location/CWE: %+v", f)
	}
}

func TestCheckLocalIntrospectionAndBatching(t *testing.T) {
	var mu sync.Mutex
	var reqs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		reqs = append(reqs, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/get-only" && r.Method == http.MethodPost && strings.Contains(string(b), "__schema") {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		q := string(b)
		if r.Method == http.MethodGet {
			q = r.URL.Query().Get("query")
		}
		if strings.Contains(q, "__schema") {
			_, _ = io.WriteString(w, `{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query"}]}}}`)
			return
		}
		// Array batch on /get-only allowed; alias batch rejected.
		if strings.HasPrefix(strings.TrimSpace(q), "[") {
			var arr []map[string]any
			if json.Unmarshal([]byte(q), &arr) == nil {
				out := make([]map[string]any, len(arr))
				for i := range arr {
					out[i] = map[string]any{"data": map[string]any{"__typename": "Query"}}
				}
				_ = json.NewEncoder(w).Encode(out)
				return
			}
		}
		if strings.Contains(q, "a19:") {
			if r.URL.Path == "/get-only" {
				_, _ = io.WriteString(w, `{"errors":[{"message":"alias limit exceeded"}]}`)
				return
			}
			m := map[string]any{}
			for i := range AliasBatchCount {
				m[fmt.Sprintf("a%d", i)] = "Query"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": m})
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	u := mustTarget(t, srv.URL+"/")
	sess := egress.NewSession(egress.Config{
		Target: u,
		Addrs:  []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Local:  true,
	}, egress.Hooks{})

	// 1. Quick profile skips batching.
	resQuick, err := Check(context.Background(), sess, Options{
		Mode:      target.Local,
		Profile:   "quick",
		Endpoints: []string{"/graphql"},
	})
	if err != nil {
		t.Fatalf("quick Check: %v", err)
	}
	if resQuick.BatchingTried != 0 || len(reqs) != 1 {
		t.Fatalf("quick mode sent batching or unexpected reqs: %+v reqs=%v", resQuick, reqs)
	}

	// 2. Full profile tries GET fallback introspection on /get-only + alias & array batching.
	reqs = nil
	resFull, err := Check(context.Background(), sess, Options{
		Mode:      target.Local,
		Profile:   "full",
		Endpoints: []string{"/graphql", "/get-only"},
	})
	if err != nil {
		t.Fatalf("full Check: %v", err)
	}
	if resFull.IntrospectionTried != 2 || resFull.BatchingTried != 2 {
		t.Fatalf("counts = %+v", resFull)
	}
	fs := Findings(u.Origin(), resFull, false, "")
	if len(fs) != 4 {
		t.Fatalf("got %d findings, want 4 (2 introspection + 2 batching): %+v", len(fs), fs)
	}
	for _, f := range fs {
		if f.Verdict != findings.Confirmed {
			t.Errorf("finding missing Confirmed verdict: %+v", f)
		}
	}
}

func TestCheckLocalWithHARQueryReplay(t *testing.T) {
	const tokA, tokC = "Bearer a", "Bearer c"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(b), "__schema") || strings.Contains(string(b), "__typename") {
			_, _ = io.WriteString(w, `{"errors":[{"message":"disabled"}]}`)
			return
		}
		if r.Header.Get("Authorization") == "" {
			_, _ = io.WriteString(w, `{"data":{"invoice":null},"errors":[{"message":"unauthorized"}]}`)
			return
		}
		if strings.Contains(string(b), `"987654321"`) || strings.Contains(string(b), `:987654321`) {
			_, _ = io.WriteString(w, `{"data":{"invoice":null},"errors":[{"message":"not found"}]}`)
			return
		}
		_, _ = io.WriteString(w, `{"data":{"invoice":{"id":"101","owner":"alice"}}}`)
	}))
	t.Cleanup(srv.Close)

	u := mustTarget(t, srv.URL+"/")
	sess := egress.NewSession(egress.Config{
		Target: u,
		Addrs:  []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Local:  true,
	}, egress.Hooks{})
	gqlHAR := &authz.GraphQLHAR{
		Endpoints: []string{"/graphql"},
		Queries: []authz.POSTRead{{
			Method:     http.MethodPost,
			Path:       "/graphql",
			Header:     http.Header{"Authorization": {tokA}, "Content-Type": {"application/json"}},
			Body:       []byte(`{"operationName":"GetInvoice","query":"query GetInvoice($id: ID!) { invoice(id: $id) { id owner } }","variables":{"id":101}}`),
			RPCKind:    "GraphQL",
			MethodName: "GetInvoice",
		}},
	}
	res, err := Check(context.Background(), sess, Options{
		Mode:      target.Local,
		Profile:   "full",
		Endpoints: []string{"/graphql"},
		HAR:       gqlHAR,
		Accounts:  authz.Accounts{C: http.Header{"Authorization": {tokC}}},
		HARUser:   "alice",
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !res.QueriesRan {
		t.Fatal("expected QueriesRan=true")
	}
	fs := Findings(u.Origin(), res, res.Queries.CWorks(), "alice")
	if len(fs) != 1 || fs[0].RuleID != "cross-account-read" || fs[0].Sources[0].Plugin != ID {
		t.Fatalf("unexpected findings: %+v", fs)
	}
	sum := Summary(res, gqlHAR, res.Queries.CWorks(), "alice")
	if !strings.Contains(sum, "1 GraphQL endpoint(s)") || !strings.Contains(sum, "replayed 1 GraphQL query request(s)") {
		t.Errorf("unexpected summary: %q", sum)
	}
}

func TestCheckRecordsInconclusiveBatchingGaps(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "__schema") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"errors":[{"message":"disabled"}]}`)
			return
		}
		// Alias batch gets 502 (ServerError, inconclusive); array batch succeeds cleanly.
		if strings.Contains(string(b), "a19:") {
			http.Error(w, "bad gateway", http.StatusBadGateway)
			return
		}
		http.Error(w, "not allowed", http.StatusBadRequest)
	}))
	t.Cleanup(srv.Close)

	u := mustTarget(t, srv.URL+"/")
	sess := egress.NewSession(egress.Config{
		Target: u,
		Addrs:  []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Local:  true,
	}, egress.Hooks{})
	res, err := Check(context.Background(), sess, Options{
		Mode:      target.Local,
		Profile:   "full",
		Endpoints: []string{"/graphql"},
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	gaps := res.Gaps()
	if len(gaps) != 1 || gaps[0].Cause != report.GapNoAnswer || gaps[0].Path != "/graphql" {
		t.Fatalf("expected 1 batching GapNoAnswer, got %+v", gaps)
	}
}

func FuzzGraphQLParsers(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"User"}]}}}`),
		[]byte(`{"data":{"a0":"Query","a1":"Query"}}`),
		[]byte(`[{"data":{"__typename":"Query"}},{"data":{"__typename":"Query"}}]`),
		[]byte(`{"query":"query GetUser($id: ID!) { user(id: $id) { id } }"}`),
		[]byte(`<!doctype html><html><body>not json</body></html>`),
		[]byte(``),
		[]byte(`[]`),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, data []byte) {
		_ = countSchemaTypes(data)
		_ = hasAliasBatchResult(data)
		_ = hasArrayBatchResult(data)
		_ = authz.GraphQLRefused(data)
	})
}
