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

func TestAddSpecWritesExtractionExclusionsAndCaps(t *testing.T) {
	tu := mustTarget(t, "http://localhost:3000/")
	aHeaders := []map[string]string{{"name": "Authorization", "value": "Bearer A"}}
	entries := []any{
		map[string]any{
			"request":  map[string]any{"method": "POST", "url": "http://localhost:3000/api/invoices", "headers": aHeaders, "postData": map[string]any{"mimeType": "application/json", "text": `{"amount":50}`}},
			"response": map[string]any{"status": 201, "content": map[string]any{"text": `{"id":101,"status":"open"}`}},
		},
		map[string]any{
			"request":  map[string]any{"method": "GET", "url": "http://localhost:3000/api/invoices/101", "headers": aHeaders},
			"response": map[string]any{"status": 200, "content": map[string]any{"text": `{"id":101,"status":"open","note":"old","archived":false}`}},
		},
		map[string]any{
			"request":  map[string]any{"method": "PUT", "url": "http://localhost:3000/api/invoices/101", "headers": aHeaders, "postData": map[string]any{"mimeType": "application/json", "text": `{"note":"recorded"}`}},
			"response": map[string]any{"status": 200, "content": map[string]any{"text": `{"ok":true}`}},
		},
	}
	harData, err := json.Marshal(map[string]any{"log": map[string]any{"entries": entries}})
	if err != nil {
		t.Fatal(err)
	}
	w, err := ParseWrites(harData, tu)
	if err != nil {
		t.Fatal(err)
	}

	// OpenAPI 3 JSON spec with base path /api covering valid, already-recorded,
	// parameterless, SSRF URL-param, read-named POST, lockout, and unreadable routes.
	spec := `{
		"openapi": "3.0.3",
		"servers": [{"url": "/api"}],
		"paths": {
			"/invoices": {"post": {"responses": {"201": {"description": "create"}}}},
			"/invoices/{id}": {
				"parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}}],
				"put": {"responses": {"200": {"description": "already recorded shape"}}},
				"patch": {"requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"note": {"type": "string"}, "archived": {"type": "boolean"}}}}}}, "responses": {"200": {"description": "patch"}}},
				"delete": {"responses": {"204": {"description": "already added by triesFor"}}}
			},
			"/invoices/{id}/void": {
				"parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}}],
				"post": {"responses": {"200": {"description": "unrecorded action"}}}
			},
			"/invoices/{id}/getStatus": {
				"parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}}],
				"post": {"responses": {"200": {"description": "read-named POST"}}}
			},
			"/invoices/{id}/password": {
				"parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}}],
				"post": {"responses": {"200": {"description": "lockout word"}}}
			},
			"/invoices/{id}/webhook": {
				"parameters": [
					{"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}},
					{"name": "callback", "in": "query", "required": true, "schema": {"type": "string", "format": "uri"}, "example": "https://example.test/hook"}
				],
				"post": {"responses": {"200": {"description": "SSRF url param"}}}
			},
			"/invoices/{missing}/bad": {
				"post": {"responses": {"200": {"description": "undeclared path param"}}}
			},
			"/orders/{id}/cancel": {
				"parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}}],
				"post": {"responses": {"200": {"description": "no A read-back for order"}}}
			}
		}
	}`
	added := w.AddSpecWrites([]byte(spec), "json", "/api")
	if len(added) != 1 || added[0].Method != http.MethodPost || added[0].Path != "/api/invoices/101/void" ||
		!added[0].FromSpec || added[0].SpecRoute != "/api/invoices/{id}/void" ||
		added[0].Create == nil || added[0].Create.OldID != "101" || added[0].Parent != "/api/invoices/101" {
		t.Fatalf("unexpected added spec writes: %+v", added)
	}
	if w.Lockout != 1 || !slices.Contains(w.LockoutPaths, "POST /api/invoices/101/password") {
		t.Errorf("expected lockout recorded for /api/invoices/101/password: %+v", w)
	}
	rec, tried, fromSpec := w.Counts()
	if rec != 2 || tried != 2 || fromSpec != 1 {
		t.Errorf("counts rec=%d tried=%d fromSpec=%d, want 2/2/1", rec, tried, fromSpec)
	}

	// Test MaxSpecWrites = 30 cap + PUT/PATCH/POST before DELETE + gap path format.
	var sb strings.Builder
	sb.WriteString("openapi: \"3.0.3\"\npaths:\n")
	for i := 0; i < MaxSpecWrites+5; i++ {
		fmt.Fprintf(&sb, "  /api/invoices/{id}/act-%02d:\n    parameters:\n      - name: id\n        in: path\n        required: true\n        schema: {type: integer}\n    post: {}\n    delete: {}\n", i)
	}
	w2, err := ParseWrites(harData, tu)
	if err != nil {
		t.Fatal(err)
	}
	added2 := w2.AddSpecWrites([]byte(sb.String()), "yaml", "")
	if len(added2) != MaxSpecWrites || w2.SpecOverLimit == 0 {
		t.Fatalf("cap: added=%d overLimit=%d", len(added2), w2.SpecOverLimit)
	}
	for _, x := range added2 {
		if x.Method == http.MethodDelete {
			t.Fatalf("expected non-DELETE spec writes before DELETE within cap: %+v", added2)
		}
	}
	foundOverLimitGap := false
	for _, g := range w2.Gaps {
		if g.Cause == report.GapOverLimit && strings.Contains(g.Detail, "over the 30-spec-write limit") {
			foundOverLimitGap = true
		}
	}
	if !foundOverLimitGap {
		t.Errorf("missing GapOverLimit for spec writes: %+v", w2.Gaps)
	}
}

func TestWriteCheckSpecWritesReadBackAndRefutedByRead(t *testing.T) {
	noSleep(t)
	var mu sync.Mutex
	type invoice struct {
		owner   string
		status  string
		starred bool
		note    string
	}
	invoices := map[string]*invoice{}
	nextID := 1
	accounts := map[string]string{"Bearer A": "alice", "Bearer B": "bob", "Bearer C": "carol"}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who := accounts[r.Header.Get("Authorization")]
		if who == "" {
			http.Error(w, "login required", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/invoices":
			id := fmt.Sprintf("%d", nextID)
			nextID++
			invoices[id] = &invoice{owner: who, status: "open", note: "init"}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"id":%q,"status":"open"}`, id)
		case strings.HasPrefix(r.URL.Path, "/api/invoices/"):
			rest := strings.TrimPrefix(r.URL.Path, "/api/invoices/")
			id, sub, _ := strings.Cut(rest, "/")
			inv := invoices[id]
			if inv == nil {
				http.NotFound(w, r)
				return
			}
			switch {
			case r.Method == http.MethodGet && sub == "":
				if inv.owner != who {
					http.Error(w, "forbidden", http.StatusForbidden)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"id":%q,"status":%q,"starred":%t,"note":%q}`, id, inv.status, inv.starred, inv.note)
			case r.Method == http.MethodPost && sub == "void":
				// Planted flaw (CWE-639): mutates status without checking owner.
				inv.status = "void"
				fmt.Fprint(w, `{"ok":true}`)
			case r.Method == http.MethodPost && sub == "star":
				// Non-mutating 200 no-op for non-owners: must be refuted via RefutedByRead.
				fmt.Fprint(w, `{"ok":true}`)
			case r.Method == http.MethodPut && sub == "note":
				inv.note = "changed"
				fmt.Fprint(w, `{"ok":true}`)
			default:
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tu := mustTarget(t, srv.URL+"/")
	cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	if ans, err := egress.SendHeader(context.Background(), cfg, http.MethodPost, "/api/invoices", http.Header{"Authorization": {"Bearer A"}}, []byte(`{}`), 1<<10); err != nil || ans.Status != 201 {
		t.Fatal(ans, err)
	}

	aHeaders := []map[string]string{{"name": "Authorization", "value": "Bearer A"}}
	harData, _ := json.Marshal(map[string]any{"log": map[string]any{"entries": []any{
		map[string]any{
			"request":  map[string]any{"method": "POST", "url": srv.URL + "/api/invoices", "headers": aHeaders, "postData": map[string]any{"mimeType": "application/json", "text": `{}`}},
			"response": map[string]any{"status": 201, "content": map[string]any{"text": `{"id":"1","status":"open"}`}},
		},
		map[string]any{
			"request":  map[string]any{"method": "GET", "url": srv.URL + "/api/invoices/1", "headers": aHeaders},
			"response": map[string]any{"status": 200, "content": map[string]any{"text": `{"id":"1","status":"open","starred":false,"note":"init"}`}},
		},
	}}})
	w, err := ParseWrites(harData, tu)
	if err != nil {
		t.Fatal(err)
	}
	spec := `{
		"openapi": "3.0.3",
		"paths": {
			"/api/invoices/{id}/void": {
				"parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
				"post": {"responses": {"200": {"description": "void"}}}
			},
			"/api/invoices/{id}/star": {
				"parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
				"post": {"responses": {"200": {"description": "star"}}}
			},
			"/api/invoices/{id}/note": {
				"parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
				"put": {"requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"note": {"type": "string"}}}}}}, "responses": {"200": {"description": "note"}}}
			}
		}
	}`
	// Keep only the spec writes so tried PUT/PATCH/DELETE on /api/invoices/1 doesn't distract.
	w.Writes = nil
	added := w.AddSpecWrites([]byte(spec), "json", "")
	if len(added) != 3 {
		t.Fatalf("added %d spec writes, want 3: %+v", len(added), added)
	}

	acc := Accounts{B: http.Header{"Authorization": {"Bearer B"}}, C: http.Header{"Authorization": {"Bearer C"}}}
	res, err := WriteCheck(context.Background(), sess(cfg), w.Writes, acc, "alice", 100, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	fs := WriteFindings(srv.URL, res)
	var rules []string
	for _, f := range fs {
		rules = append(rules, fmt.Sprintf("%s %s %s %s", f.RuleID, strings.TrimPrefix(f.Location.URI, srv.URL), f.Severity, f.Verdict))
	}
	slices.Sort(rules)
	want := []string{
		"cross-account-write /api/invoices/1/note high confirmed",
		"cross-account-write /api/invoices/1/void high confirmed",
	}
	if !slices.Equal(rules, want) {
		t.Fatalf("findings %v, want %v", rules, want)
	}
	for _, f := range fs {
		if !strings.Contains(f.Message, "from the OpenAPI spec (not in the recording) and sent") {
			t.Errorf("missing spec provenance in message: %q", f.Message)
		}
	}

	f := report.NewFinish(WriteID, Family, "siegekit", "test")
	RecordWriteCandidates(f, srv.URL, res)
	f.Ran(len(fs))
	refuted := f.Done().Refuted()
	var starRefuted int
	for _, rc := range refuted {
		if rc.Path == "/api/invoices/1/star" && rc.Cause == string(report.RefutedByRead) {
			starRefuted++
		}
	}
	if starRefuted == 0 {
		t.Errorf("expected RefutedByRead candidate for /api/invoices/1/star, got %+v", refuted)
	}
	// Original invoice 1 must stay untouched.
	if invoices["1"].status != "open" || invoices["1"].note != "init" {
		t.Errorf("original invoice mutated: %+v", invoices["1"])
	}
	if sum := res.WriteSummary(w); !strings.Contains(sum, "from the OpenAPI spec") {
		t.Errorf("summary missing spec-writes count: %q", sum)
	}
}

func TestSwagger2SpecWritesAndRemoveRollback(t *testing.T) {
	tu := mustTarget(t, "http://localhost:3000/")
	aHeaders := []map[string]string{{"name": "Authorization", "value": "Bearer A"}}
	harData, _ := json.Marshal(map[string]any{"log": map[string]any{"entries": []any{
		map[string]any{
			"request":  map[string]any{"method": "POST", "url": "http://localhost:3000/api/v1/notes", "headers": aHeaders, "postData": map[string]any{"mimeType": "application/json", "text": `{"body":"a"}`}},
			"response": map[string]any{"status": 201, "content": map[string]any{"text": `{"id":"5"}`}},
		},
		map[string]any{
			"request":  map[string]any{"method": "GET", "url": "http://localhost:3000/api/v1/notes/5", "headers": aHeaders},
			"response": map[string]any{"status": 200, "content": map[string]any{"text": `{"id":"5","body":"old","archived":false}`}},
		},
	}}})
	w, err := ParseWrites(harData, tu)
	if err != nil {
		t.Fatal(err)
	}
	baseWrites := len(w.Writes)
	baseGaps := len(w.Gaps)
	baseLockout := w.Lockout
	baseSkipped := len(w.Skipped)

	// Swagger 2.0 YAML with definitions $ref, in: body schema, plus a lockout route.
	swagger2 := `swagger: "2.0"
basePath: /api/v1
definitions:
  ArchiveReq:
    type: object
    properties:
      archived:
        type: boolean
      body:
        type: string
paths:
  /notes/{id}/archive:
    parameters:
      - name: id
        in: path
        required: true
        type: string
    post:
      parameters:
        - name: body
          in: body
          schema:
            $ref: "#/definitions/ArchiveReq"
      responses:
        "200":
          description: ok
  /notes/{id}/password:
    parameters:
      - name: id
        in: path
        required: true
        type: string
    post:
      responses:
        "200":
          description: lockout
`
	added := w.AddSpecWrites([]byte(swagger2), "yaml", "/api/v1")
	if len(added) != 1 || added[0].Path != "/api/v1/notes/5/archive" || !strings.Contains(string(added[0].Body), `"archived":true`) {
		t.Fatalf("swagger2 added=%+v body=%s", added, added[0].Body)
	}
	if w.Lockout != baseLockout+1 || len(w.Skipped) != baseSkipped+1 {
		t.Fatalf("expected lockout/skipped increment before rollback: lockout=%d skipped=%+v", w.Lockout, w.Skipped)
	}
	w.RemoveSpecWrites()
	if len(w.Writes) != baseWrites || len(w.Gaps) != baseGaps || w.Lockout != baseLockout || len(w.Skipped) != baseSkipped || len(w.LockoutPaths) != 0 {
		t.Fatalf("RemoveSpecWrites did not restore state: writes=%d/%d gaps=%d/%d lockout=%d/%d skipped=%d/%d lockoutPaths=%v",
			len(w.Writes), baseWrites, len(w.Gaps), baseGaps, w.Lockout, baseLockout, len(w.Skipped), baseSkipped, w.LockoutPaths)
	}
}

func TestSpecWritesTemplatePathsAndMethodUnclearProof(t *testing.T) {
	tu := mustTarget(t, "http://localhost:3000/")
	aHeaders := []map[string]string{{"name": "Authorization", "value": "Bearer A"}}
	harData, _ := json.Marshal(map[string]any{"log": map[string]any{"entries": []any{
		map[string]any{
			"request":  map[string]any{"method": "GET", "url": "http://localhost:3000/api/invoices/101", "headers": aHeaders},
			"response": map[string]any{"status": 200, "content": map[string]any{"mimeType": "application/json", "text": `{"id":101,"status":"open"}`}},
		},
	}}})
	w, err := ParseWrites(harData, tu)
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	sb.WriteString("openapi: \"3.0.3\"\npaths:\n")
	sb.WriteString("  /api/invoices/{id}/password:\n    parameters:\n      - name: id\n        in: path\n        required: true\n        schema: {type: integer}\n    post: {}\n")
	for i := 0; i < MaxSpecWrites+2; i++ {
		fmt.Fprintf(&sb, "  /api/invoices/{id}/act-%02d:\n    parameters:\n      - name: id\n        in: path\n        required: true\n        schema: {type: integer}\n    post: {}\n", i)
	}
	_ = w.AddSpecWrites([]byte(sb.String()), "yaml", "")
	if len(w.Skipped) != 1 || w.Skipped[0].Path != "/api/invoices/{id}/password" {
		t.Errorf("Skipped path = %+v, want template /api/invoices/{id}/password", w.Skipped)
	}
	var overGapPath string
	for _, g := range w.Gaps {
		if g.Cause == report.GapOverLimit {
			overGapPath = g.Path
			break
		}
	}
	if !strings.Contains(overGapPath, "/api/invoices/{id}/act-") {
		t.Errorf("GapOverLimit path = %q, want OpenAPI template path /api/invoices/{id}/act-...", overGapPath)
	}

	// Finding 3: FromSpec PUT/PATCH with unclear HTML method-check must report the HTML methodUnclear proof,
	// never "the read after the replay changed".
	r := WriteReplay{
		Write:       Write{Method: http.MethodPut, Path: "/api/invoices/101", FromSpec: true},
		Sent:        "/api/invoices/101",
		Who:         AsC,
		Answer:      Answer{Status: 200, Body: []byte("<html>ok</html>")},
		MethodCheck: methodUnclear,
		Read:        true,
		Before:      Answer{Status: 200, Body: []byte(`{"id":101}`)},
		Control:     Answer{Status: 404, Body: []byte("not found")},
		Again:       Answer{Status: 200, Body: []byte(`{"id":101}`)},
		After:       Answer{Status: 200, Body: []byte(`{"id":101}`)},
		Settle:      Answer{Status: 200, Body: []byte(`{"id":101}`)},
		PageReads:   1,
	}
	fs := WriteFindings("http://localhost:3000", WriteResult{Replays: []WriteReplay{r}, CTested: true})
	if len(fs) != 1 || fs[0].Severity != findings.Medium {
		t.Fatalf("expected 1 Medium finding, got %+v", fs)
	}
	if !strings.Contains(fs[0].Message, "got an HTML page") || strings.Contains(fs[0].Message, "the read after the replay changed") {
		t.Errorf("wrong FromSpec methodUnclear proof message: %s", fs[0].Message)
	}
}
