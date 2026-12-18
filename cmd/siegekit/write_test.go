package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/audit"
	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

type writeCall struct {
	cfg       egress.Config
	ws        []authz.Write
	b, c      http.Header
	loginName string
	rate      float64
	mode      target.Mode
}

// useWriteCheck replaces the write replay with one that comes to res
// after n requests the target answered, and records its calls.
func useWriteCheck(t *testing.T, res authz.WriteResult, n int) *[]writeCall {
	t.Helper()
	var calls []writeCall
	old := writeCheck
	writeCheck = func(_ context.Context, sess *egress.Session, ws []authz.Write, acc authz.Accounts, loginName string, rate float64, mode target.Mode) (authz.WriteResult, error) {
		cfg := sess.Config()
		calls = append(calls, writeCall{cfg, ws, acc.B, acc.C, loginName, rate, mode})
		sendOn(sess, n)
		return res, nil
	}
	t.Cleanup(func() { writeCheck = old })
	return &calls
}

// writesHAR is a recording with one read, A's create of item 7, its change,
// and a logout that is never replayed.
func writesHAR(t *testing.T) string {
	t.Helper()
	a := []map[string]string{{"name": "Authorization", "value": "Bearer A"}, {"name": "Content-Type", "value": "application/json"}}
	entries := []map[string]any{
		{"request": map[string]any{"method": "GET", "url": "http://localhost:3000/api/items", "headers": a}},
		{"request": map[string]any{"method": "POST", "url": "http://localhost:3000/api/items/", "headers": a, "postData": map[string]any{"mimeType": "application/json", "text": `{"product":1}`}},
			"response": map[string]any{"status": 201, "content": map[string]any{"text": `{"data":{"id":7}}`}}},
		{"request": map[string]any{"method": "PUT", "url": "http://localhost:3000/api/items/7", "headers": a, "postData": map[string]any{"mimeType": "application/json", "text": `{"qty":2}`}}},
		{"request": map[string]any{"method": "POST", "url": "http://localhost:3000/logout", "headers": a}},
	}
	b, err := json.Marshal(map[string]any{"log": map[string]any{"entries": entries}})
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(t.TempDir(), "a.har")
	if err := os.WriteFile(name, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestScanURLWriteReplay(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1", "shop.example": "93.184.215.14"}
	t.Cleanup(func() { resolver = old })
	scanIn := func(tty bool, input string, args ...string) (int, string) {
		t.Helper()
		stdinIsTerminal = func() bool { return tty }
		stdin = strings.NewReader(input)
		var out, errb bytes.Buffer
		code := run(append([]string{"scan", "--no-save"}, args...), &out, &errb)
		return code, out.String() + errb.String()
	}
	t.Cleanup(func() { stdinIsTerminal = func() bool { return false } })
	plugin := func(id string) report.PluginResult {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("siegekit-report", "report.json"))
		var r report.Run
		if err != nil || json.Unmarshal(b, &r) != nil {
			t.Fatal(err)
		}
		for _, p := range r.Plugins {
			if p.ID == id {
				return p
			}
		}
		t.Fatalf("no %s in %+v", id, r.Plugins)
		return report.PluginResult{}
	}
	harFile := writesHAR(t)
	t.Setenv(authz.SessionEnv, "Authorization: Bearer B")
	changed := authz.WriteResult{Recreated: 2, CleanedUp: 1, BTested: true, Replays: []authz.WriteReplay{{
		Write: authz.Write{Method: "PUT", Path: "/api/items/7"}, Who: authz.AsB, Sent: "/api/items/8", Recreated: true, Read: true,
		Before: authz.Answer{Status: 200, Body: []byte(`{"qty":1}`)}, Again: authz.Answer{Status: 200, Body: []byte(`{"qty":1}`)},
		Answer: authz.Answer{Status: 200}, After: authz.Answer{Status: 200, Body: []byte(`{"qty":2}`)}, Settle: authz.Answer{Status: 200, Body: []byte(`{"qty":2}`)},
	}}}

	// Write replay is local only and needs a recording.
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--replay-writes", "http://localhost:3000/"}, "--replay-writes needs --har"},
		{[]string{"--replay-writes", "--har", harFile, "--deployed", "https://shop.example/"}, "runs only on local targets, not with --deployed"},
		{[]string{"--replay-writes", t.TempDir()}, "--replay-writes needs --har"},
	} {
		calls := useWriteCheck(t, changed, 9)
		if code, out := scanIn(true, "", c.args...); code != exitUsage || !strings.Contains(out, c.want) || len(*calls) != 0 {
			t.Errorf("%v: exit %d\n%s", c.args, code, out)
		}
	}

	// Without --replay-writes the check is off, whatever the recording holds.
	useActive(t)
	useData(t)
	calls := useWriteCheck(t, changed, 9)
	if code, out := scanIn(true, "yes\ntest accounts\n", "--har", harFile, "--only", "access-control-write,zap", "http://localhost:3000/"); code != report.ExitClean || len(*calls) != 0 ||
		strings.Contains(out, "test accounts") {
		t.Errorf("off: exit %d\n%s", code, out)
	}

	// Each confirmation is needed: no terminal, "test accounts" not typed,
	// or "change test data" not typed. The read replay still runs after
	// "test accounts".
	for _, c := range []struct {
		tty         bool
		input, want string
		readRan     bool
	}{
		{false, "", "No flag skips this", false},
		{true, "no\n", `"test accounts" was not typed`, false},
		{true, "test accounts\nyes\n", `"change test data" was not typed`, true},
		{true, "test accounts\n", `"change test data" was not typed`, true},
	} {
		useActive(t)
		useData(t)
		calls := useWriteCheck(t, changed, 9)
		reads := useAuthz(t, authz.Result{ATried: 1, BTested: true}, 3, nil)
		code, out := scanIn(c.tty, c.input, "--har", harFile, "--replay-writes", "--authorized-host", "localhost", "--only", "access-control,access-control-write,zap", "http://localhost:3000/")
		p := plugin(authz.WriteID)
		if len(*calls) != 0 || code != report.ExitClean || p.Status() != report.Skipped || p.Cause() != report.CauseNotConfirmed || !strings.Contains(p.Reason(), c.want) || (len(*reads) == 1) != c.readRan {
			t.Errorf("%v %q: exit %d, %d writes, %d reads, %+v\n%s", c.tty, c.input, code, len(*calls), len(*reads), p, out)
		}
	}

	// Confirmed: the writes are listed before the phrase, and the audit
	// entry names the check. What it sends and reports is tested in
	// internal/urlcheck.
	useActive(t)
	data := useData(t)
	calls = useWriteCheck(t, changed, 9)
	useAuthz(t, authz.Result{ATried: 1, BTested: true}, 3, nil)
	code, out := scanIn(true, "yes\ntest accounts\nchange test data\n", "--har", harFile, "--har-user", "alice", "--replay-writes", "--only", "access-control,access-control-write,zap", "http://localhost:3000/")
	if code != report.ExitFindings || len(*calls) != 1 ||
		!strings.Contains(out, "access-control replays requests, and access-control-write replays writes with the sessions of accounts A (the HAR file's session) and B (SIEGEKIT_SESSION_B)") ||
		!strings.Contains(out, "access-control-write will send these 4 request(s) to http://localhost:3000/:\n  POST /api/items/\n  PUT /api/items/7\n  PATCH /api/items/7 (not in the recording)\n  DELETE /api/items/7 (not in the recording)\n") ||
		!strings.Contains(out, `Type "change test data" to run them: `) || strings.Contains(out, "  POST /logout\n") {
		t.Fatalf("exit %d, %d calls\n%s", code, len(*calls), out)
	}
	b, err := os.ReadFile(filepath.Join(data, "siegekit", "audit.log"))
	var e audit.Entry
	if err != nil || json.Unmarshal(b, &e) != nil || !slices.Contains(e.Plugins, authz.WriteID) {
		t.Errorf("audit entry %+v %v", e, err)
	}
	// With account C (ADR 0051): its session reaches the check, and the
	// listing names it.
	t.Setenv(authz.SessionEnvC, "Authorization: Bearer C")
	useActive(t)
	useData(t)
	calls = useWriteCheck(t, changed, 9)
	useAuthz(t, authz.Result{ATried: 1, BTested: true}, 3, nil)
	code, out = scanIn(true, "yes\ntest accounts\nchange test data\n", "--har", harFile, "--replay-writes", "--only", "access-control-write,zap", "http://localhost:3000/")
	if len(*calls) != 1 || (*calls)[0].c.Get("Authorization") != "Bearer C" || (*calls)[0].b.Get("Authorization") != "Bearer B" ||
		!strings.Contains(out, "Each is sent as account C, with no login and as account B; where") {
		t.Errorf("C: exit %d, %d calls\n%s", code, len(*calls), out)
	}
	os.Unsetenv(authz.SessionEnvC)

	// --profile quick leaves it out.
	useActive(t)
	useData(t)
	calls = useWriteCheck(t, changed, 9)
	if code, out := scanIn(true, "", "--profile", "quick", "--har", harFile, "--replay-writes", "--only", "access-control-write", "http://localhost:3000/"); code != exitInvalid || !strings.Contains(out, "--only names access-control-write, which --profile quick does not run") || len(*calls) != 0 {
		t.Errorf("quick: exit %d\n%s", code, out)
	}
}

func TestScanURLPOSTReadsOnly(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1", "shop.example": "93.184.215.14"}
	t.Cleanup(func() { resolver = old })
	a := []map[string]string{{"name": "X-Auth-Token", "value": "ta"}, {"name": "Content-Type", "value": "application/json"}}
	ddp := `{"message":"{\"msg\":\"method\",\"id\":\"3\",\"method\":\"loadHistory\",\"params\":[\"wKBW2YwrPahpag4zA\",null,50]}"}`
	b, err := json.Marshal(map[string]any{"log": map[string]any{"entries": []map[string]any{
		{"request": map[string]any{"method": "POST", "url": "http://localhost:3000/api/v1/method.call/loadHistory", "headers": a,
			"postData": map[string]any{"mimeType": "application/json", "text": ddp}},
			"response": map[string]any{"status": 200, "content": map[string]any{"text": `{}`}}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	harFile := filepath.Join(t.TempDir(), "rc.har")
	if err := os.WriteFile(harFile, b, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(authz.SessionEnv, "X-Auth-Token: tb")
	t.Setenv(authz.SessionEnvC, "X-Auth-Token: tc")

	var gotReqs []authz.POSTRead
	var gotB, gotC http.Header
	oldPOST := postReadCheck
	postReadCheck = func(_ context.Context, sess *egress.Session, reqs []authz.POSTRead, acc authz.Accounts, _ float64, _ target.Mode) (authz.POSTReadResult, error) {
		gotReqs, gotB, gotC = reqs, acc.B, acc.C
		sendOn(sess, 4)
		return authz.POSTReadResult{ATried: len(reqs), BTested: acc.B != nil, CTested: acc.C != nil}, nil
	}
	t.Cleanup(func() { postReadCheck = oldPOST })

	scanIn := func(tty bool, input string, args ...string) (int, string) {
		t.Helper()
		stdinIsTerminal = func() bool { return tty }
		stdin = strings.NewReader(input)
		var out, errb bytes.Buffer
		code := run(append([]string{"scan", "--no-save"}, args...), &out, &errb)
		return code, out.String() + errb.String()
	}
	t.Cleanup(func() { stdinIsTerminal = func() bool { return false } })

	// Refused with --deployed.
	if code, out := scanIn(true, "", "--replay-writes", "--har", harFile, "--deployed", "https://shop.example/"); code != exitUsage || !strings.Contains(out, "runs only on local targets, not with --deployed") || len(gotReqs) != 0 {
		t.Errorf("deployed: exit %d\n%s", code, out)
	}

	// Runs under write check confirmations (test accounts + change test data) and lists (read-named method call).
	useActive(t)
	useData(t)
	code, out := scanIn(true, "yes\ntest accounts\nchange test data\n", "--har", harFile, "--har-user", "alice", "--replay-writes", "--only", "access-control-write,zap", "http://localhost:3000/")
	if code != report.ExitClean || len(gotReqs) != 1 || gotB.Get("X-Auth-Token") != "tb" || gotC.Get("X-Auth-Token") != "tc" ||
		!strings.Contains(out, "POST /api/v1/method.call/loadHistory (read-named method call)") ||
		!strings.Contains(out, `Type "change test data" to run them: `) {
		t.Fatalf("POST reads only: exit %d reqs=%d\n%s", code, len(gotReqs), out)
	}
}

func TestScanURLOpenAPISpecWritesAndFlows(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1", "shop.example": "93.184.215.14"}
	t.Cleanup(func() { resolver = old })

	a := []map[string]string{{"name": "Authorization", "value": "Bearer A"}, {"name": "Content-Type", "value": "application/json"}}
	entry := func(method, p string, status int, ans string) map[string]any {
		return map[string]any{
			"request":  map[string]any{"method": method, "url": "http://localhost:3000" + p, "headers": a, "postData": map[string]any{"mimeType": "application/json", "text": `{}`}},
			"response": map[string]any{"status": status, "content": map[string]any{"text": ans}},
		}
	}
	harBytes, _ := json.Marshal(map[string]any{"log": map[string]any{"entries": []any{
		entry("POST", "/api/invoices", 201, `{"id":"1"}`),
		entry("GET", "/api/invoices/1", 200, `{"id":"1","status":"open"}`),
		entry("POST", "/api/checkouts", 201, `{"id":"2"}`),
		entry("GET", "/api/checkouts/2", 200, `{"id":"2","status":"pending"}`),
		entry("POST", "/api/checkouts/2/pay", 200, `{"ok":true}`),
		entry("POST", "/api/checkouts/2/complete", 200, `{"status":"completed"}`),
	}}})
	harFile := filepath.Join(t.TempDir(), "flows.har")
	if err := os.WriteFile(harFile, harBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	spec := `{"openapi":"3.0.3","paths":{"/api/invoices/{id}/void":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],"post":{"responses":{"200":{"description":"void"}}}}}}`
	specFile := filepath.Join(t.TempDir(), "openapi.json")
	if err := os.WriteFile(specFile, []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv(authz.SessionEnv, "Authorization: Bearer B")
	t.Setenv(authz.SessionEnvC, "Authorization: Bearer C")

	var gotFlows []authz.Flow
	oldFlow := flowCheck
	flowCheck = func(_ context.Context, sess *egress.Session, fs []authz.Flow, _ float64, _ target.Mode) (authz.FlowResult, error) {
		gotFlows = fs
		sendOn(sess, 5)
		return authz.FlowResult{Tested: len(fs)}, nil
	}
	t.Cleanup(func() { flowCheck = oldFlow })

	useActive(t)
	useData(t)
	wcalls := useWriteCheck(t, authz.WriteResult{BTested: true, CTested: true}, 4)
	stdinIsTerminal = func() bool { return true }
	t.Cleanup(func() { stdinIsTerminal = func() bool { return false } })
	stdin = strings.NewReader("test accounts\nchange test data\n")
	var out, errb bytes.Buffer
	code := run([]string{"scan", "--no-save", "--har", harFile, "--openapi", specFile, "--replay-writes", "--only", "access-control-write", "http://localhost:3000/"}, &out, &errb)
	combined := out.String() + errb.String()
	if code != report.ExitClean || len(*wcalls) != 1 || len(gotFlows) != 1 {
		t.Fatalf("file openapi: code=%d wcalls=%d flows=%d\n%s", code, len(*wcalls), len(gotFlows), combined)
	}
	hasSpecWrite := false
	for _, w := range (*wcalls)[0].ws {
		if w.FromSpec && w.Path == "/api/invoices/1/void" {
			hasSpecWrite = true
		}
	}
	if !hasSpecWrite {
		t.Errorf("expected spec write in WriteCheck call: %+v", (*wcalls)[0].ws)
	}
	if !strings.Contains(combined, "POST /api/invoices/1/void (from the OpenAPI spec)") || !strings.Contains(combined, "(workflow step-skip check as account A)") {
		t.Errorf("missing spec write or flow check in confirmation listing:\n%s", combined)
	}

	// Remote --openapi URL: must ask "change test data" for spec writes after fetching the spec,
	// and never send them if confirmation is withheld or terminal is absent.
	gotFlows = nil
	oldSpecSend := specSend
	specSend = func(_ context.Context, _ egress.Config, method, p string, _ http.Header, _ []byte, _ int64) (*egress.Answer, error) {
		if p == "/openapi.json" {
			return &egress.Answer{Status: 200, Body: []byte(spec)}, nil
		}
		return &egress.Answer{Status: 404}, nil
	}
	t.Cleanup(func() { specSend = oldSpecSend })

	useActive(t)
	useData(t)
	wcalls = useWriteCheck(t, authz.WriteResult{BTested: true, CTested: true}, 4)
	stdinIsTerminal = func() bool { return true }
	// First "change test data" confirms HAR writes/flows, second "no" declines newly fetched URL spec writes.
	stdin = strings.NewReader("test accounts\nchange test data\nno\n")
	out.Reset()
	errb.Reset()
	code = run([]string{"scan", "--no-save", "--har", harFile, "--openapi", "http://localhost:3000/openapi.json", "--replay-writes", "--only", "access-control-write", "http://localhost:3000/"}, &out, &errb)
	combined = out.String() + errb.String()
	if code != report.ExitClean || len(*wcalls) != 1 || !strings.Contains(combined, "POST /api/invoices/1/void (from the OpenAPI spec)") {
		t.Fatalf("url openapi decline: code=%d wcalls=%d\n%s", code, len(*wcalls), combined)
	}
	for _, w := range (*wcalls)[0].ws {
		if w.FromSpec {
			t.Errorf("declined URL spec write was still sent to WriteCheck: %+v", w)
		}
	}

	// Remote --openapi URL returning 500 (specUnknown) when HAR has 0 writes must fail the check
	// (Cause == "" / status Failed), never SkipNoInput ("no OpenAPI spec writes found").
	emptyHARBytes, err := json.Marshal(map[string]any{"log": map[string]any{"entries": []any{
		map[string]any{"request": map[string]any{"method": "GET", "url": "http://localhost:3000/api/items/1", "headers": a}, "response": map[string]any{"status": 200, "content": map[string]any{"text": `{"id":1}`}}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	emptyHARFile := filepath.Join(t.TempDir(), "reads-only.har")
	if err := os.WriteFile(emptyHARFile, emptyHARBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	specSend = func(_ context.Context, _ egress.Config, _, _ string, _ http.Header, _ []byte, _ int64) (*egress.Answer, error) {
		return &egress.Answer{Status: 500}, nil
	}
	useActive(t)
	useData(t)
	stdinIsTerminal = func() bool { return true }
	stdin = strings.NewReader("test accounts\n")
	out.Reset()
	errb.Reset()
	repDir := t.TempDir()
	code = run([]string{"scan", "--no-save", "--report-dir", repDir, "--har", emptyHARFile, "--openapi", "http://localhost:3000/openapi.json", "--replay-writes", "--only", "access-control-write", "http://localhost:3000/"}, &out, &errb)
	if code != report.ExitIncomplete {
		t.Fatalf("specUnknown exit %d, want ExitIncomplete\n%s", code, out.String()+errb.String())
	}
	rb, err := os.ReadFile(filepath.Join(repDir, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rr report.Run
	if json.Unmarshal(rb, &rr) != nil || len(rr.Plugins) != 1 || rr.Plugins[0].Status() != report.Failed || !strings.Contains(rr.Plugins[0].Reason(), "answered 500") {
		t.Fatalf("expected Failed plugin on specUnknown 500, got %+v", rr.Plugins)
	}
}
