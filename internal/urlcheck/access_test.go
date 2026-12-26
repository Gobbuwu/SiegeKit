package urlcheck

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/coderoutes"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/openapi"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

type authzCall struct {
	cfg  egress.Config
	reqs []authz.Request
	b, c http.Header
	rate float64
}

// authzFake is an access check that comes to res after n requests the
// target answered, and records its calls.
func authzFake(res authz.Result, n int, err error, calls *[]authzCall) func(context.Context, *egress.Session, []authz.Request, authz.Accounts, float64) (authz.Result, error) {
	return func(_ context.Context, sess *egress.Session, reqs []authz.Request, acc authz.Accounts, rate float64) (authz.Result, error) {
		cfg := sess.Config()
		*calls = append(*calls, authzCall{cfg, reqs, acc.B, acc.C, rate})
		sendOn(sess, n)
		return res, err
	}
}

// harEntries is a HAR file of GET requests made with account A's session.
func harEntries(t *testing.T, urls ...string) []byte {
	t.Helper()
	var entries []map[string]any
	for _, u := range urls {
		entries = append(entries, map[string]any{"request": map[string]any{"method": "GET", "url": u, "headers": []map[string]string{{"name": "Authorization", "value": "Bearer A"}}}})
	}
	b, err := json.Marshal(map[string]any{"log": map[string]any{"entries": entries}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// harInputs are the inputs from a HAR file of data at target u.
func harInputs(t *testing.T, u *target.URL, data []byte) Inputs {
	t.Helper()
	name := filepath.Join(t.TempDir(), "a.har")
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := authz.ParseHAR(data, u)
	if err != nil {
		t.Fatal(err)
	}
	return Inputs{Target: u, HAR: name, HARRequests: h}
}

const testSpec = `{"openapi":"3.0.3","info":{"title":"t","version":"1"},"servers":[{"url":"/api"}],"paths":{"/items":{"get":{"responses":{"200":{"description":"ok"}}}}}}`

func session(v string) http.Header { return http.Header{"Authorization": {v}} }

func TestAccessControl(t *testing.T) {
	har := harEntries(t, "http://localhost:3000/rest/basket/1", "http://localhost:3000/main.js", "http://localhost:3000/api/Users")
	leak := authz.Result{ATried: 3, BTested: true, Replays: []authz.Replay{{
		Request: authz.Request{Method: "GET", Path: "/rest/basket/1"},
		A:       authz.Answer{Status: 200, Body: []byte(`{"data":{"id":1}}`)},
		B:       authz.Answer{Status: 200, Body: []byte(`{"data":{"id":1}}`)},
		None:    authz.Answer{Status: 401}, BTested: true,
		Control: authz.Answer{Status: 404, Body: []byte(`{"error":"not found"}`)}, // ADR 0074 card 9
		Again:   authz.Answer{Status: 200, Body: []byte(`{"data":{"id":1}}`)},     // A's read after the control
	}}}
	var calls []authzCall
	scan := func(in Inputs, res authz.Result, n int, err error, spec bool) outcome {
		t.Helper()
		calls = nil
		s := newScan(t, in, Deps{AuthzCheck: authzFake(res, n, err, &calls)}, authz.ID)
		if spec {
			s.Spec = &openapi.Spec{Data: []byte(testSpec), Format: "json", Source: "http://localhost:3000/openapi.json"}
		}
		return run(t, s)
	}

	// A local run: read-only configuration, B's session passed, the spec's
	// routes added, and the leak is a high finding.
	in := harInputs(t, mustURL(t, site), har)
	in.HARUser, in.SessionB = "alice", session("Bearer B")
	o := scan(in, leak, 7, nil, true)
	if o.err != nil || len(calls) != 1 ||
		!strings.Contains(o.out, "access-control       siegekit 0.0.0-dev: replay 2 GET and HEAD request(s) from a.har as account A, as account B and with no login") ||
		!strings.Contains(o.out, "and every GET route of the OpenAPI spec, if one is given or found, filled with IDs from a.har (at most 500, ADR 0052)") {
		t.Fatalf("%v, %d checks\n%s", o.err, len(calls), o.out)
	}
	c := calls[0]
	if !c.cfg.ReadOnly || c.cfg.VerifyTLS || c.rate != 100 || c.b.Get("Authorization") != "Bearer B" || len(c.reqs) != 3 || c.reqs[1].Path != "/api/Users" || c.reqs[0].Header.Get("Authorization") != "Bearer A" ||
		c.reqs[2].Path != "/api/items" || c.reqs[2].Header.Get("Authorization") != "Bearer A" || len(c.reqs[2].Header) != 1 {
		t.Errorf("call %+v", c)
	}
	p := o.get(t, authz.ID)
	if p.Status() != report.Ran || p.Requests() != 7 || p.Findings() != 1 || p.Input() != "a.har, 2 request(s) recorded as account A; 1 route(s) from the OpenAPI spec http://localhost:3000/openapi.json; account B from SIEGEKIT_SESSION_B" ||
		p.Result() != "replayed 3 request(s) (2 from the HAR file, 1 from the OpenAPI spec): 1 readable by account B; account C not tested (SIEGEKIT_SESSION_C not set), 0 readable with no login, 0 with secret fields for no login; 1 static files not replayed" {
		t.Errorf("plugin %+v", p)
	}
	if len(o.fs) != 1 || o.fs[0].RuleID != "cross-account-read" || o.fs[0].Severity != findings.High || o.fs[0].Location.URI != "http://localhost:3000/rest/basket/1" || o.fs[0].CWEs[0] != "CWE-639" {
		t.Errorf("findings %+v", o.fs)
	}

	// Without B's session, only no login is tested; the plan says so.
	// Without a spec, only the HAR is replayed.
	o = scan(harInputs(t, mustURL(t, site), har), authz.Result{ATried: 2}, 4, nil, false)
	if len(calls) != 1 || calls[0].b != nil || len(calls[0].reqs) != 2 || !strings.Contains(o.out, "as account A and with no login (SIEGEKIT_SESSION_B and SIEGEKIT_SESSION_C not set: accounts B and C are not tested)") {
		t.Errorf("no B:\n%s", o.out)
	}
	if p := o.get(t, authz.ID); p.Input() != "a.har, 2 request(s) recorded as account A" || !strings.Contains(p.Result(), "accounts B and C not tested") {
		t.Errorf("no B: %+v", p)
	}

	// Account C (ADR 0051): its session is passed, and the plan names it.
	in = harInputs(t, mustURL(t, site), har)
	in.SessionB, in.SessionC = session("Bearer B"), session("Bearer C")
	o = scan(in, authz.Result{ATried: 2, BTested: true, CTested: true}, 8, nil, false)
	if len(calls) != 1 || calls[0].b.Get("Authorization") != "Bearer B" || calls[0].c.Get("Authorization") != "Bearer C" ||
		!strings.Contains(o.out, "from a.har as account A, as account C, as account B and with no login\n") {
		t.Errorf("C:\n%s", o.out)
	}
	if p := o.get(t, authz.ID); !strings.HasSuffix(p.Input(), "; account B from SIEGEKIT_SESSION_B; account C from SIEGEKIT_SESSION_C") || !strings.Contains(p.Result(), "readable by account C or B") {
		t.Errorf("C: %+v", p)
	}

	// A failed check fails; --profile quick runs it; unsupported OS fails it with
	// nothing sent; macOS (darwin) runs it.
	if p := scan(harInputs(t, mustURL(t, site), har), authz.Result{}, 0, errors.New("boom"), false).get(t, authz.ID); p.Status() != report.Failed {
		t.Errorf("failed check: %+v", p)
	}
	in = harInputs(t, mustURL(t, site), har)
	in.Profile = "quick"
	if scan(in, authz.Result{ATried: 2}, 0, nil, false); len(calls) != 1 {
		t.Errorf("quick: %d checks", len(calls))
	}
	in = harInputs(t, mustURL(t, site), har)
	in.HostOS = "darwin"
	if p := scan(in, leak, 7, nil, false).get(t, authz.ID); len(calls) != 1 || p.Status() != report.Ran {
		t.Errorf("darwin: calls=%d %+v", len(calls), p)
	}
	in = harInputs(t, mustURL(t, site), har)
	in.HostOS = "windows"
	if p := scan(in, leak, 7, nil, false).get(t, authz.ID); len(calls) != 0 || p.Status() != report.Failed || p.Cause() != report.CausePlatform {
		t.Errorf("windows: %+v", p)
	}

	// Deployed targets run it too (answer 3a), with TLS checked, at the
	// deployed rate, and with no sweep of the spec's routes (ADR 0052).
	in = harInputs(t, mustURL(t, "https://shop.example/"), harEntries(t, "https://shop.example/api/me"))
	in.Mode, in.Limits = target.Deployed, runner.DeployedLimits
	o = scan(in, authz.Result{ATried: 1}, 0, nil, false)
	if len(calls) != 1 || !calls[0].cfg.VerifyTLS || !calls[0].cfg.ReadOnly || calls[0].rate != 10 || strings.Contains(o.out, "every GET route of the OpenAPI spec") {
		t.Errorf("deployed: %+v\n%s", calls, o.out)
	}

	// A recording with no GET request skips access-control (ADR 0047).
	post, err := json.Marshal(map[string]any{"log": map[string]any{"entries": []map[string]any{{"request": map[string]any{
		"method": "POST", "url": "http://localhost:3000/api/order",
		"headers":  []map[string]string{{"name": "Cookie", "value": "s=A"}},
		"postData": map[string]string{"mimeType": "application/xml", "text": "<order/>"},
	}}}}})
	if err != nil {
		t.Fatal(err)
	}
	in = harInputs(t, mustURL(t, site), post)
	in.HAR = filepath.Join(filepath.Dir(in.HAR), "x.har")
	if p := scan(in, authz.Result{}, 0, nil, false).get(t, authz.ID); len(calls) != 0 || p.Status() != report.Skipped || p.Cause() != report.CauseNoInput ||
		!strings.Contains(p.Reason(), "x.har has no GET or HEAD request to replay (0 naming an action left out, ADR 0048); its 1 request(s) go to zap-active") {
		t.Errorf("no GET: %+v", p)
	}

	// A WebSocket-only HAR supplies an EmptyHAR (0 HTTP requests and 0 Recorded).
	in.HARRequests = authz.EmptyHAR()
	if p := scan(in, authz.Result{}, 0, nil, false).get(t, authz.ID); len(calls) != 0 || p.Status() != report.Skipped || p.Cause() != report.CauseNoInput ||
		!strings.Contains(p.Reason(), "x.har has no HTTP request to replay") || strings.Contains(p.Reason(), "0 request(s) go to zap-active") {
		t.Errorf("empty HAR: %+v", p)
	}
}

type writeCall struct {
	cfg       egress.Config
	ws        []authz.Write
	b, c      http.Header
	loginName string
	rate      float64
	mode      target.Mode
}

// writeFake is a write replay that comes to res after n requests the
// target answered, and records its calls.
func writeFake(res authz.WriteResult, n int, calls *[]writeCall) func(context.Context, *egress.Session, []authz.Write, authz.Accounts, string, float64, target.Mode) (authz.WriteResult, error) {
	return func(_ context.Context, sess *egress.Session, ws []authz.Write, acc authz.Accounts, loginName string, rate float64, mode target.Mode) (authz.WriteResult, error) {
		cfg := sess.Config()
		*calls = append(*calls, writeCall{cfg, ws, acc.B, acc.C, loginName, rate, mode})
		sendOn(sess, n)
		return res, nil
	}
}

// writesInputs are a recording with one read, A's create of item 7, its
// change, and a logout that is never replayed.
func writesInputs(t *testing.T) Inputs {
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
	in := harInputs(t, mustURL(t, site), b)
	if in.Writes, err = authz.ParseWrites(b, in.Target); err != nil {
		t.Fatal(err)
	}
	in.SessionB = session("Bearer B")
	return in
}

func TestWriteReplay(t *testing.T) {
	changed := authz.WriteResult{Recreated: 2, CleanedUp: 1, BTested: true, Replays: []authz.WriteReplay{{
		Write: authz.Write{Method: "PUT", Path: "/api/items/7"}, Who: authz.AsB, Sent: "/api/items/8", Recreated: true, Read: true,
		Before: authz.Answer{Status: 200, Body: []byte(`{"qty":1}`)}, Again: authz.Answer{Status: 200, Body: []byte(`{"qty":1}`)},
		Answer: authz.Answer{Status: 200}, After: authz.Answer{Status: 200, Body: []byte(`{"qty":2}`)}, Settle: authz.Answer{Status: 200, Body: []byte(`{"qty":2}`)},
	}}}
	var calls []writeCall
	newWrites := func(in Inputs) *Scan {
		calls = nil
		return newScan(t, in, Deps{WriteCheck: writeFake(changed, 9, &calls)}, authz.WriteID)
	}

	// Without --replay-writes the check is off and needs nothing, whatever
	// the recording holds.
	s := newWrites(writesInputs(t))
	o := run(t, s)
	if p := o.get(t, authz.WriteID); len(calls) != 0 || !strings.Contains(o.out, "access-control-write not run - off unless asked for") || p.Status() != report.Skipped || p.Cause() != report.CauseNoInput || len(s.Needs(authz.WriteID)) != 0 {
		t.Errorf("off: %+v\n%s", p, o.out)
	}

	// Asked for: it needs the test accounts and the listed writes typed;
	// then the writes go with a configuration that allows them, in local
	// mode, as B, and the change is a high finding.
	in := writesInputs(t)
	in.ReplayWrites, in.HARUser = true, "alice"
	s = newWrites(in)
	s.Prepare(t.Context(), nil)
	needs := s.Needs(authz.WriteID)
	var list *Need
	for i := range needs {
		if needs[i].Kind == WriteList {
			list = &needs[i]
		}
	}
	if len(needs) != 2 || needs[0].Kind != TestAccounts || list == nil || list.Phrase != "change test data" ||
		!strings.Contains(list.Text, "access-control-write will send these 4 request(s) to http://localhost:3000/:\n  POST /api/items/\n  PUT /api/items/7\n  PATCH /api/items/7 (not in the recording)\n  DELETE /api/items/7 (not in the recording)\n") ||
		strings.Contains(list.Text, "  POST /logout\n") {
		t.Fatalf("needs %+v", needs)
	}
	o = run(t, s)
	if len(calls) != 1 ||
		!strings.Contains(o.out, "access-control-write siegekit 0.0.0-dev: replay 2 POST, PUT, PATCH and DELETE request(s) from a.har, and try 2 PUT, PATCH or DELETE request(s) it did not make on account A's objects, as account B and with no login") {
		t.Fatalf("%d calls\n%s", len(calls), o.out)
	}
	c := calls[0]
	if c.cfg.ReadOnly || c.cfg.VerifyTLS || c.mode != target.Local || c.rate != 100 || c.loginName != "alice" || c.b.Get("Authorization") != "Bearer B" || len(c.ws) != 4 || c.ws[1].Create == nil || c.ws[1].Create.OldID != "7" {
		t.Errorf("call %+v", c)
	}
	p := o.get(t, authz.WriteID)
	if p.Status() != report.Ran || p.Requests() != 9 || p.Findings() != 1 || p.Input() != "a.har, 2 write(s) recorded as account A, 2 tried on A's objects; account B from SIEGEKIT_SESSION_B" ||
		!strings.Contains(p.Result(), "1 not replayed because they could log in, log out or lock an account out: POST /logout") || !strings.Contains(p.Result(), "PUT /api/items/8 as account B") {
		t.Errorf("plugin %+v", p)
	}
	if len(o.fs) != 1 || o.fs[0].RuleID != "cross-account-write" || o.fs[0].Severity != findings.High || o.fs[0].Location.URI != "http://localhost:3000/api/items/7" {
		t.Errorf("findings %+v", o.fs)
	}

	// With account C (ADR 0051): C goes first, and the plan, the listing
	// and the input name it.
	in = writesInputs(t)
	in.ReplayWrites, in.SessionC = true, session("Bearer C")
	s = newWrites(in)
	s.Prepare(t.Context(), nil)
	needs = s.Needs(authz.WriteID)
	o = run(t, s)
	if len(calls) != 1 || calls[0].c.Get("Authorization") != "Bearer C" || calls[0].b.Get("Authorization") != "Bearer B" ||
		!strings.Contains(o.out, "on account A's objects, as account C, with no login and as account B, each on a copy") ||
		len(needs) != 2 || !strings.Contains(needs[1].Text, "Each is sent as account C, with no login and as account B; where") ||
		!strings.HasSuffix(o.get(t, authz.WriteID).Input(), "; account B from SIEGEKIT_SESSION_B; account C from SIEGEKIT_SESSION_C") {
		t.Errorf("C: %d calls %+v\n%s", len(calls), needs, o.out)
	}

	// --profile quick leaves it out.
	in = writesInputs(t)
	in.ReplayWrites, in.Profile = true, "quick"
	if p := run(t, newWrites(in)).get(t, authz.WriteID); len(calls) != 0 || p.Cause() != report.CauseProfile {
		t.Errorf("quick: %+v", p)
	}
}

// TestAccessCapsAreGaps: what access-control's and the write replay's
// caps left out is a gap of each: requests over the replay's and sweep's
// limits, server code not read, answers too large to read, and writes or
// tries over their limits (ADR 0087).
func TestAccessCapsAreGaps(t *testing.T) {
	left := report.Gap{Cause: report.GapOverLimit, Path: "/api/x/100", Detail: "GET not replayed: over the 100-request limit"}
	code := report.Gap{Cause: report.GapTooDeep, Path: "deep/d/", Detail: "a folder deeper than 40 levels, not read for routes"}
	big := report.Gap{Cause: report.GapTooLarge, Path: "/big", Detail: "an answer over 2 MiB, not read, so not compared"}
	in := harInputs(t, mustURL(t, site), harEntries(t, "http://localhost:3000/rest/basket/1"))
	in.HARUser, in.SessionB = "alice", session("Bearer B")
	in.HARRequests.Gaps = []report.Gap{left}
	in.Code = &coderoutes.Result{Gaps: []report.Gap{code}}
	var calls []authzCall
	o := run(t, newScan(t, in, Deps{AuthzCheck: authzFake(authz.Result{ATried: 1, BTested: true, TooLarge: []string{"/big"}}, 1, nil, &calls)}, authz.ID))
	if p := o.get(t, authz.ID); len(calls) != 1 || !slices.Equal(p.Gaps(), []report.Gap{left, code, big}) {
		t.Errorf("access-control gaps %+v\n%s", p.Gaps(), o.out)
	}
	// Server code that failed to read gave no routes: its partial gaps
	// would say the rest was read, so they are not listed.
	in.CodeErr = errors.New("unreadable")
	calls = nil
	o = run(t, newScan(t, in, Deps{AuthzCheck: authzFake(authz.Result{ATried: 1, BTested: true}, 1, nil, &calls)}, authz.ID))
	if p := o.get(t, authz.ID); !slices.Equal(p.Gaps(), []report.Gap{left}) {
		t.Errorf("code error gaps %+v", p.Gaps())
	}

	over := report.Gap{Cause: report.GapOverLimit, Path: "/api/items/9", Detail: "DELETE not replayed: over the 50-write limit"}
	win := writesInputs(t)
	win.ReplayWrites, win.HARUser = true, "alice"
	win.Writes.Gaps = []report.Gap{over}
	var wcalls []writeCall
	o = run(t, newScan(t, win, Deps{WriteCheck: writeFake(authz.WriteResult{BTested: true, TooLarge: []string{"/big"}}, 1, &wcalls)}, authz.WriteID))
	if p := o.get(t, authz.WriteID); len(wcalls) != 1 || !slices.Equal(p.Gaps(), []report.Gap{over, big}) {
		t.Errorf("write gaps %+v\n%s", p.Gaps(), o.out)
	}
}

type postReadCall struct {
	cfg  egress.Config
	reqs []authz.POSTRead
	b, c http.Header
	rate float64
	mode target.Mode
}

func postReadFake(res authz.POSTReadResult, n int, calls *[]postReadCall) func(context.Context, *egress.Session, []authz.POSTRead, authz.Accounts, float64, target.Mode) (authz.POSTReadResult, error) {
	return func(_ context.Context, sess *egress.Session, reqs []authz.POSTRead, acc authz.Accounts, rate float64, mode target.Mode) (authz.POSTReadResult, error) {
		*calls = append(*calls, postReadCall{sess.Config(), reqs, acc.B, acc.C, rate, mode})
		sendOn(sess, n)
		return res, nil
	}
}

func postReadsInputs(t *testing.T, withWrite bool) Inputs {
	t.Helper()
	a := []map[string]string{{"name": "Authorization", "value": "Bearer A"}, {"name": "Content-Type", "value": "application/json"}}
	entries := []map[string]any{
		{"request": map[string]any{"method": "POST", "url": "http://localhost:3000/api/teams/rpc", "headers": a,
			"postData": map[string]any{"mimeType": "application/json", "text": `{"jsonrpc":"2.0","method":"getTeamAuditNotes","params":{"team_id":3},"id":1}`}},
			"response": map[string]any{"status": 200, "content": map[string]any{"text": `{"jsonrpc":"2.0","id":1,"result":{"team_id":3}}`}}},
		{"request": map[string]any{"method": "POST", "url": "http://localhost:3000/api/v1/method.call/loadHistory", "headers": a,
			"postData": map[string]any{"mimeType": "application/json", "text": `{"message":"{\"msg\":\"method\",\"id\":\"3\",\"method\":\"loadHistory\",\"params\":[\"wKBW2YwrPahpag4zA\",null,50]}"}`}},
			"response": map[string]any{"status": 200, "content": map[string]any{"text": `{"message":"{\"msg\":\"result\",\"id\":\"3\",\"result\":{\"messages\":[]}}","success":true}`}}},
	}
	if withWrite {
		entries = append(entries, map[string]any{
			"request": map[string]any{"method": "PUT", "url": "http://localhost:3000/api/teams/3", "headers": a,
				"postData": map[string]any{"mimeType": "application/json", "text": `{"name":"x"}`}},
			"response": map[string]any{"status": 200, "content": map[string]any{"text": `{"status":"success"}`}},
		})
	}
	b, err := json.Marshal(map[string]any{"log": map[string]any{"entries": entries}})
	if err != nil {
		t.Fatal(err)
	}
	in := harInputs(t, mustURL(t, site), b)
	if in.Writes, err = authz.ParseWrites(b, in.Target); err != nil {
		t.Fatal(err)
	}
	in.SessionB = session("Bearer B")
	in.SessionC = session("Bearer C")
	in.ReplayWrites = true
	in.HARUser = "alice"
	return in
}

func TestWriteReplayPOSTReads(t *testing.T) {
	// Case 1: HAR with only read-named POST method calls (zero writes).
	in := postReadsInputs(t, false)
	if len(in.Writes.Writes) != 0 || len(in.Writes.POSTReads) != 2 {
		t.Fatalf("unexpected parse: writes=%d postReads=%d", len(in.Writes.Writes), len(in.Writes.POSTReads))
	}
	var wcalls []writeCall
	var pcalls []postReadCall
	prRes := authz.POSTReadResult{ATried: 2, BTested: true, CTested: true, TooLarge: []string{"/big-rpc"}}
	s := newScan(t, in, Deps{
		WriteCheck:    writeFake(authz.WriteResult{}, 0, &wcalls),
		POSTReadCheck: postReadFake(prRes, 8, &pcalls),
	}, authz.WriteID)
	s.Prepare(t.Context(), nil)
	needs := s.Needs(authz.WriteID)
	if len(needs) != 2 || needs[0].Kind != TestAccounts || needs[1].Kind != WriteList || needs[1].Phrase != ChangeTestData ||
		!strings.Contains(needs[1].Text, "POST /api/teams/rpc (method getTeamAuditNotes) (read-named method call)") ||
		!strings.Contains(needs[1].Text, "POST /api/v1/method.call/loadHistory (read-named method call)") {
		t.Fatalf("needs: %+v", needs)
	}
	o := run(t, s)
	if len(wcalls) != 0 || len(pcalls) != 1 || len(pcalls[0].reqs) != 2 || pcalls[0].mode != target.Local {
		t.Fatalf("calls: w=%d p=%+v\n%s", len(wcalls), pcalls, o.out)
	}
	p := o.get(t, authz.WriteID)
	if p.Status() != report.Ran || p.Requests() != 8 || !strings.Contains(p.Input(), "2 read-named method call(s) sent as POST") ||
		!strings.Contains(p.Result(), "replayed 2 read-named method call(s) sent as POST") || len(p.Gaps()) != 1 {
		t.Errorf("plugin: %+v", p)
	}
	foundLedger := false
	for _, ev := range s.LedgerEvents() {
		if ev.Method == http.MethodPost && ev.Path == "/api/v1/method.call/loadHistory" && ev.Check == authz.WriteID && ev.Status == report.RouteTested {
			foundLedger = true
		}
	}
	if !foundLedger {
		t.Errorf("missing POSTRead route in LedgerEvents: %+v", s.LedgerEvents())
	}

	// Refused on deployed targets and --profile quick.
	dep := postReadsInputs(t, false)
	dep.Mode = target.Deployed
	if p := run(t, newScan(t, dep, Deps{POSTReadCheck: postReadFake(prRes, 8, &pcalls)}, authz.WriteID)).get(t, authz.WriteID); p.Cause() != report.CauseTargetMode {
		t.Errorf("deployed: %+v", p)
	}
	q := postReadsInputs(t, false)
	q.Profile = "quick"
	if p := run(t, newScan(t, q, Deps{POSTReadCheck: postReadFake(prRes, 8, &pcalls)}, authz.WriteID)).get(t, authz.WriteID); p.Cause() != report.CauseProfile {
		t.Errorf("quick: %+v", p)
	}

	// Case 2: HAR with both writes and POST reads shares one session tally.
	mixed := postReadsInputs(t, true)
	wcalls, pcalls = nil, nil
	sMixed := newScan(t, mixed, Deps{
		WriteCheck:    writeFake(authz.WriteResult{BTested: true, CTested: true}, 5, &wcalls),
		POSTReadCheck: postReadFake(authz.POSTReadResult{ATried: 2, BTested: true, CTested: true}, 8, &pcalls),
	}, authz.WriteID)
	oMixed := run(t, sMixed)
	if len(wcalls) != 1 || len(pcalls) != 1 {
		t.Fatalf("mixed calls: w=%d p=%d", len(wcalls), len(pcalls))
	}
	if pm := oMixed.get(t, authz.WriteID); pm.Requests() != 13 || !strings.Contains(pm.Result(), "replayed 2 read-named method call(s) sent as POST") {
		t.Errorf("mixed plugin: %+v", pm)
	}

	// Case 3: Host block during WriteCheck on a mixed HAR must not falsely claim
	// SIEGEKIT_SESSION_B / SIEGEKIT_SESSION_C are not set in the POST-read summary.
	blocked := postReadsInputs(t, true)
	pcalls = nil
	var h *hostPage
	sBlocked := newScan(t, blocked, Deps{
		WriteCheck: func(ctx context.Context, sess *egress.Session, _ []authz.Write, _ authz.Accounts, _ string, _ float64, _ target.Mode) (authz.WriteResult, error) {
			h.blocked.Store(true)
			c := sess.Config()
			c.Target, c.Addrs = h.url, []netip.Addr{netip.MustParseAddr("127.0.0.1")}
			for range egress.StreakAnswers {
				if _, err := egress.SendHeader(ctx, c, http.MethodGet, "/api/teams/3", nil, nil, 1<<20); egress.IsBlocked(err) {
					sendOn(sess, egress.StreakAnswers)
					return authz.WriteResult{BTested: true, CTested: true}, err
				}
			}
			t.Error("the watch did not stop the write replay")
			return authz.WriteResult{BTested: true, CTested: true}, nil
		},
		POSTReadCheck: postReadFake(authz.POSTReadResult{}, 0, &pcalls),
	}, authz.WriteID)
	h = watchHost(t, sBlocked)
	oBlocked := run(t, sBlocked)
	if len(pcalls) != 0 {
		t.Fatalf("POSTReadCheck should not run after host block: %d", len(pcalls))
	}
	if pb := oBlocked.get(t, authz.WriteID); strings.Contains(pb.Result(), "not set") {
		t.Errorf("host-blocked mixed run falsely claimed session env vars not set: %q", pb.Result())
	}
}

func TestAccessControlIDGuessingLocalOnlyAndLedger(t *testing.T) {
	in := basketInputs(t)
	var authzCalls []authzCall
	var guessCalls int
	gRes := authz.IDGuessResult{
		Replays: []authz.IDGuessReplay{{
			Request:     authz.Request{Method: http.MethodGet, Path: "/api/rooms/room-101"},
			GuessedFrom: "/api/rooms/room-102",
			CTested:     true,
		}},
		Tried:     1,
		Requests:  1,
		OverLimit: 1,
		Gaps:      []report.Gap{report.URLGap(report.GapOverLimit, "/api/rooms/room-100", "GET /api/rooms/room-100 not tried: over the 50-request ID-guessing limit")},
		CTested:   true,
	}
	guessFake := func(_ context.Context, sess *egress.Session, _ []authz.Request, _ authz.Result, _ authz.Accounts, _ string, _ float64, mode target.Mode) (authz.IDGuessResult, error) {
		guessCalls++
		if mode != target.Local {
			t.Errorf("IDGuessCheck called in non-local mode %v", mode)
		}
		sendOn(sess, 1)
		return gRes, nil
	}

	s := newScan(t, in, Deps{
		AuthzCheck:   authzFake(authz.Result{ATried: 1, BTested: true, CTested: true}, 4, nil, &authzCalls),
		IDGuessCheck: guessFake,
	}, authz.ID)
	o := run(t, s)
	if guessCalls != 1 {
		t.Fatalf("local mode: expected 1 IDGuessCheck call, got %d", guessCalls)
	}
	p := o.get(t, authz.ID)
	if p.Requests() != 5 || !strings.Contains(p.Result(), "tried 1 guessed neighbor ID(s)") || len(p.Gaps()) != 1 {
		t.Errorf("local plugin result: %+v", p)
	}
	foundLedger := false
	for _, ev := range s.LedgerEvents() {
		if ev.Method == http.MethodGet && ev.Path == "/api/rooms/room-101" && ev.Check == authz.ID && ev.Status == report.RouteTested {
			foundLedger = true
		}
	}
	if !foundLedger {
		t.Errorf("missing guessed route in LedgerEvents: %+v", s.LedgerEvents())
	}

	// Deployed mode must NOT invoke IDGuessCheck.
	dep := basketInputs(t)
	dep.Mode = target.Deployed
	guessCalls = 0
	sDep := newScan(t, dep, Deps{
		AuthzCheck:   authzFake(authz.Result{ATried: 1, BTested: true, CTested: true}, 4, nil, &authzCalls),
		IDGuessCheck: guessFake,
	}, authz.ID)
	oDep := run(t, sDep)
	if guessCalls != 0 {
		t.Fatalf("deployed mode called IDGuessCheck %d times", guessCalls)
	}
	if pDep := oDep.get(t, authz.ID); strings.Contains(pDep.Result(), "guessed neighbor") {
		t.Errorf("deployed mode summary mentioned ID guessing: %q", pDep.Result())
	}
}

func TestWriteReplaySpecWritesAndFlows(t *testing.T) {
	a := []map[string]string{{"name": "Authorization", "value": "Bearer A"}, {"name": "Content-Type", "value": "application/json"}}
	entry := func(method, p string, status int, ans string) map[string]any {
		return map[string]any{
			"request":  map[string]any{"method": method, "url": "http://localhost:3000" + p, "headers": a, "postData": map[string]any{"mimeType": "application/json", "text": `{}`}},
			"response": map[string]any{"status": status, "content": map[string]any{"text": ans}},
		}
	}
	b, _ := json.Marshal(map[string]any{"log": map[string]any{"entries": []any{
		entry("POST", "/api/checkouts", 201, `{"id":"1"}`),
		entry("GET", "/api/checkouts/1", 200, `{"id":"1","status":"pending"}`),
		entry("POST", "/api/checkouts/1/pay", 200, `{"ok":true}`),
		entry("POST", "/api/checkouts/1/complete", 200, `{"status":"completed"}`),
	}}})
	in := harInputs(t, mustURL(t, site), b)
	var err error
	if in.Writes, err = authz.ParseWrites(b, in.Target); err != nil {
		t.Fatal(err)
	}
	spec := `{"openapi":"3.0.3","paths":{"/api/checkouts/{id}/cancel":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],"post":{"responses":{"200":{"description":"ok"}}}}}}`
	in.Writes.AddSpecWrites([]byte(spec), "json", "")
	in.SessionB = session("Bearer B")
	in.SessionC = session("Bearer C")
	in.ReplayWrites = true

	var wcalls []writeCall
	var fcalls int
	flowRes := authz.FlowResult{
		Tested:    1,
		Recreated: 1,
		Replays: []authz.FlowReplay{{
			Flow:      in.Writes.Flows[0],
			Before:    authz.Answer{Status: 200, Body: []byte(`{"id":"2","status":"pending"}`)},
			Again:     authz.Answer{Status: 200, Body: []byte(`{"id":"2","status":"pending"}`)},
			Answer:    authz.Answer{Status: 200, Body: []byte(`{"status":"completed"}`)},
			After:     authz.Answer{Status: 200, Body: []byte(`{"id":"2","status":"completed"}`)},
			Settle:    authz.Answer{Status: 200, Body: []byte(`{"id":"2","status":"completed"}`)},
			Recreated: true,
		}},
	}
	s := newScan(t, in, Deps{
		WriteCheck: writeFake(authz.WriteResult{BTested: true, CTested: true}, 5, &wcalls),
		FlowCheck: func(_ context.Context, sess *egress.Session, fs []authz.Flow, _ float64, mode target.Mode) (authz.FlowResult, error) {
			fcalls++
			if len(fs) != 1 || mode != target.Local {
				t.Errorf("FlowCheck args: flows=%d mode=%v", len(fs), mode)
			}
			sendOn(sess, 6)
			return flowRes, nil
		},
	}, authz.WriteID)
	s.Prepare(t.Context(), nil)
	needs := s.Needs(authz.WriteID)
	if len(needs) != 2 || !strings.Contains(needs[1].Text, "(from the OpenAPI spec)") || !strings.Contains(needs[1].Text, "(workflow step-skip check as account A)") {
		t.Fatalf("unexpected needs: %+v", needs)
	}
	o := run(t, s)
	if fcalls != 1 || len(wcalls) != 1 || len(o.fs) != 1 || o.fs[0].RuleID != "workflow-step-skipped" {
		t.Fatalf("run: fcalls=%d wcalls=%d fs=%+v", fcalls, len(wcalls), o.fs)
	}
	p := o.get(t, authz.WriteID)
	if !strings.Contains(p.Input(), "from the OpenAPI spec") || !strings.Contains(p.Input(), "workflow step-skip check(s)") ||
		!strings.Contains(p.Result(), "workflow step-skipping") {
		t.Errorf("plugin summary: %+v", p)
	}
	var hasOpenAPI, hasFlow bool
	for _, ev := range s.LedgerEvents() {
		if ev.Source == report.SourceOpenAPI && ev.Path == "/api/checkouts/{id}/cancel" && ev.MatchPath == "/api/checkouts/1/cancel" && ev.Check == authz.WriteID {
			hasOpenAPI = true
		}
		if ev.Source == report.SourceHAR && ev.Path == "/api/checkouts/1/complete" && ev.Check == authz.WriteID {
			hasFlow = true
		}
	}
	if !hasOpenAPI || !hasFlow {
		t.Errorf("missing ledger events: openAPI=%v flow=%v events=%+v", hasOpenAPI, hasFlow, s.LedgerEvents())
	}
}
