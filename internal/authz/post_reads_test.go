package authz

import (
	"bytes"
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

func ddpErrAnswer(id, code, reason string) string {
	inner := fmt.Sprintf(`{"msg":"result","id":%q,"error":{"isClientSafe":true,"error":%q,"reason":%q}}`, id, code, reason)
	b, _ := json.Marshal(map[string]any{"message": inner, "success": true})
	return string(b)
}

func newPOSTReadReplay(pr POSTRead, a, b, c, none, ctrl, again Answer, bTested, cTested bool) POSTReadReplay {
	uA, aRef := unwrapRPCAnswer(a, pr.RPCKind)
	uB, bRef := unwrapRPCAnswer(b, pr.RPCKind)
	uC, cRef := unwrapRPCAnswer(c, pr.RPCKind)
	uNone, nRef := unwrapRPCAnswer(none, pr.RPCKind)
	uCtrl, _ := unwrapRPCAnswer(ctrl, pr.RPCKind)
	uAgain, againRef := unwrapRPCAnswer(again, pr.RPCKind)
	if againRef {
		uAgain.Err = "rpc envelope refused"
	}
	obs, _ := observeRequest(uA, pr.Path, pr.Body, true, func(p string, body []byte) (Answer, error) {
		if p == pr.Path && bytes.Equal(body, pr.Body) {
			return uAgain, nil
		}
		return uCtrl, nil
	})
	return POSTReadReplay{
		POSTRead:    pr,
		A:           a,
		B:           b,
		C:           c,
		None:        none,
		Control:     ctrl,
		Again:       again,
		uA:          uA,
		uB:          uB,
		uC:          uC,
		uNone:       uNone,
		aRefused:    aRef,
		bRefused:    bRef,
		cRefused:    cRef,
		noneRefused: nRef,
		obs:         obs,
		BTested:     bTested,
		CTested:     cTested,
	}
}

func TestParseWritesPOSTReads(t *testing.T) {
	u := "http://127.0.0.1:3000"
	mc := u + "/api/v1/method.call/"
	entries := []writeEntry{
		{method: "POST", url: u + "/api/v1/method.callAnon/login", mime: "application/json", body: ddpBody("1", "login", `[{"resume":"x"}]`), status: 200, answer: ddpAnswer("1", `{"id":"u"}`)},
		{method: "POST", url: u + "/__meteor__/dynamic-import/fetch", mime: "application/json", body: `{"/node_modules/x":1}`, status: 200, answer: `{}`},
		{method: "POST", url: u + "/sockjs/679/j1gpttky/xhr_send?t=1", mime: "text/plain", body: `[]`, status: 200, answer: `ok`},
		{method: "POST", url: u + "/graphql", mime: "application/json", body: `{"query":"query { viewer { id } }"}`, status: 200, answer: `{"data":{}}`},
		{method: "POST", url: mc + "loadHistory", mime: "application/json", body: ddpBody("3", "loadHistory", `["wKBW2YwrPahpag4zA",null,50]`), status: 200, answer: ddpAnswer("3", `{"messages":[]}`)},
		// Exact duplicate of loadHistory.
		{method: "POST", url: mc + "loadHistory", mime: "application/json", body: ddpBody("3", "loadHistory", `["wKBW2YwrPahpag4zA",null,50]`), status: 200, answer: ddpAnswer("3", `{"messages":[]}`)},
		{method: "POST", url: mc + "getRoomByTypeAndName", mime: "application/json", body: ddpBody("4", "getRoomByTypeAndName", `["p","priv-ab"]`), status: 200, answer: ddpAnswer("4", `{"_id":"wKBW2YwrPahpag4zA"}`)},
		{method: "POST", url: mc + "getRoomRoles", mime: "application/json", body: ddpBody("5", "getRoomRoles", `["wKBW2YwrPahpag4zA"]`), status: 200, answer: ddpAnswer("5", `[]`)},
		{method: "POST", url: u + "/jsonrpc.php", mime: "application/json", body: `{"jsonrpc":"2.0","method":"getTask","params":{"task_id":7},"id":1}`, status: 200, answer: `{"jsonrpc":"2.0","id":1,"result":{"id":7}}`},
		{method: "POST", url: u + "/jsonrpc.php", mime: "application/json", body: `[{"jsonrpc":"2.0","method":"a.get","params":[1],"id":1},{"jsonrpc":"2.0","method":"b.list","params":[],"id":2}]`, status: 200, answer: `[{"jsonrpc":"2.0","id":1,"result":{"id":1}},{"jsonrpc":"2.0","id":2,"result":[]}]`},
		// Mixed batch (read + write) stays a write, not a POSTRead.
		{method: "POST", url: u + "/jsonrpc.php", mime: "application/json", body: `[{"jsonrpc":"2.0","method":"a.get","params":[1],"id":1},{"jsonrpc":"2.0","method":"b.update","params":{"id":1},"id":2}]`, status: 200, answer: `[{"jsonrpc":"2.0","id":1,"result":{"id":1}},{"jsonrpc":"2.0","id":2,"result":true}]`},
		// Lockout RPC method stays excluded.
		{method: "POST", url: u + "/jsonrpc.php", mime: "application/json", body: `{"jsonrpc":"2.0","method":"auth.logout","params":[],"id":3}`, status: 200, answer: `{"jsonrpc":"2.0","id":3,"result":true}`},
	}
	ws, err := ParseWrites(writeHAR(t, entries), mustTarget(t, u+"/"))
	if err != nil {
		t.Fatal(err)
	}
	if ws.Lockout != 2 || ws.ReadPOSTs != 1 || ws.GraphQLReads != 1 || ws.Transport != 1 {
		t.Errorf("unexpected exclusion counts: %+v", ws)
	}
	if ws.RPCReads != 6 || ws.POSTReadsDuplicate != 1 || len(ws.POSTReads) != 5 {
		t.Fatalf("RPCReads=%d dup=%d len(POSTReads)=%d", ws.RPCReads, ws.POSTReadsDuplicate, len(ws.POSTReads))
	}
	if len(ws.Writes) != 1 || ws.Writes[0].RPC != "b.update" {
		t.Errorf("writes: %+v", ws.Writes)
	}
	var gotLabels []string
	for _, pr := range ws.POSTReads {
		gotLabels = append(gotLabels, pr.Label())
	}
	wantLabels := []string{
		"POST /api/v1/method.call/loadHistory",
		"POST /api/v1/method.call/getRoomByTypeAndName",
		"POST /api/v1/method.call/getRoomRoles",
		"POST /jsonrpc.php (method getTask)",
		"POST /jsonrpc.php (method a.get, b.list)",
	}
	if !slices.Equal(gotLabels, wantLabels) {
		t.Errorf("labels = %v, want %v", gotLabels, wantLabels)
	}

	// Cap at MaxPOSTReads with GapOverLimit; duplicates past the cap count as
	// duplicates, not extra over-limit gaps.
	var many []writeEntry
	for i := range MaxPOSTReads + 3 {
		many = append(many, writeEntry{
			method: "POST", url: u + "/jsonrpc.php", mime: "application/json",
			body:   fmt.Sprintf(`{"jsonrpc":"2.0","method":"getItem","params":{"id":%d},"id":%d}`, i+1, i+1),
			status: 200, answer: `{"jsonrpc":"2.0","id":1,"result":{"id":1}}`,
		})
	}
	many = append(many, many[MaxPOSTReads])
	capped, err := ParseWrites(writeHAR(t, many), mustTarget(t, u+"/"))
	if err != nil {
		t.Fatal(err)
	}
	if len(capped.POSTReads) != MaxPOSTReads || capped.POSTReadsOverLimit != 3 || capped.POSTReadsDuplicate != 1 || len(capped.Gaps) != 3 {
		t.Fatalf("capped: len=%d over=%d dup=%d gaps=%+v", len(capped.POSTReads), capped.POSTReadsOverLimit, capped.POSTReadsDuplicate, capped.Gaps)
	}
	if capped.Gaps[0].Cause != report.GapOverLimit || !strings.HasPrefix(capped.Gaps[0].Detail, "POST ") || !strings.Contains(capped.Gaps[0].Detail, "getItem") {
		t.Errorf("gap[0] = %+v", capped.Gaps[0])
	}
}

func TestControlRequestSwapRPC(t *testing.T) {
	// 1. DDP loadHistory swaps params[0] room ID, keeps count 50, null, $date, and envelope id.
	hist := []byte(ddpBody("3", "loadHistory", `["wKBW2YwrPahpag4zA",null,50,{"$date":1732250000000}]`))
	if !hasRequestID("/api/v1/method.call/loadHistory", hist) {
		t.Fatal("loadHistory should have request ID in params[0]")
	}
	cPath, cBody, swaps, ok := controlRequestSwap("/api/v1/method.call/loadHistory", hist)
	if !ok || cPath != "/api/v1/method.call/loadHistory" || len(swaps) != 1 || swaps[0][1] != "wKBW2YwrPahpag4zA" {
		t.Fatalf("loadHistory swap: ok=%v path=%q swaps=%v", ok, cPath, swaps)
	}
	inner, _, isDDP := ddpMessage(cBody)
	if !isDDP || inner["id"] != "3" {
		t.Fatalf("DDP envelope corrupted: %s", cBody)
	}
	ps := inner["params"].([]any)
	if ps[0] != swaps[0][0] || ps[1] != nil || ps[2] != float64(50) {
		t.Errorf("loadHistory params mutated wrongly: %#v", ps)
	}
	if ts := ps[3].(map[string]any)["$date"]; ts != float64(1732250000000) {
		t.Errorf("loadHistory $date mutated: %#v", ts)
	}

	// 2. DDP getRoomRoles swaps params[0].
	roles := []byte(ddpBody("5", "getRoomRoles", `["wKBW2YwrPahpag4zA"]`))
	if !hasRequestID("/api/v1/method.call/getRoomRoles", roles) {
		t.Fatal("getRoomRoles should have request ID")
	}

	// 3. DDP getRoomByTypeAndName has slug params (no ID).
	byName := []byte(ddpBody("4", "getRoomByTypeAndName", `["p","priv-ab"]`))
	if hasRequestID("/api/v1/method.call/getRoomByTypeAndName", byName) {
		t.Fatal("getRoomByTypeAndName should not have an ID")
	}
	if _, _, _, ok := controlRequestSwap("/api/v1/method.call/getRoomByTypeAndName", byName); ok {
		t.Fatal("getRoomByTypeAndName should not produce a swap")
	}

	// 4. JSON-RPC named object swaps task_id as JSON number, preserves limit and envelope id.
	jrpc := []byte(`{"jsonrpc":"2.0","method":"getTask","params":{"task_id":7,"limit":50},"id":7}`)
	if !hasRequestID("/jsonrpc.php", jrpc) {
		t.Fatal("JSON-RPC task_id should have request ID")
	}
	_, cBody, swaps, ok = controlRequestSwap("/jsonrpc.php", jrpc)
	if !ok || len(swaps) != 1 || swaps[0][1] != "7" || swaps[0][0] != "987654321" {
		t.Fatalf("JSON-RPC swap: ok=%v swaps=%v", ok, swaps)
	}
	var m map[string]any
	if err := json.Unmarshal(cBody, &m); err != nil {
		t.Fatal(err)
	}
	if m["id"] != float64(7) {
		t.Errorf("JSON-RPC envelope id changed: %v", m["id"])
	}
	pm := m["params"].(map[string]any)
	if pm["task_id"] != float64(987654321) || pm["limit"] != float64(50) {
		t.Errorf("JSON-RPC params = %#v", pm)
	}

	// 4b. Multi-ID object params must swap deterministically in sorted key order across repeated runs.
	twoIDs := []byte(`{"jsonrpc":"2.0","method":"getTeamNote","params":{"team_id":3,"note_id":7},"id":1}`)
	for range 25 {
		_, cb, sw, ok := controlRequestSwap("/jsonrpc.php", twoIDs)
		if !ok || len(sw) != 2 || sw[0] != [2]string{"987654321", "7"} || sw[1] != [2]string{"987654322", "3"} {
			t.Fatalf("non-deterministic two-ID swap: ok=%v sw=%v body=%s", ok, sw, cb)
		}
	}

	// 5. JSON-RPC batch swaps repeated 42 to the same value across elements, keeps envelope ids.
	batch := []byte(`[{"jsonrpc":"2.0","method":"getTask","params":[42],"id":1},{"jsonrpc":"2.0","method":"listTasks","params":{"project_id":42},"id":2}]`)
	_, cBody, swaps, ok = controlRequestSwap("/jsonrpc.php", batch)
	if !ok || len(swaps) != 1 || swaps[0][1] != "42" || swaps[0][0] != "987654321" {
		t.Fatalf("batch swap: ok=%v swaps=%v", ok, swaps)
	}
	var arr []map[string]any
	if err := json.Unmarshal(cBody, &arr); err != nil {
		t.Fatal(err)
	}
	if arr[0]["id"] != float64(1) || arr[1]["id"] != float64(2) {
		t.Errorf("batch envelope ids changed: %#v", arr)
	}
	if arr[0]["params"].([]any)[0] != float64(987654321) || arr[1]["params"].(map[string]any)["project_id"] != float64(987654321) {
		t.Errorf("batch params = %#v", arr)
	}
}

func TestCheckPOSTReadsRocketChatPrivateRoom(t *testing.T) {
	const roomID = "wKBW2YwrPahpag4zA"
	var mu sync.Mutex
	var order []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who := map[string]string{"ta": "alice", "tb": "bob", "tc": "carol"}[r.Header.Get("X-Auth-Token")]
		var outer struct{ Message string }
		_ = json.NewDecoder(r.Body).Decode(&outer)
		var in struct {
			ID     string `json:"id"`
			Method string `json:"method"`
			Params []any  `json:"params"`
		}
		_ = json.Unmarshal([]byte(outer.Message), &in)
		mu.Lock()
		order = append(order, in.Method+":"+who)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if who == "" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"status":"error","message":"You must be logged in to do this."}`)
			return
		}
		isMember := who == "alice" || who == "bob"
		switch in.Method {
		case "loadHistory":
			rid, _ := in.Params[0].(string)
			if rid != roomID || !isMember {
				// Real Rocket.Chat refusal shape: HTTP 200 with DDP result:false.
				fmt.Fprint(w, ddpAnswer(in.ID, "false"))
				return
			}
			fmt.Fprint(w, ddpAnswer(in.ID, `{"messages":[{"_id":"m1","rid":"wKBW2YwrPahpag4zA","msg":"secret plan","u":{"username":"alice"}}],"unreadNotLoaded":0}`))
		case "getRoomByTypeAndName":
			if !isMember {
				// Real Rocket.Chat refusal shape: HTTP 400 with DDP error-no-permission.
				w.WriteHeader(http.StatusBadRequest)
				inner := fmt.Sprintf(`{"msg":"result","id":%q,"error":{"isClientSafe":true,"error":"error-no-permission","reason":"No permission"}}`, in.ID)
				b, _ := json.Marshal(map[string]any{"message": inner, "success": false})
				_, _ = w.Write(b)
				return
			}
			fmt.Fprint(w, ddpAnswer(in.ID, `{"_id":"wKBW2YwrPahpag4zA","t":"p","name":"priv-ab","u":{"username":"alice"}}`))
		case "getRoomRoles":
			rid, _ := in.Params[0].(string)
			if rid != roomID || !isMember {
				fmt.Fprint(w, ddpErrAnswer(in.ID, "error-invalid-room", "Invalid room"))
				return
			}
			fmt.Fprint(w, ddpAnswer(in.ID, `[{"_id":"rr1","rid":"wKBW2YwrPahpag4zA","u":{"username":"alice"},"roles":["owner"]}]`))
		case "getDeletedRoomMessages":
			// Planted outsider leak: checks room exists, forgets membership check.
			rid, _ := in.Params[0].(string)
			if rid != roomID {
				fmt.Fprint(w, ddpErrAnswer(in.ID, "error-invalid-room", "Invalid room"))
				return
			}
			fmt.Fprint(w, ddpAnswer(in.ID, `{"deleted":[{"_id":"del9","rid":"wKBW2YwrPahpag4zA","msg":"deleted secret"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	a := map[string]string{"X-Auth-Token": "ta", "X-User-Id": "alice1"}
	mc := srv.URL + "/api/v1/method.call/"
	har := writeHAR(t, []writeEntry{
		{method: "POST", url: mc + "loadHistory", headers: a, mime: "application/json", body: ddpBody("3", "loadHistory", `["`+roomID+`",null,50]`), status: 200, answer: ddpAnswer("3", `{}`)},
		{method: "POST", url: mc + "getRoomByTypeAndName", headers: a, mime: "application/json", body: ddpBody("4", "getRoomByTypeAndName", `["p","priv-ab"]`), status: 200, answer: ddpAnswer("4", `{}`)},
		{method: "POST", url: mc + "getRoomRoles", headers: a, mime: "application/json", body: ddpBody("5", "getRoomRoles", `["`+roomID+`"]`), status: 200, answer: ddpAnswer("5", `[]`)},
		{method: "POST", url: mc + "getDeletedRoomMessages", headers: a, mime: "application/json", body: ddpBody("6", "getDeletedRoomMessages", `["`+roomID+`"]`), status: 200, answer: ddpAnswer("6", `{}`)},
	})
	tu := mustTarget(t, srv.URL+"/")
	ws, err := ParseWrites(har, tu)
	if err != nil || len(ws.POSTReads) != 4 {
		t.Fatalf("ParseWrites: %v %+v", err, ws)
	}
	cfg := egress.Config{Local: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	acc := Accounts{
		B: http.Header{"X-Auth-Token": {"tb"}, "X-User-Id": {"bob1"}},
		C: http.Header{"X-Auth-Token": {"tc"}, "X-User-Id": {"carol1"}},
	}
	res, err := CheckPOSTReads(context.Background(), sess(cfg), ws.POSTReads, acc, 100, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	if !res.CWorks() {
		t.Fatalf("expected CWorks() == true on Rocket.Chat 200 vs 401")
	}
	// Verify read order A -> C -> B -> None on first method.
	if len(order) < 4 || order[0] != "loadHistory:alice" || order[1] != "loadHistory:carol" || order[2] != "loadHistory:bob" || order[3] != "loadHistory:" {
		t.Errorf("unexpected order prefix: %v", order[:min(len(order), 6)])
	}

	fs := POSTReadFindings(srv.URL, res, res.CWorks(), "alice")
	byURI := map[string]findings.Finding{}
	for _, f := range fs {
		byURI[f.Location.URI] = f
	}
	if len(fs) != 4 {
		t.Fatalf("got %d findings, want 4: %+v", len(fs), fs)
	}
	wantDesc := map[string]string{
		"loadHistory":          "status 200",
		"getRoomByTypeAndName": "status 400",
		"getRoomRoles":         "refused inside status 200",
	}
	for _, m := range []string{"loadHistory", "getRoomByTypeAndName", "getRoomRoles"} {
		f, ok := byURI[srv.URL+"/api/v1/method.call/"+m]
		if !ok {
			t.Fatalf("missing finding for %s", m)
		}
		if f.RuleID != "b-only-read" || f.Severity != findings.Low || f.Verdict != findings.CheckByHand || f.Blocker != findings.MaybeByDesign {
			t.Errorf("%s: got rule=%s sev=%s verdict=%s blocker=%s", m, f.RuleID, f.Severity, f.Verdict, f.Blocker)
		}
		if len(f.Sources) != 1 || f.Sources[0].Plugin != WriteID {
			t.Errorf("%s: unexpected sources %+v", m, f.Sources)
		}
		if !strings.Contains(f.Message, wantDesc[m]) {
			t.Errorf("%s: message should contain %q: %s", m, wantDesc[m], f.Message)
		}
	}
	leak, ok := byURI[srv.URL+"/api/v1/method.call/getDeletedRoomMessages"]
	if !ok {
		t.Fatalf("missing leak finding")
	}
	if leak.RuleID != "cross-account-read" || leak.Severity != findings.High || leak.Verdict != findings.Confirmed || !slices.Equal(leak.CWEs, []string{"CWE-639"}) {
		t.Errorf("leak: %+v", leak)
	}
	if !strings.Contains(leak.Message, "account C") || !strings.Contains(leak.Message, "Account B got the same answer.") {
		t.Errorf("leak message: %s", leak.Message)
	}
}

func TestCheckPOSTReadsJSONRPCVariantsAndExpiredC(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who := map[string]string{"Bearer a": "alice", "Bearer b": "bob", "Bearer c": "carol"}[r.Header.Get("Authorization")]
		var req struct {
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
			ID     any            `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		// Server refuses unauthenticated requests inside HTTP 200 JSON-RPC error!
		if who == "" {
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"error":{"code":-32001,"message":"Unauthorized"}}`, req.ID)
			return
		}
		tid, _ := req.Params["team_id"].(float64)
		if tid != 3 {
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"error":{"code":-32004,"message":"no such team"}}`, req.ID)
			return
		}
		switch req.Method {
		case "getTeamAuditNotes":
			// Planted outsider leak: no team membership check.
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":{"team_id":3,"notes":"launch at midnight"}}`, req.ID)
		case "getTeamRoster":
			if who != "alice" && who != "bob" {
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"error":{"code":-32003,"message":"not a member"}}`, req.ID)
				return
			}
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":{"team_id":3,"members":["alice","bob"]}}`, req.ID)
		}
	}))
	defer srv.Close()

	a := map[string]string{"Authorization": "Bearer a"}
	har := writeHAR(t, []writeEntry{
		{method: "POST", url: srv.URL + "/jsonrpc.php", headers: a, mime: "application/json", body: `{"jsonrpc":"2.0","method":"getTeamAuditNotes","params":{"team_id":3},"id":1}`, status: 200, answer: `{"jsonrpc":"2.0","id":1,"result":{"team_id":3}}`},
		{method: "POST", url: srv.URL + "/jsonrpc.php", headers: a, mime: "application/json", body: `{"jsonrpc":"2.0","method":"getTeamRoster","params":{"team_id":3},"id":2}`, status: 200, answer: `{"jsonrpc":"2.0","id":2,"result":{"team_id":3}}`},
	})
	tu := mustTarget(t, srv.URL+"/")
	ws, err := ParseWrites(har, tu)
	if err != nil || len(ws.POSTReads) != 2 {
		t.Fatalf("%v %+v", err, ws)
	}
	cfg := egress.Config{Local: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}

	// Subcase 1: working C (proven by HTTP 200 non-error vs 200 JSON-RPC Unauthorized).
	res, err := CheckPOSTReads(context.Background(), sess(cfg), ws.POSTReads, Accounts{
		B: http.Header{"Authorization": {"Bearer b"}},
		C: http.Header{"Authorization": {"Bearer c"}},
	}, 100, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	if !res.CWorks() {
		t.Fatal("working C should be detected on HTTP 200 result vs 200 JSON-RPC error")
	}
	fs := findings.Dedupe(POSTReadFindings(srv.URL, res, res.CWorks(), "alice"))
	if len(fs) != 2 {
		t.Fatalf("Dedupe collapsed shared /jsonrpc.php methods: %+v", fs)
	}
	if fs[0].RuleID != "cross-account-read" || fs[0].Severity != findings.High || fs[0].Verdict != findings.Confirmed || !strings.Contains(fs[0].Message, "(method getTeamAuditNotes)") {
		t.Errorf("fs[0] = %+v", fs[0])
	}
	if fs[1].RuleID != "b-only-read" || fs[1].Severity != findings.Low || !strings.Contains(fs[1].Message, "(method getTeamRoster)") {
		t.Errorf("fs[1] = %+v", fs[1])
	}

	// Subcase 2: expired C (gets HTTP 200 JSON-RPC Unauthorized on every call, same as no login).
	resExp, err := CheckPOSTReads(context.Background(), sess(cfg), ws.POSTReads, Accounts{
		B: http.Header{"Authorization": {"Bearer b"}},
		C: http.Header{"Authorization": {"Bearer expired-c"}},
	}, 100, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	if resExp.CWorks() {
		t.Fatal("expired C getting HTTP 200 JSON-RPC error everywhere must NOT pass CWorks()")
	}
	fsExp := findings.Dedupe(POSTReadFindings(srv.URL, resExp, resExp.CWorks(), "alice"))
	if len(fsExp) != 2 {
		t.Fatalf("expired C findings: %+v", fsExp)
	}
	for _, f := range fsExp {
		if f.RuleID != "cross-account-read" || f.Severity != findings.High {
			t.Errorf("expired C lowered finding: %+v", f)
		}
		if !strings.Contains(f.Message, "Account C was not compared") {
			t.Errorf("missing expired C note: %s", f.Message)
		}
	}
}

func TestCheckPOSTReadsNoLoginAndSecretsAndDeployedGuard(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		var outer struct{ Message string }
		_ = json.NewDecoder(r.Body).Decode(&outer)
		var in struct {
			ID     string `json:"id"`
			Method string `json:"method"`
		}
		_ = json.Unmarshal([]byte(outer.Message), &in)
		w.Header().Set("Content-Type", "application/json")
		switch in.Method {
		case "getPublicProfile":
			fmt.Fprint(w, ddpAnswer(in.ID, `{"username":"alice","apiKey":"demo-key-value-123456"}`)) // gitleaks:allow (fake test value)
		}
	}))
	defer srv.Close()

	tu := mustTarget(t, srv.URL+"/")
	reqs := []POSTRead{{
		Method:     http.MethodPost,
		Path:       "/api/v1/method.call/getPublicProfile",
		Header:     http.Header{"Content-Type": {"application/json"}, "X-Auth-Token": {"ta"}},
		Body:       []byte(ddpBody("1", "getPublicProfile", `[]`)),
		RPCKind:    rpcDDP,
		MethodName: "getPublicProfile",
	}}
	// Fail-closed guards: deployed mode, VerifyTLS, and ReadOnly must all refuse before any request.
	for _, tc := range []struct {
		name string
		cfg  egress.Config
		mode target.Mode
	}{
		{"deployed", egress.Config{Local: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}, target.Deployed},
		{"verifyTLS", egress.Config{Local: true, VerifyTLS: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}, target.Local},
		{"readOnly", egress.Config{Local: true, ReadOnly: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}, target.Local},
	} {
		if _, err := CheckPOSTReads(context.Background(), sess(tc.cfg), reqs, Accounts{}, 100, tc.mode); err == nil {
			t.Errorf("%s: expected refusal error", tc.name)
		}
	}
	if hits != 0 {
		t.Fatalf("guard failed: sent %d request(s)", hits)
	}

	// Local mode detects both no-login-read (Medium, CWE-306) and no-login-secret (High, CWE-200) inside DDP envelope.
	cfg := egress.Config{Local: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	res, err := CheckPOSTReads(context.Background(), sess(cfg), reqs, Accounts{}, 100, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	fs := POSTReadFindings(srv.URL, res, false, "alice")
	if len(fs) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(fs), fs)
	}
	rules := map[string]findings.Finding{}
	for _, f := range fs {
		rules[f.RuleID] = f
	}
	if f, ok := rules["no-login-read"]; !ok || f.Severity != findings.Medium || !slices.Equal(f.CWEs, []string{"CWE-306"}) || f.Verdict != findings.CheckByHand || f.Blocker != findings.MaybeByDesign {
		t.Errorf("no-login-read: %+v", f)
	}
	if f, ok := rules["no-login-secret"]; !ok || f.Severity != findings.High || !slices.Equal(f.CWEs, []string{"CWE-200"}) || f.Verdict != findings.CheckByHand || f.Blocker != findings.PatternOnly || !strings.Contains(f.Message, "apiKey") {
		t.Errorf("no-login-secret: %+v", f)
	}
}

func TestEveryPOSTReadCandidateEnds(t *testing.T) {
	const login = "alice@x.test"
	jok := func(res string) Answer {
		return Answer{Status: 200, Body: []byte(`{"jsonrpc":"2.0","id":1,"result":` + res + `}`)}
	}
	jerr := Answer{Status: 200, Body: []byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"denied"}}`)}
	order := `{"id":7,"owner":"alice@x.test","total":12}`
	ticked := jok(`{"t":13}`)
	answers := []Answer{
		jok(order),
		jok(`{"id":7,"owner":"bob@x.test","total":3}`),
		jok(`{"id":7,"owner":"alice@x.test","total":13}`),
		ticked,
		jerr,
		{Status: 401, Body: []byte("log in")},
		{Err: "connection reset"},
	}
	short := []Answer{jok(order), jok(`{"id":7,"owner":"alice@x.test","total":13}`), jerr, {Status: 401}}
	firsts := []Answer{jok(order), jok(`{"t":12}`), jok(`{}`), jerr}
	bodies := []struct {
		path, method, body string
	}{
		{"/jsonrpc.php", "getOrder", `{"jsonrpc":"2.0","method":"getOrder","params":{"id":7},"id":1}`},
		{"/jsonrpc.php", "listOrders", `{"jsonrpc":"2.0","method":"listOrders","params":[],"id":1}`},
	}
	var all []POSTReadReplay
	for _, b := range bodies {
		pr := POSTRead{Method: "POST", Path: b.path, Body: []byte(b.body), RPCKind: rpcJSONRPC, MethodName: b.method}
		for _, a := range firsts {
			for _, again := range []Answer{a, jok(`{"id":7,"owner":"alice@x.test","total":13}`), ticked, {Status: 500}} {
				for _, ctrl := range []Answer{{}, jerr, a} {
					for _, ansB := range answers {
						for _, ansC := range short[1:] {
							for _, none := range short {
								for _, tested := range [][2]bool{{true, true}, {true, false}} {
									r := newPOSTReadReplay(pr, a, ansB, ansC, none, ctrl, again, tested[0], tested[1])
									all = append(all, r)
								}
							}
						}
					}
				}
			}
		}
	}
	var candidates int
	ends := map[string]int{}
	for _, r := range all {
		data := r.Outsider() || r.CrossAccount() || r.NoLogin(login)
		e, cand := r.candidate(login)
		if data && (!cand || e.kind != endReported) {
			t.Fatalf("reported POST read is not a reported candidate: %+v %+v", r, e)
		}
		if !cand {
			continue
		}
		candidates++
		if (e.kind == endReported) != data {
			t.Fatalf("candidate ends %+v, reported %v: %+v", e, data, r)
		}
		switch e.kind {
		case endReported:
			ends["reported"]++
			for _, f := range POSTReadFindings("http://o", POSTReadResult{Replays: []POSTReadReplay{r}}, false, login) {
				if f.RuleID != "no-login-secret" && f.Fingerprint != r.fingerprint("http://o", f.RuleID == "no-login-read") {
					t.Fatalf("%s fingerprint %s, candidate's %s", f.RuleID, f.Fingerprint, r.fingerprint("http://o", f.RuleID == "no-login-read"))
				}
			}
		case endInconclusive:
			if !findings.Blocker(e.cause).Valid() {
				t.Fatalf("blocker %q", e.cause)
			}
			ends[e.cause]++
		case endRefuted:
			if !slices.Contains(report.RefuteCauses, report.RefuteCause(e.cause)) {
				t.Fatalf("cause %q", e.cause)
			}
			ends[e.cause]++
		}
	}
	for _, k := range []string{"reported", "other-data", "no-control", "outcome-unseen"} {
		if ends[k] == 0 {
			t.Errorf("no candidate ended %s: %v", k, ends)
		}
	}
	res := POSTReadResult{Replays: all}
	c := CountPOSTReads(res, false, login)
	f := report.NewFinish(WriteID, Family, "siegekit", "test")
	RecordPOSTReadCandidates(f, "http://o", res, login)
	f.Ran(0)
	p := f.Done()
	if got := c.Cross + c.BOnly + c.NoLogin + p.RefutedCount() + p.InconclusiveCount(); got != candidates {
		t.Errorf("reported %d + refuted %d + inconclusive %d = %d, candidates %d", c.Cross+c.BOnly+c.NoLogin, p.RefutedCount(), p.InconclusiveCount(), got, candidates)
	}
}

func TestWriteSummaryWithPOSTReads(t *testing.T) {
	// Zero POSTReads: byte-identical to WriteSummary.
	w0 := &Writes{Lockout: 1, LockoutPaths: []string{"POST /logout"}}
	wr := WriteResult{BTested: true}
	if got, want := wr.WriteSummaryWithPOSTReads(w0, POSTReadResult{}, "alice"), wr.WriteSummary(w0); got != want {
		t.Errorf("zero POSTReads differed:\ngot:  %s\nwant: %s", got, want)
	}

	// POSTReads only (no Writes): leads with POST-read summary and does not say "method calls ... not replayed".
	wOnly := &Writes{
		RPCReads:  2,
		ReadNames: []string{"POST /api/v1/method.call/loadHistory", "POST /api/v1/method.call/getRoomRoles"},
		POSTReads: []POSTRead{
			{Method: "POST", Path: "/api/v1/method.call/loadHistory", RPCKind: rpcDDP, MethodName: "loadHistory"},
			{Method: "POST", Path: "/api/v1/method.call/getRoomRoles", RPCKind: rpcDDP, MethodName: "getRoomRoles"},
		},
	}
	postOnly := POSTReadResult{ATried: 2, BTested: true, CTested: true}
	sumOnly := WriteResult{BTested: true, CTested: true}.WriteSummaryWithPOSTReads(wOnly, postOnly, "alice")
	if !strings.Contains(sumOnly, "replayed 2 read-named method call(s) sent as POST") {
		t.Errorf("POSTReads-only summary: %s", sumOnly)
	}
	if strings.Contains(sumOnly, "whose method name reads not replayed") {
		t.Errorf("should not claim RPCReads were not replayed: %s", sumOnly)
	}
	if strings.Contains(sumOnly, "replayed 0 write(s)") {
		t.Errorf("should not say replayed 0 write(s): %s", sumOnly)
	}

	// Mixed writes + POST reads where C only proved working in POST reads:
	// WriteSummaryWithPOSTReads must stay self-consistent without pre-setting CWorkedElsewhere.
	wMix := &Writes{
		Writes:    []Write{{Method: "PUT", Path: "/api/items/1"}},
		POSTReads: wOnly.POSTReads[:1],
	}
	wRes := WriteResult{
		BTested: true, CTested: true,
		Replays: []WriteReplay{{
			Write: Write{Method: "PUT", Path: "/api/items/1"}, Index: 0, Who: AsC,
			Answer: Answer{Status: 403},
		}},
	}
	pRes := POSTReadResult{
		ATried: 1, BTested: true, CTested: true,
		Replays: []POSTReadReplay{{
			POSTRead: wOnly.POSTReads[0], CTested: true,
			C:    Answer{Status: 200, Body: []byte(ddpAnswer("3", "false"))},
			None: Answer{Status: 401, Body: []byte(`{"error":"login"}`)},
		}},
	}
	sumMix := wRes.WriteSummaryWithPOSTReads(wMix, pRes, "alice")
	if strings.Contains(sumMix, "may have expired") || strings.Contains(sumMix, "account C was not compared") {
		t.Errorf("WriteSummaryWithPOSTReads contradicted working C from POST reads: %s", sumMix)
	}
}

func TestCheckPOSTReadsAgainEnvelopeRefused(t *testing.T) {
	var aCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who := map[string]string{"Bearer a": "alice", "Bearer b": "bob"}[r.Header.Get("Authorization")]
		var req struct {
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
			ID     any            `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		if who == "" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"login"}`)
			return
		}
		tid, _ := req.Params["team_id"].(float64)
		if tid != 3 {
			// Control read: 200 JSON-RPC error.
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"error":{"code":-32004,"message":"no such team"}}`, req.ID)
			return
		}
		if who == "alice" {
			aCalls++
			if aCalls == 1 {
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":{"team_id":3,"notes":"secret"}}`, req.ID)
				return
			}
			// Second read of A (Again) fails inside HTTP 200 JSON-RPC error!
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"error":{"code":-32000,"message":"temporary error"}}`, req.ID)
			return
		}
		// B gets A's exact data on team 3.
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":{"team_id":3,"notes":"secret"}}`, req.ID)
	}))
	defer srv.Close()

	tu := mustTarget(t, srv.URL+"/")
	reqs := []POSTRead{{
		Method:     http.MethodPost,
		Path:       "/jsonrpc.php",
		Header:     http.Header{"Authorization": {"Bearer a"}, "Content-Type": {"application/json"}},
		Body:       []byte(`{"jsonrpc":"2.0","method":"getTeamNotes","params":{"team_id":3},"id":1}`),
		RPCKind:    rpcJSONRPC,
		MethodName: "getTeamNotes",
	}}
	cfg := egress.Config{Local: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	res, err := CheckPOSTReads(context.Background(), sess(cfg), reqs, Accounts{B: http.Header{"Authorization": {"Bearer b"}}}, 100, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	if fs := POSTReadFindings(srv.URL, res, false, "alice"); len(fs) != 0 {
		t.Fatalf("expected 0 findings when Again got 200 RPC error, got %+v", fs)
	}
	f := report.NewFinish(WriteID, Family, "siegekit", "test")
	RecordPOSTReadCandidates(f, srv.URL, res, "alice")
	f.Ran(0)
	inc := f.Done().Inconclusive()
	if len(inc) != 1 || inc[0].Cause != string(findings.OutcomeUnseen) || !strings.Contains(inc[0].Detail, "no second read of A's") {
		t.Fatalf("Again 200 RPC error should record OutcomeUnseen / no second read of A's, got %+v", inc)
	}
}

func TestPOSTReadMatrixParamSanitization(t *testing.T) {
	u := "http://127.0.0.1:3000"
	var entries []writeEntry
	for i := range MaxPOSTReads + 1 {
		entries = append(entries, writeEntry{
			method: "POST",
			url:    fmt.Sprintf("%s/api/rpc;jsessionid=s3cr3t?tok=9&i=%d", u, i),
			mime:   "application/json",
			body:   fmt.Sprintf(`{"jsonrpc":"2.0","method":"getItem","params":{"id":%d},"id":%d}`, i+1, i+1),
			status: 200, answer: `{"jsonrpc":"2.0","id":1,"result":{"id":1}}`,
		})
	}
	ws, err := ParseWrites(writeHAR(t, entries), mustTarget(t, u+"/"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ws.POSTReads[0].Label(), "jsessionid") || strings.Contains(ws.POSTReads[0].Label(), "s3cr3t") {
		t.Errorf("POSTRead.Label leaked matrix param: %q", ws.POSTReads[0].Label())
	}
	if len(ws.Gaps) != 1 || strings.Contains(ws.Gaps[0].Detail, "jsessionid") || strings.Contains(ws.Gaps[0].Detail, "s3cr3t") {
		t.Errorf("Gap.Detail leaked matrix param: %+v", ws.Gaps)
	}
	// Candidate.Detail and POSTReadFindings must not contain matrix parameters either.
	pr := ws.POSTReads[0]
	jok := Answer{Status: 200, Body: []byte(`{"jsonrpc":"2.0","id":1,"result":{"id":1,"note":"secret"}}`)}
	r := newPOSTReadReplay(pr, jok, jok, Answer{}, Answer{Status: 401}, Answer{Status: 500}, jok, true, false)
	f := report.NewFinish(WriteID, Family, "siegekit", "test")
	RecordPOSTReadCandidates(f, u, POSTReadResult{Replays: []POSTReadReplay{r}}, "alice")
	f.Ran(0)
	inc := f.Done().Inconclusive()
	if len(inc) != 1 || strings.Contains(inc[0].Detail, "jsessionid") || strings.Contains(inc[0].Detail, "s3cr3t") || strings.Contains(inc[0].Path, "jsessionid") {
		t.Errorf("Candidate leaked matrix param: %+v", inc)
	}
	rFind := newPOSTReadReplay(pr, jok, jok, jok, Answer{Status: 401}, Answer{Status: 404, Body: []byte(`{"error":"none"}`)}, jok, true, true)
	fs := POSTReadFindings(u, POSTReadResult{Replays: []POSTReadReplay{rFind}}, true, "alice")
	if len(fs) != 1 {
		t.Fatalf("expected 1 finding, got %+v", fs)
	}
	if strings.Contains(fs[0].Location.URI, "jsessionid") || strings.Contains(fs[0].Location.URI, "s3cr3t") ||
		strings.Contains(fs[0].Message, "jsessionid") || strings.Contains(fs[0].Message, "s3cr3t") {
		t.Errorf("POSTReadFindings leaked matrix param: uri=%q msg=%q", fs[0].Location.URI, fs[0].Message)
	}
	if got := rpcVariant("/api/v1/method.call/loadHistory;jsessionid=s3cr3t", "loadHistory"); got != "" {
		t.Errorf("rpcVariant with matrix param = %q, want empty", got)
	}

	// Mixed HAR (write + POSTRead + ReadPOST) summary must list only the
	// un-replayed ReadPOST and sanitize matrix parameters from ReadNames.
	mixedEntries := []writeEntry{
		{method: "POST", url: u + "/api/items", mime: "application/json", body: `{"name":"x"}`, status: 200, answer: `{"id":1}`},
		{method: "POST", url: u + "/api/rpc;jsessionid=s3cr3t", mime: "application/json", body: `{"jsonrpc":"2.0","method":"getItem","params":{"id":1},"id":1}`, status: 200, answer: `{"jsonrpc":"2.0","id":1,"result":{"id":1}}`},
		{method: "POST", url: u + "/__meteor__/dynamic-import/fetch;jsessionid=s3cr3t", mime: "application/json", body: `{"/x":1}`, status: 200, answer: `{}`},
	}
	mixedWS, err := ParseWrites(writeHAR(t, mixedEntries), mustTarget(t, u+"/"))
	if err != nil {
		t.Fatal(err)
	}
	sum := WriteResult{BTested: true, Replays: []WriteReplay{{Write: mixedWS.Writes[0]}}}.WriteSummaryWithPOSTReads(mixedWS, POSTReadResult{
		BTested: true,
		Replays: []POSTReadReplay{rFind},
	}, "alice")
	if strings.Contains(sum, "jsessionid") || strings.Contains(sum, "s3cr3t") {
		t.Errorf("WriteSummaryWithPOSTReads leaked matrix param: %q", sum)
	}
	if strings.Contains(sum, "getItem") {
		t.Errorf("WriteSummaryWithPOSTReads listed replayed POSTRead under un-replayed ReadPOSTs: %q", sum)
	}
	if !strings.Contains(sum, "POST /__meteor__/dynamic-import/fetch") {
		t.Errorf("WriteSummaryWithPOSTReads missing un-replayed ReadPOST name: %q", sum)
	}
}

func TestCheckPOSTReadsEmptyJSONRPCBatchNoFinding(t *testing.T) {
	pr := POSTRead{
		Method:     http.MethodPost,
		Path:       "/jsonrpc.php",
		Body:       []byte(`[{"jsonrpc":"2.0","method":"a.list","params":[],"id":1},{"jsonrpc":"2.0","method":"b.isReady","params":[],"id":2}]`),
		RPCKind:    rpcJSONRPC,
		MethodName: "a.list, b.isReady",
	}
	emptyBatch := Answer{Status: 200, Body: []byte(`[{"jsonrpc":"2.0","id":1,"result":[]},{"jsonrpc":"2.0","id":2,"result":false}]`)}
	r := newPOSTReadReplay(pr, emptyBatch, emptyBatch, emptyBatch, Answer{Status: 401}, Answer{}, emptyBatch, true, true)
	if r.holds() {
		t.Fatalf("empty/false JSON-RPC batch should not hold data: %s", r.uA.Body)
	}
	if fs := POSTReadFindings("http://127.0.0.1:3000", POSTReadResult{Replays: []POSTReadReplay{r}}, true, "alice"); len(fs) != 0 {
		t.Fatalf("expected 0 findings on empty/false JSON-RPC batch, got %+v", fs)
	}
	// Non-RPC JSON array without any "result" key must not be overwritten with empty data.
	nonRPC := Answer{Status: 200, Body: []byte(`[{"name":"alice"}]`)}
	if u, refused := unwrapRPCAnswer(nonRPC, rpcJSONRPC); refused || !bytes.Equal(u.Body, nonRPC.Body) {
		t.Errorf("non-RPC array was overwritten: refused=%v body=%s", refused, u.Body)
	}
}
