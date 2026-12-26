package authz

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

func outCookies(h http.Header) string {
	return strings.Join(h.Values("Cookie"), "; ")
}

func wsAcceptForTest(nonce string) string {
	h := sha1.Sum([]byte(nonce + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h[:])
}

func readWSFrameForTest(r *bufio.Reader) (opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	opcode = hdr[0] & 0x0f
	masked := hdr[1]&0x80 != 0
	n := uint64(hdr[1] & 0x7f)
	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		n = binary.BigEndian.Uint64(ext[:])
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	payload = make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return opcode, payload, nil
}

func writeWSFrameForTest(w io.Writer, opcode byte, payload []byte) error {
	hdr := []byte{0x80 | (opcode & 0x0f)}
	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, byte(n))
	case n <= 0xffff:
		hdr = append(hdr, 126, byte(n>>8), byte(n))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, 127)
		hdr = append(hdr, ext[:]...)
	}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	_, err := w.Write(payload)
	return err
}

func TestParseWebSocketHAR(t *testing.T) {
	tu := mustTarget(t, "https://app.example.test/")
	wsBase := "wss://app.example.test"

	entries := []any{
		// Same-origin HTTP entry supplies Cookie even when WS entry omits it.
		map[string]any{
			"request": map[string]any{
				"method":  "GET",
				"url":     "https://app.example.test/dashboard",
				"headers": []map[string]string{{"name": "Cookie", "value": "http_sid=abc"}},
			},
			"response": map[string]any{"status": 200},
		},
		// Off-origin WebSocket entry must be ignored.
		map[string]any{
			"request": map[string]any{
				"method":  "GET",
				"url":     "wss://other.example.test/ws",
				"headers": []map[string]string{{"name": "Cookie", "value": "sid=other"}},
			},
			"_webSocketMessages": []map[string]any{
				{"type": "send", "opcode": 1, "data": `{"msg":"method","id":"1","method":"getSecret","params":[1]}`},
			},
		},
		// Target DDP + SockJS + control/write/lockout + duplicate messages.
		map[string]any{
			"request": map[string]any{
				"method": "GET",
				"url":    wsBase + "/websocket",
				"headers": []map[string]string{
					{"name": "Cookie", "value": "rc_token=alice-tok"},
					{"name": "Authorization", "value": "Bearer token-a"},
				},
			},
			"response": map[string]any{"status": 101},
			"_webSocketMessages": []map[string]any{
				{"type": "send", "opcode": 1, "data": `{"msg":"connect","version":"1","support":["1"]}`},
				{"type": "send", "opcode": 1, "data": `{"msg":"ping"}`},
				{"type": "send", "opcode": 1, "data": `{"msg":"method","id":"2","method":"sendMessage","params":[{"_id":"m1"}]}`},
				{"type": "send", "opcode": 1, "data": `{"msg":"method","id":"3","method":"loginWithPassword","params":["alice"]}`},
				{"type": "send", "opcode": 1, "data": `{"msg":"method","id":"4","method":"loadRoomNotes","params":["room-9"]}`},
				{"type": "send", "opcode": 1, "data": `{"msg":"method","id":"5","method":"loadRoomNotes","params":["room-9"]}`},
				{"type": "receive", "opcode": 1, "data": `{"msg":"result","id":"4","result":[{"text":"secret"}]}`},
				{"type": "send", "opcode": 1, "data": `["{\"msg\":\"method\",\"id\":\"6\",\"method\":\"getRoomRoles\",\"params\":[10]}"]`},
				{"type": "send", "opcode": 2, "data": "AAEC"},
			},
		},
		// Target Socket.IO + action JSON.
		map[string]any{
			"request": map[string]any{
				"method":  "GET",
				"url":     "https://app.example.test/socket.io/?EIO=4&transport=websocket",
				"headers": []map[string]string{{"name": "Authorization", "value": "Bearer token-a"}},
			},
			"response": map[string]any{"status": 101},
			"_webSocketMessages": []map[string]any{
				{"type": "send", "opcode": 1, "data": `40/chat,`},
				{"type": "send", "opcode": 1, "data": `42/chat,1["getInvoice",{"id":101}]`},
				{"type": "send", "opcode": 1, "data": `42/chat,2["deleteInvoice",{"id":101}]`},
				{"type": "send", "opcode": 1, "data": `{"action":"getAuditNote","id":"req-1","noteId":7}`},
			},
		},
	}

	harData, err := json.Marshal(map[string]any{"log": map[string]any{"entries": entries}})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseWebSocketHAR(harData, tu)
	if err != nil {
		t.Fatalf("ParseWebSocketHAR: %v", err)
	}
	if len(parsed.Endpoints) != 2 || parsed.Endpoints[0] != "/websocket" || parsed.Endpoints[1] != "/socket.io/?EIO=4&transport=websocket" {
		t.Fatalf("Endpoints = %v", parsed.Endpoints)
	}
	if got := outCookies(parsed.Cookies); got != "http_sid=abc; rc_token=alice-tok" {
		t.Fatalf("Cookies = %q", got)
	}
	if len(parsed.Reads) != 4 {
		t.Fatalf("len(Reads) = %d, want 4: %+v", len(parsed.Reads), parsed.Reads)
	}
	if parsed.Reads[0].RPCKind != rpcRawDDP || parsed.Reads[0].MethodName != "loadRoomNotes" || len(parsed.Reads[0].Setup) != 1 {
		t.Errorf("Reads[0] = %+v", parsed.Reads[0])
	}
	if parsed.Reads[1].RPCKind != rpcRawDDP || parsed.Reads[1].MethodName != "getRoomRoles" {
		t.Errorf("Reads[1] = %+v", parsed.Reads[1])
	}
	if parsed.Reads[2].RPCKind != rpcSocketIO || parsed.Reads[2].MethodName != "getInvoice" || len(parsed.Reads[2].Setup) != 1 {
		t.Errorf("Reads[2] = %+v", parsed.Reads[2])
	}
	if parsed.Reads[3].RPCKind != rpcWSJSON || parsed.Reads[3].MethodName != "getAuditNote" {
		t.Errorf("Reads[3] = %+v", parsed.Reads[3])
	}
	if parsed.SkippedControl != 2 || parsed.SkippedWrites != 2 || parsed.Lockout != 1 || parsed.Duplicate != 1 {
		t.Errorf("counts control=%d writes=%d lockout=%d dup=%d", parsed.SkippedControl, parsed.SkippedWrites, parsed.Lockout, parsed.Duplicate)
	}

	// Endpoint and read caps.
	var capEntries []any
	var capMsgs []map[string]any
	for i := range 53 {
		capMsgs = append(capMsgs, map[string]any{
			"type":   "send",
			"opcode": 1,
			"data":   fmt.Sprintf(`{"action":"getItem%d","noteId":%d}`, i, i+1),
		})
	}
	for i := range 12 {
		item := map[string]any{
			"request":  map[string]any{"method": "GET", "url": fmt.Sprintf("%s/ws-%d", wsBase, i)},
			"response": map[string]any{"status": 101},
		}
		if i == 0 {
			item["_webSocketMessages"] = capMsgs
		}
		capEntries = append(capEntries, item)
	}
	capRaw, _ := json.Marshal(map[string]any{"log": map[string]any{"entries": capEntries}})
	capParsed, err := ParseWebSocketHAR(capRaw, tu)
	if err != nil {
		t.Fatal(err)
	}
	if len(capParsed.Endpoints) != MaxWebSocketEndpoints || capParsed.EndpointsOverLimit != 2 || len(capParsed.EndpointGaps) != 2 {
		t.Errorf("endpoint cap = (%d, over=%d, gaps=%d)", len(capParsed.Endpoints), capParsed.EndpointsOverLimit, len(capParsed.EndpointGaps))
	}
	if len(capParsed.Reads) != MaxWebSocketReads || capParsed.OverLimit != 3 || len(capParsed.ReadGaps) != 3 {
		t.Errorf("read cap = (%d, over=%d, gaps=%d)", len(capParsed.Reads), capParsed.OverLimit, len(capParsed.ReadGaps))
	}
}

func TestWebSocketControlAndEnvelope(t *testing.T) {
	// Raw DDP params ID swap preserves envelope id "99".
	_, cBody, swaps, ok := controlRequestSwap("/websocket", []byte(`{"msg":"method","id":"99","method":"getOrder","params":[101]}`))
	if !ok || len(swaps) != 1 || !strings.Contains(string(cBody), `"id":"99"`) || !strings.Contains(string(cBody), "987654321") {
		t.Fatalf("DDP swap = ok=%v swaps=%v body=%s", ok, swaps, cBody)
	}

	// SockJS DDP swap preserves array framing and envelope id.
	_, cBody, swaps, ok = controlRequestSwap("/websocket", []byte(`["{\"msg\":\"method\",\"id\":\"77\",\"method\":\"getOrder\",\"params\":[101]}"]`))
	if !ok || len(swaps) != 1 || !strings.HasPrefix(string(cBody), `["`) || !strings.Contains(string(cBody), "987654321") {
		t.Fatalf("SockJS DDP swap = ok=%v swaps=%v body=%s", ok, swaps, cBody)
	}

	// Socket.IO swap preserves prefix "42/chat,12" and event name "getInvoice", swaps arg ID 101.
	_, cBody, swaps, ok = controlRequestSwap("/socket.io/?EIO=4&transport=websocket", []byte(`42/chat,12["getInvoice",{"id":101}]`))
	if !ok || len(swaps) != 1 || !strings.HasPrefix(string(cBody), `42/chat,12["getInvoice"`) || !strings.Contains(string(cBody), "987654321") {
		t.Fatalf("Socket.IO swap = ok=%v swaps=%v body=%s", ok, swaps, cBody)
	}

	// Action JSON preserves correlation "id":"req-5" and swaps noteId 101.
	_, cBody, swaps, ok = controlRequestSwap("/ws", []byte(`{"action":"getNote","id":"req-5","noteId":101}`))
	if !ok || len(swaps) != 1 || !strings.Contains(string(cBody), `"id":"req-5"`) || !strings.Contains(string(cBody), "987654321") {
		t.Fatalf("WS JSON swap = ok=%v swaps=%v body=%s", ok, swaps, cBody)
	}

	// Envelope refusals and result unwrapping.
	if u, envRef := unwrapRPCAnswer(Answer{Status: 200, Body: []byte(`{"msg":"result","id":"1","error":{"error":"forbidden"}}`)}, rpcRawDDP); !envRef || u.Status != 200 {
		t.Errorf("raw DDP refusal = (%+v, %v)", u, envRef)
	}
	if u, envRef := unwrapRPCAnswer(Answer{Status: 200, Body: []byte(`43/chat,12[{"error":"forbidden"}]`)}, rpcSocketIO); !envRef || u.Status != 200 {
		t.Errorf("Socket.IO refusal = (%+v, %v)", u, envRef)
	}
	if u, envRef := unwrapRPCAnswer(Answer{Status: 200, Body: []byte(`43/chat,12[null,{"id":101,"owner":"alice@shop.test"}]`)}, rpcSocketIO); envRef || !strings.Contains(string(u.Body), "alice@shop.test") {
		t.Errorf("Socket.IO data = (%s, %v)", u.Body, envRef)
	}
}

func TestCheckWebSocketReads(t *testing.T) {
	noSleep(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who := r.Header.Get("Authorization")
		if r.URL.Path == "/ws-http-deny" && who == "" {
			http.Error(w, "login required", http.StatusUnauthorized)
			return
		}
		nonce := r.Header.Get("Sec-WebSocket-Key")
		conn, br, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+wsAcceptForTest(nonce)+"\r\n\r\n")
		for {
			op, msg, err := readWSFrameForTest(br.Reader)
			if err != nil {
				return
			}
			if op == 0x8 {
				_ = writeWSFrameForTest(conn, 0x8, nil)
				return
			}
			if op != 0x1 {
				continue
			}
			s := string(msg)
			switch {
			case strings.Contains(s, `"msg":"connect"`):
				_ = writeWSFrameForTest(conn, 0x1, []byte(`{"msg":"connected","session":"s1"}`))
			case strings.HasPrefix(s, "40/chat,"):
				_ = writeWSFrameForTest(conn, 0x1, []byte(`40/chat,{"sid":"s1"}`))
			case strings.Contains(s, `"method":"loadRoomNotes"`):
				if who == "" {
					_ = writeWSFrameForTest(conn, 0x1, []byte(`{"msg":"result","id":"4","error":{"error":"unauthorized"}}`))
					continue
				}
				_ = writeWSFrameForTest(conn, 0x1, []byte(`{"msg":"result","id":"4","result":[{"id":"note-1","owner":"alice@shop.test","text":"board secret"}]}`))
			case strings.Contains(s, `"method":"getStrictVault"`):
				if who != "Bearer A" {
					_ = writeWSFrameForTest(conn, 0x1, []byte(`{"msg":"result","id":"5","error":{"error":"forbidden"}}`))
					continue
				}
				_ = writeWSFrameForTest(conn, 0x1, []byte(`{"msg":"result","id":"5","result":{"vault":"alice-only"}}`))
			case strings.Contains(s, `"method":"getTeamFeed"`):
				if who != "Bearer A" && who != "Bearer B" {
					_ = writeWSFrameForTest(conn, 0x1, []byte(`{"msg":"result","id":"6","error":{"error":"forbidden"}}`))
					continue
				}
				_ = writeWSFrameForTest(conn, 0x1, []byte(`{"msg":"result","id":"6","result":[{"topic":"team sprint"}]}`))
			case strings.HasPrefix(s, `42/chat,7["getInvoice"`):
				if who == "" {
					// Simulate server closing WebSocket directly on unauthenticated request.
					_ = writeWSFrameForTest(conn, 0x8, nil)
					return
				}
				if strings.Contains(s, "987654321") {
					_ = writeWSFrameForTest(conn, 0x1, []byte(`43/chat,7[{"error":"not found"}]`))
					continue
				}
				_ = writeWSFrameForTest(conn, 0x1, []byte(`43/chat,7[null,{"id":101,"owner":"alice@shop.test","amount":420}]`))
			}
		}
	}))
	defer srv.Close()

	tu := mustTarget(t, srv.URL+"/")
	entries := []any{
		map[string]any{
			"request": map[string]any{
				"method":  "GET",
				"url":     strings.Replace(srv.URL, "http://", "ws://", 1) + "/websocket",
				"headers": []map[string]string{{"name": "Authorization", "value": "Bearer A"}},
			},
			"response": map[string]any{"status": 101},
			"_webSocketMessages": []map[string]any{
				{"type": "send", "opcode": 1, "data": `{"msg":"connect","version":"1","support":["1"]}`},
				{"type": "send", "opcode": 1, "data": `{"msg":"method","id":"4","method":"loadRoomNotes","params":["room-9"]}`},
				{"type": "send", "opcode": 1, "data": `{"msg":"method","id":"5","method":"getStrictVault","params":[10]}`},
				{"type": "send", "opcode": 1, "data": `{"msg":"method","id":"6","method":"getTeamFeed","params":["team-3"]}`},
			},
		},
		map[string]any{
			"request": map[string]any{
				"method":  "GET",
				"url":     strings.Replace(srv.URL, "http://", "ws://", 1) + "/ws-http-deny",
				"headers": []map[string]string{{"name": "Authorization", "value": "Bearer A"}},
			},
			"response": map[string]any{"status": 101},
			"_webSocketMessages": []map[string]any{
				{"type": "send", "opcode": 1, "data": `40/chat,`},
				{"type": "send", "opcode": 1, "data": `42/chat,7["getInvoice",{"id":101}]`},
			},
		},
	}
	harRaw, _ := json.Marshal(map[string]any{"log": map[string]any{"entries": entries}})
	parsed, err := ParseWebSocketHAR(harRaw, tu)
	if err != nil {
		t.Fatal(err)
	}

	s := sess(egress.Config{Local: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"})
	acc := Accounts{
		B: http.Header{"Authorization": {"Bearer B"}},
		C: http.Header{"Authorization": {"Bearer C"}},
	}

	// Refuses non-local / read-only modes.
	if _, err := CheckWebSocketReads(context.Background(), s, parsed.Reads, acc, 0, target.Deployed); err == nil {
		t.Fatal("expected error in deployed mode")
	}

	res, err := CheckWebSocketReads(context.Background(), s, parsed.Reads, acc, 0, target.Local)
	if err != nil {
		t.Fatalf("CheckWebSocketReads: %v", err)
	}
	if !res.CWorks() {
		t.Fatalf("expected CWorks() = true")
	}
	fs := WebSocketReadFindings(srv.URL, res, res.CWorks(), "alice@shop.test")
	got := map[string]findings.Severity{}
	for _, f := range fs {
		got[f.RuleID+" "+f.Variant] = f.Severity
		if f.Sources[0].Plugin != wsPluginID {
			t.Errorf("source plugin = %q, want %s", f.Sources[0].Plugin, wsPluginID)
		}
	}
	if got["cross-account-read method loadRoomNotes"] != findings.High {
		t.Errorf("missing cross-account-read loadRoomNotes: %v", got)
	}
	if got["cross-account-read method getInvoice"] != findings.High {
		t.Errorf("missing cross-account-read getInvoice: %v", got)
	}
	if got["b-only-read method getTeamFeed"] != findings.Low {
		t.Errorf("missing b-only-read getTeamFeed: %v", got)
	}
	if _, leaked := got["cross-account-read method getStrictVault"]; leaked {
		t.Errorf("false positive on owner-enforced getStrictVault: %v", got)
	}
}

func TestSockJSMultiElementActionJSONAndSetupLockout(t *testing.T) {
	// wsDDPInner must reject multi-element SockJS arrays.
	multi := []byte(`a["{\"msg\":\"method\",\"method\":\"getProfile\"}","{\"msg\":\"method\",\"method\":\"deleteUser\"}"]`)
	if _, _, ok := wsDDPInner(multi); ok {
		t.Fatal("wsDDPInner accepted multi-element SockJS array")
	}
	if cls, _, name, _ := classifyWSMessage(multi); cls != wsWriteCall || name != "deleteUser" {
		t.Fatalf("classifyWSMessage(multi) = (%v, %q), want (wsWriteCall, deleteUser)", cls, name)
	}

	// actionJSONMethod must not let an earlier read key shadow a write or non-read key.
	shadowed := map[string]any{"method": "getUser", "action": "deleteUser"}
	if name, ok := actionJSONMethod(shadowed); !ok || name != "deleteUser" {
		t.Fatalf("actionJSONMethod(shadowed) = (%q, %v), want (deleteUser, true)", name, ok)
	}
	rawShadowed := []byte(`{"method":"getUser","action":"deleteUser"}`)
	if cls, _, name, _ := classifyWSMessage(rawShadowed); cls != wsWriteCall || name != "deleteUser" {
		t.Fatalf("classifyWSMessage(shadowed) = (%v, %q), want (wsWriteCall, deleteUser)", cls, name)
	}

	// ParseWebSocketHAR must skip multi-element SockJS array containing a write,
	// and must never copy Account A's login/token setup frames into WSRead.Setup
	// while keeping harmless DDP connect (and allowing sub).
	tu := mustTarget(t, "https://app.example.test/")
	harMap := map[string]any{
		"log": map[string]any{
			"entries": []any{
				map[string]any{
					"request":  map[string]any{"method": "GET", "url": "wss://app.example.test/websocket"},
					"response": map[string]any{"status": 101},
					"_webSocketMessages": []map[string]any{
						{"type": "send", "opcode": 1, "data": `{"msg":"connect","version":"1","support":["1"]}`},
						{"type": "send", "opcode": 1, "data": `{"msg":"connect","version":"1","token":"alice-secret-tok"}`},
						{"type": "send", "opcode": 1, "data": `{"msg":"login","token":"alice-secret-tok"}`},
						{"type": "send", "opcode": 1, "data": `{"msg":"method","id":"1","method":"login","params":[{"resume":"alice-secret-tok"}]}`},
						{"type": "send", "opcode": 1, "data": `{"msg":"sub","id":"s1","name":"notes"}`},
						{"type": "send", "opcode": 1, "data": string(multi)},
						{"type": "send", "opcode": 1, "data": `{"msg":"method","id":"2","method":"getProfile","params":[1]}`},
					},
				},
				map[string]any{
					"request":  map[string]any{"method": "GET", "url": "wss://app.example.test/socket.io/?EIO=4&transport=websocket"},
					"response": map[string]any{"status": 101},
					"_webSocketMessages": []map[string]any{
						{"type": "send", "opcode": 1, "data": `40/chat,{"token":"alice-jwt"}`},
						{"type": "send", "opcode": 1, "data": `40/login`},
						{"type": "send", "opcode": 1, "data": `40/login,`},
						{"type": "send", "opcode": 1, "data": `40/chat,`},
						{"type": "send", "opcode": 1, "data": `42/chat,1["getNotes",{"id":1}]`},
					},
				},
			},
		},
	}
	raw, _ := json.Marshal(harMap)
	parsed, err := ParseWebSocketHAR(raw, tu)
	if err != nil {
		t.Fatalf("ParseWebSocketHAR: %v", err)
	}
	if parsed.SkippedWrites != 1 || len(parsed.Reads) != 2 {
		t.Fatalf("SkippedWrites=%d len(Reads)=%d, want 1 and 2", parsed.SkippedWrites, len(parsed.Reads))
	}
	if len(parsed.Reads[0].Setup) != 1 || string(parsed.Reads[0].Setup[0]) != `{"msg":"connect","version":"1","support":["1"]}` {
		t.Errorf("DDP Setup = %q, want only harmless connect frame", parsed.Reads[0].Setup)
	}
	if len(parsed.Reads[1].Setup) != 1 || string(parsed.Reads[1].Setup[0]) != `40/chat,` {
		t.Errorf("Socket.IO Setup = %q, want only harmless 40/chat, frame", parsed.Reads[1].Setup)
	}
}
