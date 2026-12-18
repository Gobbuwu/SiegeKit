package runner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/target"
	"github.com/Gobbuwu/SiegeKit/internal/websocket"
)

func TestWebSocketFindsPlantedIssues(t *testing.T) {
	srv := httptest.NewServer(vulnApp())
	defer srv.Close()
	tu, err := target.Parse(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	wsURL := strings.Replace(srv.URL, "http://", "ws://", 1) + "/realtime/ws"
	aHdr := []map[string]string{
		{"name": "Cookie", "value": "session=4f2a9c1e7b"},
		{"name": "Authorization", "value": "Bearer token-a"},
	}
	entries := []any{
		map[string]any{
			"request": map[string]any{
				"method":  "GET",
				"url":     wsURL,
				"headers": aHdr,
			},
			"response": map[string]any{"status": 101},
			"_webSocketMessages": []map[string]any{
				{"type": "send", "opcode": 1, "data": `{"msg":"connect","version":"1","support":["1"]}`},
				{"type": "send", "opcode": 1, "data": `{"msg":"method","id":"1","method":"loadRoomNotes","params":[901]}`},
				{"type": "send", "opcode": 1, "data": `{"msg":"method","id":"2","method":"getStrictVault","params":[10]}`},
				{"type": "send", "opcode": 1, "data": `40/chat,`},
				{"type": "send", "opcode": 1, "data": `42/chat,3["getInvoice",{"id":101}]`},
				{"type": "send", "opcode": 1, "data": `42/chat,4["getStrictNote",{"id":55}]`},
			},
		},
		map[string]any{
			"request": map[string]any{
				"method":  "GET",
				"url":     strings.Replace(srv.URL, "http://", "ws://", 1) + "/realtime/ws-strict",
				"headers": aHdr,
			},
			"response": map[string]any{"status": 101},
		},
	}
	harBytes, err := json.Marshal(map[string]any{"log": map[string]any{"entries": entries}})
	if err != nil {
		t.Fatal(err)
	}
	wsHAR, err := authz.ParseWebSocketHAR(harBytes, tu)
	if err != nil {
		t.Fatalf("ParseWebSocketHAR: %v", err)
	}

	// Local run: CSWSH on /realtime/ws + DDP loadRoomNotes + Socket.IO getInvoice
	// with zero FPs on /realtime/ws-strict, getStrictVault, or getStrictNote.
	sessLocal := egress.NewSession(egress.Config{
		Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Local: true, Version: "test",
	}, egress.Hooks{})
	acc := authz.Accounts{
		B: http.Header{"Authorization": {"Bearer token-b"}},
		C: http.Header{"Authorization": {"Bearer token-c"}},
	}
	resLocal, err := websocket.Check(context.Background(), sessLocal, websocket.Options{
		Mode:      target.Local,
		Profile:   "full",
		Endpoints: wsHAR.Endpoints,
		HAR:       wsHAR,
		Accounts:  acc,
		HARUser:   "alice@shop.test",
	})
	if err != nil {
		t.Fatalf("local websocket.Check: %v", err)
	}
	fs := websocket.Findings(srv.URL, resLocal, resLocal.Reads.CWorks(), "alice@shop.test")
	found := map[string]bool{}
	for _, f := range fs {
		u, _ := url.Parse(f.Location.URI)
		k := f.RuleID + " " + u.Path
		if f.Variant != "" {
			k += " " + f.Variant
		}
		found[k] = true
	}
	for rule, desc := range vulnAppWebSocketIssues {
		if !found[rule] {
			t.Errorf("missed %s (%s); found=%v", rule, desc, found)
		}
	}
	if len(fs) != len(vulnAppWebSocketIssues) {
		t.Errorf("got %d findings, want %d: %+v", len(fs), len(vulnAppWebSocketIssues), fs)
	}

	// Deployed run: CSWSH only (/realtime/ws), zero frames sent, no HAR replay.
	sessDep := egress.NewSession(egress.Config{
		Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, ReadOnly: true, VerifyTLS: true, Version: "test",
	}, egress.Hooks{})
	resDep, err := websocket.Check(context.Background(), sessDep, websocket.Options{
		Mode:      target.Deployed,
		Profile:   "full",
		Endpoints: wsHAR.Endpoints,
		HAR:       wsHAR,
		Accounts:  acc,
	})
	if err != nil {
		t.Fatalf("deployed websocket.Check: %v", err)
	}
	depFS := websocket.Findings(srv.URL, resDep, false, "")
	if len(depFS) != 1 || depFS[0].RuleID != "websocket-cross-origin" {
		t.Errorf("deployed findings = %+v, want only websocket-cross-origin", depFS)
	}
}
