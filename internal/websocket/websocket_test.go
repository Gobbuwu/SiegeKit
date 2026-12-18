package websocket

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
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

func testAccept(nonce string) string {
	h := sha1.Sum([]byte(nonce + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h[:])
}

func TestParseURL(t *testing.T) {
	httpBase := mustTarget(t, "http://localhost:3000/")
	httpsBase := mustTarget(t, "https://app.example.test/")
	for _, tc := range []struct {
		base    *target.URL
		raw     string
		want    string
		wantErr bool
	}{
		{httpBase, "/ws", "/ws", false},
		{httpBase, "/socket.io/?EIO=4&transport=websocket", "/socket.io/?EIO=4&transport=websocket", false},
		{httpBase, "ws://localhost:3000/realtime/ws", "/realtime/ws", false},
		{httpBase, "http://localhost:3000/realtime/ws", "/realtime/ws", false},
		{httpsBase, "wss://app.example.test/websocket", "/websocket", false},
		{httpsBase, "https://app.example.test/websocket?v=1", "/websocket?v=1", false},
		{httpBase, "", "", true},
		{httpBase, "//evil.example/ws", "", true},
		{httpBase, "ws", "", true},
		{httpBase, "wss://localhost:3000/ws", "", true},
		{httpsBase, "ws://app.example.test/ws", "", true},
		{httpBase, "ws://evil.example/ws", "", true},
		{httpBase, "ws://alice@localhost:3000/ws", "", true},
		{httpBase, "/ws#frag", "", true},
	} {
		got, err := ParseURL(tc.raw, tc.base)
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
	har := &authz.WebSocketHAR{
		Endpoints: []string{"/ws", "/socket.io/?EIO=4&transport=websocket"},
	}
	eps, gaps := CollectEndpoints("/ws", har)
	want := []string{"/ws", "/socket.io/?EIO=4&transport=websocket"}
	if !slices.Equal(eps, want) || len(gaps) != 0 {
		t.Fatalf("got (%v, %v), want (%v, nil)", eps, gaps, want)
	}

	var many []string
	for i := range MaxEndpoints + 2 {
		many = append(many, fmt.Sprintf("/ws-%d", i))
	}
	eps, gaps = CollectEndpoints("/flag-ws", &authz.WebSocketHAR{Endpoints: many})
	if len(eps) != MaxEndpoints || eps[0] != "/flag-ws" {
		t.Fatalf("capped eps = %v", eps)
	}
	if len(gaps) != 3 || gaps[0].Cause != report.GapOverLimit {
		t.Fatalf("gaps = %+v", gaps)
	}
}

func TestCheckCSWSHDeployedAndLocal(t *testing.T) {
	var mu sync.Mutex
	var reqOrigins []string
	var sawBodyFrame bool
	flakyForeign := false

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqOrigins = append(reqOrigins, r.URL.Path+" origin="+r.Header.Get("Origin")+" cookie="+r.Header.Get("Cookie"))
		mu.Unlock()

		hasCookie := strings.Contains(r.Header.Get("Cookie"), "session=alice")
		orig := r.Header.Get("Origin")
		sameOrig := orig == "http://"+r.Host

		switch r.URL.Path {
		case "/ws-vuln":
			// Cookie-authenticated, but accepts foreign Origin!
			if !hasCookie {
				http.Error(w, "login required", http.StatusUnauthorized)
				return
			}
		case "/ws-strict":
			// Cookie-authenticated AND enforces Origin!
			if !hasCookie {
				http.Error(w, "login required", http.StatusUnauthorized)
				return
			}
			if !sameOrig {
				http.Error(w, "origin not allowed", http.StatusForbidden)
				return
			}
		case "/ws-anon":
			// Unauthenticated anonymous WebSocket (e.g. token-in-frame or public feed).
		case "/ws-flaky":
			if !hasCookie {
				http.Error(w, "login required", http.StatusUnauthorized)
				return
			}
			if !sameOrig {
				mu.Lock()
				first := !flakyForeign
				flakyForeign = true
				mu.Unlock()
				if first {
					// Accepted on first probe, 502 on second: must NOT confirm CSWSH!
				} else {
					http.Error(w, "bad gateway", http.StatusBadGateway)
					return
				}
			}
		default:
			http.NotFound(w, r)
			return
		}
		nonce := r.Header.Get("Sec-WebSocket-Key")
		conn, br, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+testAccept(nonce)+"\r\n\r\n")
		// Check whether client wrote any bytes after 101 (must be zero in ReadOnly/CSWSH).
		buf := make([]byte, 16)
		if n, _ := br.Read(buf); n > 0 {
			mu.Lock()
			sawBodyFrame = true
			mu.Unlock()
		}
	}))
	t.Cleanup(srv.Close)

	u := mustTarget(t, srv.URL+"/")
	sessDep := egress.NewSession(egress.Config{
		Target:    u,
		Addrs:     []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		ReadOnly:  true,
		VerifyTLS: true,
	}, egress.Hooks{})

	res, err := Check(context.Background(), sessDep, Options{
		Mode:      target.Deployed,
		Endpoints: []string{"/ws-vuln", "/ws-strict", "/ws-anon", "/ws-flaky"},
		HAR: &authz.WebSocketHAR{
			Cookies: http.Header{"Cookie": {"session=alice"}},
		},
	})
	if err != nil {
		t.Fatalf("Check deployed: %v", err)
	}
	if sawBodyFrame {
		t.Fatal("CSWSH check transmitted bytes after 101 upgrade")
	}
	if res.ReadsRan {
		t.Fatal("deployed mode must not run WebSocket message replay")
	}
	fs := Findings(u.Origin(), res, false, "alice@shop.test")
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1 (/ws-vuln): %+v\norigins=%v", len(fs), fs, reqOrigins)
	}
	f := fs[0]
	if f.RuleID != "websocket-cross-origin" || f.Severity != findings.High || f.Verdict != findings.Confirmed {
		t.Errorf("unexpected CSWSH finding %+v", f)
	}
	if !slices.Contains(f.CWEs, "CWE-1385") || f.Location.URI != u.Origin()+"/ws-vuln" {
		t.Errorf("unexpected location/CWE: %+v", f)
	}
	// Secret/query parameter on CSWSH path must not leak into Finding.Message or Location.URI.
	resQ, err := Check(context.Background(), sessDep, Options{
		Mode:      target.Deployed,
		Endpoints: []string{"/ws-vuln?token=supersecret99"},
		HAR: &authz.WebSocketHAR{
			Cookies: http.Header{"Cookie": {"session=alice"}},
		},
	})
	if err != nil {
		t.Fatalf("Check deployed query: %v", err)
	}
	fsQ := Findings(u.Origin(), resQ, false, "")
	if len(fsQ) != 1 || strings.Contains(fsQ[0].Message, "supersecret99") || strings.Contains(fsQ[0].Location.URI, "supersecret99") {
		t.Errorf("query token leaked in CSWSH finding: %+v", fsQ)
	}

	// RFC 6265 section 5.4: multiple HAR Cookie values (and Account B/C cookies)
	// must emit a single joined Cookie header from one source so r.Header.Get("Cookie")
	// still sees session=alice when theme=dark came earlier.
	var multiCookieHeaders int
	srvCookie := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n := len(r.Header.Values("Cookie")); n > multiCookieHeaders {
			multiCookieHeaders = n
		}
		if !strings.Contains(r.Header.Get("Cookie"), "session=alice") || strings.Contains(r.Header.Get("Cookie"), "session=bob") {
			http.Error(w, "login required", http.StatusUnauthorized)
			return
		}
		nonce := r.Header.Get("Sec-WebSocket-Key")
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+testAccept(nonce)+"\r\n\r\n")
	}))
	t.Cleanup(srvCookie.Close)
	uC := mustTarget(t, srvCookie.URL+"/")
	sessC := egress.NewSession(egress.Config{
		Target:    uC,
		Addrs:     []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		ReadOnly:  true,
		VerifyTLS: true,
	}, egress.Hooks{})
	resMulti, err := Check(context.Background(), sessC, Options{
		Mode:      target.Deployed,
		Endpoints: []string{"/ws-vuln"},
		HAR: &authz.WebSocketHAR{
			Cookies: http.Header{"Cookie": {"theme=dark", "session=alice; theme=dark"}},
		},
		Accounts: authz.Accounts{
			B: http.Header{"Cookie": {"session=bob"}},
		},
	})
	if err != nil {
		t.Fatalf("Check multi-cookie: %v", err)
	}
	if multiCookieHeaders > 1 {
		t.Errorf("emitted %d Cookie headers, want <= 1 per RFC 6265", multiCookieHeaders)
	}
	if len(resMulti.CSWSH) != 1 {
		t.Fatalf("multi-cookie CSWSH = %d, want 1", len(resMulti.CSWSH))
	}

	if !strings.Contains(Summary(res, nil, false, ""), "1 cross-origin WebSocket") {
		t.Errorf("unexpected summary: %s", Summary(res, nil, false, ""))
	}
}

func TestGapsRecordCandidatesAndHARBranches(t *testing.T) {
	// Gaps covers empty Result, Missed HTTP status / error / TooLarge, and Reads.Gaps.
	if got := (Result{}).Gaps(); len(got) != 0 {
		t.Fatalf("empty Gaps = %+v", got)
	}
	resGaps := Result{
		Missed: []Missed{
			{Path: "/a?tok=secret", Status: http.StatusBadGateway, Outcome: errkind.ServerError},
			{Path: "/b?tok=secret", Err: errors.New("oversized frame"), Outcome: errkind.TooLarge},
		},
		ReadsRan: true,
		Reads: authz.POSTReadResult{
			TooLarge: []string{"/ws-read"},
		},
	}
	gaps := resGaps.Gaps()
	if len(gaps) != 3 || gaps[0].Cause != report.GapNoAnswer || gaps[0].Path != "/a" ||
		gaps[1].Cause != report.GapTooLarge || gaps[2].Path != "/ws-read" {
		t.Fatalf("unexpected Gaps: %+v", gaps)
	}

	// Local Check branches: HAR reads replay, Probe 1 200 (<400), Probe 3 403,
	// Probe 1 502 (errStopEndpoint) then subsequent Timeout + recordRemaining.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ws-ok-http":
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "plain http")
		case "/ws-p3-deny":
			if r.Header.Get("Cookie") == "" {
				http.Error(w, "login required", http.StatusUnauthorized)
				return
			}
			// Foreign origin gets 101, same-origin gets 403 (!p3.switched).
			if r.Header.Get("Origin") == ForeignOrigin {
				nonce := r.Header.Get("Sec-WebSocket-Key")
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					return
				}
				defer conn.Close()
				_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+testAccept(nonce)+"\r\n\r\n")
				return
			}
			http.Error(w, "forbidden same origin", http.StatusForbidden)
		case "/ws-ddp":
			conn, br, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			nonce := r.Header.Get("Sec-WebSocket-Key")
			_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+testAccept(nonce)+"\r\n\r\n")
			buf := make([]byte, 512)
			n, _ := br.Read(buf)
			if n == 0 {
				return
			}
			// Send unmasked server-to-client text frame echoing DDP result matching RefutedOtherData / cross-account.
			reply := []byte(`{"msg":"result","id":"1","result":[{"id":"n1","owner":"alice"}]}`)
			frame := append([]byte{0x81, byte(len(reply))}, reply...)
			_, _ = conn.Write(frame)
		case "/ws-502":
			http.Error(w, "bad gateway", http.StatusBadGateway)
		case "/ws-timeout":
			time.Sleep(150 * time.Millisecond)
			http.Error(w, "slow", http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	u := mustTarget(t, srv.URL+"/")
	sessLocal := egress.NewSession(egress.Config{
		Target: u,
		Addrs:  []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Local:  true,
		Wait:   80 * time.Millisecond,
	}, egress.Hooks{})
	har := &authz.WebSocketHAR{
		Endpoints: []string{"/ws-ddp"},
		Cookies:   http.Header{"Cookie": {"session=alice"}},
		Reads: []authz.WSRead{{
			POSTRead: authz.POSTRead{
				Method:     "WS",
				Path:       "/ws-ddp",
				Header:     http.Header{"Cookie": {"session=alice"}},
				Body:       []byte(`{"msg":"method","id":"1","method":"loadNotes","params":["n1"]}`),
				RPCKind:    "WS-DDP",
				MethodName: "loadNotes",
			},
		}},
	}
	res, err := Check(context.Background(), sessLocal, Options{
		Mode:      target.Local,
		Endpoints: []string{"/ws-ok-http", "/ws-p3-deny", "/ws-502", "/ws-timeout", "/ws-skipped-after-timeout"},
		Rate:      100,
		HAR:       har,
		Accounts: authz.Accounts{
			B: http.Header{"Cookie": {"session=bob"}},
			C: http.Header{"Cookie": {"session=carol"}},
		},
		HARUser: "alice",
	})
	if err != nil {
		t.Fatalf("Check local branches: %v", err)
	}
	if len(res.Missed) != 3 {
		t.Fatalf("Missed len = %d (%+v), want 3 (/ws-502, /ws-timeout, /ws-skipped-after-timeout)", len(res.Missed), res.Missed)
	}
	if res.Missed[1].Outcome != errkind.Timeout || res.Missed[2].Outcome != errkind.NotSent {
		t.Fatalf("unexpected Timeout/NotSent Missed entries: %+v", res.Missed)
	}

	// Verify HAR Reads replay branch runs when CSWSH endpoints complete cleanly without timeout.
	resHAR, err := Check(context.Background(), sessLocal, Options{
		Mode:      target.Local,
		Endpoints: []string{"/ws-ok-http"},
		HAR:       har,
		Accounts: authz.Accounts{
			B: http.Header{"Cookie": {"session=bob"}},
			C: http.Header{"Cookie": {"session=carol"}},
		},
		HARUser: "alice",
	})
	if err != nil {
		t.Fatalf("Check local HAR reads: %v", err)
	}
	if !resHAR.ReadsRan || resHAR.Reads.ATried != 1 {
		t.Fatalf("expected ReadsRan with ATried=1, got %+v", resHAR)
	}
	fin := report.NewFinish(ID, Family, ID, "test")
	RecordCandidates(fin, u.Origin(), resHAR, "alice")
	fin.Ran(len(Findings(u.Origin(), resHAR, resHAR.Reads.CWorks(), "alice")))
	pr := fin.Done()
	if pr.Status() != report.Ran {
		t.Fatalf("expected Ran finish, got %+v", pr)
	}
	resHAR.CSWSH = []CSWSHHit{{Path: "/ws-ddp"}}
	resHAR.OriginBlocked = 1
	resHAR.AnonAccepted = 1
	sum := Summary(resHAR, har, resHAR.Reads.CWorks(), "alice")
	for _, want := range []string{"Origin enforced on 1 endpoint(s)", "1 accepted anonymous upgrade without cookies", "replayed 1 WebSocket read message(s)"} {
		if !strings.Contains(sum, want) {
			t.Errorf("summary %q missing %q", sum, want)
		}
	}
}

func FuzzWebSocketParsers(f *testing.F) {
	f.Add("/ws", `{"log":{"entries":[{"request":{"method":"GET","url":"ws://localhost:3000/ws","headers":[{"name":"Cookie","value":"s=1"}]},"response":{"status":101},"_webSocketMessages":[{"type":"send","opcode":1,"data":"{\"msg\":\"method\",\"id\":\"1\",\"method\":\"loadNotes\",\"params\":[1]}"}]}]}}`)
	f.Add("wss://app.example.test/socket.io/?EIO=4&transport=websocket", `{"log":{"entries":[{"request":{"method":"GET","url":"https://app.example.test/socket.io/?EIO=4&transport=websocket"},"response":{"status":101},"_webSocketMessages":[{"type":"send","opcode":1,"data":"42/chat,1[\"getInvoice\",{\"id\":7}]"}]}]}}`)
	base, err := target.Parse("http://localhost:3000/")
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, rawURL, rawHAR string) {
		_, _ = ParseURL(rawURL, base)
		_, _ = authz.ParseWebSocketHAR([]byte(rawHAR), base)
	})
}
