package egress

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

const testWSGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

func testAccept(nonce string) string {
	h := sha1.Sum([]byte(nonce + testWSGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

func readTestWSFrame(r *bufio.Reader) (opcode byte, payload []byte, masked bool, err error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, false, err
	}
	opcode = hdr[0] & 0x0f
	masked = hdr[1]&0x80 != 0
	n := uint64(hdr[1] & 0x7f)
	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, false, err
		}
		n = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, false, err
		}
		n = binary.BigEndian.Uint64(ext[:])
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return 0, nil, false, err
		}
	}
	payload = make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, false, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return opcode, payload, masked, nil
}

func writeTestWSFrame(w io.Writer, fin bool, opcode byte, payload []byte) error {
	var b0 byte = opcode & 0x0f
	if fin {
		b0 |= 0x80
	}
	if _, err := w.Write([]byte{b0}); err != nil {
		return err
	}
	n := len(payload)
	switch {
	case n < 126:
		if _, err := w.Write([]byte{byte(n)}); err != nil {
			return err
		}
	case n <= 0xffff:
		var b [3]byte
		b[0] = 126
		binary.BigEndian.PutUint16(b[1:], uint16(n))
		if _, err := w.Write(b[:]); err != nil {
			return err
		}
	default:
		var b [9]byte
		b[0] = 127
		binary.BigEndian.PutUint64(b[1:], uint64(n))
		if _, err := w.Write(b[:]); err != nil {
			return err
		}
	}
	_, err := w.Write(payload)
	return err
}

func TestUpgradeAndSessionWS(t *testing.T) {
	var mu sync.Mutex
	var gotHeader http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotHeader = r.Header.Clone()
		mu.Unlock()
		switch r.URL.Path {
		case "/ws-auth":
			if r.Header.Get("Cookie") == "" {
				http.Error(w, "login required", http.StatusUnauthorized)
				return
			}
		case "/ws-bad-accept":
			conn, br, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_ = br
			_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: invalid\r\n\r\n")
			return
		case "/ws-multi-conn":
			nonce := r.Header.Get("Sec-WebSocket-Key")
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+testAccept(nonce)+"\r\n\r\n")
			return
		case "/ws":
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
		resp := "HTTP/1.1 101 Switching Protocols\r\n" +
			"Upgrade: websocket\r\n" +
			"Connection: Upgrade\r\n" +
			"Sec-WebSocket-Accept: " + testAccept(nonce) + "\r\n\r\n"
		if _, err := io.WriteString(conn, resp); err != nil {
			return
		}
		// Send ping, fragmented reply upon message, and close on second read.
		for {
			op, msg, masked, err := readTestWSFrame(br.Reader)
			if err != nil {
				return
			}
			if !masked {
				return
			}
			if op == 0x8 {
				_ = writeTestWSFrame(conn, true, 0x8, nil)
				return
			}
			if op == 0x9 {
				_ = writeTestWSFrame(conn, true, 0xA, msg)
				continue
			}
			if op != 0x1 {
				continue
			}
			if string(msg) == "big" {
				_ = writeTestWSFrame(conn, true, 0x1, []byte(strings.Repeat("x", 64)))
				continue
			}
			// Send a ping first, then split response into two continuation frames.
			_ = writeTestWSFrame(conn, true, 0x9, []byte("hb"))
			_ = writeTestWSFrame(conn, false, 0x1, []byte("echo:"))
			_ = writeTestWSFrame(conn, true, 0x0, msg)
		}
	}))
	defer srv.Close()

	tu, err := target.Parse(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Target:  tu,
		Addrs:   []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Header:  http.Header{"X-Preview": {"secretval"}},
		Version: "test",
	}
	s := NewSession(cfg, Hooks{})

	// Non-101 response tallies as Answered with status and body.
	up, o, err := s.Upgrade(context.Background(), "/ws-auth", http.Header{"Origin": {"https://other.invalid"}}, 1024)
	if err != nil || o != errkind.Answered || up == nil || up.Status != http.StatusUnauthorized || up.Conn != nil {
		t.Fatalf("unauthenticated upgrade = (%+v, %v, %v)", up, o, err)
	}

	// Bad Sec-WebSocket-Accept fails cleanly as NoAnswer.
	_, o, err = s.Upgrade(context.Background(), "/ws-bad-accept", nil, 1024)
	if err == nil || o != errkind.NoAnswer {
		t.Fatalf("bad accept = (%v, %v), want NoAnswer error", o, err)
	}

	// Valid upgrade preserves Origin, extra headers, User-Agent label, and exchanges frames.
	up, o, err = s.Upgrade(context.Background(), "/ws", http.Header{
		"Origin": {"https://other.invalid"},
		"Cookie": {"session=alice"},
	}, 1024)
	if err != nil || o != errkind.Answered || up == nil || up.Conn == nil {
		t.Fatalf("valid upgrade = (%+v, %v, %v)", up, o, err)
	}
	mu.Lock()
	h := gotHeader.Clone()
	mu.Unlock()
	if h.Get("Origin") != "https://other.invalid" || h.Get("X-Preview") != "secretval" || h.Get("User-Agent") != "SiegeKit/test" {
		t.Errorf("upgrade headers = %v", h)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := up.Conn.WriteText(ctx, []byte("hello")); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	got, err := up.Conn.ReadText(ctx, 1024)
	if err != nil || string(got) != "echo:hello" {
		t.Fatalf("ReadText = (%q, %v), want echo:hello", got, err)
	}

	// Extended 16-bit payload length frame (>= 126 bytes).
	payload200 := strings.Repeat("a", 200)
	if err := up.Conn.WriteText(ctx, []byte(payload200)); err != nil {
		t.Fatalf("WriteText 200: %v", err)
	}
	got200, err := up.Conn.ReadText(ctx, 1024)
	if err != nil || string(got200) != "echo:"+payload200 {
		t.Fatalf("ReadText 200 len=%d err=%v", len(got200), err)
	}

	// Oversized frame returns ErrTooLarge.
	if err := up.Conn.WriteText(ctx, []byte("big")); err != nil {
		t.Fatalf("WriteText big: %v", err)
	}
	if _, err := up.Conn.ReadText(ctx, 16); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized ReadText err = %v, want ErrTooLarge", err)
	}
	_ = up.Conn.Close()

	// Multiple Connection header lines (Connection: keep-alive + Connection: Upgrade) must succeed.
	multiUp, o, err := s.Upgrade(ctx, "/ws-multi-conn", nil, 1024)
	if err != nil || o != errkind.Answered || multiUp == nil || multiUp.Conn == nil {
		t.Fatalf("multi Connection header upgrade = (%+v, %v, %v)", multiUp, o, err)
	}
	_ = multiUp.Conn.Close()

	// Bad path is NotSent before dialing.
	if _, o, err := s.Upgrade(ctx, "//evil/", nil, 1024); o != errkind.NotSent || err == nil {
		t.Fatalf("bad path = (%v, %v), want NotSent", o, err)
	}

	// ReadOnly allows GET handshake and Close, but refuses WriteText.
	roCfg := cfg
	roCfg.ReadOnly = true
	roSess := NewSession(roCfg, Hooks{})
	roUp, o, err := roSess.Upgrade(ctx, "/ws", nil, 1024)
	if err != nil || o != errkind.Answered || roUp == nil || roUp.Conn == nil {
		t.Fatalf("ReadOnly upgrade = (%+v, %v, %v)", roUp, o, err)
	}
	if err := roUp.Conn.WriteText(ctx, []byte("blocked")); !errors.Is(err, errkind.ErrNotSent) {
		t.Fatalf("ReadOnly WriteText err = %v, want ErrNotSent", err)
	}
	_ = roUp.Conn.Close()

	// HTTPS/WSS pinned address handshake.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce := r.Header.Get("Sec-WebSocket-Key")
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+testAccept(nonce)+"\r\n\r\n")
	}))
	defer tlsSrv.Close()
	tlsTarget, err := target.Parse(tlsSrv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := Config{
		Target:  tlsTarget,
		Addrs:   []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Version: "test",
	}
	tlsSess := NewSession(tlsCfg, Hooks{})
	tlsUp, o, err := tlsSess.Upgrade(ctx, "/ws", nil, 1024)
	if err != nil || o != errkind.Answered || tlsUp == nil || tlsUp.Conn == nil {
		t.Fatalf("TLS upgrade = (%+v, %v, %v)", tlsUp, o, err)
	}
	_ = tlsUp.Conn.Close()
}
