package relay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// echoSocket serves a Unix socket that answers each line with "echo: " and
// the line, standing in for the egress proxy.
func echoSocket(t *testing.T) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "p.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					if _, err := io.WriteString(c, "echo: "+sc.Text()+"\n"); err != nil {
						return
					}
				}
			}()
		}
	}()
	return sock
}

func TestServeForwards(t *testing.T) {
	sock := echoSocket(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, l, sock) }()

	for i := 0; i < 3; i++ { // several connections, one after another
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(c, "hello\n"); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil || line != "echo: hello\n" {
			t.Fatalf("got %q, %v", line, err)
		}
		c.Close()
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve after cancel: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not stop")
	}
}

func TestServeNoUpstream(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Serve(ctx, l, filepath.Join(t.TempDir(), "missing.sock"))
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Errorf("connection not closed when the socket is missing: %d %v", n, err)
	}
}

func TestMainArgs(t *testing.T) {
	for _, args := range [][]string{nil, {"0.0.0.0:8080", "/s"}, {"10.0.0.1:8080", "/s"}, {"x", "/s"}, {"127.0.0.1:1", "/s", "extra"}} {
		var out, errb bytes.Buffer
		if code := Main(context.Background(), args, &out, &errb); code != 2 {
			t.Errorf("Main(%q) = %d, want 2 (%s)", args, code, errb.String())
		}
	}
	// A valid call prints the readiness line and stops with the context.
	ctx, cancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()
	var errb bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- Main(ctx, []string{"127.0.0.1:0", "/nonexistent.sock"}, pw, &errb)
		pw.Close()
	}()
	line, err := bufio.NewReader(pr).ReadString('\n')
	cancel()
	go io.Copy(io.Discard, pr)
	if code := <-done; code != 0 || err != nil || !strings.HasPrefix(line, "listening on 127.0.0.1:") {
		t.Errorf("Main exit %d, first line %q (%v), stderr %q", code, line, err, errb.String())
	}
}

func TestServeStopsOnCancelWithHalfClosedUpstream(t *testing.T) {
	dir, err := os.MkdirTemp("", "sk-relay-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "hold.sock")
	ul, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ul.Close()
	release := make(chan struct{})
	defer close(release)
	go func() {
		c, err := ul.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(io.Discard, c) // wait for client EOF, then hold write side open
		<-release
	}()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, l, sock) }()

	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c, "hi")
	_ = c.Close()
	// Give pipe(up, c) a moment to observe client EOF and enter the wait for the other direction.
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve deadlocked waiting on half-closed upstream after cancel")
	}
}

func TestNewTokenListenerRejectsInvalidArgs(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	if _, err := NewTokenListener(nil, strings.Repeat("a", 64), 5*time.Second); err == nil {
		t.Error("expected error for nil listener")
	}
	for _, tok := range []string{
		"",
		strings.Repeat("a", 63),
		strings.Repeat("a", 65),
		strings.Repeat("A", 64),
		strings.Repeat("g", 64),
		strings.Repeat("a", 63) + "\n",
	} {
		if _, err := NewTokenListener(ln, tok, 5*time.Second); err == nil {
			t.Errorf("expected error for token %q", tok)
		}
	}
}

func TestNewTokenListenerValidAndInvalidTokens(t *testing.T) {
	const tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tl, err := NewTokenListener(raw, tok, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tl.Close()

	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	// Invalid token is closed immediately without surfacing from Accept.
	badConn, err := net.Dial("tcp", tl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = badConn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(badConn, strings.Repeat("f", 64)+"\n")
	if n, err := badConn.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Errorf("invalid token connection not closed: n=%d err=%v", n, err)
	}
	_ = badConn.Close()

	// Truncated token + EOF is closed immediately.
	shortConn, err := net.Dial("tcp", tl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(shortConn, tok[:16])
	if cw, ok := shortConn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	_ = shortConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := shortConn.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Errorf("truncated token connection not closed: n=%d err=%v", n, err)
	}
	_ = shortConn.Close()

	// Valid token + immediate payload bytes: Accept returns it and payload is intact.
	goodConn, err := net.Dial("tcp", tl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer goodConn.Close()
	if _, err := io.WriteString(goodConn, tok+"\npayload\n"); err != nil {
		t.Fatal(err)
	}

	var srvConn net.Conn
	select {
	case srvConn = <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for authenticated connection")
	}
	defer srvConn.Close()
	_ = srvConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(srvConn).ReadString('\n')
	if err != nil || line != "payload\n" {
		t.Fatalf("got payload %q (%v), want %q", line, err, "payload\n")
	}
}

func TestNewTokenListenerSlowLorisDoesNotBlockValidClient(t *testing.T) {
	const tok = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tl, err := NewTokenListener(raw, tok, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tl.Close()

	slow, err := net.Dial("tcp", tl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	_, _ = io.WriteString(slow, tok[:10]) // partial handshake left idle

	good, err := net.Dial("tcp", tl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer good.Close()
	_, _ = io.WriteString(good, tok+"\nhi\n")

	done := make(chan net.Conn, 1)
	go func() {
		c, err := tl.Accept()
		if err == nil {
			done <- c
		}
	}()
	select {
	case c := <-done:
		_ = c.Close()
	case <-time.After(500 * time.Millisecond):
		t.Fatal("slow-loris peer blocked valid client past 500ms")
	}

	// Short handshakeTimeout closes slow peers promptly.
	raw2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tl2, err := NewTokenListener(raw2, tok, 80*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer tl2.Close()
	slow2, err := net.Dial("tcp", tl2.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer slow2.Close()
	_ = slow2.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := slow2.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Errorf("slow peer was not closed on handshake timeout: n=%d err=%v", n, err)
	}
}

func TestServeUnixToTCP(t *testing.T) {
	const tok = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

	// Validation errors.
	dir, err := os.MkdirTemp("", "sk-u2t-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "bridge.sock")
	ul, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	if err := ServeUnixToTCP(context.Background(), ul, nil, tok, nil); err == nil {
		t.Error("expected error for empty addrs")
	}
	if err := ServeUnixToTCP(context.Background(), ul, []string{"127.0.0.1:1"}, "bad", nil); err == nil {
		t.Error("expected error for bad token")
	}

	// Authenticated upstream TCP server echoing everything until client CloseWrite.
	rawTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tl, err := NewTokenListener(rawTCP, tok, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tl.Close()
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()

	// Closed TCP port to verify candidate address fallback.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closedLn.Addr().String()
	_ = closedLn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- ServeUnixToTCP(ctx, ul, []string{closedAddr, rawTCP.Addr().String()}, tok, nil)
	}()

	uc, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	_ = uc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(uc, "hello-bridge"); err != nil {
		t.Fatal(err)
	}
	if cw, ok := uc.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	got, err := io.ReadAll(uc)
	_ = uc.Close()
	if err != nil || string(got) != "hello-bridge" {
		t.Fatalf("got %q (%v), want %q", got, err, "hello-bridge")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("ServeUnixToTCP after cancel: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ServeUnixToTCP did not stop on cancel")
	}
}

func TestServeUnixToTCPCachesWorkingGatewayAndPinsTLS(t *testing.T) {
	const tok = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	cert, certPEM, err := GenerateRelayCert()
	if err != nil {
		t.Fatalf("GenerateRelayCert: %v", err)
	}
	rawTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(rawTCP, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	tl, err := NewTokenListener(tlsLn, tok, 5*time.Second)
	if err != nil {
		_ = tlsLn.Close()
		t.Fatal(err)
	}
	defer tl.Close()
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()

	// Plaintext client (without TLS) must fail to authenticate.
	plain, err := net.Dial("tcp", rawTCP.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = plain.SetDeadline(time.Now().Add(time.Second))
	_, _ = io.WriteString(plain, tok+"\n")
	if n, err := plain.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Errorf("plaintext client unexpectedly read bytes on TLS listener: n=%d err=%v", n, err)
	}
	_ = plain.Close()

	// Wrong pinned cert must fail TLS verification inside ServeUnixToTCPWithCA.
	_, wrongPEM, err := GenerateRelayCert()
	if err != nil {
		t.Fatal(err)
	}

	dir, err := os.MkdirTemp("", "sk-tls-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	// Track per-address dial counts via package hook to confirm gateway caching.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closedLn.Addr().String()
	_ = closedLn.Close()

	var badDials, goodDials atomic.Int32
	oldDial := dialContext
	dialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == closedAddr {
			badDials.Add(1)
		} else if addr == rawTCP.Addr().String() {
			goodDials.Add(1)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	t.Cleanup(func() { dialContext = oldDial })

	// Wrong CA fails to relay.
	wrongSock := filepath.Join(dir, "wrong.sock")
	wrongUL, err := net.Listen("unix", wrongSock)
	if err != nil {
		t.Fatal(err)
	}
	ctxWrong, cancelWrong := context.WithCancel(context.Background())
	wrongDone := make(chan error, 1)
	go func() {
		wrongDone <- ServeUnixToTCP(ctxWrong, wrongUL, []string{rawTCP.Addr().String()}, tok, wrongPEM)
	}()
	wc, err := net.Dial("unix", wrongSock)
	if err != nil {
		cancelWrong()
		t.Fatal(err)
	}
	_ = wc.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := wc.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Errorf("wrong CA unexpectedly forwarded traffic: n=%d err=%v", n, err)
	}
	_ = wc.Close()
	cancelWrong()
	<-wrongDone

	// Matching pinned cert succeeds across two sequential requests, dialing badDials only once.
	badDials.Store(0)
	goodDials.Store(0)
	sock := filepath.Join(dir, "good.sock")
	ul, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- ServeUnixToTCP(ctx, ul, []string{closedAddr, rawTCP.Addr().String()}, tok, certPEM)
	}()
	for _, msg := range []string{"tls-one", "tls-two"} {
		uc, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		_ = uc.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(uc, msg); err != nil {
			t.Fatal(err)
		}
		if cw, ok := uc.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		got, err := io.ReadAll(uc)
		_ = uc.Close()
		if err != nil || string(got) != msg {
			t.Fatalf("got %q (%v), want %q", got, err, msg)
		}
	}
	cancel()
	<-done
	if badDials.Load() != 1 {
		t.Errorf("closedAddr dialed %d times, want 1 (working gateway should be cached)", badDials.Load())
	}
	if goodDials.Load() != 2 {
		t.Errorf("working gateway dialed %d times, want 2", goodDials.Load())
	}
}
