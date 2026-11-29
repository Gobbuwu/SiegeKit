package errkind

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

// TestOfRealFailures classifies failures from real listeners: a closed
// port, a server that never answers, one that resets, and one that closes
// without an answer (measured the same on linux/amd64, linux/arm64 and
// darwin/arm64, error-handling audit 2026-11-29).
func TestOfRealFailures(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closed.Addr().String()
	closed.Close()

	serve := func(handle func(net.Conn)) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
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
				go handle(c)
			}
		}()
		return l.Addr().String()
	}
	readRequest := func(c net.Conn) {
		b := make([]byte, 4096)
		_, _ = c.Read(b)
	}
	var mu sync.Mutex
	var held []net.Conn
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			c.Close()
		}
	})
	stall := serve(func(c net.Conn) {
		readRequest(c)
		mu.Lock()
		held = append(held, c)
		mu.Unlock()
	})
	reset := serve(func(c net.Conn) {
		readRequest(c)
		c.(*net.TCPConn).SetLinger(0)
		c.Close()
	})
	eof := serve(func(c net.Conn) { readRequest(c); c.Close() })

	cases := []struct {
		name, addr string
		want       error
	}{
		{"closed port", closedAddr, ErrRefused},
		{"never answers", stall, ErrTimeout},
		{"reset", reset, ErrReset},
		{"closed without an answer", eof, nil},
	}
	for _, c := range cases {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+c.addr+"/", nil)
		resp, err := (&http.Transport{}).RoundTrip(req)
		cancel()
		if err == nil {
			resp.Body.Close()
			t.Fatalf("%s: got an answer", c.name)
		}
		if got := Of(err); got != c.want {
			t.Errorf("%s: Of(%v) = %v, want %v", c.name, err, got, c.want)
		}
		w := Wrap(err)
		if w.Error() != err.Error() {
			t.Errorf("%s: Wrap changed the text: %q", c.name, w)
		}
		if c.want != nil && !errors.Is(w, c.want) {
			t.Errorf("%s: errors.Is(Wrap(err), %v) is false", c.name, c.want)
		}
		if !errors.Is(w, err) {
			t.Errorf("%s: Wrap lost the error itself", c.name)
		}
	}
	if Of(io.EOF) != nil || Wrap(nil) != nil {
		t.Error("EOF or nil got a kind")
	}
}
