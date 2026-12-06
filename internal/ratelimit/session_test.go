package ratelimit

// This harness is copied in internal/login and internal/ratelimit (a shared
// test-only package would be dead code to deadcode, ADR 0082): change both.

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
)

// send, sleep and now are the tests' fake target and clock. send answers
// through the real egress (plan 03, Q25): sess serves it on an httptest
// server that cfg's host dials, so ReadOnly, the extra headers, the body
// cap and the watch apply as in a scan. A nil send leaves cfg as it is.
var (
	send  egress.Sender
	sleep func(context.Context, time.Duration) error
	now   func() time.Time
)

// fakeMu orders what a fake records before the answer's reader, which the
// race detector cannot see through the connection.
var fakeMu sync.Mutex

// sess is the session a test's Check runs on.
func sess(t *testing.T, cfg egress.Config) *egress.Session {
	t.Helper()
	if send != nil {
		cfg.Dial = fakeTarget(t, cfg, send)
	}
	// The real SendHeader, with the check's cap checked: the server side
	// cannot see it.
	real := func(ctx context.Context, cfg egress.Config, method, path string, h http.Header, body []byte, max int64) (*egress.Answer, error) {
		if max != MaxAnswer {
			t.Errorf("%s %s: cap %d, want %d", method, path, max, MaxAnswer)
		}
		a, err := egress.SendHeader(ctx, cfg, method, path, h, body, max)
		if a != nil && a.Header.Get(tookHeader) != "" {
			// The fake's declared time, not the local round trip, so the
			// slowness rule's floor is tested exactly.
			d, perr := time.ParseDuration(a.Header.Get(tookHeader))
			if perr != nil {
				t.Fatal(perr)
			}
			a.Took = d
			a.Header.Del(tookHeader)
		}
		// What the fake recorded happened before this answer.
		fakeMu.Lock()
		defer fakeMu.Unlock()
		return a, err
	}
	last = egress.NewSession(cfg, egress.Hooks{Sleep: sleep, Now: now, Send: real})
	return last
}

// last is the session sess made last, and answered its requests the
// target answered: what the check's row counts (plan 03b).
var last *egress.Session

func answered() int { return last.Tally().Answered() }

// tookHeader carries a fake answer's Took to sess, which sets it on the
// answer and removes the header.
const tookHeader = "X-Siegekit-Test-Took"

// fakeTarget serves fake's answers over HTTP and returns the dialer to it.
// An error answer closes the connection, unless it is egress.ErrTooLarge:
// then a body over MaxAnswer is sent. An answer's Took is sent in
// tookHeader.
func fakeTarget(t *testing.T, cfg egress.Config, fake egress.Sender) func(context.Context, string, string) (net.Conn, error) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if len(body) == 0 {
			body = nil
		}
		fakeMu.Lock()
		a, err := fake(r.Context(), cfg, r.Method, r.URL.RequestURI(), r.Header, body, MaxAnswer)
		fakeMu.Unlock()
		if a == nil || err != nil && !errors.Is(err, egress.ErrTooLarge) {
			c, _, _ := w.(http.Hijacker).Hijack()
			c.Close()
			return
		}
		// Only the fake's headers: no Date or sniffed Content-Type.
		w.Header()["Date"], w.Header()["Content-Type"] = nil, nil
		for k, vs := range a.Header {
			w.Header()[k] = vs
		}
		if a.Took > 0 {
			w.Header().Set(tookHeader, a.Took.String())
		}
		w.WriteHeader(int(a.Status))
		if err != nil {
			io.WriteString(w, strings.Repeat("x", MaxAnswer+1))
			return
		}
		w.Write(a.Body)
	}))
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
}
