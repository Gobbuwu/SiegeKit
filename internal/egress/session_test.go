package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

// sessionTarget is a config for an httptest server that h answers.
func sessionTarget(t *testing.T, h http.HandlerFunc) Config {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	tu, err := target.Parse(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	return Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
}

// A session's requests go through SendHeader: ReadOnly, the extra headers
// and the body cap apply (plan 03, Q25), and each outcome is OutcomeOf's.
func TestSessionSend(t *testing.T) {
	var mu sync.Mutex // the handler's write and the test's read
	var got http.Header
	cfg := sessionTarget(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = r.Header.Clone()
		mu.Unlock()
		switch r.URL.Path {
		case "/big":
			fmt.Fprint(w, strings.Repeat("x", 11))
		case "/busy":
			w.WriteHeader(http.StatusTooManyRequests)
		case "/down":
			w.WriteHeader(http.StatusBadGateway)
		case "/cut":
			c, _, _ := w.(http.Hijacker).Hijack()
			c.Close()
		default:
			fmt.Fprint(w, "ok")
		}
	})
	cfg.Header = http.Header{"X-Preview": {"secret"}}
	s := NewSession(cfg, Hooks{})
	for path, want := range map[string]errkind.Outcome{
		"/": errkind.Answered, "/big": errkind.TooLarge, "/busy": errkind.TryAgain,
		"/down": errkind.ServerError, "/cut": errkind.NoAnswer,
	} {
		_, o, err := s.Send(context.Background(), http.MethodGet, path, nil, nil, 10)
		if o != want {
			t.Errorf("%s: outcome %v, want %v (err %v)", path, o, want, err)
		}
	}
	mu.Lock()
	if got.Get("X-Preview") != "secret" || got.Get("User-Agent") != "SiegeKit/test" {
		t.Errorf("headers %v", got)
	}
	mu.Unlock()

	// Refused before sending: not sent, with SendHeader's own words.
	if _, o, err := s.Send(context.Background(), http.MethodGet, "//other/", nil, nil, 10); o != errkind.NotSent || !strings.Contains(err.Error(), "single /") {
		t.Errorf("bad path: outcome %v, err %v", o, err)
	}
	cfg.ReadOnly = true
	if _, o, err := NewSession(cfg, Hooks{}).Send(context.Background(), http.MethodPost, "/", nil, nil, 10); o != errkind.NotSent || err == nil || !strings.Contains(err.Error(), "only GET and HEAD") {
		t.Errorf("POST on a read-only session: outcome %v, err %v", o, err)
	}

	// A request the check's own context ended is the check's.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, o, _ := s.Send(ctx, http.MethodGet, "/", nil, nil, 10); o != errkind.ToolGaveUp {
		t.Errorf("canceled: outcome %v", o)
	}

	// SendAgent sends with a wrapped tool's User-Agent before SiegeKit's
	// label (ADR 0091), tallied with the session's, and leaves the
	// session's own requests as they were.
	if _, o, _ := s.SendAgent(context.Background(), "msnbot/1.1", http.MethodGet, "/", nil, nil, 10); o != errkind.Answered {
		t.Errorf("SendAgent: outcome %v", o)
	}
	mu.Lock()
	if got.Get("User-Agent") != "msnbot/1.1 SiegeKit/test" {
		t.Errorf("SendAgent User-Agent %q", got.Get("User-Agent"))
	}
	mu.Unlock()
	if s.Config().Agent != "" {
		t.Error("SendAgent changed the session's agent")
	}

	// Each request is tallied once, by its outcome.
	var want errkind.Tally
	for _, o := range []errkind.Outcome{errkind.Answered, errkind.Answered, errkind.TooLarge, errkind.TryAgain, errkind.ServerError, errkind.NoAnswer, errkind.NotSent, errkind.ToolGaveUp} {
		want[o]++
	}
	if got := s.Tally(); got != want {
		t.Errorf("tally %v, want %v", got, want)
	}
}

// A stop by the host watch is SiegeKit's: the answer that came is decided
// as itself, and a request the watch stopped before sending is not sent
// (plan 03b Q4).
func TestSessionBlocked(t *testing.T) {
	blk := &BlockedError{Block: &Block{Reason: "test"}}
	for name, tc := range map[string]struct {
		a    *Answer
		err  error
		want errkind.Outcome
	}{
		"answered": {&Answer{Status: 403}, blk, errkind.Answered},
		"5xx":      {&Answer{Status: 503}, blk, errkind.ServerError},
		"not sent": {nil, notSent{blk}, errkind.NotSent},
	} {
		s := NewSession(Config{}, Hooks{Send: func(context.Context, Config, string, string, http.Header, []byte, int64) (*Answer, error) {
			return tc.a, tc.err
		}})
		if _, o, err := s.Send(context.Background(), http.MethodGet, "/", nil, nil, 10); o != tc.want || !IsBlocked(err) {
			t.Errorf("%s: outcome %v, err %v", name, o, err)
		}
	}
}

// Pace waits the rest of the interval since the previous Pace, and the
// first Pace does not wait.
func TestSessionPace(t *testing.T) {
	start := time.Unix(1000, 0)
	clock := start
	var waits []time.Duration
	s := NewSession(Config{}, Hooks{
		Now: func() time.Time { return clock },
		Sleep: func(_ context.Context, d time.Duration) error {
			waits = append(waits, d)
			clock = clock.Add(d)
			return nil
		},
	})
	for _, took := range []time.Duration{0, 300 * time.Millisecond, 0} {
		clock = clock.Add(took)
		if err := s.Pace(context.Background(), time.Second); err != nil {
			t.Fatal(err)
		}
	}
	if len(waits) != 2 || waits[0] != 700*time.Millisecond || waits[1] != time.Second {
		t.Errorf("waits %v", waits)
	}
	clock = clock.Add(400 * time.Millisecond)
	if err := s.Pace(context.Background(), time.Second); err != nil || waits[2] != 600*time.Millisecond {
		t.Errorf("wait after 400ms: %v %v", waits, err)
	}

	// The real clock's wait ends with the context.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := NewSession(Config{}, Hooks{})
	if err := r.Pace(ctx, time.Hour); err != nil {
		t.Fatalf("first Pace waited: %v", err)
	}
	if err := r.Pace(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled Pace: %v", err)
	}
}

func TestSessionFromLocalAddr(t *testing.T) {
	// Hooks test: works on all OSes (including darwin). Verify FromLocalAddr
	// sets cfg.LocalAddr on the derived session, shares state (Tally/Pace),
	// and does not mutate the parent session.
	var seenLocal []netip.Addr
	clock := time.Unix(2000, 0)
	var waits []time.Duration
	s := NewSession(Config{}, Hooks{
		Now: func() time.Time { return clock },
		Sleep: func(_ context.Context, d time.Duration) error {
			waits = append(waits, d)
			clock = clock.Add(d)
			return nil
		},
		Send: func(_ context.Context, cfg Config, _ string, _ string, _ http.Header, _ []byte, _ int64) (*Answer, error) {
			seenLocal = append(seenLocal, cfg.LocalAddr)
			return &Answer{Status: 200}, nil
		},
	})
	probeAddr := netip.MustParseAddr("127.0.0.2")
	derived := s.FromLocalAddr(probeAddr)
	if err := s.Pace(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	if _, o, err := s.Send(context.Background(), http.MethodGet, "/", nil, nil, 10); err != nil || o != errkind.Answered {
		t.Fatalf("parent Send: outcome=%v err=%v", o, err)
	}
	clock = clock.Add(250 * time.Millisecond)
	if err := derived.Pace(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	if _, o, err := derived.Send(context.Background(), http.MethodGet, "/", nil, nil, 10); err != nil || o != errkind.Answered {
		t.Fatalf("derived Send: outcome=%v err=%v", o, err)
	}
	if len(seenLocal) != 2 || seenLocal[0].IsValid() || seenLocal[1] != probeAddr {
		t.Fatalf("seen LocalAddr = %v, want [invalid %s]", seenLocal, probeAddr)
	}
	if s.Config().LocalAddr.IsValid() {
		t.Fatalf("parent LocalAddr mutated: %v", s.Config().LocalAddr)
	}
	if len(waits) != 1 || waits[0] != 750*time.Millisecond {
		t.Fatalf("shared Pace waits = %v, want [750ms]", waits)
	}
	var wantTally errkind.Tally
	wantTally[errkind.Answered] = 2
	if s.Tally() != wantTally || derived.Tally() != wantTally {
		t.Fatalf("tally mismatch: parent=%v derived=%v want=%v", s.Tally(), derived.Tally(), wantTally)
	}

	// Real TCP loopback test (linux/windows have 127.0.0.2 on loopback).
	var mu sync.Mutex
	var peers []string
	cfg := sessionTarget(t, func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			t.Errorf("SplitHostPort(%q): %v", r.RemoteAddr, err)
			return
		}
		mu.Lock()
		peers = append(peers, host)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	if runtime.GOOS == "linux" || runtime.GOOS == "windows" {
		realSess := NewSession(cfg, Hooks{})
		if _, o, err := realSess.FromLocalAddr(probeAddr).Send(context.Background(), http.MethodGet, "/", nil, nil, 100); err != nil || o != errkind.Answered {
			t.Fatalf("real FromLocalAddr Send: outcome=%v err=%v", o, err)
		}
		mu.Lock()
		gotPeers := append([]string(nil), peers...)
		mu.Unlock()
		if len(gotPeers) != 1 || gotPeers[0] != "127.0.0.2" {
			t.Fatalf("server observed RemoteAddr IP = %v, want [127.0.0.2]", gotPeers)
		}
		if realSess.Config().LocalAddr.IsValid() {
			t.Fatalf("realSess LocalAddr mutated: %v", realSess.Config().LocalAddr)
		}
		var realWant errkind.Tally
		realWant[errkind.Answered] = 1
		if realSess.Tally() != realWant {
			t.Fatalf("realSess tally = %v, want %v", realSess.Tally(), realWant)
		}
	}

	// Local bind failure on an unassignable local IP (TEST-NET-3) must
	// classify as errkind.NotSent with errkind.ErrNotSent on all OSes.
	badSess := NewSession(cfg, Hooks{})
	_, o, err := badSess.FromLocalAddr(netip.MustParseAddr("203.0.113.1")).Send(context.Background(), http.MethodGet, "/", nil, nil, 100)
	if o != errkind.NotSent || !errors.Is(err, errkind.ErrNotSent) {
		t.Fatalf("unassignable LocalAddr: outcome=%v err=%v, want NotSent + ErrNotSent", o, err)
	}
	var badWant errkind.Tally
	badWant[errkind.NotSent] = 1
	if badSess.Tally() != badWant {
		t.Fatalf("badSess tally = %v, want %v", badSess.Tally(), badWant)
	}

	// Pinned address family mismatch must also classify as NotSent.
	v6cfg := cfg
	v6cfg.Addrs = []netip.Addr{netip.MustParseAddr("::1")}
	mismatchSess := NewSession(v6cfg, Hooks{})
	if _, o, err := mismatchSess.FromLocalAddr(probeAddr).Send(context.Background(), http.MethodGet, "/", nil, nil, 100); o != errkind.NotSent || !errors.Is(err, errkind.ErrNotSent) {
		t.Fatalf("family mismatch: outcome=%v err=%v, want NotSent + ErrNotSent", o, err)
	}
}
