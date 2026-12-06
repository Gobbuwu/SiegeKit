package urlcheck

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/login"
	"github.com/Gobbuwu/SiegeKit/internal/ratelimit"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/served"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

// basketLeak is access-control's replay of one GET that account B could
// read.
var basketLeak = authz.Result{ATried: 1, Requests: 3, BTested: true, Replays: []authz.Replay{{
	Request: authz.Request{Method: "GET", Path: "/rest/basket/1"},
	A:       authz.Answer{Status: 200, Body: []byte(`{"data":{"id":1}}`)},
	B:       authz.Answer{Status: 200, Body: []byte(`{"data":{"id":1}}`)},
	None:    authz.Answer{Status: 401}, BTested: true,
	Control: authz.Answer{Status: 404, Body: []byte(`{"error":"not found"}`)}, // ADR 0074 card 9
	Again:   authz.Answer{Status: 200, Body: []byte(`{"data":{"id":1}}`)},     // A's read after the control
}}}

func basketInputs(t *testing.T) Inputs {
	t.Helper()
	in := harInputs(t, mustURL(t, site), harEntries(t, "http://localhost:3000/rest/basket/1"))
	in.SessionB = session("Bearer B")
	return in
}

// TestHostBlocked checks each host-watch variant when the host stops
// serving the app (ADR 0071): a block that begins while the start page and
// its files are fetched stops the checks that read them (StartPage); a
// check that starts while the host blocks sends nothing (BeforeOnly); and a
// block that access-control sees after it or in its replay stops it but
// keeps what it found before (WholeRun).
func TestHostBlocked(t *testing.T) {
	// StartPage: the block begins during the fetch.
	var h *hostPage
	fetch := collect(startPage, nil, nil)
	s := newScan(t, Inputs{}, Deps{Collect: func(ctx context.Context, sess *egress.Session, rate float64, dir string) (served.Result, error) {
		cfg := sess.Config()
		if cfg.Watch == nil {
			t.Error("the fetch of the start page and its files is not watched")
		}
		h.blocked.Store(true)
		return fetch(ctx, sess, rate, dir)
	}}, served.ID, "public-maps")
	gitleaks(t, s, noLeaks)
	h = watchHost(t, s)
	o := run(t, s)
	for _, id := range []string{served.ID, "public-maps"} {
		if p := o.get(t, id); p.Status() != report.Failed || p.Stop() != report.StopHostBlocked || !strings.Contains(p.Reason(), "stopped by SiegeKit: the host stopped serving the app") {
			t.Errorf("%s: %+v\n%s", id, p, o.out)
		}
	}
	if r := o.get(t, served.ID).Reason(); !strings.Contains(r, "during this check: after it, the start page answered 403 (text/plain, 25000 bytes)") {
		t.Errorf("served-secrets reason %q", r)
	}
	// Before the fetch, after it, and before public-maps' spec probe.
	if n := h.fetches.Load(); n != 3 {
		t.Errorf("%d start-page fetches", n)
	}

	// BeforeOnly: the host blocks after the watch first saw the app, so
	// rate-limit sends nothing.
	var rc []rateCall
	s = newScan(t, rateInputs(t), Deps{RateLimitCheck: rateLimit(ratelimit.Result{}, nil, &rc)}, ratelimit.ID)
	h = watchHost(t, s)
	s.Watch.Begin(t.Context())
	h.blocked.Store(true)
	o = run(t, s)
	if p := o.get(t, ratelimit.ID); len(rc) != 0 || p.Status() != report.Failed || p.Stop() != report.StopHostBlocked || p.Requests() != 0 || !strings.Contains(p.Reason(), "before this check: the start page answered 403") {
		t.Errorf("rate-limit: %d checks, %+v\n%s", len(rc), p, o.out)
	}

	// WholeRun, the host already blocks: the replays send nothing.
	for id, in := range map[string]Inputs{authz.ID: basketInputs(t), authz.WriteID: func() Inputs { in := writesInputs(t); in.ReplayWrites = true; return in }()} {
		s = newScan(t, in, Deps{}, id) // a call fails the test
		h = watchHost(t, s)
		s.Watch.Begin(t.Context())
		h.blocked.Store(true)
		o = run(t, s)
		if p := o.get(t, id); p.Status() != report.Failed || p.Stop() != report.StopHostBlocked || p.Requests() != 0 {
			t.Errorf("%s blocked before: %+v\n%s", id, p, o.out)
		}
	}

	// WholeRun, the block seen after the check (D1): it fails with the stop
	// and keeps the finding it made before.
	var ac []authzCall
	stub := authzFake(basketLeak, nil, &ac)
	s = newScan(t, basketInputs(t), Deps{AuthzCheck: func(ctx context.Context, sess *egress.Session, reqs []authz.Request, acc authz.Accounts, rate float64) (authz.Result, error) {
		cfg := sess.Config()
		if cfg.Watch == nil {
			t.Error("access-control is not watched")
		}
		h.blocked.Store(true)
		return stub(ctx, sess, reqs, acc, rate)
	}}, authz.ID)
	h = watchHost(t, s)
	o = run(t, s)
	if p := o.get(t, authz.ID); p.Status() != report.Failed || p.Stop() != report.StopHostBlocked || p.Findings() != 1 || len(o.fs) != 1 ||
		!strings.Contains(p.Reason(), "during this check: after it, the start page answered 403") || !strings.Contains(p.Reason(), "the 1 finding(s) reported before the stop are kept") {
		t.Errorf("access-control after: %+v\n%s", p, o.out)
	}

	// WholeRun, the block seen in the replay (D3): the replay ends at the
	// 10th block page.
	s = newScan(t, basketInputs(t), Deps{AuthzCheck: func(ctx context.Context, sess *egress.Session, reqs []authz.Request, acc authz.Accounts, rate float64) (authz.Result, error) {
		cfg := sess.Config()
		res, _ := stub(ctx, sess, reqs, acc, rate)
		h.blocked.Store(true)
		c := cfg
		c.Target, c.Addrs = h.url, []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		for range egress.StreakAnswers {
			if _, err := egress.SendHeader(ctx, c, http.MethodGet, "/rest/basket/2", nil, nil, 1<<20); egress.IsBlocked(err) {
				res.Requests += egress.StreakAnswers
				return res, err
			}
		}
		t.Error("the watch did not stop the replay")
		return res, nil
	}}, authz.ID)
	h = watchHost(t, s)
	o = run(t, s)
	if p := o.get(t, authz.ID); p.Status() != report.Failed || p.Stop() != report.StopHostBlocked || p.Findings() != 1 || len(o.fs) != 1 || p.Requests() != 13 ||
		!strings.Contains(p.Reason(), "10 answers in a row and the start page were the same page, 403") || !strings.Contains(p.Reason(), "the 1 finding(s) reported before the stop are kept") {
		t.Errorf("access-control in the replay: %+v\n%s", p, o.out)
	}
}

// TestErrorThenBlock: a replay's own error followed by a block that End
// reports says both (#107, ADR 0077).
func TestErrorThenBlock(t *testing.T) {
	const broke = "the replay broke: connection reset by peer"
	var h *hostPage
	for id, d := range map[string]Deps{
		authz.ID: {AuthzCheck: func(context.Context, *egress.Session, []authz.Request, authz.Accounts, float64) (authz.Result, error) {
			h.blocked.Store(true)
			return authz.Result{Requests: 2}, errors.New(broke)
		}},
		authz.WriteID: {WriteCheck: func(context.Context, *egress.Session, []authz.Write, authz.Accounts, string, float64, target.Mode) (authz.WriteResult, error) {
			h.blocked.Store(true)
			return authz.WriteResult{Requests: 2}, errors.New(broke)
		}},
	} {
		in := basketInputs(t)
		if id == authz.WriteID {
			in = writesInputs(t)
			in.ReplayWrites = true
		}
		s := newScan(t, in, d, id)
		h = watchHost(t, s)
		o := run(t, s)
		if p := o.get(t, id); p.Status() != report.Failed || p.Stop() != report.StopHostBlocked || !strings.Contains(p.Reason(), broke) || !strings.Contains(p.Reason(), "stopped by SiegeKit") {
			t.Errorf("%s: %+v\n%s", id, p, o.out)
		}
	}
}

// TestInterrupted: a check interrupted by the person ends the run with
// ErrInterrupted and no results, whatever the check.
func TestInterrupted(t *testing.T) {
	for _, c := range []struct {
		id string
		in func(t *testing.T) Inputs
		d  func(stop func()) Deps
	}{
		{ratelimit.ID, rateInputs, func(stop func()) Deps {
			return Deps{RateLimitCheck: func(context.Context, *egress.Session, *ratelimit.Endpoint, int) (ratelimit.Result, error) {
				stop()
				return ratelimit.Result{}, context.Canceled
			}}
		}},
		{login.ID, loginInputs, func(stop func()) Deps {
			return Deps{LoginCheck: func(context.Context, *egress.Session, *login.Login, int, string) (login.Result, error) {
				stop()
				return login.Result{}, context.Canceled
			}}
		}},
		{authz.ID, basketInputs, func(stop func()) Deps {
			return Deps{AuthzCheck: func(context.Context, *egress.Session, []authz.Request, authz.Accounts, float64) (authz.Result, error) {
				stop()
				return authz.Result{}, context.Canceled
			}}
		}},
		{authz.WriteID, func(t *testing.T) Inputs { in := writesInputs(t); in.ReplayWrites = true; return in }, func(stop func()) Deps {
			return Deps{WriteCheck: func(context.Context, *egress.Session, []authz.Write, authz.Accounts, string, float64, target.Mode) (authz.WriteResult, error) {
				stop()
				return authz.WriteResult{}, context.Canceled
			}}
		}},
		{served.ID, func(*testing.T) Inputs { return Inputs{} }, func(stop func()) Deps {
			return Deps{Collect: func(context.Context, *egress.Session, float64, string) (served.Result, error) {
				stop()
				return served.Result{}, context.Canceled
			}}
		}},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		s := newScan(t, c.in(t), c.d(cancel), c.id)
		if c.id == served.ID {
			gitleaks(t, s, noLeaks)
		}
		if o := runCtx(ctx, t, s); !errors.Is(o.err, ErrInterrupted) || len(o.ids) != 0 {
			t.Errorf("%s: %v, results %v\n%s", c.id, o.err, o.ids, o.out)
		}
		cancel()
	}
}
