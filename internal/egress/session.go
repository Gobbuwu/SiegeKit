package egress

import (
	"context"
	"net/http"
	"net/netip"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/errkind"
)

// Hooks are a session's clock and transport. The zero value is the real
// ones: time.Now, a timer, and SendHeader. Tests pass their own clock, so
// the waits they check do not depend on how fast the machine is, and may
// pass their own transport; the session still decides each request's
// outcome itself.
type Hooks struct {
	Now     func() time.Time
	Sleep   func(ctx context.Context, d time.Duration) error
	Send    Sender
	Upgrade Upgrader
}

// Sender sends one request as SendHeader does.
type Sender func(ctx context.Context, cfg Config, method, path string, header http.Header, body []byte, max int64) (*Answer, error)

// sleep is the real clock's wait: d, or until ctx ends.
func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Session is the transport one of SiegeKit's own checks holds against one
// host (a target session, ADR 0082): every request goes through
// SendHeader, so ReadOnly, the extra headers, the body cap and the host
// watch of its Config apply; requests are paced on its clock; and each
// request's outcome is decided once, by errkind.OutcomeOf, and tallied:
// a check's row counts its sessions' tallies (Tally, plan 03b). What an
// answer means (a limit, a login wall, a readable table) stays with the
// check. A session is used by one goroutine at a time.
type Session struct {
	cfg   Config
	hooks Hooks
	*state
}

// state is what a session and its ReadOnly view share.
type state struct {
	last  time.Time // the previous Pace
	tally errkind.Tally
}

// NewSession is a session for cfg's host; a nil hook is the real one.
func NewSession(cfg Config, hooks Hooks) *Session {
	if hooks.Now == nil {
		hooks.Now = time.Now
	}
	if hooks.Sleep == nil {
		hooks.Sleep = sleep
	}
	if hooks.Send == nil {
		hooks.Send = SendHeader
	}
	if hooks.Upgrade == nil {
		hooks.Upgrade = Upgrade
	}
	return &Session{cfg: cfg, hooks: hooks, state: &state{}}
}

// ReadOnly is the session with only GET and HEAD allowed: its requests
// are paced and tallied with s's, for a check that reads the host before
// it writes (storage-write's key check, plan 03b Q5).
func (s *Session) ReadOnly() *Session {
	ro := *s
	ro.cfg.ReadOnly = true
	return &ro
}

// FromLocalAddr is the session bound to local IP address addr: its
// requests are paced and tallied with s's (ADR 0096).
func (s *Session) FromLocalAddr(addr netip.Addr) *Session {
	la := *s
	la.cfg.LocalAddr = addr
	return &la
}

// Config is the session's configuration, for what a check reads from it
// (its target, whether it is read-only).
func (s *Session) Config() Config { return s.cfg }

// Now is the session clock's time.
func (s *Session) Now() time.Time { return s.hooks.Now() }

// Sleep waits d on the session's clock, or until ctx ends.
func (s *Session) Sleep(ctx context.Context, d time.Duration) error {
	return s.hooks.Sleep(ctx, d)
}

// Pace waits until every has passed since the previous Pace (the first
// does not wait), so a check sends at most one request, or one attempt of
// a few requests, per every. It returns ctx's error when ctx ends first.
func (s *Session) Pace(ctx context.Context, every time.Duration) error {
	if !s.last.IsZero() {
		if err := s.hooks.Sleep(ctx, every-s.hooks.Now().Sub(s.last)); err != nil {
			return err
		}
	}
	s.last = s.hooks.Now()
	return nil
}

// Send sends one request as SendHeader does and returns its answer, its
// request outcome and SendHeader's error. A request ended because the
// check's own ctx ended is the check's (errkind.ToolGaveUp). A stop by the
// host watch (IsBlocked) is SiegeKit's, not how the request ended: an
// answer that came is decided as itself, and a request refused before it
// was sent (errkind.ErrNotSent) is errkind.NotSent.
func (s *Session) Send(ctx context.Context, method, path string, header http.Header, body []byte, max int64) (*Answer, errkind.Outcome, error) {
	a, err := s.hooks.Send(ctx, s.cfg, method, path, header, body, max)
	facts := errkind.Request{Err: err, ToolClosed: ctx.Err() != nil}
	if a != nil {
		facts.Status = a.Status
		if IsBlocked(err) {
			facts.Err = nil // the answer came; the watch stopped the check after it
		}
	}
	o := errkind.OutcomeOf(facts)
	s.tally[o]++
	return a, o, err
}

// SendAgent sends as Send does, with the User-Agent a wrapped tool sent,
// agent, before SiegeKit's label (ADR 0091).
func (s *Session) SendAgent(ctx context.Context, agent, method, path string, header http.Header, body []byte, max int64) (*Answer, errkind.Outcome, error) {
	t := *s // shares s's pacing and tally, as ReadOnly does
	t.cfg.Agent = agent
	return t.Send(ctx, method, path, header, body, max)
}

// Tally is what the session's requests came to, by outcome.
func (s *Session) Tally() errkind.Tally { return s.tally }

// Upgrade opens a WebSocket connection on path as Upgrade does and records its
// handshake outcome into the session's tally.
func (s *Session) Upgrade(ctx context.Context, path string, header http.Header, maxBody int64) (*Upgraded, errkind.Outcome, error) {
	u, err := s.hooks.Upgrade(ctx, s.cfg, path, header, maxBody)
	facts := errkind.Request{Err: err, ToolClosed: ctx.Err() != nil}
	if u != nil {
		facts.Status = u.Status
		if IsBlocked(err) {
			facts.Err = nil
		}
	}
	o := errkind.OutcomeOf(facts)
	s.tally[o]++
	return u, o, err
}
