package egress

import (
	"context"
	"net/http"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/errkind"
)

// Hooks are a session's clock and transport. The zero value is the real
// ones: time.Now, a timer, and SendHeader. Tests pass their own clock, so
// the waits they check do not depend on how fast the machine is, and may
// pass their own transport; the session still decides each request's
// outcome itself.
type Hooks struct {
	Now   func() time.Time
	Sleep func(ctx context.Context, d time.Duration) error
	Send  Sender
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
// request's outcome is decided once, by errkind.OutcomeOf. What an answer
// means (a limit, a login wall, a readable table) and which requests a
// check counts stay with the check: the counting rules differ today, and
// one rule changes results (step 03b). A session is used by one
// goroutine at a time.
type Session struct {
	cfg   Config
	hooks Hooks

	last time.Time // the previous Pace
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
	return &Session{cfg: cfg, hooks: hooks}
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
// answer that came is decided as itself.
func (s *Session) Send(ctx context.Context, method, path string, header http.Header, body []byte, max int64) (*Answer, errkind.Outcome, error) {
	a, err := s.hooks.Send(ctx, s.cfg, method, path, header, body, max)
	facts := errkind.Request{Err: err, ToolClosed: ctx.Err() != nil}
	if a != nil {
		facts.Status = a.Status
	}
	if IsBlocked(err) {
		facts.Err = nil
	}
	return a, errkind.OutcomeOf(facts), err
}
