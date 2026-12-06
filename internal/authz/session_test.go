package authz

import (
	"context"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
)

// The session's transport and clock, which tests replace (ADR 0082): the
// real ones until a test sets its own and restores them.
var (
	send  egress.Sender = egress.SendHeader
	sleep func(context.Context, time.Duration) error
	now   func() time.Time
)

// sess is a session for cfg on the test's transport and clock.
func sess(cfg egress.Config) *egress.Session {
	return egress.NewSession(cfg, egress.Hooks{Send: send, Sleep: sleep, Now: now})
}
