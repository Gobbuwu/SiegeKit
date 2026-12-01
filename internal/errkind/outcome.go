package errkind

import (
	"context"
	"errors"
	"net/http"
)

// ErrTooLarge is returned when an answer is larger than the caller's
// limit (egress.Send).
var ErrTooLarge = errors.New("answer larger than")

// Outcome is what one request came to. It is decided only by OutcomeOf, so
// the proxy, its stop, public-maps and the report's headline cannot judge
// the same answer differently (fresh reviews of PR #102, rounds 1 and 2;
// ADR 0076). TestOneOutcomeRule fails the build when a consumer decides
// one itself.
type Outcome int

const (
	// Answered is the target's own answer for that request: any status
	// not listed below.
	Answered Outcome = iota
	// ServerError is a 5xx answer. It is an answer (scanners provoke them
	// on purpose), and it counts toward the proxy's stop.
	ServerError
	// TryAgain is 408 Request Timeout (RFC 9110 section 15.5.9) or 429
	// Too Many Requests (RFC 6585 section 4): the request was not handled
	// and may be sent again, so the answer proves nothing about the path.
	TryAgain
	// TooLarge is an answer over the caller's size limit: not read.
	TooLarge
	// Timeout, Refused, Reset and NoAnswer are requests that got no
	// answer, by kind (NoAnswer: closed without one, or another error).
	Timeout
	Refused
	Reset
	NoAnswer
	// ToolGaveUp is a request the tool itself stopped (it closed its
	// connection after the answer head came, or stopped sending the body),
	// or one never sent to the target: not the target's failure. A tool
	// that gave up while waiting for the answer head is a Timeout
	// (Request.Waiting).
	ToolGaveUp

	// NumOutcomes is the number of outcomes, for tests that each consumer
	// handles each one: for o := Outcome(0); o < NumOutcomes; o++.
	NumOutcomes
)

// Request is what is known about one request when it ends.
type Request struct {
	Status int   // the answer's status, or 0 for none
	Err    error // the error that ended it, if any
	// ToolClosed is set when the tool's side of the request ended (its
	// context is done); a cancel then is the tool's, not the target's.
	ToolClosed bool
	// BodyFailed is set when the tool's side of the exchange failed:
	// reading the request body from the tool (other than at its end or
	// after the transport closed it), or taking over the tool's connection
	// for a protocol switch the target agreed to.
	BodyFailed bool
	// NotSent is set when the request never reached the target's transport
	// (the proxy refused the tool's request first): the tool's, not the
	// target's.
	NotSent bool
	// Waiting is set when the request was handed to the target's transport
	// and no answer head had come back when it ended. A tool that gives up
	// then was waiting on the target: a target that accepts requests and
	// never answers is the target's timeout, so the stop still ends the
	// run (owner review of PR #102: main stopped such a target, and
	// dropping every give-up did not). Only the proxy sets it; SiegeKit's
	// own checks end a request themselves only on an interrupt.
	Waiting bool
}

// OutcomeOf decides what r came to.
func OutcomeOf(r Request) Outcome {
	switch {
	case r.NotSent, r.BodyFailed:
		return ToolGaveUp
	case r.ToolClosed && errors.Is(r.Err, context.Canceled):
		if r.Waiting {
			return Timeout
		}
		return ToolGaveUp
	case errors.Is(r.Err, ErrTooLarge):
		return TooLarge
	case r.Err != nil:
		switch Of(r.Err) {
		case ErrTimeout:
			return Timeout
		case ErrRefused:
			return Refused
		case ErrReset:
			return Reset
		}
		return NoAnswer
	case r.Status == 0:
		// Neither an answer nor an error: nothing came back.
		return NoAnswer
	case r.Status >= 500:
		return ServerError
	case r.Status == http.StatusRequestTimeout, r.Status == http.StatusTooManyRequests:
		return TryAgain
	}
	return Answered
}

// Answer reports whether the target sent an answer: what the proxy and
// public-maps count as a request it answered.
func (o Outcome) Answer() bool { return o != ToolGaveUp && !o.Unanswered() }

// Unanswered reports whether the request got no answer from the target.
func (o Outcome) Unanswered() bool { return o >= Timeout && o <= NoAnswer }

// TargetFailed reports whether the request counts toward the proxy's stop:
// a 5xx answer or no answer (S1, ADR 0076).
func (o Outcome) TargetFailed() bool { return o == ServerError || o.Unanswered() }

// Inconclusive reports whether the answer proves nothing about what the
// request asked for, such as whether a spec is served at a path.
func (o Outcome) Inconclusive() bool { return o != Answered && o != ToolGaveUp }
