package errkind

import (
	"context"
	"errors"
	"net/http"
)

// ErrTooLarge is returned when an answer is larger than the caller's
// limit (egress.SendHeader).
var ErrTooLarge = errors.New("answer larger than")

// ErrNotSent marks an error returned before a request was sent: it never
// reached the target (NotSent, plan 03b Q4).
var ErrNotSent = errors.New("not sent")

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
	// ToolGaveUp is a request its caller stopped (the tool closed its
	// connection or stopped sending the body, SiegeKit ended the run, or
	// the request was interrupted): not the target's failure. Only
	// SiegeKit's own clock decides that a target did not answer in time
	// (the proxy's own timeouts, ADR 0076 "Who ended a request"): a
	// caller's give-up is never the target's, since its clock may include
	// SiegeKit's own queue and its reasons cannot be seen.
	ToolGaveUp
	// NotSent is a request that never reached the target's transport:
	// SiegeKit refused it first (the proxy refused the tool's request, or
	// SendHeader refused a path, a method a read-only configuration does
	// not allow, or a request after the host watch stopped the check). Not
	// the target's failure and not an interrupt: the caller goes on or
	// stops by its own rule (plan 03b Q4).
	NotSent

	// NumOutcomes is the number of outcomes, for tests that each consumer
	// handles each one: for o := Outcome(0); o < NumOutcomes; o++.
	NumOutcomes
)

// Status is the HTTP status of an answer to a request SiegeKit, or a tool
// through its proxy, sent. Every http.Response.StatusCode is converted to
// a Status where it is read, so the type checker follows a status wherever
// it goes, and the outcome rule can then find each decision made on one by
// its type (ADR 0085; that rule comes in a later change). A number that is not such an answer (a
// recorded HAR entry's status, a tool's report, an exit code) stays an
// int. Status has no String method, so it formats and encodes as the int.
type Status int

// Request is what is known about one request when it ends.
type Request struct {
	Status Status // the answer's status, or 0 for none
	Err    error  // the error that ended it, if any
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
}

// OutcomeOf decides what r came to.
func OutcomeOf(r Request) Outcome {
	switch {
	case r.NotSent, errors.Is(r.Err, ErrNotSent):
		return NotSent
	case r.BodyFailed:
		return ToolGaveUp
	case r.ToolClosed && errors.Is(r.Err, context.Canceled):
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
		case ErrNotSent:
			return NotSent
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
func (o Outcome) Answer() bool { return o != ToolGaveUp && o != NotSent && !o.Unanswered() }

// Unanswered reports whether the request got no answer from the target.
func (o Outcome) Unanswered() bool { return o >= Timeout && o <= NoAnswer }

// TargetFailed reports whether the request counts toward the proxy's stop:
// a 5xx answer or no answer (S1, ADR 0076).
func (o Outcome) TargetFailed() bool { return o == ServerError || o.Unanswered() }

// Inconclusive reports whether the answer proves nothing about what the
// request asked for, such as whether a spec is served at a path.
func (o Outcome) Inconclusive() bool { return o != Answered && o != ToolGaveUp }

// Tally counts requests by outcome: what one target session sent (plan
// 03b). A check's row takes it whole (report.Finish.AddTally).
type Tally [NumOutcomes]int

// Answered is the number of requests the target answered (Outcome.Answer).
func (t Tally) Answered() int {
	n := 0
	for o, k := range t {
		if Outcome(o).Answer() {
			n += k
		}
	}
	return n
}
