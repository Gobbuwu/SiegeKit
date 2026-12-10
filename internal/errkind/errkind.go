// Package errkind names the kinds of failure SiegeKit's network and engine
// calls report, so callers match them with errors.Is instead of reading
// error text (error-handling audit 2026-11-29, D-a; ADR 0076).
package errkind

import (
	"context"
	"errors"
	"net"
	"os"
	"syscall"
)

// The kinds. Wrap(err) adds one to an error from the network; a call with
// its own time limit returns ErrTimeout when the limit ends it.
var (
	ErrTimeout = errors.New("timed out")
	ErrRefused = errors.New("connection refused")
	ErrReset   = errors.New("connection reset")
)

// Of returns the kind of err (ErrTimeout, ErrRefused, ErrReset or ErrNotSent),
// or nil for any other failure, such as a connection closed without an answer.
func Of(err error) error {
	var ne net.Error
	var se *os.SyscallError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &se) && se.Syscall == "bind":
		return ErrNotSent
	case errors.Is(err, ErrTimeout), errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return ErrTimeout
	case errors.Is(err, ErrRefused), errors.Is(err, syscall.ECONNREFUSED):
		return ErrRefused
	case errors.Is(err, ErrReset), errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return ErrReset
	}
	return nil
}

// Wrap returns err with its kind added, so errors.Is(Wrap(err), ErrTimeout)
// holds for a timed-out request. The text stays err's own. An error with no
// kind, or one that already matches its kind, is returned unchanged.
func Wrap(err error) error {
	k := Of(err)
	if k == nil || errors.Is(err, k) {
		return err
	}
	return kinded{err: err, kind: k}
}

// kinded is an error that also matches its kind.
type kinded struct{ err, kind error }

func (k kinded) Error() string   { return k.err.Error() }
func (k kinded) Unwrap() []error { return []error{k.err, k.kind} }
