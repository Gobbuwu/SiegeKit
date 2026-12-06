// Package probe holds the ways TestOneOutcomeRule must find a request's
// outcome decided, and code it must not flag. A line that decides is
// marked "decides" in a line comment; no other line may be found. Fresh review round 8 of PR #102
// named the forms K1 to K10, E3 and J10.
package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/Gobbuwu/SiegeKit/internal/errkind"
)

var (
	tooMany        = 429
	tryAgain       = map[int]bool{408: true}
	refused  error = syscall.ECONNREFUSED
)

type answer struct {
	code int
	note string
}

// Status decides by a status, however it is held.
func Status(resp *http.Response) {
	status := resp.StatusCode
	_ = status != 0                                    // decides: round 4's answer that broke off
	_ = status/100 == 5                                // decides
	_ = status == 503                                  // decides
	_ = status == tooMany                              // decides K1: a var, not a const
	_ = map[int]bool{408: true}[status]                // decides K2: a map keyed by status
	_ = tryAgain[status]                               // decides K2b: the same map in a package var
	_ = status-500 >= 0                                // decides K3: arithmetic
	_ = http.StatusText(status) == "Too Many Requests" // decides K9
	_ = strconv.Itoa(status)[0] == '5'                 // decides K10
	_ = strings.HasPrefix(resp.Status, "5")            // decides: the status line's text
	_ = slices.Contains([]int{500, 503}, status)       // decides
	switch status {
	case http.StatusTooManyRequests: // decides
	}
	_ = busy(status)
	_ = later(answer{code: status})
	var boxed any = status
	_ = boxed.(int) // decides: a status out of an any
	ch := make(chan int, 1)
	ch <- status
	_ = <-ch > 499 // decides: through a channel
	over := func() bool {
		return status >= 500 // decides: in a closure
	}
	_ = over()
	var held int
	setStatus(&held, resp)
	_ = held == 429 // decides: written through a pointer
	// Not decisions: a status shown, and an outcome compared once
	// OutcomeOf decided it.
	_ = fmt.Sprintf("answered %d", status)
	_ = len(resp.Header) > 100
	o := errkind.OutcomeOf(errkind.Request{Status: status})
	_ = o == errkind.ServerError
	_ = errkind.OutcomeOf(errkind.Request{Status: status}) // decides: a second OutcomeOf
}

func busy(s int) bool { return s == 503 } // decides: a parameter

func later(a answer) bool { return a.code >= 500 } // decides: a struct field

func setStatus(p *int, resp *http.Response) { *p = resp.StatusCode }

// Errors decides by an error, however it is matched.
func Errors(err error) {
	_ = err == context.DeadlineExceeded               // decides K4
	_ = errors.Is(err, syscall.ECONNRESET)            // decides
	if t := syscall.ECONNREFUSED; errors.Is(err, t) { // decides K6: a local target
	}
	_ = errors.Is(err, refused)           // decides K6b: a package var target
	_ = errors.As(err, new(*net.OpError)) // decides K7: no &
	var te interface{ Temporary() bool }
	_ = errors.As(err, &te)   // decides K8: an unnamed interface
	_, _ = err.(*net.OpError) // decides E3: a type assertion
	for e := err; e != nil; e = errors.Unwrap(e) {
		if _, ok := e.(*net.OpError); ok { // decides K5: a manual unwrap
			break
		}
	}
	_ = errors.Is(errkind.Of(err), errkind.ErrTimeout) // decides
	_ = os.IsTimeout(err)                              // decides
	_ = strings.Contains(err.Error(), "refused")       // decides J10: the error's text
	_ = strings.Contains(fmt.Sprint(err), "reset")     // decides
	// Not decisions: whether there is an error, errors that say how a run
	// or a file read ended (ADR 0085), and an error shown.
	_ = err != nil
	_ = errors.Is(err, context.Canceled)
	_ = errors.Is(err, os.ErrNotExist)
	_ = fmt.Errorf("probe: %w", err)
}

// Slips is what the rule does not follow (ADR 0085): a status's or an
// error's text kept and matched in another function.
func Slips(resp *http.Response, err error) {
	a := answer{note: strconv.Itoa(resp.StatusCode)}
	_ = matched(a)
	_ = matched(answer{note: err.Error()})
}

func matched(a answer) bool {
	return strings.HasPrefix(a.note, "5") || strings.Contains(a.note, "refused")
}
