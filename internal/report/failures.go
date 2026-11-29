package report

import (
	"fmt"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/errkind"
)

// Failures counts the requests that failed while a check ran, by kind. It
// is shown in the check's row and summed in the headline, so a run never
// reads as clean while its requests failed (error-handling audit
// 2026-11-29, ADR 0076). A failed step that is not a request, such as a
// cleanup, is a note in the check's reason (Outcome.Notes).
type Failures struct {
	ServerErrors int `json:"serverErrors,omitempty"` // answers with a 5xx status
	Timeout      int `json:"timeout,omitempty"`      // no answer in time
	ConnRefused  int `json:"connectionRefused,omitempty"`
	Reset        int `json:"reset,omitempty"` // connection reset
	Other        int `json:"other,omitempty"` // closed without an answer, or another error
}

// Add counts one request that got no answer, by the kind of err.
func (f *Failures) Add(err error) {
	switch errkind.Of(err) {
	case errkind.ErrTimeout:
		f.Timeout++
	case errkind.ErrRefused:
		f.ConnRefused++
	case errkind.ErrReset:
		f.Reset++
	default:
		f.Other++
	}
}

// Requests is the number of failed requests.
func (f *Failures) Requests() int {
	if f == nil {
		return 0
	}
	return f.ServerErrors + f.Timeout + f.ConnRefused + f.Reset + f.Other
}

// Empty reports whether nothing failed.
func (f *Failures) Empty() bool { return f.Requests() == 0 }

// String lists the failures for the check's row.
func (f *Failures) String() string {
	if f == nil {
		return ""
	}
	var p []string
	for _, c := range []struct {
		n    int
		what string
	}{
		{f.ServerErrors, "answered with a server error (5xx)"},
		{f.Timeout, "timed out"},
		{f.ConnRefused, "connection refused"},
		{f.Reset, "connection reset"},
		{f.Other, "closed or failed without an answer"},
	} {
		if c.n > 0 {
			p = append(p, fmt.Sprintf("%d %s", c.n, c.what))
		}
	}
	if len(p) > 0 {
		p[0] = "requests: " + p[0]
	}
	return strings.Join(p, "; ")
}

// failureSentence is the headline's sentence on failures, or "".
func (r *Run) failureSentence() string {
	n, checks := 0, 0
	for _, p := range r.Plugins {
		if k := p.Failures.Requests(); k > 0 {
			n += k
			checks++
		}
	}
	if checks == 0 {
		return ""
	}
	return fmt.Sprintf("%d request(s) failed in %d check(s), so those checks tested less than they tried.", n, checks)
}
