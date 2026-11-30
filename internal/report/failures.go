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

// AddFailure counts one request of r's check by its outcome in
// r.Failures, when it failed (a 5xx answer or no answer).
func (r *PluginResult) AddFailure(o errkind.Outcome) {
	if !o.TargetFailed() {
		return
	}
	if r.Failures == nil {
		r.Failures = &Failures{}
	}
	r.Failures.Add(o)
}

// Add counts one request by its outcome: a 5xx answer or no answer, by
// kind. Other outcomes are answers, or the tool's own, and are not counted.
func (f *Failures) Add(o errkind.Outcome) {
	switch o {
	case errkind.ServerError:
		f.ServerErrors++
	case errkind.Timeout:
		f.Timeout++
	case errkind.Refused:
		f.ConnRefused++
	case errkind.Reset:
		f.Reset++
	case errkind.NoAnswer:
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

// Unanswered is the number of requests that got no answer at all.
func (f *Failures) Unanswered() int {
	if f == nil {
		return 0
	}
	return f.Timeout + f.ConnRefused + f.Reset + f.Other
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

// failureSentence is the headline's sentence on failures, or "". A
// request that got no answer is work the check did not do; a 5xx answer is
// an answer (scanners provoke them on purpose: about 540 per nuclei run on
// Juice Shop, ADR 0076), so it is named apart, not read as lost coverage.
func (r *Run) failureSentence() string {
	var lost, lostChecks, five, fiveChecks int
	for _, p := range r.Plugins {
		if k := p.Failures.Unanswered(); k > 0 {
			lost += k
			lostChecks++
		}
		if p.Failures != nil && p.Failures.ServerErrors > 0 {
			five += p.Failures.ServerErrors
			fiveChecks++
		}
	}
	var s []string
	if lost > 0 {
		s = append(s, fmt.Sprintf("%d request(s) got no answer in %d check(s), so those checks tested less than they tried.", lost, lostChecks))
	}
	if five > 0 {
		s = append(s, fmt.Sprintf("%d request(s) in %d check(s) got a server error (5xx) from the target or its backend.", five, fiveChecks))
	}
	return strings.Join(s, " ")
}
