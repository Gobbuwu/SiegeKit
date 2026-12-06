package report

import (
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/errkind"
)

// A 5xx is an answer: a run whose only failures are 5xx answers does not
// say its checks tested less (fresh review, PR #102: every Juice Shop scan
// said so), and requests with no answer do.
func TestFailureSentence(t *testing.T) {
	for name, c := range map[string]struct {
		f          []*Failures
		want, none string
	}{
		"only 5xx":  {[]*Failures{{ServerErrors: 550}, nil}, "550 request(s) in 1 check(s) got a server error (5xx) from the target or its backend.", "tested less"},
		"no answer": {[]*Failures{{Timeout: 2, Reset: 1}, {ConnRefused: 4}}, "7 request(s) got no answer in 2 check(s), so those checks tested less than they tried.", "5xx"},
		"both":      {[]*Failures{{ServerErrors: 3, Other: 1}}, "1 request(s) got no answer in 1 check(s), so those checks tested less than they tried. 3 request(s) in 1 check(s) got a server error (5xx) from the target or its backend.", ""},
		"none":      {[]*Failures{nil, {}}, "", "request(s)"},
	} {
		r := &Run{}
		for _, f := range c.f {
			r.Plugins = append(r.Plugins, PluginResult{s: shown{Status: Ran, Failures: f}})
		}
		got := r.failureSentence()
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
		if c.none != "" && strings.Contains(r.Headline(), c.none) {
			t.Errorf("%s: headline %q has %q", name, r.Headline(), c.none)
		}
	}
}

// Every outcome is counted as the outcome says: the target's failures by
// kind, nothing else.
func TestFailuresAddEveryOutcome(t *testing.T) {
	for o := errkind.Outcome(0); o < errkind.NumOutcomes; o++ {
		var f Failures
		f.Add(o)
		if (f.Requests() == 1) != o.TargetFailed() || (f.Unanswered() == 1) != o.Unanswered() || f.Requests() > 1 {
			t.Errorf("outcome %d: %+v", o, f)
		}
	}
}

// AddTally counts each outcome in its own field, and only the target's
// failures (fresh review round 8: dropping timeouts passed every test).
func TestAddTallyEveryOutcome(t *testing.T) {
	want := map[errkind.Outcome]Failures{
		errkind.ServerError: {ServerErrors: 2},
		errkind.Timeout:     {Timeout: 2},
		errkind.Refused:     {ConnRefused: 2},
		errkind.Reset:       {Reset: 2},
		errkind.NoAnswer:    {Other: 2},
	}
	for o := errkind.Outcome(0); o < errkind.NumOutcomes; o++ {
		f := NewFinish("a", "", "", "")
		f.Ran(0)
		var tl errkind.Tally
		tl[o] = 2
		f.AddTally(tl)
		r := f.Done()
		w, counted := want[o]
		switch {
		case !counted && r.Failures() != nil:
			t.Errorf("outcome %d counted: %+v", o, *r.Failures())
		case counted && (r.Failures() == nil || *r.Failures() != w):
			t.Errorf("outcome %d: %+v, want %+v", o, r.Failures(), w)
		}
		// Requests are the answers, whatever else the request came to.
		if wr := map[bool]int{true: 2}[o.Answer()]; r.Requests() != wr {
			t.Errorf("outcome %d: %d requests, want %d", o, r.Requests(), wr)
		}
	}
}
