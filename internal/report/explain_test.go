package report

import "testing"

// TestExplain pins the reason Done writes from each kind of fact (ADR
// 0075, ADR 0077): the last stop leads, each fact is said once, one
// sentence each.
func TestExplain(t *testing.T) {
	limit := stopped{StopTimeLimit, "stopped after 600 seconds, its time limit"}
	for name, tc := range map[string]struct {
		f      facts
		status Status
		want   string
	}{
		"ran": {facts{Ran: true}, Ran, ""},
		"ran, old data": {facts{Ran: true, InputNote: "The input note.", Notes: []string{"vulnerability data is 10 days old"}}, Ran,
			"vulnerability data is 10 days old"},
		"failed": {facts{Status: Failed, Ended: "tool exited with code 2: boom"}, Failed, "tool exited with code 2: boom"},
		"stopped, every step": {facts{Findings: 1, Stops: []stopped{limit}, Problems: []string{"count comments: denied", "1 file could not be read."},
			InputNote: "The input note.", Notes: []string{"vulnerability data is 10 days old"}}, TimedOut,
			"stopped after 600 seconds, its time limit; the 1 finding(s) reported before the stop are kept. count comments: denied. 1 file could not be read. The input note. vulnerability data is 10 days old"},
		"stop lost its report": {facts{Stops: []stopped{{StopMemoryKill, "the kernel killed 1 process(es) of the tool"}}, Lost: "parse: unexpected EOF"}, Failed,
			"the kernel killed 1 process(es) of the tool; no findings kept: parse: unexpected EOF"},
		"block after a stop": {facts{Findings: 1, Stops: []stopped{limit, {StopHostBlocked, "stopped by SiegeKit: blocked"}}, Dropped: 2, Problems: []string{"count comments: denied"}}, Failed,
			"stopped by SiegeKit: blocked; the tool was also cut short: stopped after 600 seconds, its time limit; 2 finding(s) read from answers like the block page dropped; the 1 finding(s) reported before the stop are kept. count comments: denied"},
		// #107: the check's own error is kept when a block follows it.
		"block after a failure": {facts{Status: Failed, Ended: "the start page could not be fetched: timeout", Stops: []stopped{{StopHostBlocked, "stopped by SiegeKit: blocked"}}}, Failed,
			"stopped by SiegeKit: blocked; before that: the start page could not be fetched: timeout"},
		"ran with a problem": {facts{Ran: true, Problems: []string{"1 file could not be read"}}, Failed, "1 file could not be read"},
		"no fact":            {facts{}, Failed, "SiegeKit bug: the check recorded no fact about how it ended"},
	} {
		p := (&Finish{f: tc.f}).Done()
		if p.Reason() != tc.want || p.Status() != tc.status {
			t.Errorf("%s:\n got %s %q\nwant %s %q", name, p.Status(), p.Reason(), tc.status, tc.want)
		}
	}
}
