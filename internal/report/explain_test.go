package report

import "testing"

// TestExplain pins the reason Explain writes from each kind of fact
// (ADR 0075): the last stop leads, each fact is said once, one sentence
// each.
func TestExplain(t *testing.T) {
	for name, tc := range map[string]struct {
		p    PluginResult
		want string
	}{
		"ran": {PluginResult{Status: Ran}, ""},
		"ran, old data": {PluginResult{Status: Ran, Outcome: Outcome{Input: "The input note.", Notes: []string{"vulnerability data is 10 days old"}}},
			"vulnerability data is 10 days old"},
		"failed": {PluginResult{Status: Failed, Outcome: Outcome{Ended: "tool exited with code 2: boom"}}, "tool exited with code 2: boom"},
		"stopped, every step": {PluginResult{Status: TimedOut, Stop: StopTimeLimit, Findings: 1, Outcome: Outcome{
			Stops: []string{"stopped after 600 seconds, its time limit"}, Problems: []string{"count comments: denied", "1 file could not be read."},
			Input: "The input note.", Notes: []string{"vulnerability data is 10 days old"}}},
			"stopped after 600 seconds, its time limit; the 1 finding(s) reported before the stop are kept. count comments: denied. 1 file could not be read. The input note. vulnerability data is 10 days old"},
		"stop lost its report": {PluginResult{Status: Failed, Stop: StopMemoryKill, Outcome: Outcome{Stops: []string{"the kernel killed 1 process(es) of the tool"}, Lost: "parse: unexpected EOF"}},
			"the kernel killed 1 process(es) of the tool; no findings kept: parse: unexpected EOF"},
		"block after a stop": {PluginResult{Status: Failed, Stop: StopHostBlocked, Findings: 1, Outcome: Outcome{
			Stops: []string{"stopped after 600 seconds, its time limit", "stopped by SiegeKit: blocked"}, Dropped: 2, Problems: []string{"count comments: denied"}}},
			"stopped by SiegeKit: blocked; the tool was also cut short: stopped after 600 seconds, its time limit; 2 finding(s) read from answers like the block page dropped; the 1 finding(s) reported before the stop are kept. count comments: denied"},
		"block after a failure": {PluginResult{Status: Failed, Stop: StopHostBlocked, Outcome: Outcome{Ended: "the start page could not be fetched: timeout", Stops: []string{"stopped by SiegeKit: blocked"}}},
			"stopped by SiegeKit: blocked; before that: the start page could not be fetched: timeout"},
	} {
		tc.p.Explain()
		if tc.p.Reason != tc.want {
			t.Errorf("%s:\n got %q\nwant %q", name, tc.p.Reason, tc.want)
		}
	}
}
