package report

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
)

// Finish is the check finish (ADR 0077): the facts about how one check
// ended, for every kind of run (tool runs, SiegeKit's in-repo checks and
// its own URL checks). The code that runs a check adds facts as they
// happen; no caller writes or reads another fact's text. Done renders the
// check's report line from them once, and it is the only way a
// PluginResult's status fields are set.
type Finish struct {
	id, family, tool, version string
	f                         facts
}

// facts are a check's facts. The fields are exported only so that Hide
// reaches them by reflection; the type is not, so no other package can
// name or set them.
type facts struct {
	// An ending before or instead of a result: Skipped or Failed, its
	// cause and why. The last one added counts.
	Status Status
	Cause  Cause
	Ended  string
	// The check ran to its end and read its findings.
	Ran      bool
	Findings int    // findings kept
	Result   string // what the check saw when that is not a finding
	Stops    []stopped
	Lost     string // why a stopped run's findings could not be read
	Dropped  int    // findings dropped as read from a block page (ADR 0071)
	Problems []string
	// InputNote is a missing input's note (ADR 0066), said unless the run
	// ran to the end.
	InputNote string
	Notes     []string // said last: old data, a failed cleanup
	Input     string
	Requests  int
	Refused   int
	RefusedTo []string
	Gaps      []Gap
	GapCount  int
	// Candidates the check tested further and did not report (ADR 0090).
	Refuted           []Candidate
	RefutedCount      int
	Inconclusive      []Candidate
	InconclusiveCount int
	// Complete: the check compared what it was given with what it checked
	// and found nothing left out (ADR 0067).
	Complete      bool
	Failures      Failures
	Usage         *Usage
	Suppressed    int
	RepoSettings  []string
	IgnoreMarkers int
}

// stopped is one stop: its kind and why.
type stopped struct {
	Kind Stop
	Why  string
}

// NewFinish starts the finish of one check.
func NewFinish(id, family, tool, version string) *Finish {
	return &Finish{id: id, family: family, tool: tool, version: version}
}

// Rename gives the finish another check's identity, keeping every fact.
func (f *Finish) Rename(id, family string) { f.id, f.family = id, family }

// Unavailable records u: the check did not run, or failed before it
// started.
func (f *Finish) Unavailable(u Unavailable) {
	if u.stop != "" {
		f.Stop(u.stop, u.why)
		f.f.Status, f.f.Cause = "", u.cause
		return
	}
	f.f.Status, f.f.Cause, f.f.Ended = u.status, u.cause, u.why
}

// Skip records that the check did not run, for cause (ADR 0041).
func (f *Finish) Skip(cause Cause, why string) { f.Unavailable(Skip(cause, why)) }

// Fail records that the check failed before it had a result; cause may
// be "".
func (f *Finish) Fail(cause Cause, why string) { f.Unavailable(Fail(cause, why)) }

// Ran records that the check ran to its end and kept findings findings.
func (f *Finish) Ran(findings int) { f.f.Ran, f.f.Findings = true, findings }

// Stop records that the check was cut short (ADR 0067): it fails (times
// out for StopTimeLimit), and the last stop leads its reason. Stops
// compose (ADR 0075 item 4).
func (f *Finish) Stop(kind Stop, why string) {
	f.f.Stops = append(f.f.Stops, stopped{kind, why})
}

// Keep records how many findings a stopped check kept.
func (f *Finish) Keep(findings int) { f.f.Findings = findings }

// Lost records why a stopped check's findings could not be read.
func (f *Finish) Lost(why string) { f.f.Lost = why }

// Problem records what left a check's kept findings incomplete: a check
// that ran fails (exit code 4) and keeps its findings.
func (f *Finish) Problem(why string) { f.f.Problems = append(f.f.Problems, why) }

// InputNote records why an input the check can use is missing (ADR 0066);
// it is said unless the check ran.
func (f *Finish) InputNote(note string) { f.f.InputNote = note }

// Note records a fact said last, such as old data or a failed cleanup.
func (f *Finish) Note(note string) { f.f.Notes = append(f.f.Notes, note) }

// SetResult records what the check saw when that is not a finding.
func (f *Finish) SetResult(line string) { f.f.Result = line }

// SetInput records what the check tested from besides the target.
func (f *Finish) SetInput(text string) { f.f.Input = text }

// AddRequests counts n requests the target answered.
func (f *Finish) AddRequests(n int) { f.f.Requests += n }

// Refused records the requests SiegeKit's proxy refused (ADR 0018).
func (f *Finish) Refused(n int, to []string) {
	f.f.Refused, f.f.RefusedTo = n, slices.Clone(to)
}

// AddGap records g, listing it while fewer than MaxGaps are listed and
// no gap the same is: items whose names are the same (requests that differ
// only in their query, ADR 0087) are counted each and listed once.
func (f *Finish) AddGap(g Gap) { listOnce(&f.f.Gaps, &f.f.GapCount, g) }

// Refute records a candidate the check refuted for cause, at the request
// path p (named as URLGapPath names it), listed as AddGap lists gaps (ADR
// 0090), with the fingerprint its finding has or would have had, so a run
// comparison lists it as refuted, not fixed (ADR 0092).
func (f *Finish) Refute(cause RefuteCause, p, detail, fingerprint string) {
	listOnce(&f.f.Refuted, &f.f.RefutedCount, Candidate{Cause: string(cause), Path: URLGapPath(p), Detail: detail, Fingerprint: fingerprint})
}

// Inconclusive records a candidate that proved nothing either way, for
// blocker, at the request path p, as Refute records one (ADR 0090): a run
// comparison lists a finding of that fingerprint as not checked again.
func (f *Finish) Inconclusive(b findings.Blocker, p, detail, fingerprint string) {
	listOnce(&f.f.Inconclusive, &f.f.InconclusiveCount, Candidate{Cause: string(b), Path: URLGapPath(p), Detail: detail, Fingerprint: fingerprint})
}

// RefuteFinding records a wrapped tool's finding x that SiegeKit refuted
// for cause, at its URL's path, with its rule and fingerprint (ADR 0091).
// Every instance is counted; one with the same cause, path, detail, rule
// and fingerprint is listed once.
func (f *Finish) RefuteFinding(cause RefuteCause, x findings.Finding, detail string) {
	listOnce(&f.f.Refuted, &f.f.RefutedCount, Candidate{Cause: string(cause), Path: uriPath(x.Location.URI), Detail: detail, Rule: x.RuleID, Fingerprint: x.Fingerprint})
}

// uriPath is a finding's URI as URLPath names it, "/" when it cannot be
// read.
func uriPath(uri string) string {
	if u, err := url.Parse(uri); err == nil {
		return URLPath(u)
	}
	return "/"
}

// DropBlockPage records finding x, dropped as read from an answer like the
// host's block page (ADR 0071 F2): it is counted for the reason and
// refuted at its URL's path with its rule and fingerprint (ADR 0090, ADR
// 0092), so a run comparison does not list it as fixed.
func (f *Finish) DropBlockPage(x findings.Finding) {
	f.f.Dropped++
	f.RefuteFinding(RefutedBlockPage, x, x.RuleID)
}

// listOnce counts x and lists it while fewer than MaxGaps are listed and
// no item the same is (ADR 0087). Past MaxGaps, an item that stands for a
// finding is still listed when no listed item stands for the same one, so
// a run comparison sees every finding a check refuted or left untested
// and never calls it fixed (ADR 0092).
func listOnce[T interface {
	comparable
	standsFor() [2]string
}](list *[]T, n *int, x T) {
	*n++
	if slices.Contains(*list, x) {
		return
	}
	if k := x.standsFor(); len(*list) < MaxGaps || k[1] != "" && !slices.ContainsFunc(*list, func(y T) bool { return y.standsFor() == k }) {
		*list = append(*list, x)
	}
}

// AddGaps records gaps a check found apart from this finish: what
// --source could not show (ADR 0077 item 6), what a cap left out, and
// answers a check's session decided were too large (errkind.TooLarge from
// egress.Session.Send, ADR 0087). Its callers are in the outcome rule's
// reach as a gap sink's direct callers, but what they call is not
// followed: a gap from a request's failure goes through AddGap where the
// request's outcome is decided.
func (f *Finish) AddGaps(gs ...Gap) {
	for _, g := range gs {
		f.AddGap(g)
	}
}

// AddTally counts a target session's requests (plan 03b): those the
// target answered as requests, and those it failed (a 5xx answer or no
// answer, ADR 0076) as failures by kind. Others (refused before sending,
// or ended by SiegeKit) are neither.
func (f *Finish) AddTally(t errkind.Tally) {
	f.AddRequests(t.Answered())
	for o, n := range t {
		f.f.Failures.addN(errkind.Outcome(o), n)
	}
}

// AddFailures adds counts made elsewhere, such as by the egress proxy.
func (f *Finish) AddFailures(c Failures) {
	f.f.Failures.ServerErrors += c.ServerErrors
	f.f.Failures.Timeout += c.Timeout
	f.f.Failures.ConnRefused += c.ConnRefused
	f.f.Failures.Reset += c.Reset
	f.f.Failures.Other += c.Other
}

// MarkComplete records that the check compared what it was given with what
// it checked (ADR 0067).
func (f *Finish) MarkComplete() { f.f.Complete = true }

// Unproven clears Complete for a check (such as served-secrets, ADR 0087
// decision 4) that reopens a complete tool run over a partial input.
func (f *Finish) Unproven() { f.f.Complete = false }

// MapGaps replaces each recorded gap's path via fn, dropping gaps where fn
// returns false and deduplicating gaps that map to the same entry.
func (f *Finish) MapGaps(fn func(string) (string, bool)) {
	old := f.f.Gaps
	extra := max(0, f.f.GapCount-len(old))
	f.f.Gaps, f.f.GapCount = nil, 0
	for _, g := range old {
		if p, ok := fn(g.Path); ok {
			g.Path = p
			listOnce(&f.f.Gaps, &f.f.GapCount, g)
		}
	}
	if len(f.f.Gaps) > 0 {
		f.f.GapCount += extra
	}
}

// SetUsage records what the check's container used; nil for none.
func (f *Finish) SetUsage(u *Usage) {
	if u != nil {
		c := *u
		u = &c
	}
	f.f.Usage = u
}

// SetSuppressed records findings the tool reported as suppressed.
func (f *Finish) SetSuppressed(n int) { f.f.Suppressed = n }

// AddRepoSetting records a settings file of the repository the tool read.
func (f *Finish) AddRepoSetting(name string) {
	f.f.RepoSettings = append(f.f.RepoSettings, name)
}

// SetIgnoreMarkers records how many lines carry the tool's ignore comment.
func (f *Finish) SetIgnoreMarkers(n int) { f.f.IgnoreMarkers = n }

// Done renders the check's report line from its facts. The status is the
// last stop's (failed, or timed out for a time limit); otherwise the
// ending's (skipped or failed); otherwise ran, or failed when a problem
// left the kept findings incomplete. A finish with none of these is a bug
// in SiegeKit and is said as one, never as an empty status.
func (f *Finish) Done() PluginResult {
	o := f.f.clone()
	s := shown{
		Cause: o.Cause, Findings: o.Findings, Suppressed: o.Suppressed, RepoSettings: o.RepoSettings,
		IgnoreMarkers: o.IgnoreMarkers, Requests: o.Requests, Refused: o.Refused, RefusedTo: o.RefusedTo,
		Input: o.Input, Result: o.Result, Gaps: o.Gaps, GapCount: o.GapCount, Usage: o.Usage,
		Refuted: o.Refuted, RefutedCount: o.RefutedCount, Inconclusive: o.Inconclusive, InconclusiveCount: o.InconclusiveCount,
	}
	switch {
	case len(o.Stops) > 0:
		last := o.Stops[len(o.Stops)-1]
		s.Status, s.Stop = Failed, last.Kind
		if last.Kind == StopTimeLimit {
			s.Status = TimedOut
		}
	case o.Status != "":
		s.Status = o.Status
	case o.Ran && len(o.Problems) > 0:
		s.Status = Failed
	case o.Ran:
		s.Status = Ran
	default:
		s.Status, o.Ended = Failed, "SiegeKit bug: the check recorded no fact about how it ended"
	}
	if !o.Failures.Empty() {
		c := o.Failures
		s.Failures = &c
	}
	if s.Status == Ran {
		switch {
		case s.GapCount > 0:
			s.Completeness = WithGaps
		case o.Complete:
			s.Completeness = Complete
		default:
			s.Completeness = NotProven
		}
	}
	s.Reason = o.reason(s.Status, s.Findings)
	// The line and its facts share no memory, so Hide replaces each value
	// once (TestHideOnce).
	facts := f.f.clone()
	return PluginResult{ID: f.id, Family: f.family, Tool: f.tool, Version: f.version, s: s, f: &facts}
}

// reason is the check's reason: why the run ended, the last stop first,
// then what left it incomplete, then the notes, one sentence each (ADR
// 0075).
func (o facts) reason(status Status, findings int) string {
	head := o.Ended
	if n := len(o.Stops); n > 0 {
		head = o.Stops[n-1].Why
		for i := n - 2; i >= 0; i-- {
			head += "; the tool was also cut short: " + o.Stops[i].Why
		}
		if o.Ended != "" {
			head += "; before that: " + o.Ended
		}
	}
	if o.Dropped > 0 {
		head += fmt.Sprintf("; %d finding(s) read from answers like the block page dropped", o.Dropped)
	}
	if len(o.Stops) > 0 {
		switch {
		case o.Lost != "":
			head += "; no findings kept: " + o.Lost
		case findings > 0:
			head += fmt.Sprintf("; the %d finding(s) reported before the stop are kept", findings)
		}
	}
	parts := append([]string{head}, o.Problems...)
	if o.InputNote != "" && status != Ran {
		parts = append(parts, o.InputNote)
	}
	var said []string
	for _, s := range append(parts, o.Notes...) {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		// Each fact is its own sentence.
		if n := len(said); n > 0 && !strings.HasSuffix(said[n-1], ".") {
			said[n-1] += "."
		}
		said = append(said, s)
	}
	return strings.Join(said, " ")
}

// clone is o with no slice or pointer shared with o.
func (o facts) clone() facts {
	o.Stops, o.Problems, o.Notes = slices.Clone(o.Stops), slices.Clone(o.Problems), slices.Clone(o.Notes)
	o.RefusedTo, o.Gaps, o.RepoSettings = slices.Clone(o.RefusedTo), slices.Clone(o.Gaps), slices.Clone(o.RepoSettings)
	o.Refuted, o.Inconclusive = slices.Clone(o.Refuted), slices.Clone(o.Inconclusive)
	if o.Usage != nil {
		u := *o.Usage
		o.Usage = &u
	}
	return o
}

// Unavailable is a check that did not run, or failed before it started,
// with why (ADR 0016, ADR 0041). Finish.Unavailable records it.
type Unavailable struct {
	status Status
	cause  Cause
	why    string
	stop   Stop
}

// Skip is a check skipped for cause, explained by why.
func Skip(cause Cause, why string) Unavailable {
	return Unavailable{status: Skipped, cause: cause, why: why}
}

// Fail is a check that failed before it started; cause may be "".
func Fail(cause Cause, why string) Unavailable {
	return Unavailable{status: Failed, cause: cause, why: why}
}

// BlockedBefore is a check that failed before it started because the host
// stopped serving the app (ADR 0071).
func BlockedBefore(why string) Unavailable {
	return Unavailable{status: Failed, why: why, stop: StopHostBlocked}
}

// Failed is u failed, with the same cause and reason.
func (u Unavailable) Failed() Unavailable {
	u.status = Failed
	return u
}

// Status is the status u gives a check.
func (u Unavailable) Status() Status {
	if u.stop != "" {
		return Failed
	}
	return u.status
}

// Cause is u's cause, or "".
func (u Unavailable) Cause() Cause { return u.cause }

// Reason is why the check did not run.
func (u Unavailable) Reason() string { return u.why }

// Stop is why a check that failed before it started was cut short, or "".
func (u Unavailable) Stop() Stop { return u.stop }

// Result is u as the report line of a check that did not run.
func (u Unavailable) Result(id, family, tool, version string) PluginResult {
	f := NewFinish(id, family, tool, version)
	f.Unavailable(u)
	return f.Done()
}

// PluginResult is the coverage record for one check (ADR 0009 item 2): its
// report line. Only Finish.Done and a saved run's JSON set it (ADR 0077);
// outside this package it is read-only.
type PluginResult struct {
	ID      string
	Family  string
	Tool    string
	Version string
	s       shown
	f       *facts // the facts s was rendered from; nil when read from a saved run
}

// shown is a report line's fields, saved in report.json in this order.
type shown struct {
	Status Status `json:"status"`
	Reason string `json:"reason,omitempty"`
	// Cause is set on every skipped check, and on a check that failed
	// before it started when the cause is known (ADR 0041).
	Cause    Cause `json:"cause,omitempty"`
	Findings int   `json:"findings"`
	// What the scanned repository told the tool to ignore (owner decision,
	// 2026-11-19: obey it, but show it).
	Suppressed    int      `json:"suppressed,omitempty"`
	RepoSettings  []string `json:"repoSettings,omitempty"`
	IgnoreMarkers int      `json:"ignoreMarkers,omitempty"`
	// Requests the target answered through the egress proxy; requests and
	// connections the proxy refused, each named once and at most 20 (ADR
	// 0018, ADR 0023).
	Requests  int      `json:"requests,omitempty"`
	Refused   int      `json:"refused,omitempty"`
	RefusedTo []string `json:"refusedTo,omitempty"`
	// What the check tested from besides the target (ADR 0028).
	Input string `json:"input,omitempty"`
	// What the check saw when that is not a finding (ADR 0030).
	Result string `json:"result,omitempty"`
	// Why the check was cut short (ADR 0067).
	Stop Stop `json:"stop,omitempty"`
	// What the check could not read; at most MaxGaps are listed and
	// GapCount counts them all (ADR 0067).
	Gaps         []Gap        `json:"gaps,omitempty"`
	GapCount     int          `json:"gapCount,omitempty"`
	Completeness Completeness `json:"completeness,omitempty"`
	// Candidates the check tested further and did not report: refuted,
	// with a RefuteCause, or inconclusive, with a findings.Blocker; at
	// most MaxGaps of each are listed, and the counts count them all (ADR
	// 0090).
	Refuted           []Candidate `json:"refuted,omitempty"`
	RefutedCount      int         `json:"refutedCount,omitempty"`
	Inconclusive      []Candidate `json:"inconclusive,omitempty"`
	InconclusiveCount int         `json:"inconclusiveCount,omitempty"`
	Usage             *Usage      `json:"usage,omitempty"`
	// Failed requests by kind (ADR 0076).
	Failures *Failures `json:"failures,omitempty"`
}

// pluginJSON is a PluginResult as saved: the identity, then shown's fields.
type pluginJSON struct {
	ID      string `json:"id"`
	Family  string `json:"family"`
	Tool    string `json:"tool"`
	Version string `json:"version"`
	shown
}

// MarshalJSON writes p in report.json's format (schema version 1).
func (p PluginResult) MarshalJSON() ([]byte, error) {
	return json.Marshal(pluginJSON{p.ID, p.Family, p.Tool, p.Version, p.s})
}

// UnmarshalJSON reads a saved report line. It has no facts.
func (p *PluginResult) UnmarshalJSON(b []byte) error {
	var j pluginJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return err
	}
	*p = PluginResult{ID: j.ID, Family: j.Family, Tool: j.Tool, Version: j.Version, s: j.shown}
	return nil
}

// Reopen returns a finish holding the facts p was rendered from, to add to
// them; ok is false for a line read from a saved run.
func (p PluginResult) Reopen() (f *Finish, ok bool) {
	if p.f == nil {
		return nil, false
	}
	return &Finish{id: p.ID, family: p.Family, tool: p.Tool, version: p.Version, f: p.f.clone()}, true
}

// Status is the check's status.
func (p PluginResult) Status() Status { return p.s.Status }

// Reason explains the status.
func (p PluginResult) Reason() string { return p.s.Reason }

// Cause is why a skipped check did not run (ADR 0041), or "".
func (p PluginResult) Cause() Cause { return p.s.Cause }

// Findings is how many findings the check kept.
func (p PluginResult) Findings() int { return p.s.Findings }

// Suppressed counts findings the tool reported as suppressed by comments.
func (p PluginResult) Suppressed() int { return p.s.Suppressed }

// RepoSettings lists the repository's settings files the tool read.
func (p PluginResult) RepoSettings() []string { return slices.Clone(p.s.RepoSettings) }

// IgnoreMarkers counts lines carrying the tool's ignore comment.
func (p PluginResult) IgnoreMarkers() int { return p.s.IgnoreMarkers }

// Requests counts the requests the target answered.
func (p PluginResult) Requests() int { return p.s.Requests }

// Refused counts the requests SiegeKit refused.
func (p PluginResult) Refused() int { return p.s.Refused }

// RefusedTo names the refused requests, at most 20.
func (p PluginResult) RefusedTo() []string { return slices.Clone(p.s.RefusedTo) }

// Input is what the check tested from besides the target.
func (p PluginResult) Input() string { return p.s.Input }

// Result is what the check saw when that is not a finding.
func (p PluginResult) Result() string { return p.s.Result }

// Stop is why the check was cut short, or "".
func (p PluginResult) Stop() Stop { return p.s.Stop }

// Gaps lists what the check could not read, at most MaxGaps.
func (p PluginResult) Gaps() []Gap { return slices.Clone(p.s.Gaps) }

// GapCount counts what the check could not read.
func (p PluginResult) GapCount() int { return p.s.GapCount }

// Refuted lists the candidates the check refuted, at most MaxGaps.
func (p PluginResult) Refuted() []Candidate { return slices.Clone(p.s.Refuted) }

// RefutedCount counts the candidates the check refuted.
func (p PluginResult) RefutedCount() int { return p.s.RefutedCount }

// Inconclusive lists the candidates that proved nothing either way, at
// most MaxGaps.
func (p PluginResult) Inconclusive() []Candidate { return slices.Clone(p.s.Inconclusive) }

// InconclusiveCount counts the candidates that proved nothing either way.
func (p PluginResult) InconclusiveCount() int { return p.s.InconclusiveCount }

// CandidateNote says in one line how many candidates the check refuted
// and how many proved nothing either way, naming the first of those, the
// reads to check by hand, or "" (ADR 0090).
func (p PluginResult) CandidateNote() string {
	var parts []string
	if n := p.s.RefutedCount; n > 0 {
		parts = append(parts, fmt.Sprintf("%d refuted", n))
	}
	if n := p.s.InconclusiveCount; n > 0 {
		names := make([]string, len(p.s.Inconclusive))
		for i, c := range p.s.Inconclusive {
			names[i] = itemName(c.Path, c.Cause, c.Detail)
		}
		parts = append(parts, fmt.Sprintf("%d proved nothing either way, to check by hand: %s", n, firstNames(n, names)))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "; ") + fmt.Sprintf(" (report.json lists up to %d of each, each once, with its cause)", MaxGaps)
}

// itemName names a listed gap or candidate: its path, then its cause and
// any detail in brackets.
func itemName(path, cause, detail string) string {
	n := path + " (" + cause
	if detail != "" {
		n += ": " + detail
	}
	return n + ")"
}

// firstNames joins the first five of names, of n items in all.
func firstNames(n int, names []string) string {
	const show = 5
	s := strings.Join(names[:min(show, len(names))], ", ")
	if shown := min(show, len(names)); n > shown {
		s += fmt.Sprintf(" and %d more", n-shown)
	}
	return s
}

// Completeness is whether a check that ran showed it checked everything.
func (p PluginResult) Completeness() Completeness { return p.s.Completeness }

// Usage is what the check's container used, or nil.
func (p PluginResult) Usage() *Usage {
	if p.s.Usage == nil {
		return nil
	}
	u := *p.s.Usage
	return &u
}

// Failures counts the check's failed requests by kind, or nil.
func (p PluginResult) Failures() *Failures {
	if p.s.Failures == nil {
		return nil
	}
	c := *p.s.Failures
	return &c
}

// GapNote says in one line what the check could not read, or "".
func (p PluginResult) GapNote() string {
	if p.s.GapCount == 0 {
		return ""
	}
	names := make([]string, len(p.s.Gaps))
	for i, g := range p.s.Gaps {
		names[i] = itemName(g.Path, string(g.Cause), g.Detail)
	}
	s := fmt.Sprintf("%d not checked: %s", p.s.GapCount, firstNames(p.s.GapCount, names))
	if p.s.GapCount > min(5, len(names)) {
		s += fmt.Sprintf(" (report.json lists up to %d, each once)", MaxGaps)
	}
	return s
}

// IgnoreNote says in one line what the repository told the tool to ignore,
// or "" if nothing.
func (p PluginResult) IgnoreNote() string {
	var parts []string
	if p.s.Suppressed > 0 {
		parts = append(parts, fmt.Sprintf("%d finding(s) suppressed by comments in the code", p.s.Suppressed))
	}
	if len(p.s.RepoSettings) > 0 {
		parts = append(parts, "obeys the repository's "+strings.Join(p.s.RepoSettings, ", ")+", which can hide findings")
	}
	if p.s.IgnoreMarkers > 0 {
		parts = append(parts, fmt.Sprintf("%d line(s) carry an ignore comment", p.s.IgnoreMarkers))
	}
	return strings.Join(parts, "; ")
}
