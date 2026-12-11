// Package knownanswers compares a scan report with what each check is
// known to find on a fixture, and with the least work a complete run does
// (ADR 0039). A check that finds less, or does less, than its known answer
// fails, whatever the cause.
package knownanswers

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
)

// Match says how a check's findings are compared with its answer.
const (
	// Exact: the same findings, no more and no fewer. For checks whose tool,
	// rules and data are all pinned, so any difference has a cause to find.
	Exact = "exact"
	// Includes: at least these findings. For checks whose data is updated
	// at run time (trivy's advisories) or whose crawl varies (ZAP).
	Includes = "includes"
)

// Answers is the known answer of one fixture.
type Answers struct {
	Fixture  string           `json:"fixture"`
	Measured string           `json:"measured"` // where the answer was measured: runs, engines, date
	Checks   map[string]Check `json:"checks"`
	// NotMetYet lists issues the fixture really has that SiegeKit does not
	// find yet, each with the change that must find it. A run that finds
	// one fails until it is moved into its check's findings.
	NotMetYet []Gap `json:"notMetYet,omitempty"`
}

// Check is the known answer of one check on one fixture.
type Check struct {
	Status      string   `json:"status"`                // "ran", "skipped", or "failed" for a known incomplete run (ADR 0040)
	Reason      string   `json:"reason,omitempty"`      // text the plugin's reason must contain
	Cause       string   `json:"cause,omitempty"`       // a skipped check's cause, compared exactly (ADR 0041)
	Match       string   `json:"match,omitempty"`       // Exact or Includes; "" when the check finds nothing to compare
	Findings    []string `json:"findings,omitempty"`    // keys, see Key
	Count       int      `json:"count,omitempty"`       // Exact: the plugin's own finding count (two findings can share a key)
	MinRequests int      `json:"minRequests,omitempty"` // URL checks: requests a complete run sends at least
	Why         string   `json:"why,omitempty"`         // how the answer was set, when not obvious
	// ByRule compares rule IDs instead of keys: Findings lists the rules
	// that must be reported at least once. For crawlers, whose pages vary
	// from run to run while the rules they report do not.
	ByRule bool `json:"byRule,omitempty"`
	// Unstable lists findings that came and went between identical runs,
	// with the cause in Why. They are neither required nor new, and each
	// run prints them: an unexplained difference is a finding to fix
	// (ADR 0038), not a pass.
	Unstable []string `json:"unstable,omitempty"`
	// ByEngine replaces this answer on one engine, for a difference between
	// engines that is explained in Why. An unexplained one is a finding
	// (ADR 0038), not an override.
	ByEngine map[string]Check `json:"byEngine,omitempty"`
	// Verdicts gives the verdict of each finding of one of SiegeKit's own
	// checks, by key (ADR 0089): "confirmed" or "check-by-hand". A finding
	// with another verdict, or none listed, fails, so a check that stops
	// deciding what it decided before is caught. A tool's finding is
	// "tool" unless listed: SiegeKit's re-check confirms some (ADR 0091).
	Verdicts map[string]string `json:"verdicts,omitempty"`
	// RefutedFindings are a tool's findings, by key, that SiegeKit's
	// re-check refutes (ADR 0091): each must be among the check's refuted
	// entries and not among its findings, so a known false positive that
	// comes back fails.
	RefutedFindings []string `json:"refutedFindings,omitempty"`
	// Refuted and Inconclusive, when set, are how many candidates the
	// check refuted and how many proved nothing either way (ADR 0090),
	// compared exactly, so a check that starts dropping a candidate it
	// listed before, or deciding one it could not, fails.
	Refuted      *int `json:"refuted,omitempty"`
	Inconclusive *int `json:"inconclusive,omitempty"`
	// UnstableRefuted lists timing-sensitive refuted candidates (e.g.
	// ZAP 10104 on Gitea's footer.tmpl) that may or may not be raised on
	// every run (ADR 0093): they are not required in RefutedFindings,
	// fail only if they leak back into Findings, and require Why.
	UnstableRefuted []string `json:"unstableRefuted,omitempty"`
	// MinRefuted is the minimum number of candidates a complete run must
	// refute (ADR 0093).
	MinRefuted int `json:"minRefuted,omitempty"`
}

// Gap is an issue the fixture has and SiegeKit does not find yet.
type Gap struct {
	Check     string `json:"check"`
	Finding   string `json:"finding"`   // key, see Key
	Needs     string `json:"needs"`     // the change that must find it
	Confirmed string `json:"confirmed"` // how the issue was confirmed to be real
}

// Load reads and checks an answer file.
func Load(path string) (*Answers, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- a path from CI's own workflow
	if err != nil {
		return nil, err
	}
	var a Answers
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := a.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &a, nil
}

func (a *Answers) validate() error {
	if a.Fixture == "" || a.Measured == "" || len(a.Checks) == 0 {
		return fmt.Errorf("fixture, measured and checks are required")
	}
	for _, id := range slices.Sorted(maps.Keys(a.Checks)) { // the same error each run
		c := a.Checks[id]
		if err := c.validate(); err != nil {
			return fmt.Errorf("check %s: %w", id, err)
		}
		for _, eng := range slices.Sorted(maps.Keys(c.ByEngine)) {
			o := c.ByEngine[eng]
			if eng != "podman" && eng != "docker" {
				return fmt.Errorf("check %s: unknown engine %q", id, eng)
			}
			if c.Why == "" {
				return fmt.Errorf("check %s: byEngine needs a why", id)
			}
			if len(o.ByEngine) > 0 {
				return fmt.Errorf("check %s: nested byEngine", id)
			}
			if err := o.validate(); err != nil {
				return fmt.Errorf("check %s on %s: %w", id, eng, err)
			}
		}
	}
	for _, g := range a.NotMetYet {
		if _, ok := a.Checks[g.Check]; !ok || g.Finding == "" || g.Needs == "" || g.Confirmed == "" {
			return fmt.Errorf("not-met-yet entry %+v: needs a known check, a finding, what it needs and how it was confirmed", g)
		}
	}
	return nil
}

func (c Check) validate() error {
	switch c.Status {
	case string(report.Ran), string(report.Skipped):
	case string(report.Failed):
		// A check that did part of its work and says what it left out
		// (ADR 0040): its findings are still compared, and the reason must
		// name what was left out.
		if c.Reason == "" || c.Why == "" {
			return fmt.Errorf("a failed check needs the reason it gives and a why")
		}
	default:
		return fmt.Errorf("status %q", c.Status)
	}
	switch c.Match {
	case Exact, Includes:
	case "":
		if len(c.Findings) > 0 {
			return fmt.Errorf("findings need a match")
		}
	default:
		return fmt.Errorf("match %q", c.Match)
	}
	if c.Count > 0 && (c.Match != Exact || len(c.Unstable) > 0 || c.ByRule) {
		return fmt.Errorf("count needs match exact, by key, with no unstable findings")
	}
	if (c.ByRule || len(c.Unstable) > 0 || len(c.UnstableRefuted) > 0) && c.Why == "" {
		return fmt.Errorf("byRule, unstable and unstableRefuted need a why")
	}
	for _, k := range c.Unstable {
		if slices.Contains(c.Findings, k) {
			return fmt.Errorf("%q is both required and unstable", k)
		}
	}
	for _, n := range []*int{c.Refuted, c.Inconclusive} {
		if n != nil && *n < 0 {
			return fmt.Errorf("a negative refuted or inconclusive count")
		}
	}
	if c.MinRefuted < 0 {
		return fmt.Errorf("a negative minRefuted count")
	}
	if c.Refuted != nil && c.MinRefuted > *c.Refuted {
		return fmt.Errorf("minRefuted %d exceeds refuted %d", c.MinRefuted, *c.Refuted)
	}
	seenUnstableRefuted := make(map[string]bool, len(c.UnstableRefuted))
	for _, k := range c.UnstableRefuted {
		r, p := splitKey(k)
		if r == "" || p == "" {
			return fmt.Errorf("unstableRefuted entry %q: want \"rule path\"", k)
		}
		if seenUnstableRefuted[k] {
			return fmt.Errorf("duplicate unstableRefuted %q", k)
		}
		seenUnstableRefuted[k] = true
		if slices.Contains(c.RefutedFindings, k) || slices.Contains(c.Findings, k) || slices.Contains(c.Unstable, k) {
			return fmt.Errorf("%q is listed in both unstableRefuted and another list", k)
		}
	}
	if len(c.Verdicts) > 0 && c.ByRule {
		return fmt.Errorf("verdicts are given by key, so not with byRule")
	}
	for _, k := range slices.Sorted(maps.Keys(c.Verdicts)) {
		if v := findings.Verdict(c.Verdicts[k]); v != findings.Confirmed && v != findings.CheckByHand {
			return fmt.Errorf("verdict %q of %q: want confirmed or check-by-hand", v, k)
		}
		if !slices.Contains(c.Findings, k) && !slices.Contains(c.Unstable, k) {
			return fmt.Errorf("verdict of %q, which is not one of the findings", k)
		}
	}
	if c.Status == string(report.Skipped) && (c.Match != "" || c.MinRequests > 0 || len(c.UnstableRefuted) > 0 || c.MinRefuted > 0 || c.Reason == "" || !report.Cause(c.Cause).Valid()) {
		return fmt.Errorf("a skipped check has a reason, a valid cause and no findings or requests")
	}
	if c.Status != string(report.Skipped) && c.Cause != "" {
		return fmt.Errorf("only a skipped check has a cause in its answer")
	}
	return nil
}

// Key names a finding for comparison: "RULE URI:LINE" for a file, or
// "RULE PATH" for a URL (the host and port belong to the run, and query
// values can vary).
func Key(rule, uri string, line int) string {
	if u, err := url.Parse(uri); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
		p := u.EscapedPath()
		if p == "" {
			p = "/"
		}
		return rule + " " + p
	}
	if line > 0 {
		return rule + " " + uri + ":" + strconv.Itoa(line)
	}
	return rule + " " + uri
}

// Observed is what a report shows for one check.
type Observed struct {
	Status   string
	Reason   string
	Cause    string
	Requests int
	Count    int      // the plugin's own finding count
	Findings []string // sorted, unique keys
	// Aliases maps a finding's key to its keys under the other IDs the
	// tool gives the same advisory (ADR 0083), at the same place.
	Aliases map[string][]string
	// Own is set for one of SiegeKit's own checks; Verdicts then gives each
	// finding's verdict by key (ADR 0089).
	Own      bool
	Verdicts map[string]string
	// Candidates the check refuted and that proved nothing either way
	// (ADR 0090).
	Refuted, Inconclusive int
	// RefutedFindings are the keys of the tool findings SiegeKit refuted
	// that the report lists (ADR 0091), sorted and unique.
	RefutedFindings []string
}

// Observe collects each check's results from r.
func Observe(r *report.Run) map[string]Observed {
	keys := map[string]map[string]bool{}
	aliases := map[string]map[string][]string{}
	verdicts := map[string]map[string]string{}
	for _, f := range r.Findings {
		for _, s := range f.Sources {
			if keys[s.Plugin] == nil {
				keys[s.Plugin], aliases[s.Plugin], verdicts[s.Plugin] = map[string]bool{}, map[string][]string{}, map[string]string{}
			}
			k := Key(s.RuleID, f.Location.URI, f.Location.StartLine)
			keys[s.Plugin][k] = true
			// Each source's own verdict (Dedupe sets it); a finding not
			// merged by Dedupe has only its own. Two findings can share a
			// key: the weaker verdict is kept, so a key never shows a
			// decision one of them lacks.
			sv := cmp.Or(s.Verdict, f.Verdict)
			if v, ok := verdicts[s.Plugin][k]; !ok || sv.Rank() < findings.Verdict(v).Rank() {
				verdicts[s.Plugin][k] = string(sv)
			}
			if s.RuleID != f.RuleID {
				continue // the aliases are those of the finding's own ID
			}
			_, place := splitKey(k)
			for _, a := range f.Aliases {
				aliases[s.Plugin][k] = append(aliases[s.Plugin][k], a+" "+place)
			}
		}
	}
	out := map[string]Observed{}
	for _, p := range r.Plugins {
		o := Observed{Status: string(p.Status()), Reason: p.Reason(), Cause: string(p.Cause()), Requests: p.Requests(), Count: p.Findings(), Aliases: aliases[p.ID],
			Own: p.Tool == "siegekit", Verdicts: verdicts[p.ID], Refuted: p.RefutedCount(), Inconclusive: p.InconclusiveCount()}
		for k, as := range o.Aliases { // two findings can share a key
			slices.Sort(as)
			o.Aliases[k] = slices.Compact(as)
		}
		for k := range keys[p.ID] {
			o.Findings = append(o.Findings, k)
		}
		sort.Strings(o.Findings)
		for _, c := range p.Refuted() {
			if c.Rule != "" {
				o.RefutedFindings = append(o.RefutedFindings, Key(c.Rule, c.Path, 0))
			}
		}
		slices.Sort(o.RefutedFindings)
		o.RefutedFindings = slices.Compact(o.RefutedFindings)
		out[p.ID] = o
	}
	return out
}

// Result of comparing a report with its answers.
type Result struct {
	Failures  []string // each fails the run
	NotMetYet []string // printed every run
	Unstable  []string // printed every run
}

// over80Pct reports whether peak exceeds 80% of limit (5*peak > 4*limit)
// without int64 overflow when limit > 0 (ADR 0067 decision 5).
func over80Pct(peak, limit int64) bool {
	if limit <= 0 || peak <= 0 {
		return false
	}
	if peak > limit {
		return true
	}
	maxAllowed := (limit/5)*4 + ((limit%5)*4)/5
	return peak > maxAllowed
}

// Compare checks the report r, from a run on engine, against a.
func Compare(a *Answers, r *report.Run, engine string) Result {
	var res Result
	// Every finding's verdict is whole: set, and a blocker and step only
	// with check-by-hand (ADR 0089).
	for i := range r.Findings {
		if err := r.Findings[i].VerdictErr(); err != nil {
			res.Failures = append(res.Failures, err.Error())
		}
	}
	// A gate fails when any check's program memory or process peak exceeds
	// 80% of its limit (ADR 0067 decision 5).
	for _, p := range r.Plugins {
		u := p.Usage()
		if u == nil {
			continue
		}
		if over80Pct(u.MemoryPeak, u.MemoryLimit) {
			res.Failures = append(res.Failures, fmt.Sprintf("%s: program memory peak %d B exceeds 80%% of %d B limit (ADR 0067)", p.ID, u.MemoryPeak, u.MemoryLimit))
		}
		if over80Pct(u.ProcessPeak, u.ProcessLimit) {
			res.Failures = append(res.Failures, fmt.Sprintf("%s: process peak %d exceeds 80%% of %d limit (ADR 0067)", p.ID, u.ProcessPeak, u.ProcessLimit))
		}
	}
	obs := Observe(r)
	ids := make([]string, 0, len(obs))
	for id := range obs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if _, ok := a.Checks[id]; !ok {
			res.Failures = append(res.Failures, fmt.Sprintf("%s: no known answer for this check on %s", id, a.Fixture))
		}
	}
	ids = ids[:0]
	for id := range a.Checks {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		want := a.Checks[id]
		if o, ok := want.ByEngine[engine]; ok {
			if o.Verdicts == nil {
				o.Verdicts = want.Verdicts // verdicts do not depend on the engine unless the override says so
			}
			o.Refuted, o.Inconclusive = cmp.Or(o.Refuted, want.Refuted), cmp.Or(o.Inconclusive, want.Inconclusive) // nor do the counts
			if o.RefutedFindings == nil {
				o.RefutedFindings = want.RefutedFindings // nor what the re-check refutes (ADR 0091)
			}
			if o.UnstableRefuted == nil {
				o.UnstableRefuted = want.UnstableRefuted // nor timing-sensitive refuted candidates (ADR 0093)
			}
			o.MinRefuted = cmp.Or(o.MinRefuted, want.MinRefuted)
			o.Why = cmp.Or(o.Why, want.Why)
			want = o
		}
		got, ok := obs[id]
		if !ok {
			res.Failures = append(res.Failures, fmt.Sprintf("%s: not in the report", id))
			continue
		}
		res.Failures = append(res.Failures, compareCheck(id, want, got)...)
		if len(want.Unstable) > 0 {
			res.Unstable = append(res.Unstable, fmt.Sprintf("%s: %d findings vary between identical runs, not compared (%s): %s", id, len(want.Unstable), want.Why, strings.Join(want.Unstable, ", ")))
		}
		if len(want.UnstableRefuted) > 0 {
			res.Unstable = append(res.Unstable, fmt.Sprintf("%s: %d timing-sensitive refuted candidates vary between runs, not required in refutedFindings (%s): %s", id, len(want.UnstableRefuted), want.Why, strings.Join(want.UnstableRefuted, ", ")))
		}
	}
	found := map[string]map[string]bool{}
	for _, g := range a.NotMetYet {
		if found[g.Check] == nil {
			found[g.Check] = names(obs[g.Check].groups(false))
		}
		if found[g.Check][g.Finding] {
			res.Failures = append(res.Failures, fmt.Sprintf("%s: now finds %q, listed as not met yet (%s): move it into the check's findings", g.Check, g.Finding, g.Needs))
			continue
		}
		res.NotMetYet = append(res.NotMetYet, fmt.Sprintf("%s: %s (needs %s)", g.Check, g.Finding, g.Needs))
	}
	return res
}

func compareCheck(id string, want Check, got Observed) []string {
	var fails []string
	if got.Status != want.Status {
		fails = append(fails, fmt.Sprintf("%s: %s %s, known answer is %s", id, got.Status, got.Reason, want.Status))
		return fails
	}
	if !strings.Contains(got.Reason, want.Reason) {
		fails = append(fails, fmt.Sprintf("%s: reason %q, known answer contains %q", id, got.Reason, want.Reason))
	}
	if want.Status == string(report.Skipped) && got.Cause != want.Cause {
		fails = append(fails, fmt.Sprintf("%s: cause %q, known answer is %q", id, got.Cause, want.Cause))
	}
	for _, c := range []struct {
		what string
		want *int
		got  int
	}{{"refuted", want.Refuted, got.Refuted}, {"inconclusive", want.Inconclusive, got.Inconclusive}} {
		if c.want != nil && *c.want != c.got {
			fails = append(fails, fmt.Sprintf("%s: %d %s candidate(s), known answer is %d (ADR 0090)", id, c.got, c.what, *c.want))
		}
	}
	for _, k := range want.RefutedFindings {
		switch {
		case slices.Contains(got.Findings, k):
			fails = append(fails, fmt.Sprintf("%s: %s is a finding again, known answer is refuted (ADR 0091)", id, k))
		case !slices.Contains(got.RefutedFindings, k):
			fails = append(fails, fmt.Sprintf("%s: %s is not among the refuted findings, known answer is refuted (ADR 0091)", id, k))
		}
	}
	for _, k := range want.UnstableRefuted {
		if slices.Contains(got.Findings, k) {
			fails = append(fails, fmt.Sprintf("%s: %s is a finding again, known answer is unstable-refuted (ADR 0093)", id, k))
		}
	}
	if want.MinRefuted > 0 && got.Refuted < want.MinRefuted {
		fails = append(fails, fmt.Sprintf("%s: %d refuted candidate(s), a complete run refutes at least %d", id, got.Refuted, want.MinRefuted))
	}
	if got.Requests < want.MinRequests {
		fails = append(fails, fmt.Sprintf("%s: sent %d requests, a complete run sends at least %d", id, got.Requests, want.MinRequests))
	}
	// A finding is met under its own ID or any of its aliases (ADR 0083).
	groups := got.groups(want.ByRule)
	have := names(groups)
	wanted := map[string]bool{}
	for _, k := range slices.Concat(want.Findings, want.Unstable) {
		wanted[k] = true
	}
	// unknown are the run's findings that no ID of the answer names;
	// atPlace names them by place, for the line of a missed answer.
	var unknown [][]string
	atPlace := map[string][]string{}
	for _, g := range groups {
		if slices.ContainsFunc(g, func(k string) bool { return wanted[k] }) {
			continue
		}
		unknown = append(unknown, g)
		if _, place := splitKey(g[0]); place != "" { // a byRule key has no place
			atPlace[place] = append(atPlace[place], strings.Join(rules(g), " or "))
		}
	}
	if want.Count > 0 && got.Count != want.Count {
		fails = append(fails, fmt.Sprintf("%s: %d findings, known answer is %d", id, got.Count, want.Count))
	}
	for _, k := range want.Findings {
		if !have[k] {
			_, place := splitKey(k)
			at := ""
			if ids := atPlace[place]; len(ids) > 0 {
				// The advisory may now go by an ID the answer does not
				// know (a CVE dropped from it, ADR 0083).
				at = "; at the same place the run reports " + strings.Join(ids, ", ")
			}
			fails = append(fails, fmt.Sprintf("%s: missed %s%s", id, k, at))
		}
	}
	if want.Match == Exact || want.Match == "" {
		for _, g := range unknown {
			fails = append(fails, fmt.Sprintf("%s: new finding %s, not in the known answer", id, g[0]))
		}
	}
	// Each finding of an own check keeps the verdict it is known to get
	// (ADR 0089); a tool's findings are always the tool's claim.
	if !want.ByRule {
		for _, k := range got.Findings {
			v, w := got.Verdicts[k], cmp.Or(want.Verdicts[k], "tool")
			if got.Own {
				w = want.Verdicts[k]
			}
			// Unstable findings are not compared (ADR 0039), nor is their
			// verdict.
			if slices.Contains(want.Findings, k) && v != w {
				fails = append(fails, fmt.Sprintf("%s: %s is %q, known answer is %q", id, k, v, w))
			}
		}
	}
	return fails
}

// groups returns each finding of o as its key followed by its alias keys,
// sorted by key. byRule keeps only the rule IDs, one group per rule.
func (o Observed) groups(byRule bool) [][]string {
	var out [][]string
	at := map[string]int{}
	for _, k := range o.Findings {
		g := append([]string{k}, o.Aliases[k]...)
		if !byRule {
			out = append(out, g)
			continue
		}
		rule, _ := splitKey(k)
		i, ok := at[rule]
		if !ok {
			i = len(out)
			at[rule] = i
			out = append(out, []string{rule})
		}
		for _, a := range g[1:] {
			if r, _ := splitKey(a); !slices.Contains(out[i], r) {
				out[i] = append(out[i], r)
			}
		}
	}
	return out
}

// names is the set of every key in groups.
func names(groups [][]string) map[string]bool {
	out := map[string]bool{}
	for _, g := range groups {
		for _, k := range g {
			out[k] = true
		}
	}
	return out
}

// splitKey is Key taken apart: the rule and its place ("" for a byRule
// key, which is a rule alone).
func splitKey(k string) (rule, place string) {
	rule, place, _ = strings.Cut(k, " ")
	return rule, place
}

// rules returns the sorted, unique rule IDs of keys.
func rules(keys []string) []string {
	var out []string
	for _, k := range keys {
		if r, _ := splitKey(k); !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	sort.Strings(out)
	return out
}

// AnswerFrom writes what r shows as an answer file, for a person to review
// when a pin changes and the answer must be measured again.
func AnswerFrom(fixture, measured string, r *report.Run, old *Answers) *Answers {
	a := &Answers{Fixture: fixture, Measured: measured, Checks: map[string]Check{}}
	if old != nil {
		a.NotMetYet = old.NotMetYet
	}
	for id, o := range Observe(r) {
		c := Check{Status: o.Status, Findings: o.Findings}
		if o.Status == string(report.Skipped) || o.Status == string(report.Failed) {
			c.Reason = o.Reason
		}
		if o.Status == string(report.Failed) {
			// To be reviewed: a failed check is only a known answer with
			// a why (ADR 0040), which Load requires.
			c.Why = "failed in the measured runs: " + o.Reason
		}
		if len(o.Findings) > 0 {
			c.Match, c.Count = Exact, o.Count
		}
		if o.Own && len(o.Verdicts) > 0 {
			c.Verdicts = o.Verdicts
		}
		if !o.Own {
			// A tool's findings are listed only when SiegeKit's re-check
			// confirmed them (ADR 0091).
			for k, v := range o.Verdicts {
				if v != string(findings.Tool) {
					if c.Verdicts == nil {
						c.Verdicts = map[string]string{}
					}
					c.Verdicts[k] = v
				}
			}
		}
		c.RefutedFindings = o.RefutedFindings
		// A count is written when not zero, or when the old answer set it.
		prev, hasPrev := Check{}, false
		if old != nil {
			prev, hasPrev = old.Checks[id]
		}
		if o.Refuted > 0 || hasPrev && prev.Refuted != nil {
			c.Refuted = &o.Refuted
		}
		if o.Inconclusive > 0 || hasPrev && prev.Inconclusive != nil {
			c.Inconclusive = &o.Inconclusive
		}
		if old != nil {
			if prev, ok := old.Checks[id]; ok {
				if prev.Why != "" {
					c.Why = prev.Why
				}
				c.ByEngine, c.ByRule, c.Unstable = prev.ByEngine, prev.ByRule, prev.Unstable
				c.UnstableRefuted, c.MinRefuted = prev.UnstableRefuted, prev.MinRefuted
				if c.ByRule {
					c.Findings, c.Verdicts = rules(c.Findings), nil
				}
				c.Findings = slices.DeleteFunc(c.Findings, func(k string) bool { return slices.Contains(c.Unstable, k) })
				c.RefutedFindings = slices.DeleteFunc(c.RefutedFindings, func(k string) bool { return slices.Contains(c.UnstableRefuted, k) })
				if prev.Reason != "" && strings.Contains(o.Reason, prev.Reason) {
					c.Reason = prev.Reason
				}
				if prev.Match != "" && len(o.Findings) > 0 {
					c.Match = prev.Match
				}
				if c.Match != Exact || c.ByRule || len(c.Unstable) > 0 {
					c.Count = 0
				}
				c.MinRequests = prev.MinRequests
			}
		}
		if c.Status == string(report.Skipped) {
			c.Match, c.Findings, c.MinRequests, c.Cause = "", nil, 0, o.Cause
			c.UnstableRefuted, c.MinRefuted = nil, 0
		}
		a.Checks[id] = c
	}
	return a
}

// EngineOf names the container engine a report's answers hold for (ADR
// 0038). A run whose checks were all SiegeKit's own, in-process checks
// started no container, so it has no engine and holds for every engine:
// "" (a byEngine answer never applies). Any other run without an engine
// is refused, since its answers cannot be compared (ADR 0054).
func EngineOf(r *report.Run) (string, error) {
	if r.Environment != nil && r.Environment.Engine != nil {
		return r.Environment.Engine.Name, nil
	}
	if len(r.Plugins) == 0 {
		return "", errors.New("the report names no container engine and no check, so its answers cannot be compared (ADR 0038)")
	}
	for _, p := range r.Plugins {
		if p.Tool != "siegekit" {
			return "", fmt.Errorf("the report names no container engine but %s ran with %s, so its answers cannot be compared (ADR 0038)", p.ID, p.Tool)
		}
	}
	return "", nil
}
