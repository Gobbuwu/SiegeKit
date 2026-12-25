// Package report builds SiegeKit's run reports (ADR 0007, ADR 0009).
//
// Wording rule (ADR 0009): a report never says "secure", "safe" or "passed".
// The strongest summary is "No issues found by the N checks that ran."
package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
)

// Status of one plugin in a run.
type Status string

// Plugin statuses.
const (
	Ran      Status = "ran"
	Skipped  Status = "skipped"
	Failed   Status = "failed"
	TimedOut Status = "timed-out"
)

// Cause says, as a fixed word, why a check did not run (ADR 0041). Code,
// CI and AI agents decide on the cause; Reason is the explanation for
// people and can be reworded.
type Cause string

// Causes of a check that did not run. Every skipped check has one; a check
// that failed before it started can have one too.
const (
	// The container engine, an image, a file or data is not installed, or
	// could not be installed.
	CauseMissingDependency Cause = "missing-dependency"
	// The person said no to installing a dependency.
	CauseDeclined Cause = "declined"
	// The target has nothing the check reads: no files of its kind, or no
	// git history.
	CauseNoFiles Cause = "no-files"
	// The check does not run in this target mode: local-only checks on
	// deployed targets, or checks that can change data.
	CauseTargetMode Cause = "deployed-or-local-only"
	// The chosen --profile leaves the check out.
	CauseProfile Cause = "profile"
	// The check needs an input that was not given or not found: a login,
	// a URL, a HAR file, a backend URL, an OpenAPI spec.
	CauseNoInput Cause = "no-input"
	// The check needs a person's confirmation, which was not given.
	CauseNotConfirmed Cause = "not-confirmed"
	// The check does not run on this operating system or architecture.
	CausePlatform Cause = "platform"
	// The plugin's kind does not fit this kind of target (a passive plugin
	// on a URL); a bug in how plugins were selected.
	CauseUnsupported Cause = "unsupported"
)

// Causes lists every cause, in the order documented in docs/agents.md.
var Causes = []Cause{CauseMissingDependency, CauseDeclined, CauseNoFiles, CauseTargetMode, CauseProfile, CauseNoInput, CauseNotConfirmed, CausePlatform, CauseUnsupported}

// Valid reports whether c is one of Causes.
func (c Cause) Valid() bool {
	for _, k := range Causes {
		if c == k {
			return true
		}
	}
	return false
}

// MissingDependency reports whether c means a dependency is missing or was
// declined: the skips --require-all counts (ADR 0016, ADR 0041).
func (c Cause) MissingDependency() bool {
	return c == CauseMissingDependency || c == CauseDeclined
}

// Stop is why a check was cut short (ADR 0067).
type Stop string

// Run stops. A stopped check fails the run with exit code 4.
const (
	StopTimeLimit      Stop = "time-limit"
	StopMemoryKill     Stop = "memory-kill"
	StopProcessLimit   Stop = "process-limit"
	StopKilled         Stop = "killed"
	StopOutputLimit    Stop = "output-limit"
	StopCountersUnread Stop = "counters-unread"
	StopTargetStopped  Stop = "target-stopped" // SiegeKit's proxy (or the tool) stopped the run: the target kept failing
	StopFileLimit      Stop = "file-limit"     // the tree has more files than a check reads
	// StopToolLimit: the tool itself hit an internal cap or stopped before
	// finishing its planned work (ADR 0067, ADR 0102).
	StopToolLimit Stop = "tool-limit"
	// StopHostBlocked: the host stopped serving the app partway through
	// and answered with its own page, such as a security checkpoint
	// (ADR 0071). Findings read from answers like that page are dropped.
	StopHostBlocked Stop = "host-blocked"
)

// Stops lists every stop value, for documentation and tests.
var Stops = []Stop{
	StopTimeLimit, StopMemoryKill, StopProcessLimit, StopKilled,
	StopOutputLimit, StopCountersUnread, StopTargetStopped,
	StopFileLimit, StopToolLimit, StopHostBlocked,
}

// Completeness says whether a check that ran showed it checked everything
// it was given (ADR 0067, decision 1).
type Completeness string

const (
	// Complete: the check compared what it was given with what it checked
	// and found nothing left out.
	Complete Completeness = "complete"
	// WithGaps: the check named what it could not read in Gaps.
	WithGaps Completeness = "gaps"
	// NotProven: the tool leaves no signal to compare, so the check cannot
	// show it read everything.
	NotProven Completeness = "not-proven"
)

// CompletenessValues lists every completeness value, for documentation and tests.
var CompletenessValues = []Completeness{Complete, WithGaps, NotProven}

// GapCause says, as a fixed word, why something was not checked.
type GapCause string

// Gap causes.
const (
	GapTooLarge  GapCause = "too-large"  // a file, answer or link over the size a check reads
	GapTooDeep   GapCause = "too-deep"   // a folder or archive deeper than a check descends
	GapNotParsed GapCause = "not-parsed" // the tool could not parse the file
	GapOverLimit GapCause = "over-limit" // more items than the check takes
	GapNoAnswer  GapCause = "no-answer"  // a request for it got no usable answer
	// GapBinary: a binary file (including unsupported archive types such as
	// .tgz) skipped by a text or secret scanner (ADR 0067, ADR 0102).
	GapBinary GapCause = "binary"
	// GapSymlink: a symbolic link skipped because link-following is disabled
	// (ADR 0067, ADR 0102).
	GapSymlink GapCause = "symlink"
	// GapObjectGone: a write replay not sent because account A's page no
	// longer shows the object it names (ADR 0092).
	GapObjectGone GapCause = "object-gone"
	// GapNotRun: a rule, template or API operation the tool skipped or
	// could not run (ADR 0067).
	GapNotRun GapCause = "not-run"
)

// GapCauses lists every gap cause, for documentation and tests.
var GapCauses = []GapCause{
	GapTooLarge, GapTooDeep, GapNotParsed, GapOverLimit,
	GapNoAnswer, GapBinary, GapSymlink, GapObjectGone, GapNotRun,
}

// Gap is one thing a check could not read.
type Gap struct {
	Cause GapCause `json:"cause"`
	// Path is a slash-separated path in the target, or a URL path.
	Path   string `json:"path"`
	Detail string `json:"detail,omitempty"`
	// Fingerprint is set on a gap that stands where a finding could be,
	// such as a write not tested (ADR 0092): a run comparison lists a
	// finding of that fingerprint as not checked again, not fixed.
	Fingerprint string `json:"fingerprint,omitempty"`
}

// standsFor is the finding g stands for: its fingerprint, if any.
func (g Gap) standsFor() [2]string { return [2]string{"", g.Fingerprint} }

// URLGapPath is the path of a request for a gap's Path: the part before
// any query or fragment, with each segment's parameters (";jsessionid=…")
// dropped, so no token in a query or a path parameter reaches a report
// (ADR 0087). p is a request path as SiegeKit sends it, starting with "/".
func URLGapPath(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if strings.Contains(p, ";") {
		segs := strings.Split(p, "/")
		for i, s := range segs {
			segs[i], _, _ = strings.Cut(s, ";")
		}
		p = strings.Join(segs, "/")
	}
	if p == "" {
		return "/"
	}
	return p
}

// URLPath is URLGapPath for u: its escaped path alone, with no scheme,
// host, user, query or fragment.
func URLPath(u *url.URL) string { return URLGapPath(u.EscapedPath()) }

// URLGap is a gap at the request path p, as URLGapPath names it.
func URLGap(cause GapCause, p, detail string) Gap {
	return Gap{Cause: cause, Path: URLGapPath(p), Detail: detail}
}

// GapsAt is a gap at each of paths, all with cause and detail.
func GapsAt(cause GapCause, detail string, paths ...string) []Gap {
	out := make([]Gap, 0, len(paths))
	for _, p := range paths {
		out = append(out, Gap{Cause: cause, Path: p, Detail: detail})
	}
	return out
}

// MaxGaps is how many gaps a check lists; GapCount counts the rest.
const MaxGaps = 200

// RefuteCause says, as a fixed word, why a check refuted a candidate: a
// sign of a finding that it tested further and found not to be one (ADR
// 0090).
type RefuteCause string

// Refute causes.
const (
	// RefutedOtherData: another account's answer had account A's status
	// and form, but other values outside what differs between A's own
	// reads: it is not A's data.
	RefutedOtherData RefuteCause = "other-data"
	// RefutedBlockPage: a finding read from an answer like the host's
	// block page (ADR 0071).
	RefutedBlockPage RefuteCause = "block-page"
	// RefutedByRead: a write the app answered with success, after which
	// account A's read showed no change.
	RefutedByRead RefuteCause = "refused-by-read"
	// RefutedMethodIgnored: a PUT, PATCH or DELETE got the page a GET of
	// its URL gets: the app ignored the method.
	RefutedMethodIgnored RefuteCause = "method-ignored"
	// RefutedSameAsControl: a tool's finding that an answer differs with
	// another User-Agent, where SiegeKit got the same answer with that
	// User-Agent as with its own (ADR 0091).
	RefutedSameAsControl RefuteCause = "same-as-control"
	// RefutedNoEffect: a tool's finding that two values differing only in
	// a condition (SQL's AND 1=1 and AND 1=2) got different answers, where
	// SiegeKit got the same answer to both, twice (ADR 0091).
	RefutedNoEffect RefuteCause = "no-effect"
)

// RefuteCauses lists every refute cause, for documentation and tests.
var RefuteCauses = []RefuteCause{RefutedOtherData, RefutedBlockPage, RefutedByRead, RefutedMethodIgnored, RefutedSameAsControl, RefutedNoEffect}

// Candidate is a sign of a finding a check tested further and did not
// report: refuted, with a RefuteCause, or inconclusive, with a
// findings.Blocker (ADR 0090). Path is named as a gap's (URLGapPath).
type Candidate struct {
	Cause  string `json:"cause"`
	Path   string `json:"path"`
	Detail string `json:"detail,omitempty"`
	// Rule and Fingerprint are set on a wrapped tool's finding that
	// SiegeKit refuted (ADR 0091): its rule, and its fingerprint, so a run
	// comparison tells it from a fixed issue. A candidate of SiegeKit's own
	// checks carries the fingerprint its finding has or would have had and
	// no rule: one sender's rules at one place share it (ADR 0092).
	Rule        string `json:"rule,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

// standsFor is the finding c stands for: its rule and fingerprint, if any.
func (c Candidate) standsFor() [2]string { return [2]string{c.Rule, c.Fingerprint} }

// Usage is the program memory and processes a check's container used.
type Usage struct {
	// MemoryPeak is the highest program memory sampled every 0.2 s, in
	// bytes (anon memory; file cache left out).
	MemoryPeak   int64 `json:"memoryPeak"`
	MemoryLimit  int64 `json:"memoryLimit"`
	ProcessPeak  int64 `json:"processPeak"`
	ProcessLimit int64 `json:"processLimit"`
}

// Run is everything a report shows.
type Run struct {
	SiegeKitVersion string             `json:"siegekitVersion"`
	Target          string             `json:"target"`
	Mode            string             `json:"mode"`
	Started         time.Time          `json:"started"`
	Finished        time.Time          `json:"finished"`
	Plugins         []PluginResult     `json:"plugins"`
	Findings        []findings.Finding `json:"findings"`
	// Comparison is set when a saved run of the same target exists.
	Comparison *Comparison `json:"comparison,omitempty"`
	// Environment names where the run happened (ADR 0038): results from one
	// container engine, mode or cgroup version do not carry over to another.
	Environment *Environment `json:"environment,omitempty"`
	// Languages summarizes detected repository languages versus those for
	// which a SAST code analyzer ran (ADR 0009, ADR 0100). Nil on URL scans.
	Languages *Languages `json:"languages,omitempty"`
	// Ledger holds the per-route coverage ledger for URL scans (never
	// serialized into report.json; written separately to ledger.json).
	Ledger *Ledger `json:"-"`
	// SBOM holds the sanitized CycloneDX JSON SBOM from syft for repository
	// scans (never serialized into report.json; written separately to
	// sbom.cdx.json, ADR 0099).
	SBOM []byte `json:"-"`
	// NotTested lists what SiegeKit does not test, for report.json and
	// report.html; the writer of the reports sets it (NotTested, ADR 0067).
	NotTested []string `json:"notTested,omitempty"`
	// DOMXSSTested records that zap-active ran to completion with --zap-browser
	// and ZAP's own statistics positively confirmed rule 40026 started without
	// being skipped (ADR 0106).
	DOMXSSTested bool `json:"-"`
}

// Languages summarizes repository languages detected versus those covered by
// a SAST code analyzer that ran to completion in this run (ADR 0009, ADR 0100).
type Languages struct {
	Detected   []string `json:"detected"`
	Analyzed   []string `json:"analyzed"`
	Unanalyzed []string `json:"unanalyzed"`
}

// LanguagesSummaryLine formats a one-line summary of detected vs analyzed
// repository languages for terminal and HTML output, or "" when no source
// languages were detected.
func (r *Run) LanguagesSummaryLine() string {
	if r == nil || r.Languages == nil || len(r.Languages.Detected) == 0 {
		return ""
	}
	analyzed := "none"
	if len(r.Languages.Analyzed) > 0 {
		analyzed = strings.Join(r.Languages.Analyzed, ", ")
	}
	s := fmt.Sprintf("Languages detected: %s. Code analyzers ran for: %s.", strings.Join(r.Languages.Detected, ", "), analyzed)
	if len(r.Languages.Unanalyzed) > 0 {
		s += fmt.Sprintf(" No code analyzer ran for: %s (dependencies, secrets and configuration files are still checked).", strings.Join(r.Languages.Unanalyzed, ", "))
	}
	return s
}

// Environment is the machine and container engine of a run.
type Environment struct {
	OS   string `json:"os"`
	Arch string `json:"arch"`
	// Go is the Go release SiegeKit was built with, such as "go1.27.4"; it
	// decides the built-in checks' and the relay's behavior (full project
	// check F11). Tools in images bring their own.
	Go     string  `json:"go,omitempty"`
	Engine *Engine `json:"engine,omitempty"` // nil when no engine was found or it did not answer
}

// Engine is the container engine that ran the tools.
type Engine struct {
	Name     string `json:"name"` // "docker" or "podman"
	Version  string `json:"version"`
	Rootless bool   `json:"rootless"`
	Cgroup   string `json:"cgroup,omitempty"` // "v1" or "v2"
}

// String is the form shown in the terminal and the HTML report.
func (e *Environment) String() string {
	s := e.OS + "/" + e.Arch
	if e.Go != "" {
		s += ", SiegeKit built with " + e.Go
	}
	if e.Engine == nil {
		return s + ", no container engine"
	}
	s += ", " + e.Engine.Name + " " + e.Engine.Version
	if e.Engine.Rootless {
		s += " rootless"
	} else {
		s += " rootful"
	}
	if e.Engine.Cgroup != "" {
		s += ", cgroup " + e.Engine.Cgroup
	}
	return s
}

// Comparison says what changed since the last saved run of the same target
// (ADR 0013). A finding that disappeared counts as fixed only if a plugin
// that reported it ran to completion in this run. Otherwise it is listed as
// not run, when the person left every such check out of this run (ADR
// 0063), or as not checked again, when a check could not run or did not
// complete, so a failed check cannot make problems look fixed.
type Comparison struct {
	PreviousRun     string             `json:"previousRun"`
	PreviousStarted time.Time          `json:"previousStarted"`
	PreviousVersion string             `json:"previousVersion"`
	New             []string           `json:"new"` // fingerprints of findings the previous run did not report
	Fixed           []findings.Finding `json:"fixed"`
	// Refuted are gone from this run because SiegeKit refuted them (ADR
	// 0091: a tool's finding re-checked; ADR 0092: a candidate of its own
	// checks): not fixed, disputed.
	Refuted      []findings.Finding `json:"refuted"`
	NotRechecked []findings.Finding `json:"notRechecked"` // gone from this run, but a check that reported them could not run, did not complete, or could not test them this time (ADR 0092)
	NotRun       []findings.Finding `json:"notRun"`       // gone from this run, but every check that reported them was left out by --only, --skip or --profile
	StillPresent int                `json:"stillPresent"` // reported by both runs
}

// Summary is one line for the terminal and the HTML report.
func (c *Comparison) Summary() string {
	s := fmt.Sprintf("Since the last scan of this target (%s): %d new, %d fixed, %d still present",
		c.PreviousStarted.UTC().Format("2006-01-02 15:04 UTC"), len(c.New), len(c.Fixed), c.StillPresent)
	if n := len(c.Refuted); n > 0 {
		s += fmt.Sprintf(", %d refuted by SiegeKit (listed under the check's refuted entries)", n)
	}
	if n := len(c.NotRun); n > 0 {
		s += fmt.Sprintf(", %d not run this time because their check was left out (--only, --skip or --profile)", n)
	}
	if n := len(c.NotRechecked); n > 0 {
		s += fmt.Sprintf(", %d not checked again because their check could not run, did not complete, or could not test them this time", n)
	}
	return s + "."
}

// VersionNote warns when the previous run used another SiegeKit version:
// tool and parser changes can make findings look new or fixed.
func (c *Comparison) VersionNote(current string) string {
	if c.PreviousVersion == current {
		return ""
	}
	prev := c.PreviousVersion
	if prev == "" {
		prev = "an unknown version"
	}
	return fmt.Sprintf("The previous run used SiegeKit %s, this one %s: some changes may come from the upgrade, not from the target.", prev, current)
}

// notTested lists what automated checks cannot cover, but for the URL
// checks' own sentences.
var notTested = []string{
	// Keep this list true for the current version.
	"The running application, unless you scanned its URL: a directory scan only reads files. A URL scan crawls the app with ZAP and runs ZAP's passive checks, runs Nuclei's templates for known issues, exposed files and misconfigurations, and asks for common paths with ffuf. Attack tests (ZAP's attack scan, Nuclei's intrusive and default-login templates, Schemathesis's API tests) run only on local targets; deployed targets get only GET and HEAD requests (except login-throttle's capped POST logins when explicitly configured and confirmed). ZAP's crawler follows HTML links, so pages that a single-page app builds in JavaScript are mostly not reached. Nuclei runs only its HTTP templates (its TCP, DNS, SSL and JavaScript templates cannot pass SiegeKit's proxy), without out-of-band callbacks (so blind flaws such as blind SSRF are not found), and without its denial-of-service, fuzzing and brute-force templates; its default-login templates, which try each vendor's documented factory logins once, run only on local targets. ffuf guesses 4,751 common paths on local targets but only 210 on deployed targets, so exposed files with other names are missed there. Schemathesis tests an API only with an OpenAPI or Swagger 2.0 spec, given with --openapi or found at one of 11 common paths; APIs without one are not tested by it, and its random inputs can miss bugs. ZAP's attack scan sends request bodies (XML, JSON, forms) only for the requests of a --har recording, so XML external entities (XXE) and flaws in writes the recording does not hold are not tested, and SAML is not tested.",
	"The source code, unless you scanned its directory: a URL scan only sends requests to the running app.",
	"Code in languages without an analyzer: Python (bandit), Go (gosec), JavaScript and TypeScript (opengrep), and Android/iOS mobile code in Java, Kotlin, Swift and Objective-C (opengrep with mobsfscan's mobile rules) are analyzed; general server-side Java and other languages are not analyzed unless an analyzer for them ran. Secrets, dependencies and configuration files are checked in any language.",
	"Mobile application archives (.apk, .aab, .ipa): MobSF runs static analysis only offline in a sandbox without an emulator or device, skips decompiled Android classes under 26 library package prefixes (SKIP_CLASS_PATH), and refuses FairPlay-encrypted .ipa files; runtime behavior, network calls, native obfuscated code beyond static binary checks, and server APIs are not tested by mobile scans.",
	"Password hash files (siegekit scan hashfile FILE): hashcat runs an offline straight dictionary audit on the CPU using SiegeKit's bundled ~10,000-entry common-password and factory-default wordlist only; salted or high-cost hashes of uncommon passwords, rule-based mutations, brute-force masks, and GPU cracking are not run.",
	"Dependency and version-control folders in SiegeKit's own repository checks (backend-rules, dotenv-gitignore, weak-passwords): they do not read .git, node_modules, vendor, .venv, venv or __pycache__. Text files over 1 MiB and folders deeper than 40 levels are not read either; each check names those in its gaps.",
	"Development dependencies in pnpm lockfiles older than version 9: Trivy leaves them out of its results, so their vulnerabilities are not reported. In npm, Yarn, Bun and uv lockfiles development dependencies are scanned and a finding says when the package is one (measured); other lockfile formats were not measured.",
	"Business logic: skipping steps, replaying actions, tampering with prices or limits.",
	"Authentication and session design decisions that need human judgement.",
	"Code paths the tools did not reach: pages behind logins that were not configured, endpoints missing from specs, code without fuzz harnesses.",
	"Systems that were not scanned: cloud accounts, third-party services, infrastructure outside the target.",
}

// DOMXSSNotTested is included in NotTested whenever ZAP's attack scan did not
// run with --zap-browser to execute rule 40026 (ADR 0106).
const DOMXSSNotTested = "DOM-based cross-site scripting (DOM XSS, ZAP rule 40026): ZAP's attack scan runs without a browser by default (/tmp is mounted noexec); pass --zap-browser on a local URL scan to allow ZAP's headless browser and run rule 40026."

// NotTested lists what automated checks cannot cover (ADR 0009 item 3):
// the general entries, with the sentences of SiegeKit's URL checks after the
// first, omitting DOMXSSNotTested only when domXSSTested is true (zap-active
// ran to completion with --zap-browser and positively ran rule 40026, ADR 0106).
func NotTested(urlChecks []string, domXSSTested bool) []string {
	if domXSSTested {
		return slices.Concat(notTested[:1], urlChecks, notTested[1:])
	}
	return slices.Concat(notTested[:1], []string{DOMXSSNotTested}, urlChecks, notTested[1:])
}

// Complete reports whether every selected plugin ran to completion.
func (r *Run) Complete() bool {
	for _, p := range r.Plugins {
		if p.s.Status == Failed || p.s.Status == TimedOut {
			return false
		}
	}
	return true
}

// GapCount counts what the checks that ran could not read.
func (r *Run) GapCount() int {
	n := 0
	for _, p := range r.Plugins {
		if p.s.Status == Ran {
			n += p.s.GapCount
		}
	}
	return n
}

// CheckCauses makes every skipped check without a valid cause failed, so a
// missing cause is never read as an acceptable skip (ADR 0041). It returns
// the IDs it changed; any is a bug in SiegeKit.
func (r *Run) CheckCauses() []string {
	var bad []string
	for i, p := range r.Plugins {
		if p.s.Status == Skipped && !p.s.Cause.Valid() {
			r.Plugins[i].s.Status = Failed
			r.Plugins[i].s.Reason = fmt.Sprintf("SiegeKit bug: skipped with no valid cause (%q): %s", p.s.Cause, p.s.Reason)
			bad = append(bad, p.ID)
		}
	}
	return bad
}

// RanCount returns how many plugins ran to completion.
func (r *Run) RanCount() int {
	n := 0
	for _, p := range r.Plugins {
		if p.s.Status == Ran {
			n++
		}
	}
	return n
}

// Counts returns the number of findings per severity.
func (r *Run) Counts() map[findings.Severity]int {
	c := map[findings.Severity]int{}
	for _, f := range r.Findings {
		c[f.Severity]++
	}
	return c
}

// VerdictSentence says who stands behind the run's findings (ADR 0089),
// or "" when there are none.
func (r *Run) VerdictSentence() string {
	n := map[findings.Verdict]int{}
	for _, f := range r.Findings {
		n[f.Verdict]++
	}
	if len(r.Findings) == 0 || r.RanCount() == 0 {
		return "" // the headline says nothing was tested
	}
	return fmt.Sprintf("Of these, %d confirmed by SiegeKit's own checks, %d to check by hand, and %d reported by a tool and not checked again by SiegeKit.",
		n[findings.Confirmed], n[findings.CheckByHand], n[findings.Tool])
}

// FoundBy counts the run's findings that list the check id as a source,
// after findings of the same place and rule were merged (findings.Dedupe):
// what each check's line shows (Porchlet R1 note N3, ADR 0088). A check's
// own count (PluginResult.Findings, report.json's "findings") is what its
// tool reported before merging, which can be far more: ZAP raises a rule
// once on each URL it sees.
func (r *Run) FoundBy(id string) int {
	n := 0
	for _, f := range r.Findings {
		if slices.ContainsFunc(f.Sources, func(s findings.Source) bool { return s.Plugin == id }) {
			n++
		}
	}
	return n
}

// MergedNote says how many results a check's tool reported before they
// were merged, when that differs from FoundBy, or "".
func (r *Run) MergedNote(p PluginResult) string {
	if n := r.FoundBy(p.ID); n != p.Findings() {
		return fmt.Sprintf("%d result(s) from the tool before merging", p.Findings())
	}
	return ""
}

// Headline is the one-sentence summary at the top of every report.
func (r *Run) Headline() string {
	h := r.findingsSentence()
	if f := r.failureSentence(); f != "" {
		h += " " + f
	}
	return h
}

func (r *Run) findingsSentence() string {
	switch {
	case r.RanCount() == 0:
		return "No checks completed. Nothing was tested."
	case len(r.Findings) > 0:
		return fmt.Sprintf("%d issue(s) found by the %d check(s) that ran.", len(r.Findings), r.RanCount())
	default:
		return fmt.Sprintf("No issues found by the %d check(s) that ran. This does not mean the application is secure.", r.RanCount())
	}
}

// Exit codes for CI use (ADR 0009 item 4). 1 and 2 are used by the CLI for
// invalid input and usage errors.
const (
	ExitClean      = 0
	ExitFindings   = 3
	ExitIncomplete = 4
)

// ExitCode returns ExitFindings if any finding is at or above threshold,
// otherwise ExitIncomplete if any plugin failed or timed out, or, with
// requireComplete, if a check that ran named gaps (ADR 0067), otherwise
// ExitClean. An incomplete run is never reported as clean.
func (r *Run) ExitCode(threshold findings.Severity, requireComplete bool) int {
	for _, f := range r.Findings {
		if f.Severity >= threshold {
			return ExitFindings
		}
	}
	if !r.Complete() || r.RanCount() == 0 || requireComplete && r.GapCount() > 0 {
		return ExitIncomplete
	}
	return ExitClean
}

// WriteJSON writes the run as indented JSON.
func WriteJSON(w io.Writer, r *Run) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		SchemaVersion int `json:"schemaVersion"`
		*Run
	}{SchemaVersion, r})
}

// SchemaVersion is the report.json format version. It changes only when a
// field is removed or changes meaning; new fields keep the version.
const SchemaVersion = 1

// WriteSARIF writes the deduplicated findings as one SARIF 2.1.0 log with a
// single "SiegeKit" run, so code hosts and IDEs can read them.
func WriteSARIF(w io.Writer, r *Run) error {
	type msg struct {
		Text string `json:"text"`
	}
	type rule struct {
		ID               string         `json:"id"`
		ShortDescription msg            `json:"shortDescription"`
		HelpURI          string         `json:"helpUri,omitempty"`
		Properties       map[string]any `json:"properties,omitempty"`
	}
	type region struct {
		StartLine int `json:"startLine,omitempty"`
	}
	type loc struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region *region `json:"region,omitempty"`
		} `json:"physicalLocation"`
	}
	type result struct {
		RuleID              string            `json:"ruleId"`
		Level               string            `json:"level"`
		Message             msg               `json:"message"`
		Locations           []loc             `json:"locations,omitempty"`
		PartialFingerprints map[string]string `json:"partialFingerprints"`
		Properties          map[string]any    `json:"properties"`
	}
	levels := map[findings.Severity]string{
		findings.Critical: "error", findings.High: "error",
		findings.Medium: "warning", findings.Low: "note", findings.Info: "none",
	}
	var rules []rule
	seenRule := map[string]bool{}
	var results []result
	for _, f := range r.Findings {
		if !seenRule[f.RuleID] {
			seenRule[f.RuleID] = true
			var props map[string]any
			if len(f.CWEs) > 0 {
				props = map[string]any{"tags": f.CWEs}
			}
			rules = append(rules, rule{ID: f.RuleID, ShortDescription: msg{f.Title}, HelpURI: f.HelpURI, Properties: props})
		}
		res := result{
			RuleID:              f.RuleID,
			Level:               levels[f.Severity],
			Message:             msg{f.Message},
			PartialFingerprints: map[string]string{"siegekit/v1": f.Fingerprint},
			Properties:          map[string]any{"siegekit-severity": f.Severity.String(), "sources": f.Sources, "siegekit-verdict": f.Verdict},
		}
		if f.Verdict == findings.CheckByHand {
			res.Properties["siegekit-blocker"], res.Properties["siegekit-step"] = f.Blocker, f.Step
		}
		if f.Location.URI != "" {
			var l loc
			l.PhysicalLocation.ArtifactLocation.URI = f.Location.URI
			if f.Location.StartLine > 0 {
				l.PhysicalLocation.Region = &region{StartLine: f.Location.StartLine}
			}
			res.Locations = []loc{l}
		}
		results = append(results, res)
	}
	if results == nil {
		results = []result{}
	}
	out := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name": "SiegeKit", "version": r.SiegeKitVersion,
				"informationUri": "https://github.com/Gobbuwu/SiegeKit", "rules": rules,
			}},
			"results": results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// WriteHTML writes a self-contained HTML report: no scripts, no external
// resources, every value escaped by html/template (threat model T8).
func WriteHTML(w io.Writer, r *Run) error {
	plugins := append([]PluginResult(nil), r.Plugins...)
	sort.SliceStable(plugins, func(i, j int) bool { return plugins[i].Family < plugins[j].Family })
	counts := r.Counts()
	isNew := map[string]bool{}
	versionNote := ""
	if r.Comparison != nil {
		for _, fp := range r.Comparison.New {
			isNew[fp] = true
		}
		versionNote = r.Comparison.VersionNote(r.SiegeKitVersion)
	}
	return page.Execute(w, map[string]any{
		"Run":              r,
		"New":              isNew,
		"VersionNote":      versionNote,
		"Headline":         r.Headline(),
		"Verdicts":         r.VerdictSentence(),
		"LedgerSummary":    r.LedgerSummaryLine(),
		"LanguagesSummary": r.LanguagesSummaryLine(),
		"Complete":         r.Complete(),
		"Gaps":             r.GapCount(),
		"Plugins":          plugins,
		"NotTested":        r.NotTested,
		"Counts": []struct {
			Name string
			N    int
		}{
			{"critical", counts[findings.Critical]},
			{"high", counts[findings.High]},
			{"medium", counts[findings.Medium]},
			{"low", counts[findings.Low]},
			{"info", counts[findings.Info]},
		},
	})
}

// WriteSBOM writes the run's sanitized CycloneDX JSON SBOM to w (ADR 0099).
func WriteSBOM(w io.Writer, r *Run) error {
	if r == nil || len(r.SBOM) == 0 {
		return fmt.Errorf("run has no SBOM")
	}
	_, err := w.Write(r.SBOM)
	return err
}

var page = template.Must(template.New("report").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SiegeKit report</title>
<style>
body{font:15px/1.5 system-ui,sans-serif;margin:0 auto;max-width:960px;padding:16px;color:#1b1b1b;background:#fff}
h1{font-size:22px}h2{font-size:18px;margin-top:32px}
table{border-collapse:collapse;width:100%}th,td{border-bottom:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}
.warn{background:#fff4e5;border:1px solid #f0b46b;padding:8px 12px;border-radius:6px}
.sev-critical,.sev-high{font-weight:600}
code,pre{font:13px ui-monospace,monospace;white-space:pre-wrap;word-break:break-word}
@media (prefers-color-scheme:dark){body{background:#151515;color:#e8e8e8}th,td{border-color:#333}.warn{background:#3a2a12;border-color:#8a5a1a}}
</style>
</head>
<body>
<h1>SiegeKit report</h1>
<p><strong>{{.Headline}}</strong></p>
{{if not .Complete}}<p class="warn">This run is incomplete: at least one check failed, timed out or was cut short. Missing checks may hide issues.</p>{{end}}
{{with .Gaps}}<p class="warn">{{.}} file(s) or item(s) could not be checked; each check below names them.</p>{{end}}
<p>Target: <code>{{.Run.Target}}</code> · Mode: {{.Run.Mode}} · SiegeKit {{.Run.SiegeKitVersion}} · {{.Run.Started.Format "2006-01-02 15:04 MST"}}{{with .Run.Environment}} · {{.String}}{{end}}</p>

{{with .Run.Comparison}}<h2>Since the last scan</h2>
<p>{{.Summary}} Previous run: <code>{{.PreviousRun}}</code>.</p>
{{with $.VersionNote}}<p class="warn">{{.}}</p>{{end}}
{{if .Fixed}}<p>Fixed: the check that reported each one ran to completion and did not report it again. An ignore setting added to the repository also hides a finding; each check's ignore counts are under "What was tested".</p>
<ul>{{range .Fixed}}<li>[{{.Severity}}] {{.Title}} · <code>{{.Location.URI}}{{if .Location.StartLine}}:{{.Location.StartLine}}{{end}}</code></li>{{end}}</ul>{{end}}
{{if .Refuted}}<p>Refuted: SiegeKit sent the tool's request again next to a control request and the control got the same; each is listed with its cause under the check's refuted entries.</p>
<ul>{{range .Refuted}}<li>[{{.Severity}}] {{.Title}} · <code>{{.Location.URI}}</code></li>{{end}}</ul>{{end}}
{{if .NotRechecked}}<p class="warn">Not checked again, because their check could not run, did not complete, or could not test them in this run:</p>
<ul>{{range .NotRechecked}}<li>[{{.Severity}}] {{.Title}} · <code>{{.Location.URI}}{{if .Location.StartLine}}:{{.Location.StartLine}}{{end}}</code></li>{{end}}</ul>{{end}}
{{if .NotRun}}<p>Not run this time, because their check was left out with --only, --skip or --profile. They are still open from the last scan:</p>
<ul>{{range .NotRun}}<li>[{{.Severity}}] {{.Title}} · <code>{{.Location.URI}}{{if .Location.StartLine}}:{{.Location.StartLine}}{{end}}</code></li>{{end}}</ul>{{end}}
{{end}}
<h2>What was tested</h2>
{{with .LedgerSummary}}<p>{{.}}</p>{{end}}
{{with .LanguagesSummary}}<p>{{.}}</p>{{end}}
<table>
<tr><th>Check</th><th>Family</th><th>Tool</th><th>Status</th><th>Findings</th></tr>
{{range .Plugins}}<tr><td>{{.ID}}</td><td>{{.Family}}</td><td>{{.Tool}} {{.Version}}</td><td>{{.Status}}{{if .Reason}}: {{.Reason}}{{end}}{{with .IgnoreNote}}<br>Repository ignores: {{.}}{{end}}{{with .Input}}<br>Tested from: {{.}}{{end}}{{with .Result}}<br>Result: {{.}}{{end}}{{with .Stop}}<br>Cut short: {{.}}{{end}}{{if not .Failures.Empty}}<br>Failures: {{.Failures}}{{end}}{{with .GapNote}}<br>Gaps: {{.}}{{end}}{{with .CandidateNote}}<br>Not reported: {{.}}{{end}}{{if eq .Completeness "not-proven"}}<br>Not proven complete: the tool gives no count of what it read.{{end}}{{if or .Requests .Refused}}<br>Requests answered by the target: {{.Requests}}. Refused by SiegeKit: {{.Refused}}{{if .RefusedTo}} ({{range $i, $d := .RefusedTo}}{{if $i}}, {{end}}<code>{{$d}}</code>{{end}}){{end}}.{{end}}</td><td>{{$.Run.FoundBy .ID}}{{with $.Run.MergedNote .}} ({{.}}){{end}}</td></tr>
{{else}}<tr><td colspan="5">No checks were selected.</td></tr>{{end}}
</table>

<h2>Not tested by SiegeKit</h2>
<p>Automated tools cannot check these. Review them yourself before deploying; see the pre-deploy checklist in the SiegeKit documentation.</p>
<ul>{{range .NotTested}}<li>{{.}}</li>{{end}}</ul>

<h2>Findings</h2>
<p>{{range $i, $c := .Counts}}{{if $i}} · {{end}}{{$c.Name}}: {{$c.N}}{{end}}</p>
{{with .Verdicts}}<p>{{.}}</p>{{end}}
{{range .Run.Findings}}
<h3 class="sev-{{.Severity}}">{{if index $.New .Fingerprint}}New: {{end}}[{{.Severity}}] {{.Title}}</h3>
<p>{{.Message}}</p>
<p><code>{{.Location.URI}}{{if .Location.StartLine}}:{{.Location.StartLine}}{{end}}</code>{{if .CWEs}} · {{range $i, $c := .CWEs}}{{if $i}}, {{end}}{{$c}}{{end}}{{end}}</p>
{{if .Snippet}}<pre>{{.Snippet}}</pre>{{end}}
{{if .Aliases}}<p>Also known as: {{range $i, $a := .Aliases}}{{if $i}}, {{end}}{{$a}}{{end}}</p>{{end}}
{{with .VerdictText}}<p>{{.}}</p>{{end}}
<p>Reported by: {{range $i, $s := .Sources}}{{if $i}}, {{end}}{{$s.Plugin}} ({{$s.RuleID}}){{end}}{{if .HelpURI}} · <a href="{{.HelpURI}}" rel="noreferrer">About this rule</a>{{end}}</p>
{{else}}<p>None reported by the checks that ran.</p>{{end}}
</body>
</html>
`))
