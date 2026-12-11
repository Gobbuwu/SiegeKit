// Package findings is SiegeKit's tool-independent model of a security finding
// (ADR 0007).
package findings

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/errkind"
)

// Severity is SiegeKit's single severity scale.
type Severity int

// Severities from least to most severe.
const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < Info || s > Critical {
		return "unknown"
	}
	return severityNames[s]
}

// ParseSeverity converts a name such as "high" to a Severity.
func ParseSeverity(name string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(name, n) {
			return Severity(i), nil
		}
	}
	return Info, fmt.Errorf("unknown severity %q (want one of %s)", name, strings.Join(severityNames, ", "))
}

// MarshalText encodes the severity as its name.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText decodes a severity name.
func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// Location is where a finding was observed: a file and line, or a URL.
type Location struct {
	URI       string `json:"uri"`
	StartLine int    `json:"startLine,omitempty"`
}

// Source records which plugin and rule reported a finding.
type Source struct {
	Plugin string `json:"plugin"`
	RuleID string `json:"ruleId"`
	// Verdict is this source's own verdict, set by Dedupe: a merged
	// finding shows the strongest, and the known answers compare each
	// check's own (ADR 0089).
	Verdict Verdict `json:"verdict,omitempty"`
}

// Finding is one normalized result.
type Finding struct {
	RuleID     string   `json:"ruleId"`
	Title      string   `json:"title"`
	Message    string   `json:"message"`
	Severity   Severity `json:"severity"`
	CWEs       []string `json:"cwes,omitempty"`
	Location   Location `json:"location"`
	Snippet    string   `json:"snippet,omitempty"`
	Family     string   `json:"family"`
	Sources    []Source `json:"sources"`
	Confidence string   `json:"confidence,omitempty"`
	// HelpURI is the tool's page about the rule (https only), for fixing it.
	HelpURI string `json:"helpUri,omitempty"`
	// Aliases are other IDs of the same advisory, from the tool (Trivy's
	// VendorIDs): the primary ID can change when the advisory gets a CVE
	// (ADR 0083). They are not part of the fingerprint.
	Aliases []string `json:"aliases,omitempty"`
	// Fingerprint identifies the same issue across runs and tools.
	Fingerprint string `json:"fingerprint"`
	// Verdict says who stands behind the finding (ADR 0089): SiegeKit's own
	// check on complete evidence, the wrapped tool alone, or nobody yet.
	// Every finding of a run has one; it is not part of the fingerprint.
	Verdict Verdict `json:"verdict,omitempty"`
	// Blocker and Step are set only on a CheckByHand finding: why SiegeKit
	// could not decide, as a fixed word, and the check a person makes.
	Blocker Blocker `json:"blocker,omitempty"`
	Step    string  `json:"step,omitempty"`
	// Answers are the answers a URL finding was read from, when the check
	// knows them (ffuf, access-control). They are not saved: SiegeKit uses
	// them to drop findings read from a host's block page (ADR 0071).
	Answers []Answer `json:"-"`
	// Replay is the request a wrapped tool sent for this finding, for
	// SiegeKit's re-check (ADR 0091). It is not saved.
	Replay *Replay `json:"-"`
	// Variant tells apart findings of one rule at one location that are
	// different issues, such as two Server Actions posted to one page's
	// URL (issue #95). It is part of the key only.
	Variant string `json:"-"`
	// credEndLine remembers the original inclusive end line of a credential
	// finding's snippet before RedactCredentials replaces it, so cross-plugin
	// RedactCredentialsSlice passes still cover multi-line credential spans.
	credEndLine int
}

// Verdict says who stands behind a finding (ADR 0089).
type Verdict string

// Verdicts, from the weakest to the strongest.
const (
	// Tool: the wrapped tool's claim; SiegeKit did not check it again.
	Tool Verdict = "tool"
	// CheckByHand: SiegeKit's own check found a sign it could not decide;
	// Blocker says why and Step what to check.
	CheckByHand Verdict = "check-by-hand"
	// Confirmed: SiegeKit's own check decided it on complete evidence: a
	// live answer compared against a control or the effect itself, or a
	// static rule evaluated in full on the parsed file.
	Confirmed Verdict = "confirmed"
)

// Rank orders verdicts from the weakest (Tool, 1) to the strongest
// (Confirmed, 3); 0 for anything else.
func (v Verdict) Rank() int {
	switch v {
	case Tool:
		return 1
	case CheckByHand:
		return 2
	case Confirmed:
		return 3
	}
	return 0
}

// Valid reports whether v is one of the verdicts.
func (v Verdict) Valid() bool { return v.Rank() > 0 }

// Blocker says, as a fixed word, why a CheckByHand finding was not decided.
type Blocker string

// Blockers.
const (
	// NoControl: no control answer rules out an answer every request gets
	// (a page that answers every URL, default settings every account sees).
	NoControl Blocker = "no-control"
	// OutcomeUnseen: SiegeKit could not see what the request did (a block
	// page, a refusal that answers 200, a change A's reads cannot show).
	OutcomeUnseen Blocker = "outcome-unseen"
	// MaybeByDesign: the access seen may be allowed on purpose (a shared
	// space, a public profile), which only the app's owner knows.
	MaybeByDesign Blocker = "maybe-by-design"
	// PatternOnly: the decision rests on a name rule SiegeKit cannot check
	// further (a field named like a secret, whose value is not kept).
	PatternOnly Blocker = "pattern-only"
)

// Blockers lists every blocker, for documentation and tests.
var Blockers = []Blocker{NoControl, OutcomeUnseen, MaybeByDesign, PatternOnly}

// Valid reports whether b is one of the blockers.
func (b Blocker) Valid() bool { return slices.Contains(Blockers, b) }

// ByHand marks f as CheckByHand with blocker b and the check step.
func (f *Finding) ByHand(b Blocker, step string) {
	f.Verdict, f.Blocker, f.Step = CheckByHand, b, step
}

// VerdictText says the verdict in a sentence for reports, or "" when f has
// none (a finding of a run saved before verdicts).
func (f Finding) VerdictText() string {
	switch f.Verdict {
	case Confirmed:
		return "Confirmed by SiegeKit's own check."
	case Tool:
		return "Reported by the tool; SiegeKit did not check it again."
	case CheckByHand:
		return "Check by hand (" + string(f.Blocker) + "): " + f.Step
	}
	return ""
}

// VerdictErr says what is wrong with f's verdict fields, or returns nil: a
// verdict is set, and a blocker and step come with CheckByHand only.
func (f *Finding) VerdictErr() error {
	switch {
	case !f.Verdict.Valid():
		return fmt.Errorf("finding %s at %s: verdict %q is not one of tool, check-by-hand, confirmed", f.RuleID, f.Location.URI, f.Verdict)
	case f.Verdict == CheckByHand && (!f.Blocker.Valid() || f.Step == ""):
		return fmt.Errorf("finding %s at %s: check-by-hand needs a blocker and a step", f.RuleID, f.Location.URI)
	case f.Verdict != CheckByHand && (f.Blocker != "" || f.Step != ""):
		return fmt.Errorf("finding %s at %s: a blocker or step without check-by-hand", f.RuleID, f.Location.URI)
	}
	return nil
}

// Answer is the status and body length of an answer behind a finding.
type Answer struct {
	Status errkind.Status
	Length int64
}

// key is what makes two findings "the same issue": the location plus the
// weakness. When CWEs are known, different tools agree on them even though
// their rule IDs differ, so they deduplicate across tools. Dependency
// findings are keyed by advisory ID instead: one manifest line can carry many
// different vulnerabilities that share a CWE.
func (f *Finding) key() string { return f.keyFor(f.RuleID) }

// keyFor is the key f has under the rule or advisory ID id.
func (f *Finding) keyFor(id string) string {
	what := "rule:" + id
	if f.Family == "sca" {
		what = "advisory:" + id
	} else if len(f.CWEs) > 0 {
		c := append([]string(nil), f.CWEs...)
		sort.Strings(c)
		what = "cwe:" + strings.Join(c, ",")
	}
	return keyAt(f.Location.URI, f.Location.StartLine, what, f.Variant)
}

func keyAt(uri string, line int, what, variant string) string {
	k := fmt.Sprintf("%s|%d|%s", uri, line, what)
	if variant != "" {
		k += "|" + variant
	}
	return k
}

// FingerprintAt is the fingerprint a finding at uri with no line, the one
// CWE cwe and variant has: what a check's refuted or untested candidate
// carries for the finding it would have reported (ADR 0092).
func FingerprintAt(uri, cwe, variant string) string {
	return fingerprint(keyAt(uri, 0, "cwe:"+cwe, variant))
}

// ComputeFingerprint sets f.Fingerprint from its key.
func (f *Finding) ComputeFingerprint() { f.Fingerprint = fingerprint(f.key()) }

func fingerprint(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:16])
}

// MaxAliases is the most other IDs kept per finding.
const MaxAliases = 32

// SortAliases sorts ids, drops repeats and keeps at most MaxAliases.
func SortAliases(ids []string) []string {
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) > MaxAliases {
		ids = ids[:MaxAliases]
	}
	return slices.Clip(ids)
}

// MatchKeys returns the keys under which f is the same issue as a finding
// of another run: its fingerprint and, for a dependency finding, the
// fingerprint it has under each of its aliases. An advisory whose primary
// ID changed between runs (a GHSA that got a CVE) then still matches
// (ADR 0083).
func (f Finding) MatchKeys() []string {
	fp := f.Fingerprint
	if fp == "" {
		fp = fingerprint(f.key())
	}
	keys := []string{fp}
	if f.Family != "sca" {
		return keys
	}
	for _, a := range f.Aliases {
		keys = append(keys, fingerprint(f.keyFor(a)))
	}
	return keys
}

// Dedupe merges findings with the same fingerprint, keeping the most
// severe one's own text and listing every source: a merged finding never
// pairs one finding's severity with another's message (issue #95). The
// result is sorted most severe first, then by location, so output is
// stable.
func Dedupe(in []Finding) []Finding {
	byFP := map[string]int{}
	var out []Finding
	for _, f := range in {
		if f.Fingerprint == "" {
			f.ComputeFingerprint()
		}
		f.Sources = slices.Clone(f.Sources)
		for k := range f.Sources {
			if f.Sources[k].Verdict == "" {
				f.Sources[k].Verdict = f.Verdict
			}
		}
		i, ok := byFP[f.Fingerprint]
		if !ok {
			byFP[f.Fingerprint] = len(out)
			out = append(out, f)
			continue
		}
		existing := &out[i]
		// The same advisory from two packages at one place: keep the
		// other IDs both carry (ADR 0083).
		var aliases []string
		if f.RuleID == existing.RuleID {
			aliases = SortAliases(slices.Concat(existing.Aliases, f.Aliases))
		}
		prev := *existing
		if f.Severity > existing.Severity {
			kept, help := existing.Sources, existing.HelpURI
			*existing = f
			existing.Sources = kept
			if existing.HelpURI == "" {
				existing.HelpURI = help
			}
		} else if existing.HelpURI == "" {
			existing.HelpURI = f.HelpURI
		}
		if aliases != nil {
			existing.Aliases = aliases
		}
		// The strongest verdict stands for the merged finding, with its
		// own blocker and step (ADR 0089). The kept text may be another
		// source's; the verdict says that one source decided it. Of two
		// equal verdicts, the one whose text is kept gives the step, so a
		// step never names another finding's check.
		strong := prev
		if r := f.Verdict.Rank() - prev.Verdict.Rank(); r > 0 || r == 0 && f.Severity > prev.Severity {
			strong = f
		}
		existing.Verdict, existing.Blocker, existing.Step = strong.Verdict, strong.Blocker, strong.Step
		for _, s := range f.Sources {
			if k := sourceAt(existing.Sources, s); k < 0 {
				existing.Sources = append(existing.Sources, s)
			} else if s.Verdict.Rank() < existing.Sources[k].Verdict.Rank() {
				// One check, two findings at one key: keep the weaker,
				// so the key never shows a decision one of them lacks.
				existing.Sources[k].Verdict = s.Verdict
			}
		}
	}
	Sort(out)
	return out
}

// Sort orders findings most severe first, then by URI, line and rule.
func Sort(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Location.URI != b.Location.URI {
			return a.Location.URI < b.Location.URI
		}
		if a.Location.StartLine != b.Location.StartLine {
			return a.Location.StartLine < b.Location.StartLine
		}
		return a.RuleID < b.RuleID
	})
}

// sourceAt is the index of s's plugin and rule in list, or -1.
func sourceAt(list []Source, s Source) int {
	return slices.IndexFunc(list, func(x Source) bool { return x.Plugin == s.Plugin && x.RuleID == s.RuleID })
}

// MaskSecret hides all but the first four characters of a secret value
// (ADR 0007: secrets are masked in every output by default).
func MaskSecret(s string) string {
	r := []rune(s)
	if len(r) <= 4 {
		return strings.Repeat("*", len(r))
	}
	return string(r[:4]) + strings.Repeat("*", min(len(r)-4, 16))
}

// credentialCWEs are weaknesses whose findings quote a credential: hard-coded
// passwords and keys, plaintext or unprotected credentials/transport, and
// credential disclosure in logs.
var credentialCWEs = map[string]bool{"CWE-256": true, "CWE-259": true, "CWE-321": true, "CWE-522": true, "CWE-523": true, "CWE-532": true, "CWE-798": true}

var reQuoted = regexp.MustCompile(`"""(?:\\[\s\S]|[^\\])*?"""|'''(?:\\[\s\S]|[^\\])*?'''|"(?:\\(?:\r\n|[\s\S])|[^"\\\n])*"|'(?:\\(?:\r\n|[\s\S])|[^'\\\n])*'|` + "`[^`]*`")

const redactedSnippet = "[snippet removed: it may contain a credential]"

func (f *Finding) isCredential() bool {
	if f.Family == "secrets" {
		return true
	}
	for _, c := range f.CWEs {
		if credentialCWEs[c] {
			return true
		}
	}
	return false
}

func (f *Finding) endLine() int {
	if f.Snippet == "" || f.Snippet == redactedSnippet {
		return f.Location.StartLine
	}
	return f.Location.StartLine + strings.Count(strings.TrimRight(f.Snippet, "\r\n"), "\n")
}

// RedactCredentials removes credential values from findings about
// credentials, whichever tool reported them (ADR 0007, threat model T9).
// Code scanners quote the value they flag, for example Bandit's "Possible
// hardcoded password: '<value>'". The snippet is replaced and every quoted
// string in the message is masked. Secret-scanner findings are masked when
// they are converted; this is the second line of defence for the others.
func (f *Finding) RedactCredentials() {
	if !f.isCredential() {
		return
	}
	if f.Location.StartLine > 0 && f.credEndLine == 0 {
		f.credEndLine = f.endLine()
	}
	if f.Family != "secrets" && f.Snippet != "" {
		f.Snippet = redactedSnippet
	}
	f.Message = reQuoted.ReplaceAllStringFunc(f.Message, func(q string) string {
		r := []rune(q)
		delim := 1
		if len(r) >= 6 && (strings.HasPrefix(q, `"""`) || strings.HasPrefix(q, `'''`)) {
			delim = 3
		}
		return string(r[:delim]) + MaskSecret(string(r[delim:len(r)-delim])) + string(r[len(r)-delim:])
	})
}

type lineSpan struct{ start, end int }

// RedactCredentialsSlice runs RedactCredentials on every finding and also
// strips snippets from any non-secrets finding whose source lines overlap a
// credential finding in the same file (threat model T9). That stops a generic
// SAST rule (for example a missing-timeout or plain-HTTP check) from quoting
// an inline secret that another rule or secret scanner already flagged on the
// same or overlapping lines.
func RedactCredentialsSlice(fs []Finding) {
	var spans map[string][]lineSpan
	for i := range fs {
		fs[i].RedactCredentials()
		if fs[i].isCredential() && fs[i].Location.URI != "" && fs[i].Location.StartLine > 0 {
			if spans == nil {
				spans = map[string][]lineSpan{}
			}
			start := fs[i].Location.StartLine
			end := max(start, fs[i].credEndLine)
			spans[fs[i].Location.URI] = append(spans[fs[i].Location.URI], lineSpan{start: start, end: end})
		}
	}
	if len(spans) == 0 {
		return
	}
	for uri, s := range spans {
		slices.SortFunc(s, func(a, b lineSpan) int { return a.start - b.start })
		merged := s[:1]
		for _, cur := range s[1:] {
			last := &merged[len(merged)-1]
			if cur.start <= last.end {
				last.end = max(last.end, cur.end)
			} else {
				merged = append(merged, cur)
			}
		}
		spans[uri] = merged
	}
	for i := range fs {
		if fs[i].Family == "secrets" || fs[i].Snippet == "" || fs[i].Snippet == redactedSnippet {
			continue
		}
		if fs[i].Location.URI == "" || fs[i].Location.StartLine <= 0 {
			continue
		}
		merged := spans[fs[i].Location.URI]
		if len(merged) == 0 {
			continue
		}
		start := fs[i].Location.StartLine
		end := fs[i].endLine()
		k := sort.Search(len(merged), func(k int) bool { return merged[k].end >= start })
		if k < len(merged) && merged[k].start <= end {
			fs[i].Snippet = redactedSnippet
		}
	}
}

// SafeHelpURI returns u if it is an absolute https URL without user
// information and at most 2048 bytes long, and "" otherwise. Tool output is
// untrusted, and the link ends up in reports.
func SafeHelpURI(u string) string {
	if len(u) > 2048 {
		return ""
	}
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "https" || p.Host == "" || p.User != nil || p.Opaque != "" {
		return ""
	}
	return u
}
