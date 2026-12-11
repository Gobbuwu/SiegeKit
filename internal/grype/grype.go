// Package grype converts Grype's JSON vulnerability report to findings (ADR 0099).
//
// Grype reports a primary vulnerability alongside relatedVulnerabilities and
// advisories, with CWEs encoded as objects ({"cwe": "CWE-..."}). SiegeKit
// promotes valid CVE IDs to the primary RuleID and moves the other validated
// advisory IDs into Aliases (ADR 0083) so findings deduplicate cleanly with
// Trivy and OSV-Scanner. The report is untrusted input (threat model T7): size,
// paths, and field lengths are bounded and deduplication is linear-time.
package grype

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/sarif"
)

// MaxSize is the largest report accepted, in bytes.
const MaxSize = sarif.MaxSize

const (
	maxSourcePath = 4096
	maxFieldBytes = 256
)

// Options control conversion.
type Options struct {
	Plugin    string // plugin id recorded as the source
	Family    string // test family
	MountPath string // container path of the target, removed from file names
}

var (
	reCWE   = regexp.MustCompile(`^CWE-[1-9][0-9]{0,4}$`)
	reAlias = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,19}-[A-Za-z0-9._:-]{1,64}$`)
	reCVE   = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
)

type match struct {
	Vulnerability          vuln   `json:"vulnerability"`
	RelatedVulnerabilities []vuln `json:"relatedVulnerabilities"`
	Artifact               struct {
		Name      string `json:"name"`
		Version   string `json:"version"`
		Type      string `json:"type"`
		Locations []struct {
			Path string `json:"path"`
		} `json:"locations"`
	} `json:"artifact"`
}

type vuln struct {
	ID          string   `json:"id"`
	DataSource  string   `json:"dataSource"`
	Severity    string   `json:"severity"`
	Description string   `json:"description"`
	URLs        []string `json:"urls"`
	CWEs        []struct {
		CWE string `json:"cwe"`
	} `json:"cwes"`
	Fix struct {
		Versions []string `json:"versions"`
		State    string   `json:"state"`
	} `json:"fix"`
	Advisories []struct {
		ID   string `json:"id"`
		Link string `json:"link"`
	} `json:"advisories"`
}

// ToFindings reads a Grype JSON report and converts every match into a finding.
func ToFindings(r io.Reader, opt Options) ([]findings.Finding, error) {
	if opt.Plugin == "" || opt.Family == "" {
		return nil, errors.New("plugin and family are required")
	}
	data, err := io.ReadAll(io.LimitReader(r, MaxSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxSize {
		return nil, fmt.Errorf("grype report larger than %d bytes", MaxSize)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("decode Grype report: %w", err)
	}
	if top == nil {
		return nil, errors.New("decode Grype report: expected JSON object")
	}
	rawMatches, ok := top["matches"]
	if !ok {
		return nil, errors.New("decode Grype report: missing \"matches\" field")
	}
	var matches []match
	if string(bytes.TrimSpace(rawMatches)) != "null" {
		if err := json.Unmarshal(rawMatches, &matches); err != nil {
			return nil, fmt.Errorf("decode Grype matches: %w", err)
		}
	}

	var out []findings.Finding
	for i := range matches {
		m := &matches[i]
		var locPath string
		for _, loc := range m.Artifact.Locations {
			if len(loc.Path) > maxSourcePath {
				return nil, errors.New("decode Grype report: artifact location path too long")
			}
			if p := strings.TrimSpace(loc.Path); locPath == "" && p != "" {
				locPath = p
			}
		}
		uri := relURI(locPath, opt.MountPath)

		aliasCandidates := make([]string, 0, len(m.RelatedVulnerabilities)+len(m.Vulnerability.Advisories))
		for _, rv := range m.RelatedVulnerabilities {
			aliasCandidates = append(aliasCandidates, rv.ID)
		}
		for _, adv := range m.Vulnerability.Advisories {
			aliasCandidates = append(aliasCandidates, adv.ID)
		}
		ruleID, aliases := pickIDs(m.Vulnerability.ID, aliasCandidates)
		if ruleID == "" {
			return nil, errors.New("decode Grype report: match without a valid vulnerability ID")
		}

		sev := severity(m)
		title := firstTitle(m)
		if title == "" {
			title = ruleID
		}
		help := helpURI(m)
		fixed := fixedVersions(m.Vulnerability.Fix.Versions)
		pkgName := clipUTF8(m.Artifact.Name, maxFieldBytes)
		pkgVer := clipUTF8(m.Artifact.Version, maxFieldBytes)

		f := findings.Finding{
			Verdict:  findings.Tool,
			RuleID:   ruleID,
			Title:    title,
			Message:  message(pkgName, pkgVer, ruleID, sev, fixed, help),
			Severity: sev,
			CWEs:     cwes(m),
			Aliases:  aliases,
			Location: findings.Location{URI: uri, StartLine: 1},
			HelpURI:  help,
			Family:   opt.Family,
			Sources:  []findings.Source{{Plugin: opt.Plugin, RuleID: ruleID}},
		}
		f.ComputeFingerprint()
		out = append(out, f)
	}
	return out, nil
}

// pickIDs keeps a valid primary CVE, otherwise promotes the lexicographically
// smallest valid CVE from aliases, and returns the remaining unique validated
// aliases sorted and capped at findings.MaxAliases.
func pickIDs(primaryID string, aliases []string) (string, []string) {
	primaryID = strings.TrimSpace(primaryID)
	if len(primaryID) > 85 || !reAlias.MatchString(primaryID) {
		primaryID = ""
	}
	var validAliases []string
	seenAliases := make(map[string]struct{}, len(aliases))
	for _, id := range aliases {
		id = strings.TrimSpace(id)
		if len(id) > 85 || !reAlias.MatchString(id) {
			continue
		}
		if _, ok := seenAliases[id]; !ok {
			seenAliases[id] = struct{}{}
			validAliases = append(validAliases, id)
		}
	}

	var ruleID string
	if primaryID != "" && reCVE.MatchString(primaryID) {
		ruleID = primaryID
	}
	if ruleID == "" {
		var cves []string
		for _, id := range validAliases {
			if reCVE.MatchString(id) {
				cves = append(cves, id)
			}
		}
		if len(cves) > 0 {
			sort.Strings(cves)
			ruleID = cves[0]
		}
	}
	if ruleID == "" && primaryID != "" {
		ruleID = primaryID
	}
	if ruleID == "" && len(validAliases) > 0 {
		ruleID = validAliases[0]
	}
	if ruleID == "" {
		return "", nil
	}

	seenRest := make(map[string]struct{}, len(validAliases)+1)
	seenRest[ruleID] = struct{}{}
	var rest []string
	if primaryID != "" && primaryID != ruleID {
		seenRest[primaryID] = struct{}{}
		rest = append(rest, primaryID)
	}
	for _, id := range validAliases {
		if _, ok := seenRest[id]; !ok {
			seenRest[id] = struct{}{}
			rest = append(rest, id)
		}
	}
	return ruleID, findings.SortAliases(rest)
}

func mapSeverity(s string) (findings.Severity, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return findings.Critical, true
	case "HIGH":
		return findings.High, true
	case "MEDIUM", "MODERATE":
		return findings.Medium, true
	case "LOW":
		return findings.Low, true
	case "NEGLIGIBLE":
		return findings.Info, true
	default:
		return findings.Info, false
	}
}

func severity(m *match) findings.Severity {
	if s, ok := mapSeverity(m.Vulnerability.Severity); ok {
		return s
	}
	best := findings.Info
	for _, rv := range m.RelatedVulnerabilities {
		if s, ok := mapSeverity(rv.Severity); ok && s > best {
			best = s
		}
	}
	return best
}

func firstTitle(m *match) string {
	if t := firstLine(m.Vulnerability.Description); t != "" {
		return t
	}
	for _, rv := range m.RelatedVulnerabilities {
		if t := firstLine(rv.Description); t != "" {
			return t
		}
	}
	return ""
}

func firstLine(s string) string {
	// Clip first so scanning for newlines on multi-MiB prose is O(maxFieldBytes).
	s = clipUTF8(strings.TrimLeft(s, " \t\r\n"), maxFieldBytes)
	if idx := strings.IndexAny(s, "\r\n"); idx >= 0 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

func cwes(m *match) []string {
	var out []string
	seen := make(map[string]struct{})
	add := func(list []struct {
		CWE string `json:"cwe"`
	}) {
		for _, item := range list {
			id := strings.TrimSpace(item.CWE)
			if len(id) > 9 || !reCWE.MatchString(id) {
				continue
			}
			if _, ok := seen[id]; !ok {
				seen[id] = struct{}{}
				out = append(out, id)
			}
		}
	}
	add(m.Vulnerability.CWEs)
	for _, rv := range m.RelatedVulnerabilities {
		add(rv.CWEs)
	}
	return out
}

func helpURI(m *match) string {
	if u := findings.SafeHelpURI(m.Vulnerability.DataSource); u != "" {
		return u
	}
	for _, raw := range m.Vulnerability.URLs {
		if u := findings.SafeHelpURI(raw); u != "" {
			return u
		}
	}
	for _, adv := range m.Vulnerability.Advisories {
		if u := findings.SafeHelpURI(adv.Link); u != "" {
			return u
		}
	}
	for _, rv := range m.RelatedVulnerabilities {
		if u := findings.SafeHelpURI(rv.DataSource); u != "" {
			return u
		}
		for _, raw := range rv.URLs {
			if u := findings.SafeHelpURI(raw); u != "" {
				return u
			}
		}
	}
	return ""
}

func relURI(raw, mount string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "."
	}
	if m := strings.Trim(mount, "/"); m != "" {
		trimmed := strings.TrimRight(p, "/")
		if trimmed == "/"+m || trimmed == "file:///"+m || trimmed == m {
			return "."
		}
		p = sarif.RelURI(p, mount)
	}
	p = strings.TrimLeft(p, "/")
	p = strings.TrimPrefix(p, "./")
	if p == "" {
		return "."
	}
	return p
}

func fixedVersions(versions []string) string {
	if len(versions) == 0 {
		return ""
	}
	seen := make(map[string]struct{}, len(versions))
	var out []string
	for _, raw := range versions {
		v := clipUTF8(strings.TrimSpace(raw), maxFieldBytes)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	sort.Strings(out)
	var b strings.Builder
	for i, v := range out {
		if i > 0 {
			if b.Len()+2 > maxFieldBytes {
				break
			}
			b.WriteString(", ")
		}
		if b.Len()+len(v) > maxFieldBytes {
			b.WriteString(clipUTF8(v, maxFieldBytes-b.Len()))
			break
		}
		b.WriteString(v)
	}
	return b.String()
}

func clipUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes && utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	b.Grow(min(len(s), maxBytes))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			if b.Len()+len("\uFFFD") > maxBytes {
				break
			}
			b.WriteString("\uFFFD")
			i++
			continue
		}
		if b.Len()+size > maxBytes {
			break
		}
		b.WriteString(s[i : i+size])
		i += size
	}
	return b.String()
}

func message(pkgName, version, ruleID string, sev findings.Severity, fixed, help string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Package: %s\nInstalled Version: %s\nVulnerability %s\nSeverity: %s",
		pkgName, version, ruleID, strings.ToUpper(sev.String()))
	if fixed != "" {
		fmt.Fprintf(&b, "\nFixed Version: %s", fixed)
	}
	if help != "" {
		fmt.Fprintf(&b, "\nLink: [%s](%s)", ruleID, help)
	}
	return b.String()
}
