// Package osv converts OSV-Scanner's JSON report to findings (ADR 0098).
//
// OSV-Scanner groups aliased advisories per package (GHSA, PYSEC, GO, CVE) and
// computes a group max_severity score. SiegeKit promotes any CVE ID in the
// group to the primary RuleID and moves the other valid advisory IDs into
// Aliases (ADR 0083) so findings deduplicate cleanly alongside Trivy and keep
// stable fingerprints across database updates. The report is untrusted input
// (threat model T7): size is limited and values are only decoded.
package osv

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/logparse"
	"github.com/Gobbuwu/SiegeKit/internal/sarif"
	"github.com/Gobbuwu/SiegeKit/internal/trivy"
)

// MaxSize is the largest report accepted, in bytes.
const MaxSize = sarif.MaxSize

const (
	// maxSourcePath caps source.path at Linux PATH_MAX so oversized paths
	// cannot amplify fingerprint hashing or report size across groups (T7).
	maxSourcePath = 4096
	// maxFieldBytes caps package name and version/commit copied into each
	// finding message so oversized package-level fields cannot amplify heap
	// across thousands of groups (T7).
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

type result struct {
	Source struct {
		Path string `json:"path"`
		Type string `json:"type"`
	} `json:"source"`
	Packages []pkgVulns `json:"packages"`
}

type pkgVulns struct {
	Package struct {
		Name      string `json:"name"`
		Version   string `json:"version"`
		Commit    string `json:"commit"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Groups           []group  `json:"groups"`
	Vulnerabilities  []vuln   `json:"vulnerabilities"`
	DependencyGroups []string `json:"dependency_groups"`
}

type group struct {
	IDs         []string `json:"ids"`
	Aliases     []string `json:"aliases"`
	MaxSeverity string   `json:"max_severity"`
}

type vuln struct {
	ID       string   `json:"id"`
	Summary  string   `json:"summary"`
	Aliases  []string `json:"aliases"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced string `json:"introduced"`
				Fixed      string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
	DatabaseSpecific struct {
		CWEIDs   []string `json:"cwe_ids"`
		Severity string   `json:"severity"`
	} `json:"database_specific"`
}

// ToFindings reads an OSV-Scanner JSON report and converts every vulnerability
// group (or individual vulnerability when groups are absent) into findings.
func ToFindings(r io.Reader, opt Options) ([]findings.Finding, error) {
	if opt.Plugin == "" || opt.Family == "" {
		return nil, errors.New("plugin and family are required")
	}
	data, err := io.ReadAll(io.LimitReader(r, MaxSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxSize {
		return nil, fmt.Errorf("osv-scanner report larger than %d bytes", MaxSize)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("decode OSV-Scanner report: %w", err)
	}
	if top == nil {
		return nil, errors.New("decode OSV-Scanner report: expected JSON object")
	}
	rawResults, ok := top["results"]
	if !ok {
		return nil, errors.New("decode OSV-Scanner report: missing \"results\" field")
	}
	var results []result
	if string(bytes.TrimSpace(rawResults)) != "null" {
		if err := json.Unmarshal(rawResults, &results); err != nil {
			return nil, fmt.Errorf("decode OSV-Scanner results: %w", err)
		}
	}

	var out []findings.Finding
	for _, res := range results {
		if len(res.Source.Path) > maxSourcePath {
			return nil, errors.New("decode OSV-Scanner report: source path too long")
		}
		uri := logparse.CleanPath(res.Source.Path, opt.MountPath)
		if uri == "" {
			uri = "."
		}
		for _, p := range res.Packages {
			dev := isDevOnly(p.DependencyGroups)
			ver := p.Package.Version
			if ver == "" {
				ver = p.Package.Commit
			}
			pkgName := clipUTF8(logparse.CleanText(clipUTF8(p.Package.Name, maxFieldBytes*4), "", 0), maxFieldBytes)
			pkgVer := clipUTF8(logparse.CleanText(clipUTF8(ver, maxFieldBytes*4), "", 0), maxFieldBytes)
			if len(p.Groups) > 0 {
				vulnIdx := indexVulns(p.Vulnerabilities)
				used := make([]bool, len(p.Vulnerabilities))
				for _, g := range p.Groups {
					matched := groupVulns(g, p.Vulnerabilities, vulnIdx, used)
					allAliases := slices.Clone(g.Aliases)
					for _, v := range matched {
						allAliases = append(allAliases, v.ID)
						allAliases = append(allAliases, v.Aliases...)
					}
					ruleID, al := pickIDs(g.IDs, allAliases)
					if ruleID == "" {
						return nil, errors.New("decode OSV-Scanner report: vulnerability group without an ID")
					}
					out = append(out, buildFinding(opt, uri, p.Package.Name, pkgName, pkgVer, ruleID, al, g.MaxSeverity, matched, dev))
				}
				continue
			}
			for i := range p.Vulnerabilities {
				v := &p.Vulnerabilities[i]
				ruleID, al := pickIDs([]string{v.ID}, v.Aliases)
				if ruleID == "" {
					return nil, errors.New("decode OSV-Scanner report: vulnerability without an ID")
				}
				out = append(out, buildFinding(opt, uri, p.Package.Name, pkgName, pkgVer, ruleID, al, "", []*vuln{v}, dev))
			}
		}
	}
	return out, nil
}

func buildFinding(opt Options, uri, rawPkgName, pkgName, pkgVer, ruleID string, aliases []string, maxSev string, vs []*vuln, dev bool) findings.Finding {
	sev := severity(maxSev, vs)
	title := firstSummary(vs)
	if title == "" {
		title = ruleID
	}
	help := helpURI(vs)
	fixed := fixedVersions(rawPkgName, vs)
	msg := message(pkgName, pkgVer, ruleID, sev, fixed, help)
	if dev {
		msg += trivy.DevNote
	}
	f := findings.Finding{
		Verdict:  findings.Tool,
		RuleID:   ruleID,
		Title:    title,
		Message:  msg,
		Severity: sev,
		CWEs:     cwes(vs),
		Aliases:  aliases,
		Location: findings.Location{URI: uri, StartLine: 1},
		HelpURI:  help,
		Family:   opt.Family,
		Sources:  []findings.Source{{Plugin: opt.Plugin, RuleID: ruleID}},
	}
	f.ComputeFingerprint()
	return f
}

// pickIDs selects the primary RuleID (promoting any valid CVE ID, sorted
// deterministically) and returns the remaining valid, deduplicated, sorted
// aliases capped at findings.MaxAliases.
func pickIDs(ids, aliases []string) (string, []string) {
	var validIDs, validAliases []string
	seenIDs := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if len(id) > 85 || !reAlias.MatchString(id) {
			continue
		}
		if _, ok := seenIDs[id]; !ok {
			seenIDs[id] = struct{}{}
			validIDs = append(validIDs, id)
		}
	}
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

	var primary string
	var idCVEs []string
	for _, id := range validIDs {
		if reCVE.MatchString(id) {
			idCVEs = append(idCVEs, id)
		}
	}
	if len(idCVEs) > 0 {
		sort.Strings(idCVEs)
		primary = idCVEs[0]
	}
	if primary == "" {
		var aliasCVEs []string
		for _, id := range validAliases {
			if reCVE.MatchString(id) {
				aliasCVEs = append(aliasCVEs, id)
			}
		}
		if len(aliasCVEs) > 0 {
			sort.Strings(aliasCVEs)
			primary = aliasCVEs[0]
		}
	}
	if primary == "" && len(validIDs) > 0 {
		primary = validIDs[0]
	}
	if primary == "" && len(validAliases) > 0 {
		primary = validAliases[0]
	}
	if primary == "" {
		return "", nil
	}

	seenRest := make(map[string]struct{}, len(validIDs)+len(validAliases))
	seenRest[primary] = struct{}{}
	var rest []string
	for _, id := range validIDs {
		if _, ok := seenRest[id]; !ok {
			seenRest[id] = struct{}{}
			rest = append(rest, id)
		}
	}
	for _, id := range validAliases {
		if _, ok := seenRest[id]; !ok {
			seenRest[id] = struct{}{}
			rest = append(rest, id)
		}
	}
	return primary, findings.SortAliases(rest)
}

func indexVulns(vs []vuln) map[string]int {
	if len(vs) == 0 {
		return nil
	}
	idx := make(map[string]int, len(vs))
	for i := range vs {
		id := strings.TrimSpace(vs[i].ID)
		if id == "" {
			continue
		}
		if _, exists := idx[id]; !exists {
			idx[id] = i
		}
	}
	return idx
}

func groupVulns(g group, vs []vuln, idx map[string]int, used []bool) []*vuln {
	if len(vs) == 0 || len(idx) == 0 {
		return nil
	}
	var idxs []int
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" {
			return
		}
		pos, ok := idx[id]
		if !ok || used[pos] {
			return
		}
		used[pos] = true
		idxs = append(idxs, pos)
	}
	for _, id := range g.IDs {
		add(id)
	}
	for _, id := range g.Aliases {
		add(id)
	}
	if len(idxs) == 0 {
		return nil
	}
	sort.Ints(idxs)
	matched := make([]*vuln, len(idxs))
	for i, pos := range idxs {
		matched[i] = &vs[pos]
	}
	return matched
}

func severity(maxSev string, vs []*vuln) findings.Severity {
	if maxSev = strings.TrimSpace(maxSev); maxSev != "" {
		if score, err := strconv.ParseFloat(maxSev, 64); err == nil && !math.IsNaN(score) && !math.IsInf(score, 0) {
			switch {
			case score >= 9:
				return findings.Critical
			case score >= 7:
				return findings.High
			case score >= 4:
				return findings.Medium
			case score > 0:
				return findings.Low
			}
		}
	}
	best := findings.Info
	for _, v := range vs {
		var s findings.Severity
		switch strings.ToUpper(strings.TrimSpace(v.DatabaseSpecific.Severity)) {
		case "CRITICAL":
			s = findings.Critical
		case "HIGH":
			s = findings.High
		case "MODERATE", "MEDIUM":
			s = findings.Medium
		case "LOW":
			s = findings.Low
		default:
			s = findings.Info
		}
		if s > best {
			best = s
		}
	}
	return best
}

func firstSummary(vs []*vuln) string {
	for _, v := range vs {
		if s := logparse.CleanText(v.Summary, "", 0); s != "" {
			return s
		}
	}
	return ""
}

func cwes(vs []*vuln) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, v := range vs {
		for _, id := range v.DatabaseSpecific.CWEIDs {
			id = strings.TrimSpace(id)
			if len(id) > 9 || !reCWE.MatchString(id) {
				continue
			}
			if _, ok := seen[id]; !ok {
				seen[id] = struct{}{}
				out = append(out, id)
			}
		}
	}
	return out
}

func helpURI(vs []*vuln) string {
	for _, v := range vs {
		for _, ref := range v.References {
			if strings.EqualFold(ref.Type, "ADVISORY") {
				if u := findings.SafeHelpURI(ref.URL); u != "" {
					return u
				}
			}
		}
	}
	for _, v := range vs {
		for _, ref := range v.References {
			if u := findings.SafeHelpURI(ref.URL); u != "" {
				return u
			}
		}
	}
	return ""
}

func fixedVersions(pkgName string, vs []*vuln) string {
	var matched, fallback []string
	seenMatched := make(map[string]struct{})
	seenFallback := make(map[string]struct{})
	for _, v := range vs {
		for _, aff := range v.Affected {
			pkgMatch := pkgName != "" && strings.EqualFold(aff.Package.Name, pkgName)
			for _, r := range aff.Ranges {
				for _, ev := range r.Events {
					fix := logparse.CleanText(ev.Fixed, "", 0)
					if fix == "" {
						continue
					}
					if pkgMatch {
						if _, ok := seenMatched[fix]; !ok {
							seenMatched[fix] = struct{}{}
							matched = append(matched, fix)
						}
					} else if _, ok := seenFallback[fix]; !ok {
						seenFallback[fix] = struct{}{}
						fallback = append(fallback, fix)
					}
				}
			}
		}
	}
	out := matched
	if len(out) == 0 {
		out = fallback
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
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

func isDevOnly(groups []string) bool {
	if len(groups) == 0 {
		return false
	}
	for _, g := range groups {
		switch strings.ToLower(strings.TrimSpace(g)) {
		case "dev", "development":
		default:
			return false
		}
	}
	return true
}
