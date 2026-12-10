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

	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/sarif"
	"github.com/Gobbuwu/SiegeKit/internal/trivy"
)

// MaxSize is the largest report accepted, in bytes.
const MaxSize = sarif.MaxSize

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
	dec := json.NewDecoder(bytes.NewReader(data))
	var top map[string]json.RawMessage
	if err := dec.Decode(&top); err != nil {
		return nil, fmt.Errorf("decode OSV-Scanner report: %w", err)
	}
	if top == nil {
		return nil, errors.New("decode OSV-Scanner report: expected JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("decode OSV-Scanner report: unexpected data after JSON object")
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
		uri := sarif.RelURI(res.Source.Path, opt.MountPath)
		for _, p := range res.Packages {
			dev := isDevOnly(p.DependencyGroups)
			if len(p.Groups) > 0 {
				for _, g := range p.Groups {
					matched := groupVulns(g, p.Vulnerabilities)
					allAliases := slices.Clone(g.Aliases)
					for _, v := range matched {
						allAliases = append(allAliases, v.ID)
						allAliases = append(allAliases, v.Aliases...)
					}
					ruleID, al := pickIDs(g.IDs, allAliases)
					if ruleID == "" {
						return nil, errors.New("decode OSV-Scanner report: vulnerability group without an ID")
					}
					out = append(out, buildFinding(opt, uri, p, ruleID, al, g.MaxSeverity, matched, dev))
				}
				continue
			}
			for _, v := range p.Vulnerabilities {
				ruleID, al := pickIDs([]string{v.ID}, v.Aliases)
				if ruleID == "" {
					return nil, errors.New("decode OSV-Scanner report: vulnerability without an ID")
				}
				out = append(out, buildFinding(opt, uri, p, ruleID, al, "", []vuln{v}, dev))
			}
		}
	}
	return out, nil
}

func buildFinding(opt Options, uri string, p pkgVulns, ruleID string, aliases []string, maxSev string, vs []vuln, dev bool) findings.Finding {
	sev := severity(maxSev, vs)
	title := firstSummary(vs)
	if title == "" {
		title = ruleID
	}
	help := helpURI(vs)
	fixed := fixedVersions(p.Package.Name, vs)
	msg := message(p.Package.Name, p.Package.Version, ruleID, sev, fixed, help)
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

// pickIDs selects the primary RuleID (promoting any valid CVE ID) and returns
// the remaining valid, deduplicated, sorted aliases capped at findings.MaxAliases.
func pickIDs(ids, aliases []string) (string, []string) {
	var validIDs, validAliases []string
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if reAlias.MatchString(id) && !slices.Contains(validIDs, id) {
			validIDs = append(validIDs, id)
		}
	}
	for _, id := range aliases {
		id = strings.TrimSpace(id)
		if reAlias.MatchString(id) && !slices.Contains(validAliases, id) {
			validAliases = append(validAliases, id)
		}
	}

	var primary string
	for _, id := range validIDs {
		if reCVE.MatchString(id) {
			primary = id
			break
		}
	}
	if primary == "" {
		var cves []string
		for _, id := range validAliases {
			if reCVE.MatchString(id) {
				cves = append(cves, id)
			}
		}
		if len(cves) > 0 {
			sort.Strings(cves)
			primary = cves[0]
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

	var rest []string
	for _, id := range slices.Concat(validIDs, validAliases) {
		if id != primary && !slices.Contains(rest, id) {
			rest = append(rest, id)
		}
	}
	return primary, findings.SortAliases(rest)
}

func groupVulns(g group, vs []vuln) []vuln {
	if len(vs) == 0 {
		return nil
	}
	idSet := map[string]bool{}
	for _, id := range g.IDs {
		idSet[id] = true
	}
	for _, id := range g.Aliases {
		idSet[id] = true
	}
	var matched []vuln
	for _, v := range vs {
		if idSet[v.ID] {
			matched = append(matched, v)
		}
	}
	return matched
}

func severity(maxSev string, vs []vuln) findings.Severity {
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

func firstSummary(vs []vuln) string {
	for _, v := range vs {
		if s := strings.TrimSpace(v.Summary); s != "" {
			return s
		}
	}
	return ""
}

func cwes(vs []vuln) []string {
	var out []string
	for _, v := range vs {
		for _, id := range v.DatabaseSpecific.CWEIDs {
			id = strings.TrimSpace(id)
			if reCWE.MatchString(id) && !slices.Contains(out, id) {
				out = append(out, id)
			}
		}
	}
	return out
}

func helpURI(vs []vuln) string {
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

func fixedVersions(pkgName string, vs []vuln) string {
	var matched, fallback []string
	for _, v := range vs {
		for _, aff := range v.Affected {
			for _, r := range aff.Ranges {
				for _, ev := range r.Events {
					fix := strings.TrimSpace(ev.Fixed)
					if fix == "" {
						continue
					}
					if pkgName != "" && strings.EqualFold(aff.Package.Name, pkgName) {
						if !slices.Contains(matched, fix) {
							matched = append(matched, fix)
						}
					} else if !slices.Contains(fallback, fix) {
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
