package report

import (
	"fmt"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
)

// ValidateLedger verifies structural, ordering, sanitization, summary, and
// cross-file invariants between run (report.json) and l (ledger.json).
func ValidateLedger(run *Run, l *Ledger) []string {
	var errs []string
	if l == nil {
		return []string{"ledger is nil"}
	}
	if l.SchemaVersion != LedgerSchemaVersion {
		errs = append(errs, fmt.Sprintf("schemaVersion = %d, want %d", l.SchemaVersion, LedgerSchemaVersion))
	}
	if l.Target == "" {
		errs = append(errs, "target is empty")
	}
	if l.TotalRoutes < len(l.Routes) {
		errs = append(errs, fmt.Sprintf("totalRoutes = %d < len(routes) = %d", l.TotalRoutes, len(l.Routes)))
	}
	if l.Truncated && len(l.Routes) != MaxLedgerRoutes {
		errs = append(errs, fmt.Sprintf("truncated=true but len(routes)=%d (want %d)", len(l.Routes), MaxLedgerRoutes))
	}
	if !l.Truncated && l.TotalRoutes != len(l.Routes) {
		errs = append(errs, fmt.Sprintf("truncated=false but totalRoutes=%d != len(routes)=%d", l.TotalRoutes, len(l.Routes)))
	}

	var gotSummary LedgerSummary
	seen := map[routeKey]bool{}
	foundFPs := map[string]bool{}
	refutedFPs := map[string]bool{}
	inconclusiveFPs := map[string]bool{}

	for i, r := range l.Routes {
		if r.Path == "" || !strings.HasPrefix(r.Path, "/") {
			errs = append(errs, fmt.Sprintf("routes[%d].path %q must start with /", i, r.Path))
		}
		if strings.HasPrefix(r.Path, "//") {
			errs = append(errs, fmt.Sprintf("routes[%d].path %q must not start with //", i, r.Path))
		}
		if strings.Contains(r.Path, "://") {
			errs = append(errs, fmt.Sprintf("routes[%d].path %q must not contain URL scheme", i, r.Path))
		}
		if hasControlChars(r.Path) {
			errs = append(errs, fmt.Sprintf("routes[%d].path %q must not contain control characters", i, r.Path))
		}
		if strings.ContainsAny(r.Path, "?#;") {
			errs = append(errs, fmt.Sprintf("routes[%d].path %q must not contain query, fragment, or path parameter", i, r.Path))
		}
		if !r.Status.Valid() {
			errs = append(errs, fmt.Sprintf("routes[%d].status %q is invalid", i, r.Status))
		}
		if len(r.Sources) == 0 {
			errs = append(errs, fmt.Sprintf("routes[%d] has no sources", i))
		}
		for _, s := range r.Sources {
			if !s.Valid() {
				errs = append(errs, fmt.Sprintf("routes[%d] has invalid source %q", i, s))
			}
		}
		k := routeKey{method: r.Method, path: r.Path}
		if seen[k] {
			errs = append(errs, fmt.Sprintf("duplicate route %q %q", r.Method, r.Path))
		}
		seen[k] = true
		if i > 0 {
			prev := l.Routes[i-1]
			if r.Path < prev.Path || (r.Path == prev.Path && r.Method < prev.Method) {
				errs = append(errs, fmt.Sprintf("routes[%d] (%s %s) is out of order after (%s %s)", i, r.Method, r.Path, prev.Method, prev.Path))
			}
		}
		best := RouteUntested
		for j, c := range r.Checks {
			if c.Check == "" {
				errs = append(errs, fmt.Sprintf("routes[%d].checks[%d] has empty check", i, j))
			}
			if !c.Status.Valid() {
				errs = append(errs, fmt.Sprintf("routes[%d].checks[%d].status %q is invalid", i, j, c.Status))
			}
			if c.Status.rank() > best.rank() {
				best = c.Status
			}
			if c.Status == RouteFinding {
				if c.Verdict != "" && !c.Verdict.Valid() {
					errs = append(errs, fmt.Sprintf("routes[%d].checks[%d].verdict %q is invalid", i, j, c.Verdict))
				}
				if c.Blocker != "" && !c.Blocker.Valid() {
					errs = append(errs, fmt.Sprintf("routes[%d].checks[%d].blocker %q is invalid", i, j, c.Blocker))
				}
				if c.Fingerprint != "" {
					foundFPs[c.Fingerprint] = true
				}
			}
			if c.Status == RouteInconclusive && c.Fingerprint != "" {
				inconclusiveFPs[c.Fingerprint] = true
			}
			if c.Status == RouteRefuted && c.Fingerprint != "" {
				refutedFPs[c.Fingerprint] = true
			}
			if c.Status == RouteUntested && c.Cause != "" && !UntestedCause(c.Cause).Valid() && !gapCauseValid(GapCause(c.Cause)) && !stopValid(Stop(c.Cause)) {
				errs = append(errs, fmt.Sprintf("routes[%d].checks[%d].cause %q is invalid", i, j, c.Cause))
			}
		}
		if r.Status != best {
			errs = append(errs, fmt.Sprintf("routes[%d].status = %q, want %q from checks", i, r.Status, best))
		}
		if !l.Truncated {
			switch r.Status {
			case RouteFinding:
				gotSummary.Finding++
			case RouteInconclusive:
				gotSummary.Inconclusive++
			case RouteRefuted:
				gotSummary.Refuted++
			case RouteTested:
				gotSummary.Tested++
			case RouteUntested:
				gotSummary.Untested++
			}
		}
	}

	if !l.Truncated && gotSummary != l.Summary {
		errs = append(errs, fmt.Sprintf("summary = %+v, want %+v", l.Summary, gotSummary))
	}
	if l.Truncated {
		sumTotal := l.Summary.Finding + l.Summary.Inconclusive + l.Summary.Refuted + l.Summary.Tested + l.Summary.Untested
		if sumTotal != l.TotalRoutes {
			errs = append(errs, fmt.Sprintf("summary total = %d != totalRoutes = %d", sumTotal, l.TotalRoutes))
		}
	}

	if run != nil {
		for _, f := range run.Findings {
			if _, ok := originPath(f.Location.URI, l.Target); !ok {
				continue
			}
			if f.Fingerprint != "" && !foundFPs[f.Fingerprint] {
				errs = append(errs, fmt.Sprintf("target-origin finding %s (%s) missing from ledger", f.RuleID, f.Fingerprint))
			}
		}
		for _, pr := range run.Plugins {
			for _, c := range pr.Inconclusive() {
				if _, ok := cleanCandidatePath(c.Path, l.Target); !ok {
					continue
				}
				if c.Fingerprint != "" && !inconclusiveFPs[c.Fingerprint] {
					errs = append(errs, fmt.Sprintf("inconclusive candidate %s (%s) missing from ledger", c.Path, c.Fingerprint))
				}
			}
			if !l.Truncated {
				for _, c := range pr.Refuted() {
					if _, ok := cleanCandidatePath(c.Path, l.Target); !ok {
						continue
					}
					if c.Fingerprint != "" && !refutedFPs[c.Fingerprint] {
						errs = append(errs, fmt.Sprintf("refuted candidate %s (%s) missing from ledger", c.Path, c.Fingerprint))
					}
				}
			}
		}
	}
	_ = findings.Confirmed
	return errs
}

func gapCauseValid(c GapCause) bool {
	switch c {
	case GapTooLarge, GapTooDeep, GapNotParsed, GapOverLimit, GapNoAnswer, GapObjectGone:
		return true
	}
	return false
}

func stopValid(s Stop) bool {
	switch s {
	case StopTimeLimit, StopMemoryKill, StopProcessLimit, StopKilled, StopOutputLimit, StopCountersUnread, StopTargetStopped, StopFileLimit, StopHostBlocked:
		return true
	}
	return false
}
