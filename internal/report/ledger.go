package report

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
)

// LedgerSchemaVersion is the ledger.json format version.
const LedgerSchemaVersion = 1

// MaxLedgerRoutes caps how many routes ledger.json lists; TotalRoutes and
// Summary always count them all, and finding/inconclusive routes are kept
// before truncating others.
const MaxLedgerRoutes = 2000

// RouteStatus is the aggregate or per-check coverage status of one HTTP route.
type RouteStatus string

const (
	RouteFinding      RouteStatus = "finding"
	RouteInconclusive RouteStatus = "inconclusive"
	RouteRefuted      RouteStatus = "refuted"
	RouteTested       RouteStatus = "tested"
	RouteUntested     RouteStatus = "untested"
)

// RouteStatuses lists every route status, for documentation and tests.
var RouteStatuses = []RouteStatus{RouteFinding, RouteInconclusive, RouteRefuted, RouteTested, RouteUntested}

func (s RouteStatus) rank() int {
	switch s {
	case RouteUntested:
		return 1
	case RouteTested:
		return 2
	case RouteRefuted:
		return 3
	case RouteInconclusive:
		return 4
	case RouteFinding:
		return 5
	}
	return 0
}

// Valid reports whether s is one of RouteStatuses.
func (s RouteStatus) Valid() bool { return s.rank() > 0 }

// RouteSource names where a route was discovered.
type RouteSource string

const (
	SourceHAR       RouteSource = "har"
	SourceOpenAPI   RouteSource = "openapi"
	SourceCode      RouteSource = "code"
	SourceFlag      RouteSource = "flag"
	SourceStartPage RouteSource = "start-page"
	SourceTool      RouteSource = "tool"
)

// RouteSources lists every route source, for documentation and tests.
var RouteSources = []RouteSource{SourceHAR, SourceOpenAPI, SourceCode, SourceFlag, SourceStartPage, SourceTool}

// Valid reports whether s is one of RouteSources.
func (s RouteSource) Valid() bool { return slices.Contains(RouteSources, s) }

// UntestedCause names why a route was not tested by a check, beyond the
// run-level skip Causes.
type UntestedCause string

const (
	UntestedActionGet       UntestedCause = "action-get"
	UntestedLockoutWrite    UntestedCause = "lockout-write"
	UntestedNoID            UntestedCause = "no-id"
	UntestedURLParam        UntestedCause = "url-param"
	UntestedUnreadableParam UntestedCause = "unreadable-param"
	UntestedNotRecorded     UntestedCause = "not-recorded"
	UntestedOverLimit       UntestedCause = "over-limit"
	UntestedCheckFailed     UntestedCause = "check-failed"
)

// UntestedCauses lists every route-level untested cause, for documentation
// and tests.
var UntestedCauses = []UntestedCause{
	UntestedActionGet, UntestedLockoutWrite, UntestedNoID, UntestedURLParam,
	UntestedUnreadableParam, UntestedNotRecorded, UntestedOverLimit, UntestedCheckFailed,
}

// Valid reports whether c is a valid untested cause (either a run-level
// skip Cause or a route-level UntestedCause).
func (c UntestedCause) Valid() bool {
	return Cause(c).Valid() || slices.Contains(UntestedCauses, c)
}

// Ledger is the per-route HTTP coverage ledger written to ledger.json on
// URL scans.
type Ledger struct {
	SchemaVersion int           `json:"schemaVersion"`
	Target        string        `json:"target"`
	TotalRoutes   int           `json:"totalRoutes"`
	Truncated     bool          `json:"truncated,omitempty"`
	Summary       LedgerSummary `json:"summary"`
	Routes        []RouteEntry  `json:"routes"`
}

// LedgerSummary counts routes by their strongest status across all routes.
type LedgerSummary struct {
	Finding      int `json:"finding"`
	Inconclusive int `json:"inconclusive"`
	Refuted      int `json:"refuted"`
	Tested       int `json:"tested"`
	Untested     int `json:"untested"`
}

// RouteEntry is one (method, path) HTTP route and every check's disposition
// on it.
type RouteEntry struct {
	Method  string            `json:"method,omitempty"`
	Path    string            `json:"path"`
	Sources []RouteSource     `json:"sources"`
	Status  RouteStatus       `json:"status"`
	Checks  []RouteCheckEntry `json:"checks"`
}

// RouteCheckEntry records one check's outcome on a route.
type RouteCheckEntry struct {
	Check       string           `json:"check"`
	Status      RouteStatus      `json:"status"`
	Verdict     findings.Verdict `json:"verdict,omitempty"`
	Blocker     findings.Blocker `json:"blocker,omitempty"`
	Cause       string           `json:"cause,omitempty"`
	Detail      string           `json:"detail,omitempty"`
	Fingerprint string           `json:"fingerprint,omitempty"`
}

// RouteEvent is an observation of a route from discovery or a URL check,
// fed into BuildLedger.
type RouteEvent struct {
	Method      string
	Path        string
	MatchPath   string // concrete path (e.g. filled sweep path) used only to match findings; never serialized
	Source      RouteSource
	Check       string
	Status      RouteStatus
	Cause       string
	Detail      string
	Fingerprint string
}

type routeKey struct {
	method string
	path   string
}

type routeAccum struct {
	key     routeKey
	sources map[RouteSource]bool
	checks  []RouteCheckEntry
}

// BuildLedger builds the per-route coverage ledger for a URL scan from
// enumerated/tested RouteEvents and the run's Findings and PluginResults.
func BuildLedger(run *Run, targetOrigin string, events []RouteEvent) *Ledger {
	if run == nil {
		return nil
	}
	targetOrigin = strings.TrimRight(targetOrigin, "/")
	routes := map[routeKey]*routeAccum{}
	matchMap := map[string]routeKey{} // check + "\x00" + concretePath -> canonical routeKey

	ensure := func(method, path string, src RouteSource) *routeAccum {
		k := routeKey{method: strings.ToUpper(strings.TrimSpace(method)), path: cleanRoutePath(path)}
		acc, ok := routes[k]
		if !ok {
			acc = &routeAccum{key: k, sources: map[RouteSource]bool{}}
			routes[k] = acc
		}
		if src != "" {
			acc.sources[src] = true
		}
		return acc
	}

	addCheck := func(acc *routeAccum, ce RouteCheckEntry) {
		if ce.Check == "" {
			return
		}
		// Upgrade or replace a placeholder tested/untested entry for the same
		// check when a stronger disposition arrives, or avoid keeping both
		// tested and untested for the same check unless distinct.
		if ce.Status.rank() >= RouteRefuted.rank() {
			acc.checks = slices.DeleteFunc(acc.checks, func(x RouteCheckEntry) bool {
				return x.Check == ce.Check && (x.Status == RouteTested || x.Status == RouteUntested)
			})
		}
		if ce.Status == RouteTested {
			// If already has finding/inconclusive/refuted for this check, don't add tested.
			if slices.ContainsFunc(acc.checks, func(x RouteCheckEntry) bool {
				return x.Check == ce.Check && x.Status.rank() >= RouteRefuted.rank()
			}) {
				return
			}
			// Replace untested placeholder from earlier discovery if now tested.
			acc.checks = slices.DeleteFunc(acc.checks, func(x RouteCheckEntry) bool {
				return x.Check == ce.Check && x.Status == RouteUntested
			})
		}
		if ce.Status == RouteUntested {
			if slices.ContainsFunc(acc.checks, func(x RouteCheckEntry) bool {
				return x.Check == ce.Check && x.Status.rank() >= RouteTested.rank()
			}) {
				return
			}
		}
		if !slices.Contains(acc.checks, ce) {
			acc.checks = append(acc.checks, ce)
		}
	}

	for _, ev := range events {
		if ev.Path == "" {
			continue
		}
		acc := ensure(ev.Method, ev.Path, ev.Source)
		if ev.MatchPath != "" && ev.Check != "" {
			matchMap[ev.Check+"\x00"+cleanRoutePath(ev.MatchPath)] = acc.key
		}
		if ev.Check != "" && ev.Status != "" {
			addCheck(acc, RouteCheckEntry{
				Check:       ev.Check,
				Status:      ev.Status,
				Cause:       ev.Cause,
				Detail:      ev.Detail,
				Fingerprint: ev.Fingerprint,
			})
		}
	}

	// Reconcile target-origin findings.
	for _, f := range run.Findings {
		p, ok := originPath(f.Location.URI, targetOrigin)
		if !ok {
			continue
		}
		for _, src := range f.Sources {
			v := src.Verdict
			if v == "" {
				v = f.Verdict
			}
			rk, matched := matchMap[src.Plugin+"\x00"+p]
			var acc *routeAccum
			if matched {
				acc = routes[rk]
			} else if existing := findSingleCheckRoute(routes, src.Plugin, p); existing != nil {
				acc = existing
			} else {
				acc = ensure("", p, defaultSourceForPlugin(src.Plugin))
			}
			addCheck(acc, RouteCheckEntry{
				Check:       src.Plugin,
				Status:      RouteFinding,
				Verdict:     v,
				Blocker:     blockerForSource(f, v),
				Detail:      src.RuleID,
				Fingerprint: f.Fingerprint,
			})
		}
	}

	// Reconcile refuted, inconclusive, and URL gaps from PluginResults, and
	// index plugin status for applicable-check enrichment.
	pluginByID := map[string]PluginResult{}
	for _, pr := range run.Plugins {
		pluginByID[pr.ID] = pr
		for _, c := range pr.Inconclusive() {
			p := cleanRoutePath(c.Path)
			m := methodFromDetail(c.Detail)
			var acc *routeAccum
			if m != "" {
				acc = ensure(m, p, defaultSourceForPlugin(pr.ID))
			} else if existing := findSingleCheckRoute(routes, pr.ID, p); existing != nil {
				acc = existing
			} else {
				acc = ensure("", p, defaultSourceForPlugin(pr.ID))
			}
			addCheck(acc, RouteCheckEntry{
				Check:       pr.ID,
				Status:      RouteInconclusive,
				Blocker:     findings.Blocker(c.Cause),
				Detail:      c.Detail,
				Fingerprint: c.Fingerprint,
			})
		}
		for _, c := range pr.Refuted() {
			p := cleanRoutePath(c.Path)
			m := methodFromDetail(c.Detail)
			var acc *routeAccum
			if m != "" {
				acc = ensure(m, p, defaultSourceForPlugin(pr.ID))
			} else if existing := findSingleCheckRoute(routes, pr.ID, p); existing != nil {
				acc = existing
			} else {
				acc = ensure("", p, defaultSourceForPlugin(pr.ID))
			}
			addCheck(acc, RouteCheckEntry{
				Check:       pr.ID,
				Status:      RouteRefuted,
				Cause:       c.Cause,
				Detail:      c.Detail,
				Fingerprint: c.Fingerprint,
			})
		}
		for _, g := range pr.Gaps() {
			p, ok := gapRoutePath(g.Path, targetOrigin)
			if !ok {
				continue
			}
			m := methodFromDetail(g.Detail)
			var acc *routeAccum
			if m != "" {
				acc = ensure(m, p, defaultSourceForPlugin(pr.ID))
			} else if existing := findSingleCheckRoute(routes, pr.ID, p); existing != nil {
				acc = existing
			} else {
				acc = ensure("", p, defaultSourceForPlugin(pr.ID))
			}
			// Only mark untested when the check did not already produce a stronger disposition on this route.
			addCheck(acc, RouteCheckEntry{
				Check:       pr.ID,
				Status:      RouteUntested,
				Cause:       string(g.Cause),
				Detail:      g.Detail,
				Fingerprint: g.Fingerprint,
			})
		}
	}

	// Enrich GET/HEAD and write routes with applicable-but-untested authz
	// checks when those checks were selected in run.Plugins.
	enrichAuthzChecks(routes, pluginByID, addCheck)

	entries := make([]RouteEntry, 0, len(routes))
	var summary LedgerSummary
	for _, acc := range routes {
		entry := finalizeRoute(acc)
		switch entry.Status {
		case RouteFinding:
			summary.Finding++
		case RouteInconclusive:
			summary.Inconclusive++
		case RouteRefuted:
			summary.Refuted++
		case RouteTested:
			summary.Tested++
		case RouteUntested:
			summary.Untested++
		}
		entries = append(entries, entry)
	}

	sortRoutes(entries)
	total := len(entries)
	truncated := false
	if total > MaxLedgerRoutes {
		truncated = true
		entries = truncateRoutes(entries, MaxLedgerRoutes)
		sortRoutes(entries)
	}

	return &Ledger{
		SchemaVersion: LedgerSchemaVersion,
		Target:        targetOrigin,
		TotalRoutes:   total,
		Truncated:     truncated,
		Summary:       summary,
		Routes:        entries,
	}
}

func enrichAuthzChecks(routes map[routeKey]*routeAccum, plugins map[string]PluginResult, addCheck func(*routeAccum, RouteCheckEntry)) {
	az, hasAz := plugins["access-control"]
	aw, hasAw := plugins["access-control-write"]
	for _, acc := range routes {
		switch acc.key.method {
		case http.MethodGet, http.MethodHead:
			if !hasAz || hasCheck(acc.checks, "access-control") {
				continue
			}
			if cause := unrunCause(az); cause != "" {
				addCheck(acc, RouteCheckEntry{Check: "access-control", Status: RouteUntested, Cause: cause})
			} else if az.Status() == Ran && acc.sources[SourceOpenAPI] && strings.Contains(acc.key.path, "{") {
				// Parameterized OpenAPI route not swept/replayed
				addCheck(acc, RouteCheckEntry{Check: "access-control", Status: RouteUntested, Cause: string(UntestedNotRecorded)})
			} else if az.Status() == Ran && acc.sources[SourceStartPage] && !acc.sources[SourceHAR] && !acc.sources[SourceOpenAPI] && !acc.sources[SourceCode] {
				// Start-page link not in HAR/OpenAPI
				addCheck(acc, RouteCheckEntry{Check: "access-control", Status: RouteUntested, Cause: string(UntestedNotRecorded)})
			}
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			if !hasAw || hasCheck(acc.checks, "access-control-write") {
				continue
			}
			if cause := unrunCause(aw); cause != "" {
				addCheck(acc, RouteCheckEntry{Check: "access-control-write", Status: RouteUntested, Cause: cause})
			} else if aw.Status() == Ran {
				addCheck(acc, RouteCheckEntry{Check: "access-control-write", Status: RouteUntested, Cause: string(UntestedNotRecorded)})
			}
		}
	}
}

func unrunCause(pr PluginResult) string {
	switch pr.Status() {
	case Skipped:
		if pr.Cause() != "" {
			return string(pr.Cause())
		}
		return string(UntestedCheckFailed)
	case Failed, TimedOut:
		if pr.Cause() != "" {
			return string(pr.Cause())
		}
		return string(UntestedCheckFailed)
	}
	return ""
}

func hasCheck(checks []RouteCheckEntry, id string) bool {
	return slices.ContainsFunc(checks, func(c RouteCheckEntry) bool { return c.Check == id })
}

func finalizeRoute(acc *routeAccum) RouteEntry {
	sources := make([]RouteSource, 0, len(acc.sources))
	for s := range acc.sources {
		sources = append(sources, s)
	}
	slices.Sort(sources)

	checks := slices.Clone(acc.checks)
	if checks == nil {
		checks = []RouteCheckEntry{}
	}
	slices.SortFunc(checks, func(a, b RouteCheckEntry) int {
		if c := cmp.Compare(b.Status.rank(), a.Status.rank()); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Check, b.Check); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Fingerprint, b.Fingerprint); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Cause, b.Cause); c != 0 {
			return c
		}
		return cmp.Compare(a.Detail, b.Detail)
	})

	status := RouteUntested
	for _, c := range checks {
		if c.Status.rank() > status.rank() {
			status = c.Status
		}
	}
	return RouteEntry{
		Method:  acc.key.method,
		Path:    acc.key.path,
		Sources: sources,
		Status:  status,
		Checks:  checks,
	}
}

func sortRoutes(entries []RouteEntry) {
	slices.SortFunc(entries, func(a, b RouteEntry) int {
		if c := cmp.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		return cmp.Compare(a.Method, b.Method)
	})
}

// truncateRoutes keeps at most limit entries, prioritizing higher-severity
// dispositions (finding, then inconclusive, then refuted, then tested, then
// untested) and sorting deterministically within each tier.
func truncateRoutes(entries []RouteEntry, limit int) []RouteEntry {
	byPriority := slices.Clone(entries)
	slices.SortStableFunc(byPriority, func(a, b RouteEntry) int {
		return cmp.Compare(b.Status.rank(), a.Status.rank())
	})
	return slices.Clone(byPriority[:limit])
}

func findSingleCheckRoute(routes map[routeKey]*routeAccum, check, path string) *routeAccum {
	var found *routeAccum
	for k, acc := range routes {
		if k.path != path || !hasCheck(acc.checks, check) {
			continue
		}
		if found != nil {
			return nil
		}
		found = acc
	}
	return found
}

func blockerForSource(f findings.Finding, v findings.Verdict) findings.Blocker {
	if v == findings.CheckByHand {
		return f.Blocker
	}
	return ""
}

func defaultSourceForPlugin(plugin string) RouteSource {
	switch plugin {
	case "served-secrets", "public-maps":
		return SourceStartPage
	case "access-control", "access-control-write":
		return SourceHAR
	case "login-throttle", "login-spray", "rate-limit", "reset-limit", "signup-limit", "code-limit":
		return SourceFlag
	default:
		return SourceTool
	}
}

func cleanRoutePath(p string) string {
	p = strings.TrimSpace(p)
	if strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") {
		if u, err := url.Parse(p); err == nil {
			return URLPath(u)
		}
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return URLGapPath(p)
}

func originPath(uri, targetOrigin string) (string, bool) {
	u, err := url.Parse(uri)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", false
	}
	orig := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	if orig != strings.ToLower(targetOrigin) {
		return "", false
	}
	return URLPath(u), true
}

func gapRoutePath(p, targetOrigin string) (string, bool) {
	if strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") {
		return originPath(p, targetOrigin)
	}
	if !strings.HasPrefix(p, "/") {
		return "", false
	}
	return URLGapPath(p), true
}

var detailMethods = []string{
	http.MethodGet, http.MethodHead, http.MethodPost,
	http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions,
}

func methodFromDetail(detail string) string {
	for _, m := range detailMethods {
		if detail == m || strings.HasPrefix(detail, m+" ") {
			return m
		}
	}
	return ""
}

// LedgerSummaryLine returns a concise one-line route coverage summary for
// terminal and HTML output, or "" when r.Ledger is nil.
func (r *Run) LedgerSummaryLine() string {
	if r == nil || r.Ledger == nil {
		return ""
	}
	s := r.Ledger.Summary
	line := fmt.Sprintf("Route coverage ledger (ledger.json): %d route(s) (%d finding, %d inconclusive, %d refuted, %d tested, %d untested)",
		r.Ledger.TotalRoutes, s.Finding, s.Inconclusive, s.Refuted, s.Tested, s.Untested)
	if r.Ledger.Truncated {
		line += fmt.Sprintf(" — first %d listed", len(r.Ledger.Routes))
	}
	return line + "."
}

// WriteLedger writes r.Ledger as indented JSON.
func WriteLedger(w io.Writer, r *Run) error {
	if r == nil || r.Ledger == nil {
		return errors.New("run has no route coverage ledger")
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r.Ledger)
}
