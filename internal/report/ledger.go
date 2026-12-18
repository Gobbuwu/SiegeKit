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

	ensure := func(method, path string, src RouteSource) (*routeAccum, bool) {
		clean, ok := cleanRoutePath(path)
		if !ok {
			return nil, false
		}
		k := routeKey{method: strings.ToUpper(strings.TrimSpace(method)), path: clean}
		acc, exists := routes[k]
		if !exists {
			acc = &routeAccum{key: k, sources: map[RouteSource]bool{}}
			routes[k] = acc
		}
		if src != "" {
			acc.sources[src] = true
		}
		return acc, true
	}

	addCheck := func(acc *routeAccum, ce RouteCheckEntry, replaceTested bool) {
		if acc == nil || ce.Check == "" {
			return
		}
		// Upgrade or replace a placeholder tested/untested entry for the same
		// check when a stronger disposition arrives, or let a concrete gap from
		// pr.Gaps() supersede an event-level RouteTested placeholder.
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
			minRank := RouteTested.rank()
			if replaceTested {
				minRank = RouteRefuted.rank()
			}
			if slices.ContainsFunc(acc.checks, func(x RouteCheckEntry) bool {
				return x.Check == ce.Check && x.Status.rank() >= minRank
			}) {
				return
			}
			if replaceTested {
				acc.checks = slices.DeleteFunc(acc.checks, func(x RouteCheckEntry) bool {
					return x.Check == ce.Check && x.Status == RouteTested
				})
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
		acc, ok := ensure(ev.Method, ev.Path, ev.Source)
		if !ok {
			continue
		}
		if ev.MatchPath != "" && ev.Check != "" {
			if matchClean, ok := cleanRoutePath(ev.MatchPath); ok {
				matchMap[ev.Check+"\x00"+matchClean] = acc.key
			}
		}
		if ev.Check != "" && ev.Status != "" {
			addCheck(acc, RouteCheckEntry{
				Check:       ev.Check,
				Status:      ev.Status,
				Cause:       ev.Cause,
				Detail:      ev.Detail,
				Fingerprint: ev.Fingerprint,
			}, false)
		}
	}

	resolveCheckRoute := func(checkID, p, detail string) *routeAccum {
		if m := methodFromDetail(detail); m == "WS" {
			acc, _ := ensure(m, p, defaultSourceForPlugin(checkID))
			return acc
		}
		if rk, matched := matchMap[checkID+"\x00"+p]; matched {
			if acc := routes[rk]; acc != nil {
				return acc
			}
		}
		if m := methodFromDetail(detail); m != "" {
			acc, _ := ensure(m, p, defaultSourceForPlugin(checkID))
			return acc
		}
		if existing := findSingleCheckRoute(routes, checkID, p); existing != nil {
			return existing
		}
		switch checkID {
		case "access-control":
			if acc := routes[routeKey{http.MethodGet, p}]; acc != nil {
				return acc
			}
			if acc := routes[routeKey{http.MethodHead, p}]; acc != nil {
				return acc
			}
			if strings.HasPrefix(detail, "a route from ") || strings.HasPrefix(detail, "a swept route") {
				acc, _ := ensure(http.MethodGet, p, SourceOpenAPI)
				return acc
			}
		case "access-control-write":
			if acc := findSingleWriteRoute(routes, p); acc != nil {
				return acc
			}
		}
		acc, _ := ensure("", p, defaultSourceForPlugin(checkID))
		return acc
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
			var acc *routeAccum
			if src.Plugin == "websocket" && src.RuleID != "websocket-cross-origin" {
				if wsAcc := routes[routeKey{"WS", p}]; wsAcc != nil {
					acc = wsAcc
				}
			}
			if acc == nil {
				if rk, matched := matchMap[src.Plugin+"\x00"+p]; matched {
					acc = routes[rk]
				} else if existing := findSingleCheckRoute(routes, src.Plugin, p); existing != nil {
					acc = existing
				} else {
					acc, _ = ensure("", p, defaultSourceForPlugin(src.Plugin))
				}
			}
			addCheck(acc, RouteCheckEntry{
				Check:       src.Plugin,
				Status:      RouteFinding,
				Verdict:     v,
				Blocker:     blockerForSource(f, v),
				Detail:      src.RuleID,
				Fingerprint: f.Fingerprint,
			}, false)
		}
	}

	// Reconcile refuted, inconclusive, and URL gaps from PluginResults, and
	// index plugin status for applicable-check enrichment.
	pluginByID := map[string]PluginResult{}
	for _, pr := range run.Plugins {
		pluginByID[pr.ID] = pr
		for _, c := range pr.Inconclusive() {
			p, ok := cleanCandidatePath(c.Path, targetOrigin)
			if !ok {
				continue
			}
			acc := resolveCheckRoute(pr.ID, p, c.Detail)
			addCheck(acc, RouteCheckEntry{
				Check:       pr.ID,
				Status:      RouteInconclusive,
				Blocker:     findings.Blocker(c.Cause),
				Detail:      c.Detail,
				Fingerprint: c.Fingerprint,
			}, false)
		}
		for _, c := range pr.Refuted() {
			p, ok := cleanCandidatePath(c.Path, targetOrigin)
			if !ok {
				continue
			}
			acc := resolveCheckRoute(pr.ID, p, c.Detail)
			addCheck(acc, RouteCheckEntry{
				Check:       pr.ID,
				Status:      RouteRefuted,
				Cause:       c.Cause,
				Detail:      c.Detail,
				Fingerprint: c.Fingerprint,
			}, false)
		}
		for _, g := range pr.Gaps() {
			p, ok := gapRoutePath(g.Path, targetOrigin)
			if !ok {
				continue
			}
			acc := resolveCheckRoute(pr.ID, p, g.Detail)
			addCheck(acc, RouteCheckEntry{
				Check:       pr.ID,
				Status:      RouteUntested,
				Cause:       string(g.Cause),
				Detail:      g.Detail,
				Fingerprint: g.Fingerprint,
			}, true)
		}
	}

	// Enrich GET/HEAD and write routes with applicable-but-untested authz
	// checks when those checks were selected in run.Plugins.
	enrichAuthzChecks(routes, pluginByID, func(acc *routeAccum, ce RouteCheckEntry) {
		addCheck(acc, ce, false)
	})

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
			} else if az.Status() == Ran && (acc.sources[SourceOpenAPI] || acc.sources[SourceCode] || acc.sources[SourceStartPage]) {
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
	case Skipped, Failed, TimedOut:
		if pr.Cause() != "" {
			return string(pr.Cause())
		}
		if pr.Stop() != "" {
			return string(pr.Stop())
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

func findSingleWriteRoute(routes map[routeKey]*routeAccum, path string) *routeAccum {
	var found *routeAccum
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if acc := routes[routeKey{m, path}]; acc != nil {
			if found != nil {
				return nil
			}
			found = acc
		}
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

func hasHTTPScheme(s string) bool {
	if len(s) >= 7 && strings.EqualFold(s[:7], "http://") {
		return true
	}
	return len(s) >= 8 && strings.EqualFold(s[:8], "https://")
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func stripControlChars(s string) string {
	if !hasControlChars(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x20 && s[i] != 0x7f {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func cleanRoutePath(p string) (string, bool) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", false
	}
	if hasHTTPScheme(p) {
		u, err := url.Parse(p)
		if err != nil {
			return "", false
		}
		p = URLPath(u)
	}
	if strings.HasPrefix(p, "//") || strings.Contains(p, "://") {
		return "", false
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = stripControlChars(URLGapPath(p))
	if p == "" || strings.HasPrefix(p, "//") || strings.Contains(p, "://") {
		return "", false
	}
	return p, true
}

func cleanCandidatePath(p, targetOrigin string) (string, bool) {
	if hasHTTPScheme(strings.TrimSpace(p)) {
		p, ok := originPath(p, targetOrigin)
		if !ok {
			return "", false
		}
		return cleanRoutePath(p)
	}
	return cleanRoutePath(p)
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
	p := stripControlChars(URLPath(u))
	if strings.HasPrefix(p, "//") {
		return "", false
	}
	return p, true
}

func gapRoutePath(p, targetOrigin string) (string, bool) {
	p = strings.TrimSpace(p)
	if hasHTTPScheme(p) {
		return originPath(p, targetOrigin)
	}
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return "", false
	}
	return cleanRoutePath(p)
}

var detailMethods = []string{
	http.MethodGet, http.MethodHead, http.MethodPost,
	http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions, "WS",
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
