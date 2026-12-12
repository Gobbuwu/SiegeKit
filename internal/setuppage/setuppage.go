// Package setuppage checks whether well-known first-run setup and install
// routes (plus any user-named --setup-path routes) remain reachable after
// setup (issue #132, ADR 0105, OWASP WSTG-CONF-05). Only GET requests are
// sent, so the check runs on deployed targets too.
package setuppage

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
	"github.com/Gobbuwu/SiegeKit/internal/webform"
)

// ID, Name and Family describe the check in plans and reports.
const (
	ID     = "setup-page"
	Name   = "First-run setup and install pages"
	Family = "dast"
)

// MaxSize caps the body read from each setup probe, matching ratelimit.MaxAnswer.
const MaxSize = 2 << 20

// MaxCustomPaths caps how many user-named --setup-path routes can be added.
const MaxCustomPaths = 20

// DefaultPaths are the well-known first-run setup and install routes probed on
// every URL target (ADR 0105).
var DefaultPaths = []string{
	"/setup",
	"/install",
	"/installer",
	"/install.php",
	"/setup.php",
	"/wp-admin/install.php",
	"/wp-admin/setup-config.php",
	"/_setup",
	"/admin/setup",
	"/admin/install",
}

// ParsePaths validates a comma-separated --setup-path flag value against t's
// origin. Each item must be a path starting with a single "/" or an http(s) URL
// on t's origin, with no fragment, at most MaxCustomPaths unique paths.
func ParsePaths(raw string, t *target.URL) ([]string, error) {
	parts := strings.Split(raw, ",")
	var out []string
	seen := map[string]bool{}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, errors.New("--setup-path has an empty path")
		}
		var candidate string
		lower := strings.ToLower(p)
		switch {
		case strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://"):
			candidate = p
		case strings.HasPrefix(p, "//"):
			return nil, fmt.Errorf("--setup-path %q must start with a single /", p)
		case strings.HasPrefix(p, "/"):
			candidate = t.Origin() + p
		default:
			return nil, fmt.Errorf("--setup-path %q must start with / or be a URL on %s", p, t.Origin())
		}
		u, query, err := target.OnOrigin(t, candidate, "--setup-path", true)
		if err != nil {
			return nil, err
		}
		path := u.Path
		if query != "" {
			path += "?" + query
		}
		if seen[path] {
			continue
		}
		if len(out) >= MaxCustomPaths {
			return nil, fmt.Errorf("--setup-path accepts at most %d paths", MaxCustomPaths)
		}
		seen[path] = true
		out = append(out, path)
	}
	return out, nil
}

// Paths returns the deduplicated list of paths Check probes: DefaultPaths
// followed by any custom paths not already in DefaultPaths.
func Paths(custom []string) []string {
	out := slices.Clone(DefaultPaths)
	for _, p := range custom {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// Hit is one setup or install route that answered 200 differently from a
// random nonexistent path.
type Hit struct {
	URL      string
	Path     string
	HasForm  bool
	Custom   bool
	Outsider bool // reached as account C (SIEGEKIT_SESSION_C) after anonymous was closed
	Status   errkind.Status
	Length   int64
}

// Missed is one path whose probe got no usable answer.
type Missed struct {
	Path    string
	Status  errkind.Status
	Err     error
	Outcome errkind.Outcome
}

// Result is what Check observed.
type Result struct {
	Hits          []Hit
	Tried         int
	OutsiderTried int
	Missed        []Missed
}

// Gaps returns one named report.Gap per missed path.
func (r Result) Gaps() []report.Gap {
	if len(r.Missed) == 0 {
		return nil
	}
	out := make([]report.Gap, 0, len(r.Missed))
	for _, m := range r.Missed {
		cause := report.GapNoAnswer
		if m.Outcome == errkind.TooLarge {
			cause = report.GapTooLarge
		}
		detail := fmt.Sprintf("the target answered %d", m.Status)
		if m.Err != nil {
			detail = m.Err.Error()
		}
		out = append(out, report.URLGap(cause, m.Path, detail))
	}
	return out
}

// Summary describes r in one line for reports.
func Summary(r Result) string {
	s := fmt.Sprintf("checked %d setup/install path(s): %d open", r.Tried, len(r.Hits))
	if r.OutsiderTried > 0 {
		s += fmt.Sprintf(" (plus %d path(s) checked as account C)", r.OutsiderTried)
	}
	return s
}

func randomControlPath() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "/siegekit-not-found-0000000000000000"
	}
	return "/siegekit-not-found-" + hex.EncodeToString(b[:])
}

func normalizeBody(body []byte, probedPath string) string {
	s := string(body)
	basePath, _, _ := strings.Cut(probedPath, "?")
	for _, tok := range []string{probedPath, basePath, url.PathEscape(probedPath), url.PathEscape(basePath)} {
		if tok != "" && tok != "/" {
			s = strings.ReplaceAll(s, tok, "")
		}
	}
	// Strip per-request random tokens (e.g. CSP nonces, build hashes) across
	// the full HTML body while keeping page structure intact.
	return strings.TrimSpace(webform.StripTokens(s))
}

func looksHTML(h http.Header, body []byte) bool {
	ct := strings.ToLower(h.Get("Content-Type"))
	if strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml+xml") {
		return true
	}
	t := strings.ToLower(strings.TrimSpace(string(body[:min(len(body), 256)])))
	return strings.HasPrefix(t, "<!doctype html") || strings.HasPrefix(t, "<html") || strings.HasPrefix(t, "<form")
}

// Check probes DefaultPaths plus custom paths with GET requests (no login, and
// when sessionC is non-nil, also as outsider account C for paths not already
// open to anonymous visitors). It compares 200 answers against a random
// nonexistent path to suppress SPA catch-all shells.
func Check(ctx context.Context, sess *egress.Session, custom []string, sessionC http.Header, rate float64) (Result, error) {
	var res Result
	var interval time.Duration
	if rate > 0 {
		interval = time.Duration(float64(time.Second) / rate)
	}
	paths := Paths(custom)
	customSet := map[string]bool{}
	for _, p := range custom {
		customSet[p] = true
	}

	probePass := func(paths []string, session http.Header, outsider bool) (open map[string]bool, stopped bool, err error) {
		open = map[string]bool{}
		hdr := http.Header{"Accept": {webform.HTMLAccept}}
		for k, vs := range session {
			hdr[k] = slices.Clone(vs)
		}
		if err := sess.Pace(ctx, interval); err != nil {
			return open, false, err
		}
		if err := ctx.Err(); err != nil {
			return open, false, err
		}
		ctrlPath := randomControlPath()
		ctrlAns, ctrlOut, ctrlErr := sess.Send(ctx, http.MethodGet, ctrlPath, hdr, nil, MaxSize)
		if ctrlOut == errkind.ToolGaveUp {
			return open, false, ctx.Err()
		}
		if egress.IsBlocked(ctrlErr) {
			return open, true, nil
		}
		if ctrlOut.Inconclusive() {
			reason := fmt.Sprintf("the catch-all control request did not give a usable answer (%v)", ctrlOut)
			if ctrlErr != nil {
				reason = fmt.Sprintf("the catch-all control request failed (%v)", ctrlErr)
			} else if ctrlAns != nil {
				reason = fmt.Sprintf("the catch-all control request answered %d", ctrlAns.Status)
			}
			for _, p := range paths {
				res.Missed = append(res.Missed, Missed{
					Path:    p,
					Err:     fmt.Errorf("not tried: %s, so SiegeKit stopped probing", reason),
					Outcome: errkind.NotSent,
				})
			}
			return open, true, nil
		}
		ctrlIs200 := !ctrlOut.Inconclusive() && ctrlAns != nil && ctrlAns.Status == http.StatusOK
		ctrlRaw, ctrlNorm := "", ""
		if ctrlIs200 {
			ctrlRaw = strings.TrimSpace(webform.StripTokens(string(ctrlAns.Body)))
			ctrlNorm = normalizeBody(ctrlAns.Body, ctrlPath)
		}

		t := sess.Config().Target
		for i, p := range paths {
			if err := sess.Pace(ctx, interval); err != nil {
				return open, false, err
			}
			if err := ctx.Err(); err != nil {
				return open, false, err
			}
			if outsider {
				res.OutsiderTried++
			} else {
				res.Tried++
			}
			ans, o, err := sess.Send(ctx, http.MethodGet, p, hdr, nil, MaxSize)
			var status errkind.Status
			var body []byte
			var respHdr http.Header
			if ans != nil {
				status, body, respHdr = ans.Status, ans.Body, ans.Header
			}
			if o == errkind.ToolGaveUp {
				return open, false, ctx.Err()
			}
			if egress.IsBlocked(err) {
				return open, true, nil
			}
			if o.Inconclusive() {
				res.Missed = append(res.Missed, Missed{Path: p, Status: status, Err: err, Outcome: o})
				if o == errkind.Timeout {
					for _, rest := range paths[i+1:] {
						res.Missed = append(res.Missed, Missed{
							Path:    rest,
							Err:     errors.New("not tried: an earlier setup path timed out, so SiegeKit stopped probing"),
							Outcome: errkind.NotSent,
						})
					}
					return open, true, nil
				}
				continue
			}
			if status != http.StatusOK {
				continue
			}
			if ctrlIs200 && (strings.TrimSpace(webform.StripTokens(string(body))) == ctrlRaw || normalizeBody(body, p) == ctrlNorm) {
				continue // matches the app's SPA catch-all / soft-404 shell
			}
			fullURL := t.Origin() + p
			pu, perr := url.Parse(fullURL)
			hasForm := perr == nil && looksHTML(respHdr, body) && webform.Read(body).HasNonLoginPostForm(pu, t)
			isCustom := customSet[p]
			if !hasForm && !isCustom {
				continue
			}
			open[p] = true
			res.Hits = append(res.Hits, Hit{
				URL:      fullURL,
				Path:     p,
				HasForm:  hasForm,
				Custom:   isCustom,
				Outsider: outsider,
				Status:   status,
				Length:   int64(len(body)),
			})
		}
		return open, false, nil
	}

	anonOpen, stopped, err := probePass(paths, nil, false)
	if err != nil {
		return res, err
	}
	if !stopped && len(sessionC) > 0 {
		var remaining []string
		for _, p := range paths {
			if !anonOpen[p] {
				remaining = append(remaining, p)
			}
		}
		if len(remaining) > 0 {
			if _, _, err := probePass(remaining, sessionC, true); err != nil {
				return res, err
			}
		}
	}
	return res, ctx.Err()
}

// Findings turns r's open setup/install hits into findings.
func Findings(r Result) []findings.Finding {
	if len(r.Hits) == 0 {
		return nil
	}
	out := make([]findings.Finding, 0, len(r.Hits))
	for _, h := range r.Hits {
		uri := strings.SplitN(h.URL, "?", 2)[0]
		sev := findings.High
		blocker := findings.MaybeByDesign
		var cwes []string
		var msg string
		if h.Outsider {
			cwes = []string{"CWE-284", "CWE-862"}
			if h.HasForm {
				msg = fmt.Sprintf("GET %s did not serve a setup page without a login, but answered 200 with a POST form to outsider account C (%s) and differed from a random nonexistent path. A first-run setup or install page left reachable to non-admin accounts after setup can let another user re-run setup or claim administrator privileges. Close the route (answer 404 or 403) once initial setup is complete.", h.Path, authz.SessionEnvC)
			} else {
				sev = findings.Medium
				blocker = findings.OutcomeUnseen
				msg = fmt.Sprintf("GET %s (named by --setup-path) did not serve a 200 page without a login, but answered 200 to outsider account C (%s) and differed from a random nonexistent path. No static POST <form> was found in the HTML, so it may render in JavaScript or return a status page; verify that first-run setup is closed to non-admin users.", h.Path, authz.SessionEnvC)
			}
		} else {
			cwes = []string{"CWE-284", "CWE-306"}
			if h.HasForm {
				msg = fmt.Sprintf("GET %s answered 200 with a POST form to a request with no login and differed from a random nonexistent path. A first-run setup or install wizard left reachable after setup lets an unauthenticated visitor claim administrator privileges or reconfigure the instance (OWASP WSTG-CONF-05). Close the route (answer 404 or 403) once initial setup is complete.", h.Path)
			} else {
				sev = findings.Medium
				blocker = findings.OutcomeUnseen
				msg = fmt.Sprintf("GET %s (named by --setup-path) answered 200 to a request with no login and differed from a random nonexistent path. No static POST <form> was found in the HTML, so it may render in JavaScript or return an already-configured page; verify that first-run setup is closed after setup.", h.Path)
			}
		}
		f := findings.Finding{
			RuleID:   "open-setup-page",
			Title:    "First-run setup or install page is reachable",
			Message:  msg,
			Severity: sev,
			Verdict:  findings.CheckByHand,
			CWEs:     cwes,
			Location: findings.Location{URI: uri},
			Family:   Family,
			Answers:  []findings.Answer{{Status: h.Status, Length: h.Length}},
			Sources:  []findings.Source{{Plugin: ID, RuleID: "open-setup-page"}},
		}
		f.ByHand(blocker, "Open this URL in a browser after initial setup is complete: if it still lets a visitor run first-run setup or claim an admin account, make it answer 404 or 403 once setup is locked.")
		f.ComputeFingerprint()
		out = append(out, f)
	}
	return out
}
