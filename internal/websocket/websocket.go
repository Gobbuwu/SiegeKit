// Package websocket implements SiegeKit's WebSocket security checks
// (DoD 1.14, ADR 0113): cookie-authenticated Cross-Site WebSocket Hijacking
// (CSWSH) via GET upgrade handshakes (closing immediately with zero frames
// sent, read-only on both --deployed and local targets) plus local-only HAR
// _webSocketMessages authorization replay across DDP, SockJS DDP, Socket.IO,
// and JSON-RPC/action frames.
package websocket

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

const (
	// ID, Name and Family identify the check in plans and reports.
	ID     = "websocket"
	Name   = "WebSocket cross-origin handshake and message access"
	Family = "dast"

	// MaxEndpoints caps how many unique WebSocket endpoints are tested.
	MaxEndpoints = authz.MaxWebSocketEndpoints
	// MaxAnswer caps the HTTP body size read on a rejected upgrade handshake.
	MaxAnswer = 64 << 10

	// ForeignOrigin is the RFC 2606 unregistrable origin sent in CSWSH probes.
	ForeignOrigin = "https://siegekit-origin-test.invalid"
)

var errStopEndpoint = errors.New("stop endpoint")

// ParseURL validates --ws-url against t's origin. It accepts an http(s):// or
// ws(s):// URL matching t's security and origin (ws matches http; wss matches
// https), or a path starting with a single "/", rejecting fragments and
// userinfo while preserving query parameters (e.g., ?EIO=4&transport=websocket).
func ParseURL(raw string, t *target.URL) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("--ws-url cannot be empty")
	}
	lower := strings.ToLower(raw)
	var candidate string
	switch {
	case strings.HasPrefix(lower, "ws://"):
		if t.Scheme != "http" {
			return "", fmt.Errorf("--ws-url %q uses ws://, which does not match %s targets", raw, t.Scheme)
		}
		candidate = "http://" + raw[len("ws://"):]
	case strings.HasPrefix(lower, "wss://"):
		if t.Scheme != "https" {
			return "", fmt.Errorf("--ws-url %q uses wss://, which does not match %s targets", raw, t.Scheme)
		}
		candidate = "https://" + raw[len("wss://"):]
	case strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://"):
		candidate = raw
	case strings.HasPrefix(raw, "//"):
		return "", fmt.Errorf("--ws-url %q must start with a single /", raw)
	case strings.HasPrefix(raw, "/"):
		candidate = t.Origin() + raw
	default:
		return "", fmt.Errorf("--ws-url %q must start with / or be a ws/http URL on %s", raw, t.Origin())
	}
	u, err := url.Parse(candidate)
	if err != nil {
		return "", fmt.Errorf("--ws-url %q: %w", raw, err)
	}
	if u.User != nil {
		return "", errors.New("--ws-url cannot include a username or password")
	}
	if u.Fragment != "" {
		return "", errors.New("--ws-url cannot include a #fragment")
	}
	onOrigin, _, err := target.OnOrigin(t, candidate, "--ws-url", true)
	if err != nil {
		return "", err
	}
	p := u.EscapedPath()
	if p == "" {
		p = onOrigin.Path
	}
	if p == "" {
		p = "/"
	}
	if u.RawQuery != "" {
		p += "?" + u.RawQuery
	}
	return p, nil
}

// CollectEndpoints merges an optional --ws-url path and HAR-discovered
// WebSocket endpoints, deduplicated in order and capped at MaxEndpoints.
func CollectEndpoints(flagPath string, har *authz.WebSocketHAR) ([]string, []report.Gap) {
	var eps []string
	var gaps []report.Gap
	seen := map[string]bool{}
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		if len(eps) >= MaxEndpoints {
			gaps = append(gaps, report.URLGap(report.GapOverLimit, report.URLGapPath(p),
				fmt.Sprintf("WebSocket endpoint not tested: over the %d-endpoint limit", MaxEndpoints)))
			return
		}
		eps = append(eps, p)
	}
	if flagPath != "" {
		add(flagPath)
	}
	if har != nil {
		for _, p := range har.Endpoints {
			add(p)
		}
		gaps = append(gaps, har.EndpointGaps...)
	}
	return eps, gaps
}

// Options configures one WebSocket check run.
type Options struct {
	Mode      target.Mode
	Profile   string
	Rate      float64
	Endpoints []string
	HAR       *authz.WebSocketHAR
	Accounts  authz.Accounts
	HARUser   string
}

// CSWSHHit records an endpoint accepting cookie-authenticated cross-origin
// WebSocket upgrades.
type CSWSHHit struct {
	Path string
}

// Missed records an inconclusive handshake probe.
type Missed struct {
	Path    string
	Status  errkind.Status
	Err     error
	Outcome errkind.Outcome
}

// Result holds what Check observed.
type Result struct {
	Endpoints     []string
	CSWSH         []CSWSHHit
	AnonAccepted  int
	OriginBlocked int
	Missed        []Missed
	Reads         authz.POSTReadResult
	ReadsRan      bool
}

// Gaps returns one report.Gap per missed probe plus any read-replay size gaps.
func (r Result) Gaps() []report.Gap {
	var out []report.Gap
	for _, m := range r.Missed {
		cause := report.GapNoAnswer
		if m.Outcome == errkind.TooLarge {
			cause = report.GapTooLarge
		}
		detail := fmt.Sprintf("the target answered %d", m.Status)
		if m.Err != nil {
			detail = m.Err.Error()
		}
		out = append(out, report.URLGap(cause, report.URLGapPath(m.Path), detail))
	}
	if r.ReadsRan {
		out = append(out, r.Reads.Gaps()...)
	}
	return out
}

func ambientCookie(opts Options) string {
	var harCookies http.Header
	if opts.HAR != nil {
		harCookies = opts.HAR.Cookies
	}
	for _, h := range []http.Header{harCookies, opts.Accounts.B, opts.Accounts.C} {
		if h == nil {
			continue
		}
		var vals []string
		seen := map[string]bool{}
		for _, raw := range h.Values("Cookie") {
			for _, part := range strings.Split(raw, ";") {
				part = strings.TrimSpace(part)
				if part != "" && !seen[part] {
					seen[part] = true
					vals = append(vals, part)
				}
			}
		}
		if len(vals) > 0 {
			return strings.Join(vals, "; ")
		}
	}
	return ""
}

type wsProbe struct {
	switched bool
	status   errkind.Status
	outcome  errkind.Outcome
}

// Check runs 4-probe cookie-bound CSWSH handshake verification (read-only on both
// --deployed and local targets) plus local-only HAR _webSocketMessages replay.
func Check(ctx context.Context, sess *egress.Session, opts Options) (Result, error) {
	var res Result
	res.Endpoints = opts.Endpoints
	var interval time.Duration
	if opts.Rate > 0 {
		interval = time.Duration(float64(time.Second) / opts.Rate)
	}
	sameOrigin := sess.Config().Target.Origin()
	cookieHeader := ambientCookie(opts)
	local := opts.Mode == target.Local && !sess.Config().VerifyTLS && !sess.Config().ReadOnly

	probe := func(ep, origin string, withCookies bool) (wsProbe, error) {
		if err := sess.Pace(ctx, interval); err != nil {
			return wsProbe{}, err
		}
		if err := ctx.Err(); err != nil {
			return wsProbe{}, err
		}
		hdr := http.Header{"Origin": {origin}}
		if withCookies && cookieHeader != "" {
			hdr.Set("Cookie", cookieHeader)
		}
		u, o, err := sess.Upgrade(ctx, ep, hdr, MaxAnswer)
		closeConn := func() {
			if u != nil && u.Conn != nil {
				_ = u.Conn.Close()
				u.Conn = nil
			}
		}
		if ctx.Err() != nil {
			closeConn()
			return wsProbe{}, ctx.Err()
		}
		if o == errkind.ToolGaveUp {
			closeConn()
			return wsProbe{}, ctx.Err()
		}
		if egress.IsBlocked(err) {
			closeConn()
			return wsProbe{}, err
		}
		var p wsProbe
		p.outcome = o
		if u != nil {
			p.status = u.Status
			if u.Conn != nil {
				p.switched = true
				closeConn()
			}
		}
		if o.Inconclusive() {
			return p, err
		}
		return p, nil
	}

	recordRemaining := func(from int) {
		for _, rest := range opts.Endpoints[from:] {
			res.Missed = append(res.Missed, Missed{
				Path:    rest,
				Err:     errors.New("not tried: an earlier WebSocket handshake timed out, so SiegeKit stopped probing"),
				Outcome: errkind.NotSent,
			})
		}
	}
	stepProbe := func(i int, ep, origin string, withCookies bool) (p wsProbe, done bool, retErr error) {
		var err error
		p, err = probe(ep, origin, withCookies)
		if ctx.Err() != nil {
			return p, true, ctx.Err()
		}
		if err != nil && egress.IsBlocked(err) {
			return p, true, err
		}
		if p.outcome.Inconclusive() {
			res.Missed = append(res.Missed, Missed{Path: ep, Status: p.status, Err: err, Outcome: p.outcome})
			if p.outcome == errkind.Timeout {
				recordRemaining(i + 1)
				return p, true, nil
			}
			return p, true, errStopEndpoint
		}
		return p, false, nil
	}

	for i, ep := range opts.Endpoints {
		p1, stop, err := stepProbe(i, ep, sameOrigin, false)
		if stop {
			if err != nil && !errors.Is(err, errStopEndpoint) {
				return res, err
			}
			if errors.Is(err, errStopEndpoint) {
				continue
			}
			return res, nil
		}
		if cookieHeader == "" || p1.switched {
			if p1.switched {
				res.AnonAccepted++
			}
			continue
		}
		if p1.status < 400 {
			continue
		}

		// Probe 2: Foreign Origin + Cookie; Probe 3: Same-Origin + Cookie; Probe 4: Foreign Origin + Cookie (anti-flake).
		p2, stop, err := stepProbe(i, ep, ForeignOrigin, true)
		if stop {
			if err != nil && !errors.Is(err, errStopEndpoint) {
				return res, err
			}
			if errors.Is(err, errStopEndpoint) {
				continue
			}
			return res, nil
		}
		if !p2.switched {
			if p2.status >= 400 {
				res.OriginBlocked++
			}
			continue
		}
		p3, stop, err := stepProbe(i, ep, sameOrigin, true)
		if stop {
			if err != nil && !errors.Is(err, errStopEndpoint) {
				return res, err
			}
			if errors.Is(err, errStopEndpoint) {
				continue
			}
			return res, nil
		}
		if !p3.switched {
			continue
		}
		p4, stop, err := stepProbe(i, ep, ForeignOrigin, true)
		if stop {
			if err != nil && !errors.Is(err, errStopEndpoint) {
				return res, err
			}
			if errors.Is(err, errStopEndpoint) {
				continue
			}
			return res, nil
		}
		if !p4.switched {
			if p4.status >= 400 {
				res.OriginBlocked++
			}
			continue
		}
		res.CSWSH = append(res.CSWSH, CSWSHHit{Path: ep})
	}

	if local && opts.HAR != nil && len(opts.HAR.Reads) > 0 {
		rr, err := authz.CheckWebSocketReads(ctx, sess, opts.HAR.Reads, opts.Accounts, opts.Rate, opts.Mode)
		res.Reads = rr
		res.ReadsRan = true
		if err != nil {
			return res, err
		}
	}
	return res, nil
}

// Findings converts Result into SiegeKit findings.
func Findings(origin string, res Result, cWorks bool, loginName string) []findings.Finding {
	var out []findings.Finding
	for _, h := range res.CSWSH {
		cleanPath := report.URLGapPath(h.Path)
		loc := findings.Location{URI: origin + cleanPath}
		f := findings.Finding{
			RuleID:   "websocket-cross-origin",
			Title:    "WebSocket endpoint accepts cookie-authenticated cross-origin upgrades",
			Message:  fmt.Sprintf("GET %s rejected an unauthenticated same-origin upgrade without cookies, yet completed 101 Switching Protocols with Origin: %s and recorded session cookies twice while also accepting same-origin cookie upgrades. Another origin visited by a signed-in user could hijack WebSocket messages (Cross-Site WebSocket Hijacking).", cleanPath, ForeignOrigin),
			Severity: findings.High,
			CWEs:     []string{"CWE-1385"},
			Location: loc,
			Family:   Family,
			Verdict:  findings.Confirmed,
			Sources:  []findings.Source{{Plugin: ID, RuleID: "websocket-cross-origin"}},
		}
		f.ComputeFingerprint()
		out = append(out, f)
	}
	if res.ReadsRan {
		out = append(out, authz.WebSocketReadFindings(origin, res.Reads, cWorks, loginName)...)
	}
	return out
}

// RecordCandidates records inconclusive and refuted read-replay candidates in f.
func RecordCandidates(f *report.Finish, origin string, res Result, loginName string) {
	if res.ReadsRan {
		authz.RecordWebSocketReadCandidates(f, origin, res.Reads, loginName)
	}
}

// Summary formats a concise human summary of the WebSocket check run.
func Summary(res Result, har *authz.WebSocketHAR, cWorks bool, loginName string) string {
	s := fmt.Sprintf("checked %d WebSocket endpoint(s): %d cross-origin WebSocket hijacking finding(s)", len(res.Endpoints), len(res.CSWSH))
	if res.OriginBlocked > 0 {
		s += fmt.Sprintf(", Origin enforced on %d endpoint(s)", res.OriginBlocked)
	}
	if res.AnonAccepted > 0 {
		s += fmt.Sprintf(", %d accepted anonymous upgrade without cookies", res.AnonAccepted)
	}
	if res.ReadsRan {
		s += "; " + authz.WebSocketReadSummary(res.Reads, har, cWorks, loginName)
	}
	return s
}
