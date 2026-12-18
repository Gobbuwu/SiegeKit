// Package authz is SiegeKit's access-control check between accounts
// (ADR 0011 item 1, ADR 0035). It replays the GET and HEAD requests of a
// browser recording (a HAR file) made as account A: as A, as account B,
// as account C and with no login. A request whose answer B or C gets
// exactly as A does, while a request with no login is refused, is reported
// as data that account can likely read. C is an account outside every
// space A shares (ADR 0051): what only B reads is reported as low, because
// B may be a member of A's space. One whose answer comes back to a request with no login,
// holding A's login name, is reported as data anyone can read. It sends no
// other method. A GET can still change data, so GETs whose URL names an
// action (change, save, delete...) are not replayed (ADR 0048).
package authz

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

// ID, Name and Family describe the check in plans and reports.
const (
	ID     = "access-control"
	Name   = "Access control between accounts"
	Family = "dast"
)

// Limits (ADR 0035).
const (
	MaxRequests = 100      // requests replayed, each sent up to three times
	MaxHARSize  = 64 << 20 // bytes read from the HAR file
	MaxAnswer   = 2 << 20  // bytes read from each answer
	maxSession  = 8 << 10  // bytes of SIEGEKIT_SESSION_B or SIEGEKIT_SESSION_C
)

// SessionEnv names the environment variable that holds account B's session
// headers, one "Name: value" per line (answer 2a).
const SessionEnv = "SIEGEKIT_SESSION_B"

// SessionEnvC names the environment variable that holds account C's
// session headers, in the same form: an account outside every space A
// shares with B (ADR 0051).
const SessionEnvC = "SIEGEKIT_SESSION_C"

// Accounts are the sessions the checks send as besides A's own: B and C,
// each nil when not given.
type Accounts struct{ B, C http.Header }

// sessionHeaders carry a login. They are taken from A's requests for B and
// for the request with no login; B's own header names are added to them.
var sessionHeaders = []string{"Authorization", "Cookie", "X-Api-Key", "X-Auth-Token", "X-Access-Token", "X-Session-Token"}

// IsSessionHeader reports whether name is a header the checks treat as a
// login: one of the usual session headers, or one that a session in
// sessions sets. The extra headers of ADR 0070 may not set one.
func IsSessionHeader(name string, sessions ...http.Header) bool {
	return sessionNames(sessions...)[http.CanonicalHeaderKey(name)]
}

// skipHeaders are never replayed: the transport and SiegeKit set them, or
// they only make sense in the browser.
var skipHeaders = map[string]bool{
	"Host": true, "User-Agent": true, "Content-Length": true, "Connection": true, "Keep-Alive": true,
	"Transfer-Encoding": true, "Te": true, "Trailer": true, "Upgrade": true, "Accept-Encoding": true,
	"If-None-Match": true, "If-Modified-Since": true, "Cache-Control": true, "Pragma": true,
}

// staticExt are files the browser loads for the page itself; replaying them
// tells nothing about access control.
var staticExt = map[string]bool{
	".js": true, ".mjs": true, ".css": true, ".map": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".svg": true, ".ico": true, ".webp": true, ".avif": true, ".woff": true, ".woff2": true, ".ttf": true, ".otf": true,
	".eot": true, ".mp4": true, ".webm": true, ".mp3": true,
}

// IsStaticPath reports whether p (a URL path with optional query) names a
// static browser asset such as a script, stylesheet, image or font.
func IsStaticPath(p string) bool {
	pathPart, _, _ := strings.Cut(p, "?")
	return staticExt[strings.ToLower(path.Ext(pathPart))]
}

// Request is one request to replay.
type Request struct {
	Method string
	Path   string // path and query on the target's origin
	Header http.Header
	// Route is the spec's template of a swept request, the name report
	// lists give it: its filled values are harvested from account A's
	// recording and may be tokens (ADR 0087). Empty for other requests.
	Route string
}

// listed is the path report lists name r by (ADR 0087).
func (r Request) listed() string { return cmp.Or(r.Route, r.Path) }

// HAR is what was taken from a HAR file.
type HAR struct {
	Requests []Request
	// Sessions are accounts B's and C's session headers, when known: their
	// names are the app's session headers (X-Gotify-Key,
	// X-Nd-Authorization), so spec and swept routes carry A's (ADR 0053).
	Sessions    []http.Header
	Static      int // static files, not replayed
	OtherMethod int // not GET or HEAD
	OtherOrigin int // on another origin (ADR 0005)
	BadPath     int // a path that does not start with a single / (ADR 0042)
	Duplicate   int
	OverLimit   int // past MaxRequests
	FromSpec    int // added from the OpenAPI spec by AddSpecRoutes
	FromSweep   int // added by the route sweep (AddSweepRoutes, ADR 0052)
	// FromCodeSweep counts the swept requests whose route was read from
	// the app's server code (ADR 0053); they are part of FromSweep.
	FromCodeSweep int
	// SweepNoID counts sweep routes dropped because no ID from A's
	// recording fit a required path or ID-named query parameter.
	SweepNoID int
	// SweepURL counts sweep routes dropped because a required parameter
	// asks for an address the app would fetch (asksURL).
	SweepURL int
	// SweepUnreadable counts sweep routes dropped because the spec does
	// not say what one of their parameters is (SpecRoute.Unreadable).
	SweepUnreadable int
	// SweepOverLimit counts filled sweep routes past MaxSweep.
	SweepOverLimit int
	ids            *idSet // ID-shaped tokens harvested from A's recording
	// Action counts GETs and HEADs not replayed because their URL names an
	// action (ADR 0048); ActionPaths holds the first few, without query.
	Action      int
	ActionPaths []string
	// Recorded holds the recording's GET, HEAD, POST, PUT, PATCH and
	// DELETE requests to the target's origin, bodies included and static
	// files left out, for ZAP's attack scan (ADR 0047). This check
	// replays only their GET and HEAD requests.
	Recorded []RecordedRequest
	// Gaps names each request access-control left out for a cap: over
	// MaxRequests, or swept over MaxSweep; RecordedGaps each recorded
	// request zap-active did not get, over MaxRecorded. Paths carry no
	// query (ADR 0087).
	Gaps, RecordedGaps []report.Gap
	// Skipped records routes left out by policy or missing parameters for
	// ledger.json, using canonical templates or query-stripped paths.
	Skipped []SkippedRoute
}

// SkippedRoute is a route left out of replay with a typed cause.
type SkippedRoute struct {
	Method string
	Path   string
	Cause  report.UntestedCause
	Detail string
}

// leftOut names the request to p as a gap of access-control's, for the
// cap detail names.
func (h *HAR) leftOut(p, detail string) {
	h.Gaps = append(h.Gaps, report.URLGap(report.GapOverLimit, p, detail))
}

// MaxRecorded is how many recorded requests go to ZAP (ADR 0047).
const MaxRecorded = 100

// recordMethods are the methods kept for ZAP's attack scan.
var recordMethods = map[string]bool{
	http.MethodGet: true, http.MethodHead: true, http.MethodPost: true,
	http.MethodPut: true, http.MethodPatch: true, http.MethodDelete: true,
}

// RecordedRequest is a request of the recording, for ZAP's attack scan.
type RecordedRequest struct {
	Method   string
	URL      string // origin, path and query
	Header   http.Header
	MimeType string
	Body     string
}

type harFile struct {
	Log struct {
		Entries []harEntry `json:"entries"`
	} `json:"log"`
}

type harEntry struct {
	Request struct {
		Method   string       `json:"method"`
		URL      string       `json:"url"`
		Headers  []harHeader  `json:"headers"`
		PostData *harPostData `json:"postData"`
	} `json:"request"`
	Response struct {
		Content struct {
			Text string `json:"text"`
		} `json:"content"`
	} `json:"response"`
}

type harHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harPostData struct {
	MimeType string `json:"mimeType"`
	Text     string `json:"text"`
}

// ParseHAR reads a HAR file recorded as account A. It keeps the GET and
// HEAD requests to the target's origin for replay, in order, without
// duplicates and without static files, at most MaxRequests, and the
// requests for ZAP's attack scan in Recorded (ADR 0047).
func ParseHAR(data []byte, t *target.URL) (*HAR, error) {
	if len(data) > MaxHARSize {
		return nil, fmt.Errorf("the HAR file is larger than %d MiB", MaxHARSize>>20)
	}
	var f harFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("not a HAR file: %v", err)
	}
	if len(f.Log.Entries) == 0 {
		return nil, errors.New("the HAR file holds no requests")
	}
	h := &HAR{ids: newIDSet()}
	seen, seenRec := map[string]bool{}, map[string]bool{}
	for _, e := range f.Log.Entries {
		r := e.Request
		u, err := url.Parse(r.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
			h.OtherOrigin++
			continue
		}
		o, err := target.Parse(u.Scheme + "://" + u.Host + "/")
		if err != nil || o.Origin() != t.Origin() {
			h.OtherOrigin++
			continue
		}
		method := strings.ToUpper(r.Method)
		if !recordMethods[method] {
			h.OtherMethod++
			continue
		}
		if IsStaticPath(u.Path) {
			h.Static++
			continue
		}
		// Harvest ID-shaped tokens from A's own traffic for the sweep
		// (ADR 0052): the query, the request body and the answer. The
		// answer is where a room or object ID A never put in a URL
		// appears (Rocket.Chat reads rooms over method calls).
		h.ids.harvest(u.RawQuery, r.PostData, e.Response.Content.Text)
		p := u.EscapedPath()
		if p == "" {
			p = "/"
		}
		if !target.SendablePath(p) {
			h.BadPath++
			continue
		}
		if u.RawQuery != "" {
			p += "?" + u.RawQuery
		}
		h.addRecorded(method, t.Origin(), p, r.Headers, r.PostData, seenRec)
		if method != http.MethodGet && method != http.MethodHead {
			h.OtherMethod++
			continue
		}
		if seen[method+" "+p] {
			h.Duplicate++
			continue
		}
		seen[method+" "+p] = true
		if ActionReason(p) != "" {
			h.addAction(p)
			h.addSkipped(method, p, report.UntestedActionGet, ActionReason(p))
			continue
		}
		if len(h.Requests) == MaxRequests {
			h.OverLimit++
			h.leftOut(p, fmt.Sprintf("%s not replayed: over the %d-request limit", method, MaxRequests))
			continue
		}
		h.Requests = append(h.Requests, Request{Method: method, Path: p, Header: replayHeaders(r.Headers)})
	}
	if len(h.Requests) == 0 && len(h.Recorded) == 0 {
		return nil, noTargetRequestsError{origin: t.Origin()}
	}
	return h, nil
}

type noTargetRequestsError struct{ origin string }

func (e noTargetRequestsError) Error() string {
	return fmt.Sprintf("the HAR file has no request to %s other than static files", e.origin)
}

// IsNoTargetRequests reports whether err means a valid HAR file held no HTTP
// or HTTPS requests to the target's origin other than static files.
func IsNoTargetRequests(err error) bool {
	var e noTargetRequestsError
	return errors.As(err, &e)
}

// EmptyHAR returns an initialized HAR with zero HTTP requests, used when a
// HAR recording holds only WebSocket entries on the target's origin.
func EmptyHAR() *HAR { return &HAR{ids: newIDSet()} }

// maxActionPaths is how many skipped action paths the report names.
const maxActionPaths = 5

// addAction counts a request not replayed because its URL names an action,
// keeping its path without the query: a query can hold a password.
func (h *HAR) addAction(p string) {
	h.Action++
	if len(h.ActionPaths) < maxActionPaths {
		pathOnly, _, _ := strings.Cut(p, "?")
		h.ActionPaths = append(h.ActionPaths, pathOnly)
	}
}

func (h *HAR) addSkipped(method, p string, cause report.UntestedCause, detail string) {
	if len(h.Skipped) >= report.MaxLedgerRoutes {
		return
	}
	sr := SkippedRoute{Method: method, Path: report.URLGapPath(p), Cause: cause, Detail: detail}
	if !slices.Contains(h.Skipped, sr) {
		h.Skipped = append(h.Skipped, sr)
	}
}

// replayHeaders keeps the recorded headers that a replay may send.
func replayHeaders(in []harHeader) http.Header {
	hd := http.Header{}
	for _, kv := range in {
		k := http.CanonicalHeaderKey(kv.Name)
		if k == "" || strings.HasPrefix(kv.Name, ":") || skipHeaders[k] || strings.HasPrefix(k, "Proxy-") || strings.HasPrefix(k, "Sec-") {
			continue
		}
		hd.Add(k, kv.Value)
	}
	return hd
}

// addRecorded keeps a request for ZAP's attack scan (ADR 0047): its
// method, URL (origin, path and query), the headers a replay may send and
// the body with its type. seen drops duplicates of the same method, URL and
// body; at most MaxRecorded are kept. p is the URL's path and query.
func (h *HAR) addRecorded(method, origin, p string, headers []harHeader, pd *harPostData, seen map[string]bool) {
	u := origin + p
	var body, mime string
	if pd != nil {
		body, mime = pd.Text, pd.MimeType
	}
	key := method + " " + u + " " + body
	if seen[key] {
		return
	}
	seen[key] = true
	if len(h.Recorded) == MaxRecorded {
		h.RecordedGaps = append(h.RecordedGaps, report.URLGap(report.GapOverLimit, p, fmt.Sprintf("%s not sent to ZAP: over the %d-request limit on recorded requests", method, MaxRecorded)))
		return
	}
	hd := replayHeaders(headers)
	if mime == "" {
		mime = hd.Get("Content-Type")
	}
	if body == "" {
		mime = ""
		hd.Del("Content-Type")
	} else if mime != "" {
		hd.Set("Content-Type", mime)
	}
	h.Recorded = append(h.Recorded, RecordedRequest{Method: method, URL: u, Header: hd, MimeType: mime, Body: body})
}

// SpecRoutes returns the GET paths of a JSON OpenAPI or Swagger spec that
// take no path parameter, sorted. A YAML spec gives none here (ADR 0035):
// YAML specs are read only by the route sweep, on local targets (ADR
// 0052). Paths with a parameter are left out because no value for it is
// known.
func SpecRoutes(data []byte, format string) []string {
	if format != "json" {
		return nil
	}
	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if json.Unmarshal(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), &doc) != nil {
		return nil
	}
	var out []string
	for p, ops := range doc.Paths {
		if _, ok := ops["get"]; !ok || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "{}?#\\ \t\r\n\x00") {
			continue
		}
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// AddSpecRoutes adds GET requests for the spec's routes under base (the
// spec's base path, "" for the root) after the HAR's own requests, without
// duplicates and within MaxRequests. They carry every header of the last
// HAR request that has one of account A's session headers (lastSession,
// ADR 0052); with none, nothing is added, because A's answer would be the
// same as no login.
func (h *HAR) AddSpecRoutes(routes []string, base string) {
	session := h.lastSession()
	if session == nil {
		return
	}
	seen := map[string]bool{}
	for _, r := range h.Requests {
		seen[r.Method+" "+r.Path] = true
	}
	for _, r := range routes {
		p := base + r
		if seen["GET "+p] {
			continue
		}
		seen["GET "+p] = true
		if ActionReason(p) != "" {
			h.addAction(p)
			h.addSkipped(http.MethodGet, p, report.UntestedActionGet, ActionReason(p))
			continue
		}
		if len(h.Requests) == MaxRequests {
			h.OverLimit++
			h.leftOut(p, fmt.Sprintf("a route from the OpenAPI spec, not replayed: over the %d-request limit", MaxRequests))
			continue
		}
		h.Requests = append(h.Requests, Request{Method: http.MethodGet, Path: p, Header: session.Clone()})
		h.FromSpec++
	}
}

var reHeaderName = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_|~-]+$`)

// ParseSession reads account B's session headers: one "Name: value" per
// line, for example "Authorization: Bearer ..." or "Cookie: session=...".
func ParseSession(s string) (http.Header, error) { return ParseSessionFrom(SessionEnv, s) }

// ParseSessionFrom reads session headers given in the environment variable
// env (SessionEnv or SessionEnvC), in the form ParseSession reads.
func ParseSessionFrom(env, s string) (http.Header, error) {
	if len(s) > maxSession {
		return nil, fmt.Errorf("%s is longer than %d KiB", env, maxSession>>10)
	}
	h := http.Header{}
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok || !reHeaderName.MatchString(name) || value == "" || strings.ContainsAny(value, "\r\n\x00") {
			return nil, fmt.Errorf("%s must hold one \"Name: value\" header per line", env)
		}
		k := http.CanonicalHeaderKey(name)
		if skipHeaders[k] || strings.HasPrefix(k, "Proxy-") {
			return nil, fmt.Errorf("%s cannot set %s", env, k)
		}
		h.Add(k, value)
	}
	if len(h) == 0 {
		return nil, fmt.Errorf("%s is empty", env)
	}
	return h, nil
}

// Answer is what one replay got back.
type Answer struct {
	Status errkind.Status
	Body   []byte
	Err    string // the target did not answer, or the answer was too large
}

// Replay is one request replayed as A, as B, as C and with no login.
// Again is A's second answer, sent when another answer shows what A's does
// with some values changed (sameShape): the slots whose values differ
// between A's two answers are page noise, such as a nonce or a render
// time, and are left out of the comparison (noise, issue #95, ADR 0074).
type Replay struct {
	Request
	A, B, C, None Answer
	Again         Answer
	noise         noiseSet
	noiseOK       bool
	// Control is the answer to A's request with every ID swapped for one
	// that does not exist (controlPath), read when an answer will be
	// compared with A's on a path with an ID (ADR 0074 card 9).
	Control          Answer
	BTested, CTested bool
	// stopped: the check stopped (the host blocked it) during the control
	// or A's read after it, so what they would have shown is not known.
	stopped bool
}

// Result is what Check did.
type Result struct {
	Replays  []Replay
	ATried   int // requests replayed as A
	AFailed  int // A's replay did not answer 2xx: B, C and no login not sent
	BRefused int // B's replay refused with 401 or 403
	// Rate429 counts answers with status 429 (rate limited): they say
	// nothing about access, so a route answered 429 for C or B is not
	// compared, and the summary says coverage may be incomplete (ADR 0052).
	Rate429          int
	BTested          bool
	CTested          bool
	CWorkedElsewhere bool
	// TooLarge holds the path, with no query, of each request an answer
	// to was over MaxAnswer, so not read or compared (ADR 0087).
	TooLarge []string
}

// Gaps names each request an answer to was too large to read (ADR 0087).
func (r Result) Gaps() []report.Gap { return tooLargeGaps(r.TooLarge) }

// tooLargeGaps names each path in paths as an answer over MaxAnswer.
func tooLargeGaps(paths []string) []report.Gap {
	return report.GapsAt(report.GapTooLarge, fmt.Sprintf("an answer over %d MiB, not read, so not compared", MaxAnswer>>20), paths...)
}

// Check replays the requests one at a time, at most rate per second. acc
// holds accounts B's and C's sessions; with neither, only requests with
// no login are tested. C is sent before B (ADR 0051). sess must be
// read-only: only GET and HEAD are sent. A request whose URL names an
// action (ActionReason) is refused: ParseHAR and AddSpecRoutes leave them
// out (ADR 0048).
func Check(ctx context.Context, sess *egress.Session, reqs []Request, acc Accounts, rate float64) (Result, error) {
	if !sess.Config().ReadOnly {
		return Result{}, errors.New("the access-control check sends only GET and HEAD: pass a read-only configuration")
	}
	var interval time.Duration
	if rate > 0 {
		interval = time.Duration(float64(time.Second) / rate)
	}
	for _, r := range reqs {
		if why := ActionReason(r.Path); why != "" {
			pathOnly, _, _ := strings.Cut(r.Path, "?")
			return Result{}, fmt.Errorf("%s is not replayed: %s, and a GET can change data (ADR 0048)", pathOnly, why)
		}
	}
	res := Result{BTested: acc.B != nil, CTested: acc.C != nil}
	local := sess.Config().Local
	do := func(r Request, h http.Header) (Answer, error) {
		if err := sess.Pace(ctx, interval); err != nil {
			return Answer{}, err
		}
		a, o, err := sess.Send(ctx, r.Method, r.Path, h, nil, MaxAnswer)
		if ctx.Err() != nil {
			return Answer{}, ctx.Err()
		}
		if o == errkind.TooLarge {
			res.TooLarge = appendOnce(res.TooLarge, report.URLGapPath(r.listed()))
		}
		if a != nil && a.Status == http.StatusTooManyRequests {
			res.Rate429++
		}
		if egress.IsBlocked(err) {
			return Answer{}, err // the replay ends; what it read so far is kept
		}
		if a == nil {
			return Answer{Err: errString(err)}, nil
		}
		if err != nil {
			return Answer{Status: a.Status, Err: errString(err)}, nil
		}
		return Answer{Status: a.Status, Body: a.Body}, nil
	}
	session := sessionNames(acc.B, acc.C)
	as := func(none, s http.Header) http.Header {
		h := none.Clone()
		for k, vs := range s {
			h[k] = append([]string(nil), vs...)
		}
		return h
	}
	for _, r := range reqs {
		rp := Replay{Request: r}
		var err error
		res.ATried++
		if rp.A, err = do(r, r.Header); err != nil {
			return res, err
		}
		if !ok2xx(rp.A) {
			res.AFailed++
			res.Replays = append(res.Replays, rp)
			continue
		}
		none := without(r.Header, session)
		if acc.C != nil {
			if rp.C, err = do(r, as(none, acc.C)); err != nil {
				return res, err
			}
			rp.CTested = true
		}
		if acc.B != nil {
			if rp.B, err = do(r, as(none, acc.B)); err != nil {
				return res, err
			}
			rp.BTested = true
			if rp.B.Status == http.StatusUnauthorized || rp.B.Status == http.StatusForbidden {
				res.BRefused++
			}
		}
		if rp.None, err = do(r, none); err != nil {
			return res, err
		}
		// The control and A's second read (observe): the control only
		// when an answer will be compared with A's on a path with an ID,
		// on a local target (ADR 0074 card 9 and item 15); A's second
		// read whenever the control is read or an answer lines up with
		// A's with other values.
		compared := rp.needsAgain() || same(rp.A, rp.C) || same(rp.A, rp.B) || same(rp.A, rp.None)
		guess := local && compared
		if (guess && hasID(r.Path)) || rp.needsAgain() {
			o, err := observe(rp.A, r.Path, guess, func(p string) (Answer, error) {
				kr := r
				kr.Path = p
				return do(kr, r.Header)
			})
			rp.Control, rp.Again, rp.noise, rp.noiseOK = o.control, o.second, o.noise, o.noiseOK
			if err != nil {
				if egress.IsBlocked(err) { // every other answer was read: keep them
					rp.stopped = true
					res.Replays = append(res.Replays, rp)
				}
				return res, err
			}
		}
		res.Replays = append(res.Replays, rp)
	}
	return res, nil
}

// answerText describes an answer by status or error, for messages.
func answerText(a Answer) string {
	switch {
	case a.Err != "" && a.Status != 0:
		return fmt.Sprintf("status %d, answer not read in full", a.Status)
	case a.Err != "" || a.Status == 0:
		return "no answer"
	}
	return fmt.Sprintf("status %d", a.Status)
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func ok2xx(a Answer) bool { return a.Err == "" && a.Status >= 200 && a.Status < 300 }

// sessionNames are the headers removed for B, for C and for no login:
// the usual session headers and every header B or C sets.
func sessionNames(sessions ...http.Header) map[string]bool {
	m := map[string]bool{}
	for _, k := range sessionHeaders {
		m[k] = true
	}
	for _, s := range sessions {
		for k := range s {
			m[http.CanonicalHeaderKey(k)] = true
		}
	}
	return m
}

func without(h http.Header, names map[string]bool) http.Header {
	out := http.Header{}
	for k, vs := range h {
		if !names[http.CanonicalHeaderKey(k)] {
			out[k] = append([]string(nil), vs...)
		}
	}
	return out
}

// refused: the request with no login was turned away (answer 4a).
func refused(a Answer) bool {
	return a.Err == "" && (a.Status == http.StatusUnauthorized || a.Status == http.StatusForbidden || (a.Status >= 300 && a.Status < 400))
}

func same(x, y Answer) bool {
	return ok2xx(x) && ok2xx(y) && x.Status == y.Status && bytes.Equal(x.Body, y.Body)
}

// needsAgain reports whether an answer of C, B or no login is a 2xx
// answer with A's status that shows what A's does with some values
// changed (sameShape): then A's request is sent again to see which values
// are noise.
func (r Replay) needsAgain() bool {
	d := func(y Answer) bool {
		return ok2xx(r.A) && ok2xx(y) && r.A.Status == y.Status && !bytes.Equal(r.A.Body, y.Body) && sameShape(r.A, y)
	}
	return d(r.C) || d(r.B) || d(r.None)
}

// vs is what y proves about being A's answer, as one typed value (ADR
// 0074 cards 8 and 9; fresh review round 1 of PR #105, M3):
//   - eChanged: y is clearly not A's: a clear answer with another status
//     or shape, or a slot outside the noise that differs;
//   - eSame: the same bytes with a value that shows A's data
//     (basis.holdsData), or compare finds it the same;
//   - eNone: nothing proved either way: no clear answer, A's read after the
//     control failed, a value none of A's reads showed, or no data value
//     matched.
func (r Replay) vs(y Answer) evidence {
	switch {
	case !clearAnswer(y):
		return eNone
	case !ok2xx(r.A) || !ok2xx(y) || r.A.Status != y.Status:
		return eChanged
	}
	b := r.basis()
	if same(r.A, y) {
		switch {
		case !b.noID && !r.noiseOK && !same(r.A, r.Again):
			return eNone // no read of A's after the control
		case b.holdsData(r.A):
			return eSame
		}
		return eNone
	}
	switch {
	case !sameShape(r.A, y):
		return eChanged
	case !r.noiseOK:
		return eNone
	}
	return compare(r.A, y, b)
}

// sameAsA reports whether y is A's answer (vs).
func (r Replay) sameAsA(y Answer) bool { return r.vs(y) == eSame }

// controlRead reports whether the control was read (whatever it got).
func (r Replay) controlRead() bool { return r.Control.Status != 0 || r.Control.Err != "" }

// controlUsable reports whether the control tells A's data apart: it got a
// clear answer and does not show every value of A's outside the noise. A
// control that shows A's own answer means the swapped value selects
// nothing, such as a cache-buster in the query (fresh review round 1 of PR
// #105, M1); one with no clear answer says nothing (M2).
func (r Replay) controlUsable() bool { return r.obs().controlUsable() }

// basis is what the read check's comparisons with A's answer rest on. A
// control that cannot tell A's data apart (controlUsable) leaves nothing
// as data: those reads prove nothing and are named in the summary
// (unsure), rather than handed to the older rule beyond routes with no ID
// (fresh review round 1 of PR #105, class 1: both measured through
// SiegeKit, identical on Juice Shop, Next.js and Porchlet; option b).
func (r Replay) basis() basis { return r.obs().basis() }

// obs is the replay's observation: A's read, the control, A's second read.
func (r Replay) obs() observation {
	return observation{path: r.Path, first: r.A, control: r.Control, second: r.Again, noise: r.noise, noiseOK: r.noiseOK}
}

// aLike reports whether y passed the first sign of being A's answer: A's
// status with A's bytes or form (sameShape), so that vs compares it.
func (r Replay) aLike(y Answer) bool {
	return ok2xx(r.A) && ok2xx(y) && r.A.Status == y.Status && (same(r.A, y) || sameShape(r.A, y))
}

// noneWhy says why the comparison of y, aLike, with A's answer proved
// nothing either way (vs found eNone), and the blocker (fresh review
// round 1 of PR #105, M2 and M3; ADR 0090). It always names one: eNone is
// never a refutation, as a value only A's noise held may still be A's.
func (r Replay) noneWhy(y Answer) (string, findings.Blocker) {
	b := r.basis()
	switch {
	case r.stopped:
		return "the check stopped before the control and A's read after it", findings.OutcomeUnseen
	case !b.noID && !r.controlRead():
		return "no control read on a deployed target", findings.NoControl
	case !b.noID && r.controlRead() && !clearAnswer(r.Control):
		return "control not clear", findings.NoControl
	case !b.noID && r.controlRead() && !r.controlUsable():
		return "control shows A's answer", findings.NoControl
	case !r.noiseOK && !same(r.A, r.Again):
		return "no second read of A's", findings.OutcomeUnseen
	case !same(r.A, y) && unseen(r.A, y, r.noise):
		return "a value none of A's reads showed", findings.OutcomeUnseen
	}
	// Only on a route with no ID: every value the app chose differed
	// between A's reads, so none is left to compare.
	return "no value the app chose stayed the same between A's reads", findings.OutcomeUnseen
}

// olderRule: a finding of another account or of no login reading A's data
// rests on the older data rule (basis), the only rule on a path with no
// ID (ADR 0074 card 9).
func (r Replay) olderRule(loginName string) bool {
	return r.basis().noID && (r.Outsider() || r.CrossAccount() || r.NoLogin(loginName))
}

// CrossAccount reports whether B got A's data (answer 4a): the same status
// and body as A, a request with no login refused, and data in the answer.
func (r Replay) CrossAccount() bool {
	return r.BTested && r.sameAsA(r.B) && refused(r.None) && r.holds()
}

// Outsider reports whether C got A's data, by the rule CrossAccount uses
// for B (ADR 0051).
func (r Replay) Outsider() bool {
	return r.CTested && r.sameAsA(r.C) && refused(r.None) && r.holds()
}

// clearAnswer: the target answered with a status that says what it
// decided. A 429, a 5xx or no answer says nothing about access, so B's
// finding is not lowered on it (ADR 0051 item 3).
func clearAnswer(a Answer) bool {
	return a.Err == "" && a.Status >= 200 && a.Status < 500 && a.Status != http.StatusTooManyRequests
}

// cSent reports whether any request was sent as C.
func (r Result) cSent() bool {
	for _, rp := range r.Replays {
		if rp.CTested {
			return true
		}
	}
	return false
}

// BOnly reports whether only B got A's data: B did, and C, whose session
// works (CWorks), got a clear answer that was not A's (ADR 0051 item 3).
// Such a finding is low: B may be a member of a space A shares.
func (r Replay) BOnly(cWorks bool) bool {
	return cWorks && r.CrossAccount() && r.vs(r.C) == eChanged
}

// CWorks reports whether C's session was seen to work: on at least one
// replay, C got an answer a logged-out client does not (seenLoggedIn). An
// expired or mistyped session gets the no-login answers everywhere, and
// then no finding of B's is lowered (ADR 0051 item 4).
func (r Result) CWorks() bool {
	if !r.CTested {
		return false
	}
	if r.CWorkedElsewhere {
		return true
	}
	for _, rp := range r.Replays {
		if rp.CTested && seenLoggedIn(rp.C, rp.None) {
			return true
		}
	}
	return false
}

// seenLoggedIn reports whether c, the answer to C's request, shows that
// C's session is taken: c and none (the same request with no login) both
// answered, their statuses differ, and c is not 401 or a redirect, which
// apps give a session they do not take. An acceptance alone does not
// count: Rocket.Chat answers anyone's DELETE of a room's avatar with 200
// (measured 2026-11-22 with an expired session for C, ADR 0051).
func seenLoggedIn(c, none Answer) bool {
	return c.Err == "" && none.Err == "" && c.Status != 0 && none.Status != 0 && c.Status != none.Status &&
		c.Status != http.StatusUnauthorized && (c.Status < 300 || c.Status >= 400)
}

// NoLogin reports whether a request with no login got A's data (answer 6a):
// the same status and body as A, with data and A's login name in it.
func (r Replay) NoLogin(loginName string) bool {
	return r.sameAsA(r.None) && r.holds() && namesA(r.A.Body, loginName)
}

// namesA reports whether an answer holds A's login name, in any case.
func namesA(body []byte, loginName string) bool {
	return loginName != "" && bytes.Contains(bytes.ToLower(body), []byte(strings.ToLower(loginName)))
}

// holds reports whether A's answer holds data to compare (HoldsData). A
// Next.js router prefetch of a route's loading boundary or segment tree
// (Next-Router-Prefetch: 1) is not compared: every account gets the same
// layout skeleton, and the route's data comes in the page's own request,
// which is compared (issue #96, ADR 0074). A full prefetch carries no such
// header in Next.js 16.4.6, and the runtime prefetches (2 and 3) are
// compared.
func (r Replay) holds() bool { return HoldsData(r.A.Body) && !skeleton(r.Header) }

// isRSC and isPrefetch report whether a request is a Next.js React Server
// Components request and a router prefetch; skeleton whether it is a
// prefetch of a route's loading boundary or segment tree (holds).
func isRSC(h http.Header) bool      { return h.Get("Rsc") == "1" }
func isPrefetch(h http.Header) bool { return h.Get("Next-Router-Prefetch") != "" }
func skeleton(h http.Header) bool   { return isRSC(h) && h.Get("Next-Router-Prefetch") == "1" }

// statusKeys hold an answer's status, not its data.
var statusKeys = map[string]bool{"status": true, "message": true, "msg": true, "result": true, "error": true, "code": true, "ok": true, "success": true}

// HoldsData reports whether an answer holds data: for JSON, a non-empty
// array, a non-zero number, true, or a non-empty string outside status
// fields, anywhere inside; any other non-blank body counts as data.
func HoldsData(body []byte) bool {
	b := bytes.TrimSpace(body)
	if len(b) == 0 {
		return false
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return true
	}
	return holds(v, 0)
}

func holds(v any, depth int) bool {
	if depth > 64 {
		return true
	}
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case float64:
		return x != 0
	case string:
		return x != ""
	case []any:
		return len(x) > 0
	case map[string]any:
		for k, e := range x {
			if statusKeys[strings.ToLower(k)] {
				continue
			}
			if holds(e, depth+1) {
				return true
			}
		}
	}
	return false
}

// Summary says what was replayed in one line, for reports.
func (r Result) Summary(h *HAR, loginName string, c Counts) string {
	s := fmt.Sprintf("replayed %d request(s) from the HAR file", r.ATried)
	if h != nil && (h.FromSpec > 0 || h.FromSweep > 0) {
		s = fmt.Sprintf("replayed %d request(s) (%d from the HAR file, %d from the OpenAPI spec", r.ATried, r.ATried-h.FromSpec-h.FromSweep, h.FromSpec)
		if h.FromSweep > 0 {
			s += fmt.Sprintf(", %d from the route sweep", h.FromSweep)
			if h.FromCodeSweep > 0 {
				s += fmt.Sprintf(" (%d of them on routes read from the server code)", h.FromCodeSweep)
			}
		}
		s += ")"
	}
	switch {
	case r.BTested && r.CTested:
		s += fmt.Sprintf(": %d readable by account C or B, %d only by account B (low)", c.Cross, c.BOnly)
	case r.CTested:
		s += fmt.Sprintf(": %d readable by account C; account B not tested (%s not set)", c.Cross, SessionEnv)
	case r.BTested:
		s += fmt.Sprintf(": %d readable by account B; account C not tested (%s not set)", c.Cross, SessionEnvC)
	default:
		s += ": accounts B and C not tested (" + SessionEnv + " and " + SessionEnvC + " not set)"
	}
	if loginName != "" {
		s += fmt.Sprintf(", %d readable with no login", c.NoLogin)
	} else {
		s += ", no-login reads not reported (no --har-user)"
	}
	s += fmt.Sprintf(", %d with secret fields for no login", c.Secrets)
	var notes []string
	if r.AFailed > 0 {
		notes = append(notes, fmt.Sprintf("%d did not answer account A with 2xx and were not sent further", r.AFailed))
	}
	if r.BTested && r.BRefused > 0 && r.BRefused == r.ATried-r.AFailed {
		notes = append(notes, "account B was refused on every request: check that its session in "+SessionEnv+" is still valid")
	}
	if r.Rate429 > 0 {
		notes = append(notes, fmt.Sprintf("%d answer(s) were 429 (rate limited) and say nothing about access, so coverage may be incomplete: lower the request rate and run again", r.Rate429))
	}
	if r.cSent() && !r.CWorks() {
		notes = append(notes, "account C got the same status as a request with no login on every request, so its session may have expired (check "+SessionEnvC+"); no finding of account B's was lowered")
	}
	skeletons := 0
	for _, rp := range r.Replays {
		if ok2xx(rp.A) && skeleton(rp.Header) {
			skeletons++
		}
	}
	if skeletons > 0 {
		notes = append(notes, fmt.Sprintf("%d Next.js router prefetch(es) (Next-Router-Prefetch: 1) not compared: every account gets the route's layout, and the page's own request is compared (issue #96)", skeletons))
	}
	// The reads that proved nothing either way, and those refuted, are
	// on the check's line, not here (ADR 0090: RecordCandidates).
	var older []string
	for _, rp := range r.Replays {
		if rp.olderRule(loginName) {
			older = appendOnce(older, rp.Method+" "+pathOf(rp.Path))
		}
	}
	if len(older) > 0 {
		notes = append(notes, olderRuleNote("the findings", older))
	}
	if h != nil {
		for _, x := range []struct {
			n    int
			what string
		}{
			{h.Static, "static files"}, {h.OtherMethod, "not GET or HEAD"}, {h.OtherOrigin, "on another origin"}, {h.BadPath, "with a path that does not start with a single /"},
			{h.Action, "naming an action that can change data, such as change, save or delete (ADR 0048)" + actionList(h)},
			{h.Duplicate, "duplicates"}, {h.OverLimit, fmt.Sprintf("over the %d-request limit", MaxRequests)},
			{h.SweepNoID, "swept routes needing an object ID the HAR file never showed (the sweep does not guess IDs)"},
			{h.SweepURL, "swept routes needing an address the app would fetch (the sweep does not make the target contact other sites)"},
			{h.SweepUnreadable, "spec routes with a parameter the spec does not describe (a $ref to another file, or a {name} in the path no parameter declares)"},
			{h.SweepOverLimit, fmt.Sprintf("swept routes over the route sweep's %d-request limit", MaxSweep)},
		} {
			if x.n > 0 {
				notes = append(notes, fmt.Sprintf("%d %s not replayed", x.n, x.what))
			}
		}
	}
	if len(notes) > 0 {
		s += "; " + strings.Join(notes, "; ")
	}
	return s
}

// end is what became of a candidate (ADR 0090): a read that could have
// shown another account or no login reading A's data, as decided by vs.
// Its kind is one typed value every consumer switches over (reported,
// inconclusive for a blocker, refuted for a cause), with a detail that
// names the request's method, who sent it and, when inconclusive, why.
type end struct {
	kind    endKind
	cause   string // a findings.Blocker when inconclusive, a report.RefuteCause when refuted
	detail  string
	noLogin bool // the request with no login's end
}

// endKind is what became of a candidate, in the order a replay's senders'
// ends count: a report first, then a read that proved nothing, then a
// refutation.
type endKind int

const (
	endReported endKind = iota
	endInconclusive
	endRefuted
	endKinds // the number of kinds, for the tests
)

// candidate is what became of r, and false when r is no candidate: A's
// answer holds data, and an answer passed the first sign of being A's
// (aLike) where a finding could follow: C's or B's with the request with
// no login refused, or no login's with A's login name in A's answer. Of
// its senders' ends, a report counts first, then a read that proved
// nothing, then a refutation, each in the order C, B, no login, as the
// findings and the hand checks before it were read (ADR 0090).
func (r Replay) candidate(loginName string) (end, bool) {
	if !r.holds() {
		return end{}, false
	}
	var first end
	found := false
	for _, s := range []struct {
		who   string
		y     Answer
		first bool
	}{
		{whoName(AsC), r.C, r.CTested && refused(r.None)},
		{whoName(AsB), r.B, r.BTested && refused(r.None)},
		{whoName(AsNoLogin), r.None, namesA(r.A.Body, loginName)},
	} {
		if !s.first || !r.aLike(s.y) {
			continue
		}
		e := end{detail: r.Method + " as " + s.who, noLogin: s.who == whoName(AsNoLogin)}
		switch r.vs(s.y) {
		case eSame:
			e.kind = endReported
		case eChanged:
			e.kind, e.cause = endRefuted, string(report.RefutedOtherData)
		default:
			why, b := r.noneWhy(s.y)
			e.kind, e.cause, e.detail = endInconclusive, string(b), e.detail+": "+why
		}
		if !found || e.kind < first.kind {
			first, found = e, true
		}
		if e.kind == endReported {
			break // nothing counts before a report
		}
	}
	return first, found
}

// cweFor is the weakness an access finding at path names: missing
// authentication for the request with no login, else missing
// authorization, by a user-controlled key when the URL holds an ID.
func cweFor(noLogin bool, path string) string {
	switch {
	case noLogin:
		return "CWE-306"
	case hasID(path):
		return "CWE-639"
	}
	return "CWE-862"
}

// fingerprint is the fingerprint r's read finding, for the request with no
// login or for another account, has or would have had on origin (ADR
// 0092).
func (r Replay) fingerprint(origin string, noLogin bool) string {
	return findings.FingerprintAt(origin+pathOf(r.Path), cweFor(noLogin, r.Path), "")
}

// RecordCandidates records in f each candidate of res that was not
// reported: refuted or inconclusive, at its path (ADR 0090), with the
// fingerprint its finding would have had on origin (ADR 0092).
func RecordCandidates(f *report.Finish, origin string, res Result, loginName string) {
	for _, r := range res.Replays {
		e, ok := r.candidate(loginName)
		if !ok {
			continue
		}
		switch e.kind {
		case endReported:
		case endInconclusive:
			f.Inconclusive(findings.Blocker(e.cause), r.listed(), e.detail, r.fingerprint(origin, e.noLogin))
		case endRefuted:
			f.Refute(report.RefuteCause(e.cause), r.listed(), e.detail, r.fingerprint(origin, e.noLogin))
		default:
			panic("authz: unknown candidate end")
		}
	}
}

// olderRuleNote names the routes with no ID where the older data rule
// decided (basis, ADR 0074 card 9), for the summaries.
// what says what the rule decided there.
func olderRuleNote(what string, routes []string) string {
	return fmt.Sprintf("%s on %d route(s) with no ID in the URL rest on the older data rule (values the app chose, as there is no control answer for an ID that does not exist), which can take values the framework writes for account A's data; check them by hand: %s", what, len(routes), strings.Join(routes, ", "))
}

// actionList names the first skipped action paths, for the summary.
func actionList(h *HAR) string {
	if len(h.ActionPaths) == 0 {
		return ""
	}
	s := " (" + strings.Join(h.ActionPaths, ", ")
	if h.Action > len(h.ActionPaths) {
		s += fmt.Sprintf(" and %d more", h.Action-len(h.ActionPaths))
	}
	return s + ")"
}

var reID = regexp.MustCompile(`^(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,})$`)

// shownPath is the request's path with its query's names (the values are
// left out: a query can hold a token), and what kind of request it is when
// that matters for reading the finding: a Next.js RSC request or prefetch
// (issue #96).
func shownPath(r Request) string {
	pathOnly, query, _ := strings.Cut(r.Path, "?")
	s := pathOnly
	if q, err := url.ParseQuery(query); err == nil && len(q) > 0 {
		names := make([]string, 0, len(q))
		for k := range q {
			names = append(names, k+"=…")
		}
		sort.Strings(names)
		s += "?" + strings.Join(names, "&")
	} else if query != "" {
		s += "?…"
	}
	switch {
	case isRSC(r.Header) && isPrefetch(r.Header):
		s += " (a Next.js RSC prefetch: RSC: 1, Next-Router-Prefetch: " + r.Header.Get("Next-Router-Prefetch") + ")"
	case isRSC(r.Header):
		s += " (a Next.js RSC request: RSC: 1)"
	}
	return s
}

// stepBOnly is the check a person makes for a b-only finding (ADR 0089).
const stepBOnly = "Check whether account B is a member of a space account A shares, such as a group, team, project or conversation; if it is not, B should not have this access."

// verdict sets a cross-account read's verdict (ADR 0089): on a URL with an
// ID, the data was told apart from a control answer, A's request for an ID
// that does not exist, so SiegeKit decided it; with no ID there is no
// control, and the answer may be one every account gets.
func (r Replay) verdict(f *findings.Finding) {
	if hasID(r.Path) {
		f.Verdict = findings.Confirmed
		return
	}
	f.ByHand(findings.NoControl, "Open this URL as account A and as another account; check that the other account sees account A's own data, not an answer every account gets, such as default settings.")
}

// Findings turns the replays into findings at the request's URL, without
// the query, so the findings of one path merge as before (ADR 0074 item 7);
// the message shows the query's names and the request's kind. Answers are
// described by status and size; their content is not copied into the
// report.
func Findings(origin string, res Result, loginName string) []findings.Finding {
	var out []findings.Finding
	cWorks := res.CWorks()
	for _, r := range res.Replays {
		pathOnly, _, _ := strings.Cut(r.Path, "?")
		shown := shownPath(r.Request)
		loc := findings.Location{URI: origin + pathOnly}
		cwe := cweFor(false, r.Path)
		// High only with a sign that the answer is A's own: an ID in the
		// URL or A's login name in it. Otherwise two new accounts can get
		// the same default answer (measured on Gitea's /user/settings, ADR
		// 0035).
		sev, note := findings.Medium, " The URL holds no ID and the answer does not name account A, so this may be an answer every account gets, such as default settings: check it by hand."
		if hasID(r.Path) || namesA(r.A.Body, loginName) {
			sev, note = findings.High, ""
		}
		switch {
		case r.Outsider():
			also := ""
			if r.CrossAccount() {
				also = " Account B got the same answer."
			}
			out = append(out, findings.Finding{
				RuleID:   "cross-account-read",
				Title:    "Another account can read this data",
				Message:  fmt.Sprintf("%s %s answered account C (%s, an account outside every space account A shares) %s, while a request with no login was refused (status %d). Any logged-in account can likely read account A's data here: broken access control (OWASP API1 and API5).%s This is a heuristic, not proof: compare both answers yourself.%s", r.Method, shown, SessionEnvC, r.likeA(r.C), r.None.Status, also, note),
				Severity: sev,
				CWEs:     []string{cwe},
				Location: loc,
				Family:   Family,
				Answers:  answered(r.A, r.B, r.C, r.None, r.Again),
			})
			r.verdict(&out[len(out)-1])
		case r.BOnly(cWorks):
			out = append(out, findings.Finding{
				RuleID:   "b-only-read",
				Title:    "Only account B can read this data",
				Message:  fmt.Sprintf("%s %s answered account B %s, while account C (%s, an account outside every space account A shares) did not get it (status %d, %d bytes) and a request with no login was refused (status %d). B has access C lacks: expected if B is a member of a space A shares with it, such as a group, team, project or conversation; a flaw if B should not have it, such as a role or group the app trusts wrongly. Check it by hand.", r.Method, shown, r.likeA(r.B), SessionEnvC, r.C.Status, len(r.C.Body), r.None.Status),
				Severity: findings.Low,
				CWEs:     []string{cwe},
				Location: loc,
				Family:   Family,
				Answers:  answered(r.A, r.B, r.C, r.None, r.Again),
			})
			out[len(out)-1].ByHand(findings.MaybeByDesign, stepBOnly)
		case r.CrossAccount():
			if r.CTested {
				switch {
				case !cWorks:
					note += " Account C was not compared: its session got the same status as a request with no login on every request, so it may have expired (check " + SessionEnvC + ")."
				case !clearAnswer(r.C):
					note += fmt.Sprintf(" Account C was not compared: its replay got no clear answer (%s).", answerText(r.C))
				case r.vs(r.C) == eNone:
					note += " Account C's answer proved nothing either way (it showed A's status, but a value none of account A's reads showed, or no value that shows A's data), so this finding was not lowered: check C by hand."
				}
			}
			out = append(out, findings.Finding{
				RuleID:   "cross-account-read",
				Title:    "Another account can read this data",
				Message:  fmt.Sprintf("%s %s answered account B %s, while a request with no login was refused (status %d). Account B can likely read account A's data here: broken access control (OWASP API1 and API5). This is a heuristic, not proof: compare both answers yourself.%s", r.Method, shown, r.likeA(r.B), r.None.Status, note),
				Severity: sev,
				CWEs:     []string{cwe},
				Location: loc,
				Family:   Family,
				Answers:  answered(r.A, r.B, r.None, r.Again),
			})
			r.verdict(&out[len(out)-1])
		case r.NoLogin(loginName):
			out = append(out, findings.Finding{
				RuleID:   "no-login-read",
				Title:    "Account data is readable with no login",
				Message:  fmt.Sprintf("%s %s answered a request with no login %s, and the answer holds A's login name. Anyone may be able to read this account's data: missing authentication (OWASP API2). Public pages such as profiles or commit lists also name their author by design, so check it by hand.", r.Method, shown, r.likeA(r.None)),
				Severity: findings.Medium,
				CWEs:     []string{cweFor(true, r.Path)},
				Location: loc,
				Family:   Family,
				Answers:  answered(r.A, r.None, r.Again),
			})
			out[len(out)-1].ByHand(findings.MaybeByDesign, "Open this URL signed out and check whether it is meant to be public, such as a profile page; if not, it needs a login.")
		}
		if fields := r.NoLoginSecrets(); len(fields) > 0 {
			out = append(out, findings.Finding{
				RuleID:   "no-login-secret",
				Title:    "Secrets are readable with no login",
				Message:  fmt.Sprintf("%s %s answered a request with no login (status %d, %d bytes) with fields named like secrets that hold a value: %s. Anyone can likely read them, such as password hashes, tokens or keys: excessive data exposure (OWASP API3). The values are not copied into this report; check the answer yourself.", r.Method, shown, r.None.Status, len(r.None.Body), strings.Join(fields, ", ")),
				Severity: findings.High,
				CWEs:     []string{"CWE-200"},
				Location: loc,
				Family:   Family,
				Answers:  answered(r.None),
			})
			out[len(out)-1].ByHand(findings.PatternOnly, "Open this URL signed out and look at the fields this finding names; if they hold real secrets, such as password hashes, tokens or keys, remove them from the answer.")
		}
	}
	for i := range out {
		out[i].Sources = []findings.Source{{Plugin: ID, RuleID: out[i].RuleID}}
		out[i].ComputeFingerprint()
	}
	return out
}

// likeA says how y matched A's answer, for messages: byte for byte, or
// outside the values that differ between A's own reads (compare).
func (r Replay) likeA(y Answer) string {
	if bytes.Equal(r.A.Body, y.Body) {
		return fmt.Sprintf("exactly as it answered account A (status %d, %d bytes)", r.A.Status, len(r.A.Body))
	}
	return fmt.Sprintf("as it answered account A outside the values that differ between A's own reads (status %d, %d bytes; A's answer %d bytes)", y.Status, len(y.Body), len(r.A.Body))
}

// answered lists the answers a finding was read from, for SiegeKit to drop
// it when one of them was a host's block page (ADR 0071). Requests that got
// no answer are left out.
func answered(as ...Answer) []findings.Answer {
	var out []findings.Answer
	for _, a := range as {
		if a.Status != 0 {
			out = append(out, findings.Answer{Status: a.Status, Length: int64(len(a.Body))})
		}
	}
	return out
}

// secretKeys are field names (lower case, without "_", "-" and spaces)
// that hold credentials or keys (ADR 0035 item 7). Generic names such as
// "token" or "key" are left out: public answers carry CSRF tokens and
// lookup keys by design.
var secretKeys = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "passwordhash": true, "hashedpassword": true, "encryptedpassword": true,
	"passwordsalt": true, "salt": true, "totpsecret": true, "otpsecret": true, "mfasecret": true, "twofactorsecret": true,
	"secret": true, "clientsecret": true, "apisecret": true, "secretkey": true, "privatekey": true, "apikey": true,
	"accesstoken": true, "refreshtoken": true, "sessiontoken": true, "authtoken": true, "resettoken": true,
	"passwordresettoken": true, "deluxetoken": true, "ssn": true, "socialsecuritynumber": true, "cardnumber": true,
	"cardnum": true, "cvv": true, "cvc": true,
}

// notSecret are values that say a field is empty, hidden or a setting.
var notSecret = map[string]bool{"true": true, "false": true, "null": true, "none": true, "nil": true, "undefined": true, "redacted": true, "[redacted]": true, "hidden": true, "[hidden]": true, "[filtered]": true, "masked": true}

// translationDirs are path segments of translation files, whose JSON maps
// words such as "password" to labels.
var translationDirs = map[string]bool{"i18n": true, "locale": true, "locales": true, "lang": true, "langs": true, "translations": true, "l10n": true}

// SecretFields returns the names of fields in a JSON answer that are named
// like secrets and hold a value: a number other than 0, or a string with no
// space that is not masked ("****") or a word such as "null" or "redacted".
// Names are returned once each, sorted, at most 5.
func SecretFields(body []byte) []string {
	var v any
	if json.Unmarshal(bytes.TrimSpace(body), &v) != nil {
		return nil
	}
	found := map[string]bool{}
	secretsIn(v, found, 0)
	out := make([]string, 0, len(found))
	for k := range found {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > 5 {
		out = out[:5]
	}
	return out
}

func secretsIn(v any, found map[string]bool, depth int) {
	if depth > 64 || len(found) > 5 {
		return
	}
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			secretsIn(e, found, depth+1)
		}
	case map[string]any:
		for k, e := range x {
			name := strings.NewReplacer("_", "", "-", "", " ", "").Replace(strings.ToLower(k))
			if secretKeys[name] && holdsSecret(e) {
				found[k] = true
			}
			secretsIn(e, found, depth+1)
		}
	}
}

func holdsSecret(v any) bool {
	switch x := v.(type) {
	case float64:
		return x != 0
	case string:
		s := strings.TrimSpace(x)
		return s != "" && !strings.ContainsAny(s, " \t\r\n*•") && !notSecret[strings.ToLower(s)] && strings.Trim(strings.ToLower(s), "x") != ""
	}
	return false
}

// NoLoginSecrets returns the secret fields in the answer to the request
// with no login (ADR 0035 item 7), except in translation files.
func (r Replay) NoLoginSecrets() []string {
	if !ok2xx(r.None) {
		return nil
	}
	pathOnly, _, _ := strings.Cut(r.Path, "?")
	for _, seg := range strings.Split(strings.ToLower(pathOnly), "/") {
		if translationDirs[seg] {
			return nil
		}
	}
	return SecretFields(r.None.Body)
}

// Counts are how many replays each rule reported: Cross by C or by B at
// high or medium, BOnly by B alone (low, ADR 0051).
type Counts struct{ Cross, BOnly, NoLogin, Secrets int }

// Count counts the replays each rule reports.
func Count(res Result, loginName string) Counts {
	var c Counts
	cWorks := res.CWorks()
	for _, r := range res.Replays {
		switch {
		case r.Outsider():
			c.Cross++
		case r.BOnly(cWorks):
			c.BOnly++
		case r.CrossAccount():
			c.Cross++
		case r.NoLogin(loginName):
			c.NoLogin++
		}
		if len(r.NoLoginSecrets()) > 0 {
			c.Secrets++
		}
	}
	return c
}
