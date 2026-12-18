package authz

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

// MaxIDGuessRequests is the hard ceiling on total HTTP requests sent by
// CheckIDGuesses (probes plus confirmation reads) on a local target (DoD 1.19,
// ADR 0110).
const MaxIDGuessRequests = 50

// IDGuessReplay is one guessed neighbor-ID request tried by CheckIDGuesses.
type IDGuessReplay struct {
	Request
	GuessedFrom string // sanitized source path from the recording
	template    string
	Prober      string // "C", "B", or "" (no login)
	A, B, C     Answer
	None        Answer
	Control     Answer
	Again       Answer
	obs         guessObservation
	BTested     bool
	CTested     bool
	stopped     bool
}

// IDGuessResult holds the outcome of CheckIDGuesses.
type IDGuessResult struct {
	Replays   []IDGuessReplay
	Tried     int
	Requests  int
	OverLimit int
	Rate429   int
	Gaps      []report.Gap
	TooLarge  []string
	CTested   bool
}

// AllGaps returns the over-limit and oversized-answer gaps from r.
func (r IDGuessResult) AllGaps() []report.Gap {
	out := make([]report.Gap, 0, len(r.Gaps)+len(r.TooLarge))
	out = append(out, r.Gaps...)
	out = append(out, tooLargeGaps(r.TooLarge)...)
	return out
}

// CWorks reports whether account C's session was seen to work differently from
// a request with no login during ID guessing (ADR 0051 item 4).
func (r IDGuessResult) CWorks() bool {
	if !r.CTested {
		return false
	}
	for _, rp := range r.Replays {
		if rp.CTested && seenLoggedIn(rp.C, rp.None) {
			return true
		}
	}
	return false
}

// idGuessCandidate is one deduplicated neighbor-ID request derived from a
// recorded GET/HEAD request.
type idGuessCandidate struct {
	Request
	GuessedFrom string
	template    string
}

var (
	rePureSeqID = regexp.MustCompile(`^\d{1,9}$`)
	// Query keys whose numeric values control pagination, display, caching, or
	// versioning rather than naming an object record.
	nonIDQueryKeys = map[string]bool{
		"page": true, "p": true, "limit": true, "offset": true, "count": true,
		"size": true, "per_page": true, "perpage": true, "sort": true,
		"order": true, "dir": true, "v": true, "ver": true, "version": true,
		"t": true, "ts": true, "_": true, "cb": true, "cache": true,
		"tab": true, "step": true,
	}
)

func isExcludedGuessQueryKey(k string) bool {
	l := strings.ToLower(strings.TrimSpace(k))
	if nonIDQueryKeys[l] {
		return true
	}
	return strings.Contains(l, "date") || strings.Contains(l, "time") || strings.Contains(l, "unix")
}

// parseSequentialID extracts (prefix, digits, numericValue, ok) from a single
// path segment or query value (stripped of matrix parameters). Pure integers
// 1..999999999 and separator-prefixed IDs ("room-102", "room_007") match;
// zero, 10+ digit timestamps, UUIDs, and 16+ hex strings do not.
func parseSequentialID(raw string) (prefix, digits string, n int, ok bool) {
	if raw == "" || reHexID.MatchString(raw) {
		return "", "", 0, false
	}
	if rePureSeqID.MatchString(raw) {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 {
			return "", "", 0, false
		}
		return "", raw, v, true
	}
	if m := rePrefixedID.FindStringSubmatch(raw); m != nil {
		v, err := strconv.Atoi(m[2])
		if err != nil || v < 1 {
			return "", "", 0, false
		}
		return m[1], m[2], v, true
	}
	return "", "", 0, false
}

func neighborIDs(prefix, digits string, n int) []string {
	zeroPad := len(digits) > 1 && digits[0] == '0'
	width := len(digits)
	var out []string
	seen := map[int]bool{n: true}
	for _, v := range []int{n - 1, n + 1, n - 2, n + 2, 1} {
		if v < 1 || v > 999999999 || seen[v] {
			continue
		}
		seen[v] = true
		var num string
		if zeroPad {
			num = fmt.Sprintf("%0*d", width, v)
		} else {
			num = strconv.Itoa(v)
		}
		out = append(out, prefix+num)
	}
	return out
}

// guessSlot describes one predictable sequential ID position inside a URL.
type guessSlot struct {
	isQuery   bool
	index     int // path segment index or query pair index
	prefix    string
	digits    string
	n         int
	matrix    string
	hasMatrix bool
	template  string // method + path/query with this slot replaced by {id}
}

func extractGuessSlots(method, p string) []guessSlot {
	pathPart, query, hasQ := strings.Cut(p, "?")
	segs := strings.Split(pathPart, "/")
	var slots []guessSlot

	for i, seg := range segs {
		if seg == "" {
			continue
		}
		rawBase, rawMat, hasMat := strings.Cut(seg, ";")
		base := rawBase
		if u, err := url.PathUnescape(rawBase); err == nil {
			base = u
		}
		pref, digs, n, ok := parseSequentialID(base)
		if !ok {
			continue
		}
		tmplSegs := append([]string(nil), segs...)
		tmplSegs[i] = pref + "{id}"
		tmpl := method + " " + report.URLGapPath(strings.Join(tmplSegs, "/"))
		if hasQ {
			tmpl += "?" + queryTemplate(query, -1)
		}
		slots = append(slots, guessSlot{
			index:     i,
			prefix:    pref,
			digits:    digs,
			n:         n,
			matrix:    rawMat,
			hasMatrix: hasMat,
			template:  tmpl,
		})
	}

	if hasQ {
		pairs := splitQueryPairs(query)
		for i, kv := range pairs {
			k, v, hasEq := strings.Cut(kv.raw, "=")
			if !hasEq {
				continue
			}
			key, val := k, v
			if u, err := url.QueryUnescape(k); err == nil {
				key = u
			}
			if u, err := url.QueryUnescape(v); err == nil {
				val = u
			}
			if isExcludedGuessQueryKey(key) {
				continue
			}
			pref, digs, n, ok := parseSequentialID(val)
			if !ok {
				continue
			}
			tmpl := method + " " + report.URLGapPath(pathPart) + "?" + queryTemplate(query, i)
			slots = append(slots, guessSlot{
				isQuery:  true,
				index:    i,
				prefix:   pref,
				digits:   digs,
				n:        n,
				template: tmpl,
			})
		}
	}
	return slots
}

type queryPair struct {
	raw string
	sep byte
}

func splitQueryPairs(query string) []queryPair {
	var out []queryPair
	start := 0
	for i := 0; i <= len(query); i++ {
		if i < len(query) && query[i] != '&' && query[i] != ';' {
			continue
		}
		var sep byte
		if i < len(query) {
			sep = query[i]
		}
		out = append(out, queryPair{raw: query[start:i], sep: sep})
		start = i + 1
	}
	return out
}

func queryTemplate(query string, slotIdx int) string {
	pairs := splitQueryPairs(query)
	var b strings.Builder
	for i, kv := range pairs {
		if i == slotIdx {
			k, _, _ := strings.Cut(kv.raw, "=")
			b.WriteString(k + "={id}")
		} else {
			b.WriteString(kv.raw)
		}
		if kv.sep != 0 {
			b.WriteByte(kv.sep)
		}
	}
	return b.String()
}

func replaceGuessSlot(p string, sl guessSlot, newVal string) string {
	pathPart, query, hasQ := strings.Cut(p, "?")
	if !sl.isQuery {
		segs := strings.Split(pathPart, "/")
		seg := url.PathEscape(newVal)
		if sl.hasMatrix {
			seg += ";" + sl.matrix
		}
		segs[sl.index] = seg
		out := strings.Join(segs, "/")
		if hasQ {
			return out + "?" + query
		}
		return out
	}
	pairs := splitQueryPairs(query)
	var b strings.Builder
	for i, kv := range pairs {
		if i == sl.index {
			k, _, _ := strings.Cut(kv.raw, "=")
			b.WriteString(k + "=" + url.QueryEscape(newVal))
		} else {
			b.WriteString(kv.raw)
		}
		if kv.sep != 0 {
			b.WriteByte(kv.sep)
		}
	}
	return pathPart + "?" + b.String()
}

// idGuessCandidates builds deduplicated neighbor-ID guesses from recorded
// GET/HEAD requests, skipping routes whose templates already leaked in base.
func idGuessCandidates(reqs []Request, baseReplays []Replay, acc *Accounts, loginName string) []idGuessCandidate {
	recorded := make(map[string]bool, len(reqs)+len(baseReplays))
	for _, r := range reqs {
		recorded[r.Method+" "+r.Path] = true
	}
	for _, rp := range baseReplays {
		recorded[rp.Method+" "+rp.Path] = true
	}
	hasC := acc != nil && len(acc.C) > 0

	leakedTemplate := map[string]bool{}
	for _, rp := range baseReplays {
		slots := extractGuessSlots(rp.Method, rp.Path)
		for _, sl := range slots {
			if rp.Outsider() || (!hasC && rp.CrossAccount()) || rp.NoLogin(loginName) || len(rp.NoLoginSecrets()) > 0 {
				leakedTemplate[sl.template] = true
			}
		}
	}

	var out []idGuessCandidate
	seen := map[string]bool{}
	for _, r := range reqs {
		if r.Route != "" || (r.Method != http.MethodGet && r.Method != http.MethodHead) ||
			ActionReason(r.Path) != "" || IsStaticPath(r.Path) || isPrefetch(r.Header) {
			continue
		}
		for _, sl := range extractGuessSlots(r.Method, r.Path) {
			if leakedTemplate[sl.template] {
				continue
			}
			for _, nv := range neighborIDs(sl.prefix, sl.digits, sl.n) {
				gp := replaceGuessSlot(r.Path, sl, nv)
				if ActionReason(gp) != "" || IsStaticPath(gp) {
					continue
				}
				key := r.Method + " " + gp
				if recorded[key] || seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, idGuessCandidate{
					Request: Request{
						Method: r.Method,
						Path:   gp,
						Header: r.Header.Clone(),
					},
					GuessedFrom: report.URLGapPath(r.Path),
					template:    sl.template,
				})
			}
		}
	}
	return out
}

// CheckIDGuesses probes up to MaxIDGuessRequests neighbor IDs around
// predictable sequential IDs in reqs on local targets only (DoD 1.19, ADR 0110).
func CheckIDGuesses(ctx context.Context, sess *egress.Session, reqs []Request, base Result, acc Accounts, loginName string, rate float64, mode target.Mode) (IDGuessResult, error) {
	cfg := sess.Config()
	if mode != target.Local || !cfg.Local || cfg.VerifyTLS || !cfg.ReadOnly {
		return IDGuessResult{}, fmt.Errorf("ID guessing runs only on local read-only targets (ADR 0110)")
	}
	cands := idGuessCandidates(reqs, base.Replays, &acc, loginName)
	if len(cands) == 0 {
		return IDGuessResult{}, nil
	}

	bRefusedTemplate := map[string]bool{}
	if len(acc.C) == 0 && len(acc.B) > 0 {
		for _, rp := range base.Replays {
			if rp.BTested && rp.vs(rp.B) == eChanged {
				for _, sl := range extractGuessSlots(rp.Method, rp.Path) {
					bRefusedTemplate[sl.template] = true
				}
			}
		}
	}

	var interval time.Duration
	if rate > 0 {
		interval = time.Duration(float64(time.Second) / rate)
	}
	res := IDGuessResult{CTested: len(acc.C) > 0}
	sessHdrs := sessionNames(acc.B, acc.C)
	confirmedTemplate := map[string]bool{}

	sendOne := func(method, p string, h http.Header) (Answer, bool, error) {
		if res.Requests >= MaxIDGuessRequests {
			return Answer{}, false, nil
		}
		if err := sess.Pace(ctx, interval); err != nil {
			return Answer{}, false, err
		}
		res.Requests++
		a, o, err := sess.Send(ctx, method, p, h, nil, MaxAnswer)
		if ctx.Err() != nil {
			return Answer{}, true, ctx.Err()
		}
		if o == errkind.TooLarge {
			res.TooLarge = appendOnce(res.TooLarge, report.URLGapPath(p))
		}
		if o == errkind.TryAgain {
			res.Rate429++
		}
		if egress.IsBlocked(err) {
			return Answer{}, true, err
		}
		if a == nil {
			return Answer{Err: errString(err)}, true, nil
		}
		if err != nil {
			return Answer{Status: a.Status, Err: errString(err)}, true, nil
		}
		return Answer{Status: a.Status, Body: a.Body}, true, nil
	}

	addOverLimit := func(c idGuessCandidate) {
		res.OverLimit++
		res.Gaps = append(res.Gaps, report.URLGap(report.GapOverLimit, c.Path, fmt.Sprintf("%s %s not tried: over the %d-request ID-guessing limit", c.Method, report.URLGapPath(c.Path), MaxIDGuessRequests)))
	}
	addUnconfirmedCap := func(c idGuessCandidate) {
		res.Gaps = append(res.Gaps, report.URLGap(report.GapOverLimit, c.Path, fmt.Sprintf("%s %s not confirmed: over the %d-request ID-guessing limit", c.Method, report.URLGapPath(c.Path), MaxIDGuessRequests)))
	}

	for _, c := range cands {
		if confirmedTemplate[c.template] {
			continue
		}
		if res.Requests >= MaxIDGuessRequests {
			addOverLimit(c)
			continue
		}
		prober := ""
		switch {
		case len(acc.C) > 0:
			prober = "C"
		case len(acc.B) > 0 && bRefusedTemplate[c.template]:
			prober = "B"
		}
		rp := IDGuessReplay{
			Request:     c.Request,
			GuessedFrom: c.GuessedFrom,
			template:    c.template,
			Prober:      prober,
		}
		baseHdr := without(c.Header, sessHdrs)
		probeHdr := baseHdr.Clone()
		switch prober {
		case "C":
			rp.CTested = true
			for k, vs := range acc.C {
				probeHdr[k] = append([]string(nil), vs...)
			}
		case "B":
			rp.BTested = true
			for k, vs := range acc.B {
				probeHdr[k] = append([]string(nil), vs...)
			}
		}

		ans, sent, err := sendOne(c.Method, c.Path, probeHdr)
		if err != nil {
			return res, err
		}
		if !sent {
			addOverLimit(c)
			continue
		}
		res.Tried++
		switch prober {
		case "C":
			rp.C = ans
		case "B":
			rp.B = ans
		default:
			rp.None = ans
		}

		if !ok2xx(ans) || !holdsBody(c.Header, ans) {
			res.Replays = append(res.Replays, rp)
			continue
		}

		if prober == "" {
			// Unauthenticated probe got 2xx with data.
			if len(rp.noLoginSecrets()) > 0 {
				confirmedTemplate[c.template] = true
			}
			if !namesA(ans.Body, loginName) {
				res.Replays = append(res.Replays, rp)
				continue
			}
			// Confirm no-login-read with A + control + again.
			if !confirmGuessWithA(&rp, c, sendOne, &err) {
				rp.stopped = true
				if err != nil {
					res.Replays = append(res.Replays, rp)
					return res, err
				}
				if !ok2xx(rp.A) {
					addUnconfirmedCap(c)
				}
			}
			res.Replays = append(res.Replays, rp)
			if rp.NoLogin(loginName) {
				confirmedTemplate[c.template] = true
			}
			continue
		}

		// Prober was C or B and received 2xx with data: check no-login first.
		ansNone, sent, err := sendOne(c.Method, c.Path, baseHdr)
		if err != nil {
			rp.stopped = true
			res.Replays = append(res.Replays, rp)
			return res, err
		}
		if !sent {
			rp.stopped = true
			addUnconfirmedCap(c)
			res.Replays = append(res.Replays, rp)
			continue
		}
		rp.None = ansNone
		if len(rp.noLoginSecrets()) > 0 {
			confirmedTemplate[c.template] = true
		}
		// If no-login was NOT refused and doesn't name A, this neighbor is public.
		if !refused(ansNone) && !namesA(ansNone.Body, loginName) {
			res.Replays = append(res.Replays, rp)
			continue
		}

		// Confirm with A + control + again.
		if !confirmGuessWithA(&rp, c, sendOne, &err) {
			rp.stopped = true
			if err != nil {
				res.Replays = append(res.Replays, rp)
				return res, err
			}
			if !ok2xx(rp.A) {
				addUnconfirmedCap(c)
			}
		}
		res.Replays = append(res.Replays, rp)
		if rp.Outsider() || rp.CrossAccount() || rp.NoLogin(loginName) {
			confirmedTemplate[c.template] = true
		}
	}
	return res, nil
}

func confirmGuessWithA(
	rp *IDGuessReplay,
	c idGuessCandidate,
	sendOne func(method, p string, h http.Header) (Answer, bool, error),
	outErr *error,
) bool {
	ansA, sent, err := sendOne(c.Method, c.Path, c.Header)
	if err != nil {
		*outErr = err
		return false
	}
	if !sent {
		return false
	}
	rp.A = ansA
	if !ok2xx(ansA) {
		// Account A was refused on this guessed ID (e.g. C's own private record).
		return true
	}
	var budgetHit bool
	obs, err := observeGuess(ansA, c.Path, func(p string) (Answer, error) {
		a, ok, sendErr := sendOne(c.Method, p, c.Header)
		if sendErr != nil {
			return Answer{}, sendErr
		}
		if !ok {
			budgetHit = true
			return Answer{}, errBudgetExhausted
		}
		return a, nil
	})
	rp.obs = obs
	rp.Control = obs.control
	rp.Again = obs.second
	if errors.Is(err, errBudgetExhausted) || budgetHit {
		return false
	}
	if err != nil {
		*outErr = err
		return false
	}
	return true
}

var errBudgetExhausted = errors.New("id-guess request budget reached")

func holdsBody(h http.Header, a Answer) bool {
	return HoldsData(a.Body) && !skeleton(h)
}

func (r IDGuessReplay) holds() bool {
	return holdsBody(r.Header, r.A)
}

func (r IDGuessReplay) basis() basis { return r.obs.basis() }

func (r IDGuessReplay) vs(y Answer) evidence {
	switch {
	case !clearAnswer(y):
		return eNone
	case !ok2xx(r.A) || !ok2xx(y) || r.A.Status != y.Status:
		return eChanged
	}
	b := r.basis()
	if same(r.A, y) {
		switch {
		case !b.noID && !r.obs.noiseOK && !same(r.A, r.Again):
			return eNone
		case b.holdsData(r.A):
			return eSame
		}
		return eNone
	}
	switch {
	case !sameShape(r.A, y):
		return eChanged
	case !r.obs.noiseOK:
		return eNone
	}
	return compare(r.A, y, b)
}

func (r IDGuessReplay) sameAsA(y Answer) bool { return r.vs(y) == eSame }

func (r IDGuessReplay) aLike(y Answer) bool {
	return ok2xx(r.A) && ok2xx(y) && r.A.Status == y.Status && (same(r.A, y) || sameShape(r.A, y))
}

func (r IDGuessReplay) controlRead() bool { return r.Control.Status != 0 || r.Control.Err != "" }

func (r IDGuessReplay) noneWhy(y Answer) (string, findings.Blocker) {
	b := r.basis()
	switch {
	case r.stopped:
		return "the check stopped before the control and A's read after it", findings.OutcomeUnseen
	case !b.noID && !r.controlRead():
		return "no control read", findings.NoControl
	case !b.noID && r.controlRead() && !clearAnswer(r.Control):
		return "control not clear", findings.NoControl
	case !b.noID && r.controlRead() && !r.obs.controlUsable():
		return "control shows A's answer", findings.NoControl
	case !r.obs.noiseOK && !same(r.A, r.Again):
		return "no second read of A's", findings.OutcomeUnseen
	case !same(r.A, y) && unseen(r.A, y, r.obs.noise):
		return "a value none of A's reads showed", findings.OutcomeUnseen
	}
	return "no value the app chose stayed the same between A's reads", findings.OutcomeUnseen
}

func (r IDGuessReplay) likeA(y Answer) string {
	if bytes.Equal(r.A.Body, y.Body) {
		return fmt.Sprintf("exactly as it answered account A (status %d, %d bytes)", y.Status, len(y.Body))
	}
	return fmt.Sprintf("with the same data as account A (status %d, %d bytes, outside values that changed between A's reads)", y.Status, len(y.Body))
}

// Outsider reports whether outsider C read a guessed neighbor ID's data.
func (r IDGuessReplay) Outsider() bool {
	return r.CTested && r.sameAsA(r.C) && refused(r.None) && r.holds()
}

// CrossAccount reports whether account B read a guessed neighbor ID's data.
func (r IDGuessReplay) CrossAccount() bool {
	return r.BTested && !r.CTested && r.sameAsA(r.B) && refused(r.None) && r.holds()
}

// NoLogin reports whether a request with no login read A's guessed neighbor data.
func (r IDGuessReplay) NoLogin(loginName string) bool {
	return r.sameAsA(r.None) && r.holds() && namesA(r.A.Body, loginName)
}

func (r IDGuessReplay) noLoginSecrets() []string {
	if !ok2xx(r.None) {
		return nil
	}
	for _, seg := range strings.Split(strings.ToLower(report.URLGapPath(r.Path)), "/") {
		if translationDirs[seg] {
			return nil
		}
	}
	return SecretFields(r.None.Body)
}

// IDGuessFindings converts confirmed guessed-ID leaks into findings.
func IDGuessFindings(origin string, res IDGuessResult, loginName string) []findings.Finding {
	var out []findings.Finding
	for _, r := range res.Replays {
		cleanPath := report.URLGapPath(r.Path)
		loc := findings.Location{URI: origin + cleanPath}
		srcNote := fmt.Sprintf(" (unrecorded neighbor ID guessed from %s)", r.GuessedFrom)
		switch {
		case r.Outsider():
			out = append(out, findings.Finding{
				RuleID:   "cross-account-read",
				Title:    "Another account can read this data",
				Message:  fmt.Sprintf("%s %s%s answered account C (%s, an account outside every space account A shares) %s, while a request with no login was refused (status %d). Any logged-in account can likely enumerate and read other records here by guessing predictable IDs: broken access control (OWASP API1 and API5). This is a heuristic, not proof: compare both answers yourself.", r.Method, cleanPath, srcNote, SessionEnvC, r.likeA(r.C), r.None.Status),
				Severity: findings.High,
				CWEs:     []string{"CWE-639"},
				Location: loc,
				Family:   Family,
				Verdict:  findings.Confirmed,
				Answers:  answered(r.A, r.C, r.None, r.Control, r.Again),
			})
		case r.CrossAccount():
			out = append(out, findings.Finding{
				RuleID:   "cross-account-read",
				Title:    "Another account can read this data",
				Message:  fmt.Sprintf("%s %s%s answered account B (%s) %s, while a request with no login was refused (status %d). Another logged-in account can likely enumerate and read other records here by guessing predictable IDs: broken access control (OWASP API1 and API5). This is a heuristic, not proof: compare both answers yourself.", r.Method, cleanPath, srcNote, SessionEnv, r.likeA(r.B), r.None.Status),
				Severity: findings.High,
				CWEs:     []string{"CWE-639"},
				Location: loc,
				Family:   Family,
				Verdict:  findings.Confirmed,
				Answers:  answered(r.A, r.B, r.None, r.Control, r.Again),
			})
		case r.NoLogin(loginName):
			out = append(out, findings.Finding{
				RuleID:   "no-login-read",
				Title:    "Account data is readable with no login",
				Message:  fmt.Sprintf("%s %s%s answered a request with no login %s, and the answer holds A's login name. Anyone may be able to read this account's data by guessing predictable IDs: missing authentication (OWASP API2). Public pages such as profiles or commit lists also name their author by design, so check it by hand.", r.Method, cleanPath, srcNote, r.likeA(r.None)),
				Severity: findings.Medium,
				CWEs:     []string{"CWE-306"},
				Location: loc,
				Family:   Family,
				Verdict:  findings.CheckByHand,
				Blocker:  findings.MaybeByDesign,
				Step:     "Open this URL signed out and check whether it is meant to be public, such as a profile page; if not, it needs a login.",
				Answers:  answered(r.A, r.None, r.Control, r.Again),
			})
		}
		if fields := r.noLoginSecrets(); len(fields) > 0 {
			out = append(out, findings.Finding{
				RuleID:   "no-login-secret",
				Title:    "Secrets are readable with no login",
				Message:  fmt.Sprintf("%s %s%s answered a request with no login (status %d, %d bytes) with fields named like secrets that hold a value: %s. Anyone can likely read them by guessing predictable IDs: excessive data exposure (OWASP API3). The values are not copied into this report; check the answer yourself.", r.Method, cleanPath, srcNote, r.None.Status, len(r.None.Body), strings.Join(fields, ", ")),
				Severity: findings.High,
				CWEs:     []string{"CWE-200"},
				Location: loc,
				Family:   Family,
				Verdict:  findings.CheckByHand,
				Blocker:  findings.PatternOnly,
				Step:     "Open this URL signed out and look at the fields this finding names; if they hold real secrets, such as password hashes, tokens or keys, remove them from the answer.",
				Answers:  answered(r.None),
			})
		}
	}
	for i := range out {
		out[i].Sources = []findings.Source{{Plugin: ID, RuleID: out[i].RuleID}}
		out[i].ComputeFingerprint()
	}
	return out
}

// RecordIDGuessCandidates records inconclusive and refuted neighbor-ID
// candidates on f (ADR 0090, ADR 0092, ADR 0110).
func RecordIDGuessCandidates(f *report.Finish, origin string, res IDGuessResult, loginName string) {
	for _, r := range res.Replays {
		if !r.holds() {
			continue
		}
		cleanPath := report.URLGapPath(r.Path)
		var first end
		found := false
		for _, s := range []struct {
			who   string
			y     Answer
			first bool
		}{
			{whoName(AsC), r.C, r.CTested && refused(r.None)},
			{whoName(AsB), r.B, r.BTested && !r.CTested && refused(r.None)},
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
				break
			}
		}
		if !found {
			continue
		}
		cwe := "CWE-639"
		if first.noLogin {
			cwe = "CWE-306"
		}
		fp := findings.FingerprintAt(origin+cleanPath, cwe, "")
		switch first.kind {
		case endReported:
		case endInconclusive:
			f.Inconclusive(findings.Blocker(first.cause), cleanPath, first.detail, fp)
		case endRefuted:
			f.Refute(report.RefuteCause(first.cause), cleanPath, first.detail, fp)
		}
	}
}

// SummaryWithIDGuesses returns base.Summary unchanged when no neighbor IDs
// were probed or dropped, and appends ID-guessing counts otherwise.
func SummaryWithIDGuesses(base Result, h *HAR, loginName string, c Counts, g IDGuessResult) string {
	s := base.Summary(h, loginName, c)
	if g.Tried == 0 && g.OverLimit == 0 && g.Rate429 == 0 {
		return s
	}
	var extra []string
	if g.Tried > 0 {
		extra = append(extra, fmt.Sprintf("tried %d guessed neighbor ID(s) (%d request(s), %d finding(s))", g.Tried, g.Requests, len(IDGuessFindings("", g, loginName))))
	}
	if g.OverLimit > 0 {
		extra = append(extra, fmt.Sprintf("%d neighbor ID(s) over the %d-request limit not tried", g.OverLimit, MaxIDGuessRequests))
	}
	if g.Rate429 > 0 {
		extra = append(extra, fmt.Sprintf("%d answer(s) were 429/408 (rate limited or request timeout); ID-guessing coverage may be incomplete", g.Rate429))
	}
	return s + "; " + strings.Join(extra, "; ")
}
