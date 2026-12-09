// Package recheck sends a wrapped tool's request for a URL finding again,
// next to a control request, and decides whether SiegeKit confirms the
// finding, refutes it, or leaves it as the tool's claim (ADR 0091).
package recheck

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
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
)

const (
	// MaxGroups caps the (rule, URL) groups re-checked in one plugin's
	// run; the others are named gaps (ADR 0087).
	MaxGroups = 50
	// maxAnswer caps each answer read, as the form checks do.
	maxAnswer = 2 << 20
)

// outcome is what a re-check decided.
type outcome int

const (
	kept      outcome = iota // the tool's claim: nothing decided
	confirmed                // the effect shows with the attack and not with the control
	refuted                  // the control shows the same
)

type result struct {
	o     outcome
	cause report.RefuteCause
	why   string // a sentence for the finding's message or the refuted entry
}

// answer is one request's answer, as the comparison reads it.
type answer struct {
	a      authz.Answer
	header http.Header
	len    int
	o      errkind.Outcome // Answered or ServerError
}

// Result is what a re-check decided. It is applied to the check's row
// only once the run's host watch saw no block (ADR 0091): answers read
// from a block page refute nothing.
type Result struct {
	// Findings are the findings to report: the refuted ones left out,
	// the others in their place, with what SiegeKit saw added to their
	// message, and every Replay cleared, as it can hold a session.
	Findings []findings.Finding
	refuted  []refutation
	gaps     []report.Gap
}

type refutation struct {
	cause report.RefuteCause
	x     findings.Finding
	why   string
}

// Apply records the result in the row f: the gaps, each refuted finding,
// and the findings kept.
func (res Result) Apply(f *report.Finish) {
	f.AddGaps(res.gaps...)
	for _, r := range res.refuted {
		f.RefuteFinding(r.cause, r.x, r.why)
	}
	f.Keep(len(res.Findings))
}

// Run re-checks every finding in fs that carries a Replay through sess,
// at most one request per 1/rate seconds.
func Run(ctx context.Context, sess *egress.Session, rate float64, fs []findings.Finding) Result {
	r := &run{sess: sess}
	if rate > 0 {
		r.interval = time.Duration(float64(time.Second) / rate)
	}
	// What is not re-checked, and the gaps, are known before any request
	// is sent.
	notes, gaps := plan(fs, sess.Config().Target.Origin())
	out := Result{Findings: fs[:0:0], gaps: gaps}
	for i, x := range fs {
		rp := x.Replay
		x.Replay = nil
		if rp == nil || ctx.Err() != nil {
			out.Findings = append(out.Findings, x)
			continue
		}
		res := keep(notes[i])
		if notes[i] == "" {
			res = r.check(ctx, rp)
		}
		switch res.o {
		case refuted:
			out.refuted = append(out.refuted, refutation{res.cause, x, res.why})
			continue
		case confirmed:
			x.Verdict = findings.Confirmed
		}
		if res.why != "" {
			x.Message = strings.TrimSpace(x.Message) + "\n\n" + res.why
		}
		out.Findings = append(out.Findings, x)
	}
	return out
}

type run struct {
	sess     *egress.Session
	interval time.Duration
}

// plan says, for each finding in fs with a Replay, why it is not
// re-checked (empty when it is), and names a gap for each finding over
// the limit of MaxGroups (rule, URL) groups.
func plan(fs []findings.Finding, origin string) (map[int]string, []report.Gap) {
	notes := map[int]string{}
	var gaps []report.Gap
	groups := map[string]bool{}
	for i, x := range fs {
		if x.Replay == nil {
			continue
		}
		u, err := url.Parse(x.Replay.URL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			notes[i] = "SiegeKit could not re-check this finding: the tool named a URL it cannot read."
			continue
		}
		if o, err := target.Parse(u.Scheme + "://" + u.Host + "/"); err != nil || o.Origin() != origin {
			notes[i] = "SiegeKit did not re-check this finding: its request is not to the target's origin."
			continue
		}
		key := x.RuleID + "\x00" + x.Replay.URL
		if !groups[key] {
			if len(groups) == MaxGroups {
				notes[i] = fmt.Sprintf("SiegeKit did not re-check this finding: over the limit of %d rule and URL pairs a run (ADR 0091).", MaxGroups)
				gaps = append(gaps, report.URLGap(report.GapOverLimit, u.EscapedPath(), fmt.Sprintf("a finding of rule %s not re-checked: over the %d-group limit", x.RuleID, MaxGroups)))
				continue
			}
			groups[key] = true
		}
	}
	return notes, gaps
}

// check decides one finding whose request plan accepted.
func (r *run) check(ctx context.Context, rp *findings.Replay) result {
	u, _ := url.Parse(rp.URL)
	switch rp.Technique {
	case findings.UserAgent:
		return r.userAgent(ctx, rp, u.RequestURI())
	case findings.ConditionPair:
		return r.pair(ctx, rp, u.RequestURI())
	case findings.Evidence:
		return r.evidence(ctx, rp, u.RequestURI())
	}
	return result{}
}

func keep(why string) result { return result{o: kept, why: why} }

// send sends the tool's request with path and body, its headers, and
// agent as the User-Agent before SiegeKit's label. ok is false when the
// target gave no whole answer.
func (r *run) send(ctx context.Context, rp *findings.Replay, agent, path string, body []byte) (answer, string, bool) {
	if err := r.sess.Pace(ctx, r.interval); err != nil {
		return answer{}, "was not sent: " + err.Error(), false
	}
	a, o, err := r.sess.SendAgent(ctx, agent, rp.Method, path, rp.Header, body, maxAnswer)
	if o != errkind.Answered && o != errkind.ServerError || egress.IsBlocked(err) || a == nil {
		return answer{}, outcomeText(a, o, err), false
	}
	return answer{a: authz.Answer{Status: a.Status, Body: a.Body}, header: a.Header, len: len(a.Body), o: o}, "", true
}

// reads is how many times each side of a re-check is sent; a split only
// in numbers sends as many again (ADR 0091).
const reads = 3

// decide compares two groups of answers (authz.CompareGroups), plus what
// that comparison does not read: a redirect's target, and markup. Markup
// is compared whole when each group's answers were the same to the byte,
// and by the bodies' lengths otherwise, as markup that differs mostly
// changes them. Any doubt is Unclear, and so are alike answers when one
// was a server error.
func decide(xs, ys []answer) authz.Likeness {
	lx, ly := locations(xs), locations(ys)
	switch {
	case len(lx) > 1 || len(ly) > 1:
		return authz.Unclear
	case lx[0] != ly[0]:
		return authz.Unlike
	}
	ax, ay := make([]authz.Answer, len(xs)), make([]authz.Answer, len(ys))
	for i, x := range xs {
		ax[i] = x.a
	}
	for i, y := range ys {
		ay[i] = y.a
	}
	l := authz.CompareGroups(ax, ay)
	if l != authz.Alike {
		return l
	}
	bx, by := bodies(xs), bodies(ys)
	if len(bx) == 1 && len(by) == 1 && bx[0] != by[0] {
		return authz.Unclear
	}
	minX, maxX := lengths(xs)
	minY, maxY := lengths(ys)
	if maxX < minY || maxY < minX {
		return authz.Unclear
	}
	// A server error shows the app failed, not what it would have shown:
	// alike answers then refute nothing (an overloaded app answers 503 to
	// both values of a real injection).
	for _, a := range slices.Concat(xs, ys) {
		if a.o == errkind.ServerError {
			return authz.Unclear
		}
	}
	return authz.Alike
}

// decideMore decides with more of each group when the first reads split
// only in numbers: get(n) returns the first n of each, sending what is
// missing. A split that holds is not decided.
func decideMore(get func(n int) ([]answer, []answer, string, bool)) (authz.Likeness, string) {
	xs, ys, why, ok := get(reads)
	if !ok {
		return authz.Unclear, why
	}
	l := decide(xs, ys)
	if l != authz.DigitsSplit {
		return l, ""
	}
	if xs, ys, why, ok = get(2 * reads); !ok {
		return authz.Unclear, why
	}
	if l = decide(xs, ys); l == authz.DigitsSplit {
		return authz.Unclear, ""
	}
	return l, ""
}

func locations(as []answer) []string {
	var out []string
	for _, a := range as {
		if !slices.Contains(out, a.header.Get("Location")) {
			out = append(out, a.header.Get("Location"))
		}
	}
	return out
}

func bodies(as []answer) []string {
	var out []string
	for _, a := range as {
		if !slices.Contains(out, string(a.a.Body)) {
			out = append(out, string(a.a.Body))
		}
	}
	return out
}

func lengths(as []answer) (lo, hi int) {
	lo = as[0].len
	for _, a := range as {
		lo, hi = min(lo, a.len), max(hi, a.len)
	}
	return lo, hi
}

// userAgent re-checks ZAP's User Agent Fuzzer (10104): reads with the
// tool's User-Agent against reads with SiegeKit's own, interleaved, so a
// value that changes with time (a token renewed every few seconds) falls
// on both sides. Redirects are not followed: ZAP follows them and
// compares the last answer with the first (ADR 0043), which made it
// differ on every redirect.
func (r *run) userAgent(ctx context.Context, rp *findings.Replay, path string) result {
	var got [2][]answer // SiegeKit's own User-Agent, the tool's
	l, why := decideMore(func(n int) ([]answer, []answer, string, bool) {
		for len(got[1]) < n {
			for i, agent := range []string{"", rp.Attack} {
				a, why, ok := r.send(ctx, rp, agent, path, rp.Body)
				if !ok {
					return nil, nil, fmt.Sprintf("its request with %s %s", []string{"SiegeKit's own User-Agent", "the tool's User-Agent"}[i], why), false
				}
				got[i] = append(got[i], a)
			}
		}
		return got[0], got[1], "", true
	})
	switch {
	case why != "":
		return keep("SiegeKit could not re-check this finding: " + why + ".")
	case l == authz.Alike:
		return result{o: refuted, cause: report.RefutedSameAsControl, why: "SiegeKit sent the request again with the tool's User-Agent and with its own, interleaved, not following redirects: every part of an answer with the tool's User-Agent was in an answer with SiegeKit's own too"}
	case l == authz.Unlike:
		return result{o: confirmed, why: fmt.Sprintf("SiegeKit confirmed this finding (ADR 0091): it sent %s %s %d times with the User-Agent %q and %d times with its own, interleaved, not following redirects, and every answer of the one differed from every answer of the other.", rp.Method, report.URLGapPath(path), len(got[1]), rp.Attack, len(got[0]))}
	}
	return keep("SiegeKit re-checked this finding and could not tell (ADR 0091): the answers with the tool's User-Agent and with SiegeKit's own differed, but not on every read, or only in numbers that still differed on more reads.")
}

// pair re-checks a finding decided by two values that differ only in a
// condition: each is sent the same number of times, interleaved. Values
// the answer shows back are removed first, as ZAP does.
func (r *run) pair(ctx context.Context, rp *findings.Replay, path string) result {
	old, enc, ok := placed(rp, path, rp.Pair[0], rp.Pair[1], rp.Attack)
	if !ok {
		return keep("SiegeKit could not re-check this finding: the value the tool sent is not in its request exactly once.")
	}
	var got [2][]answer
	l, why := decideMore(func(n int) ([]answer, []answer, string, bool) {
		for len(got[1]) < n {
			for i, v := range rp.Pair {
				p, b := swap(path, rp.Body, enc(old), enc(v))
				a, why, ok := r.send(ctx, rp, rp.Header.Get("User-Agent"), p, b)
				if !ok {
					return nil, nil, fmt.Sprintf("its request with %q %s", v, why), false
				}
				a.a.Body = strip(a.a.Body, rp.Pair[0], rp.Pair[1])
				a.len = len(a.a.Body)
				got[i] = append(got[i], a)
			}
		}
		return got[0], got[1], "", true
	})
	switch {
	case why != "":
		return keep("SiegeKit could not re-check this finding: " + why + ".")
	case l == authz.Alike:
		return result{o: refuted, cause: report.RefutedNoEffect, why: "SiegeKit sent the tool's two values again, interleaved: every part of an answer to the one was in an answer to the other too"}
	case l == authz.Unlike:
		return result{o: confirmed, why: fmt.Sprintf("SiegeKit confirmed this finding (ADR 0091): it sent %s %s %d times with %q and %d times with %q, interleaved, and every answer to the one differed from every answer to the other.", rp.Method, report.URLGapPath(path), len(got[0]), rp.Pair[0], len(got[1]), rp.Pair[1])}
	}
	return keep(fmt.Sprintf("SiegeKit re-checked this finding and could not tell (ADR 0091): the answers to %q and %q differed, but not on every read, or only in numbers that still differed on more reads.", rp.Pair[0], rp.Pair[1]))
}

// evidence re-checks a finding read from text in the answer to the
// attack: the attack is sent again twice, interleaved with a control that
// has a harmless value of the same length in the attack's place.
func (r *run) evidence(ctx context.Context, rp *findings.Replay, path string) result {
	old, enc, ok := placed(rp, path, rp.Attack)
	if !ok {
		return keep("SiegeKit could not re-check this finding: the attack is not in the tool's request exactly once.")
	}
	ctl := control(old)
	agent := rp.Header.Get("User-Agent")
	cp, cb := swap(path, rp.Body, enc(old), enc(ctl))
	ev := []byte(rp.Evidence)
	inA, inC := 0, 0
	for range 2 {
		c, why, ok := r.send(ctx, rp, agent, cp, cb)
		if !ok {
			return keep("SiegeKit could not re-check this finding: its control request " + why + ".")
		}
		a, why, ok := r.send(ctx, rp, agent, path, rp.Body)
		if !ok {
			return keep("SiegeKit could not re-check this finding: the tool's request " + why + ".")
		}
		if bytes.Contains(a.a.Body, ev) {
			inA++
		}
		if bytes.Contains(c.a.Body, ev) {
			inC++
		}
	}
	// Evidence in the control's answers too refutes nothing: a letter can
	// break a numeric SQL context as the quote did, and an attack an
	// earlier request stored shows to every request.
	if inA == 2 && inC == 0 {
		return result{o: confirmed, why: fmt.Sprintf("SiegeKit confirmed this finding (ADR 0091): it sent %s %s again twice and both answers held the evidence; the same request with the harmless value %q in the attack's place, sent twice, got none.", rp.Method, report.URLGapPath(path), ctl)}
	}
	return keep(fmt.Sprintf("SiegeKit re-checked this finding and could not tell (ADR 0091): of 2 answers to the tool's request sent again, %d held the evidence, and of 2 to the control, %d.", inA, inC))
}

// control is a harmless value as long as v, and not v.
func control(v string) string {
	const letters = "siegekitcontrol"
	n := max(len(v), 1)
	s := strings.Repeat(letters, n/len(letters)+1)[:n]
	if s == v {
		s = strings.Repeat("x", n)
	}
	return s
}

// encoders are the ways a tool may have written a value into a request:
// a query or form value, a path segment, as it is (a header or plain
// body), a JSON string's content.
var encoders = []func(string) string{url.QueryEscape, url.PathEscape, func(s string) string { return s }, jsonText}

// jsonText is s as it is written inside a JSON string, with no HTML
// escaping.
func jsonText(s string) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(s) // a string always encodes
	t := strings.TrimSuffix(b.String(), "\n")
	return t[1 : len(t)-1]
}

// placed finds which of values the request holds, written one way,
// exactly once in its path and body together, and returns it and that
// way of writing. Values not found, or found in more than one place or
// way, leave ok false: SiegeKit would not know which value to swap.
func placed(rp *findings.Replay, path string, values ...string) (string, func(string) string, bool) {
	for _, v := range values {
		if v == "" {
			continue
		}
		var hit func(string) string
		seen, n := map[string]bool{}, 0
		for _, enc := range encoders {
			e := enc(v)
			if e == "" || seen[e] {
				continue
			}
			seen[e] = true
			if c := strings.Count(path, e) + bytes.Count(rp.Body, []byte(e)); c > 0 {
				n += c
				hit = enc
			}
		}
		if n == 1 {
			return v, hit, true
		}
		if n > 1 {
			return "", nil, false
		}
	}
	return "", nil, false
}

// swap replaces old with v in path or body, wherever placed found it.
func swap(path string, body []byte, old, v string) (string, []byte) {
	if strings.Contains(path, old) {
		return strings.Replace(path, old, v, 1), body
	}
	return path, bytes.Replace(body, []byte(old), []byte(v), 1)
}

// strip removes every way of writing each value from b, and as a page
// shows it (HTML-escaped, with any of the entities apps write for a quote,
// or JSON-escaped as \u0027), so an answer that shows the value back does
// not differ by it.
func strip(b []byte, values ...string) []byte {
	for _, v := range values {
		h := html.EscapeString(v) // &#39; and &#34;
		ws := []string{v, url.QueryEscape(v), url.PathEscape(v), jsonText(v), h, jsonHTML(v),
			strings.NewReplacer("&#39;", "&#x27;", "&#34;", "&#x22;").Replace(h),
			strings.NewReplacer("&#39;", "&apos;", "&#34;", "&quot;").Replace(h),
			strings.NewReplacer("'", `\u0027`, `"`, `\u0022`).Replace(v)}
		for _, w := range ws {
			if w != "" {
				b = bytes.ReplaceAll(b, []byte(w), nil)
			}
		}
	}
	return b
}

// jsonHTML is v inside a JSON string as Go and many servers write it, with
// <, > and & escaped.
func jsonHTML(v string) string {
	t, _ := json.Marshal(v) // a string always encodes
	return string(t[1 : len(t)-1])
}

// outcomeText says how a request ended, for messages.
func outcomeText(a *egress.Answer, o errkind.Outcome, err error) string {
	switch {
	case a != nil && egress.IsBlocked(err):
		return fmt.Sprintf("was answered %d, which SiegeKit took for the host's block page", a.Status)
	case o == errkind.TooLarge:
		return fmt.Sprintf("was answered with more than %d MiB", maxAnswer>>20)
	case a != nil:
		return fmt.Sprintf("was answered %d", a.Status)
	case err != nil:
		return "got no answer: " + err.Error()
	}
	return "got no answer"
}
