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
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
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

func keep(why string) result { return result{o: kept, why: why} }

// answer is one request's answer, as the comparison reads it.
type answer struct {
	a      authz.Answer
	header http.Header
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
	result
	x findings.Finding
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
		sec := float64(time.Second) / rate
		if sec >= float64(time.Hour) {
			r.interval = time.Hour
		} else {
			r.interval = time.Duration(sec)
		}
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
		var res result
		if notes[i] != "" {
			res = keep(notes[i])
		} else {
			res = r.check(ctx, rp)
		}
		switch res.o {
		case refuted:
			out.refuted = append(out.refuted, refutation{res, x})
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
func plan(fs []findings.Finding, origin string) ([]string, []report.Gap) {
	notes := make([]string, len(fs))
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
	u, _ := url.Parse(rp.URL) // plan read it
	path := u.RequestURI()
	switch rp.Technique {
	case findings.UserAgent:
		return r.userAgent(ctx, rp, path)
	case findings.ConditionPair:
		return r.pair(ctx, rp, path)
	case findings.TemplateEval:
		return r.templateEval(ctx, rp, path)
	}
	return r.evidence(ctx, rp, path)
}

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
	return answer{a: authz.Answer{Status: a.Status, Body: a.Body}, header: a.Header, o: o}, "", true
}

// reads is how many times each side of a re-check is sent initially; a
// split only in numbers escalates up to 4*reads (ADR 0091).
const reads = 3

// decide compares two groups of answers (authz.CompareGroups), plus what
// that comparison does not read: a redirect's target. Alike answers
// refute nothing when one was a server error: the app failed rather than
// showed what it would have (an overloaded app answers 503 to both values
// of a real injection).
func decide(xs, ys []answer) authz.Likeness {
	lx, ly := locations(xs), locations(ys)
	switch {
	case len(lx) == 0 || len(ly) == 0:
		return authz.Unclear
	case len(lx) > 1 || len(ly) > 1:
		return authz.Unclear
	case lx[0] != ly[0]:
		return authz.Unlike
	}
	l := authz.CompareGroups(answers(xs), answers(ys))
	if l != authz.Alike {
		return l
	}
	for _, a := range slices.Concat(xs, ys) {
		if a.o == errkind.ServerError {
			return authz.Unclear
		}
	}
	return authz.Alike
}

// decideMore decides with more of each group when the first reads split
// only in numbers: get(n) returns the first n of each, sending what is
// missing. It escalates from reads (3) to 2*reads (6) and finally 4*reads
// (12); a split that still holds is not decided.
func decideMore(get func(n int) ([]answer, []answer, string, bool)) (authz.Likeness, string) {
	for _, n := range []int{reads, 2 * reads, 4 * reads} {
		xs, ys, why, ok := get(n)
		if !ok {
			return authz.Unclear, why
		}
		if l := decide(xs, ys); l != authz.DigitsSplit {
			return l, ""
		}
	}
	return authz.Unclear, ""
}

func locations(as []answer) []string {
	var out []string
	for _, a := range as {
		if l := a.header.Get("Location"); !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	return out
}

func answers(as []answer) []authz.Answer {
	out := make([]authz.Answer, len(as))
	for i, a := range as {
		out[i] = a.a
	}
	return out
}

// interleave sends a re-check's two sides in turn, side 0 first, until
// each has enough answers to decide (decideMore), and returns how they
// compared and the answers. send(i) sends side i; its sentence on a
// failure names the side.
func interleave(send func(side int) (answer, string, bool)) (authz.Likeness, string, [2][]answer) {
	var got [2][]answer
	l, why := decideMore(func(n int) ([]answer, []answer, string, bool) {
		for len(got[1]) < n {
			for i := range got {
				a, why, ok := send(i)
				if !ok {
					return nil, nil, why, false
				}
				got[i] = append(got[i], a)
			}
		}
		return got[0], got[1], "", true
	})
	return l, why, got
}

// verdict turns how a re-check's two sides compared into its result:
// alike refutes for cause, with the sentence no; unlike confirms, with
// yes; anything else leaves the tool's claim, with unsure.
func verdict(l authz.Likeness, why string, cause report.RefuteCause, no, yes, unsure string) result {
	switch {
	case why != "":
		return keep("SiegeKit could not re-check this finding: " + why + ".")
	case l == authz.Alike:
		return result{o: refuted, cause: cause, why: no}
	case l == authz.Unlike:
		return result{o: confirmed, why: yes}
	}
	return keep(unsure)
}

// userAgent re-checks ZAP's User Agent Fuzzer (10104): reads with the
// tool's User-Agent against reads with SiegeKit's own, interleaved, so a
// value that changes with time (a token renewed every few seconds) falls
// on both sides. Redirects are not followed: ZAP follows them and
// compares the last answer with the first (ADR 0043), which made it
// differ on every redirect.
func (r *run) userAgent(ctx context.Context, rp *findings.Replay, path string) result {
	agents := [2]string{"", rp.Attack} // SiegeKit's own User-Agent, the tool's
	names := [2]string{"SiegeKit's own User-Agent", "the tool's User-Agent"}
	l, why, got := interleave(func(i int) (answer, string, bool) {
		a, why, ok := r.send(ctx, rp, agents[i], path, rp.Body)
		return a, fmt.Sprintf("its request with %s %s", names[i], why), ok
	})
	return verdict(l, why, report.RefutedSameAsControl,
		"SiegeKit sent the request again with the tool's User-Agent and with its own, interleaved, not following redirects: every part of an answer with the tool's User-Agent was in an answer with SiegeKit's own too",
		fmt.Sprintf("SiegeKit confirmed this finding (ADR 0091): it sent %s %s %d times with the User-Agent %q and %d times with its own, interleaved, not following redirects, and every answer of the one differed from every answer of the other.", rp.Method, report.URLGapPath(path), len(got[1]), rp.Attack, len(got[0])),
		"SiegeKit re-checked this finding and could not tell (ADR 0091): the answers with the tool's User-Agent and with SiegeKit's own differed, but not on every read, or only in numbers that still differed on more reads.")
}

// pair re-checks a finding decided by two values that differ only in a
// condition: each is sent the same number of times, interleaved. Values
// the answer shows back are removed first, as ZAP does.
func (r *run) pair(ctx context.Context, rp *findings.Replay, path string) result {
	old, enc, ok := placed(rp, path, rp.Pair[0], rp.Pair[1], rp.Attack)
	if !ok {
		return keep("SiegeKit could not re-check this finding: the value the tool sent is not in its request exactly once.")
	}
	var paths [2]string
	var bodies [2][]byte
	for i, v := range rp.Pair {
		paths[i], bodies[i] = swap(path, rp.Body, enc(old), enc(v))
	}
	shown := shownForms(rp.Pair[0], rp.Pair[1])
	agent := rp.Header.Get("User-Agent")
	l, why, got := interleave(func(i int) (answer, string, bool) {
		a, why, ok := r.send(ctx, rp, agent, paths[i], bodies[i])
		a.a.Body = strip(a.a.Body, shown)
		return a, fmt.Sprintf("its request with %q %s", rp.Pair[i], why), ok
	})
	return verdict(l, why, report.RefutedNoEffect,
		"SiegeKit sent the tool's two values again, interleaved: every part of an answer to the one was in an answer to the other too",
		fmt.Sprintf("SiegeKit confirmed this finding (ADR 0091): it sent %s %s %d times with %q and %d times with %q, interleaved, and every answer to the one differed from every answer to the other.", rp.Method, report.URLGapPath(path), len(got[0]), rp.Pair[0], len(got[1]), rp.Pair[1]),
		fmt.Sprintf("SiegeKit re-checked this finding and could not tell (ADR 0091): the answers to %q and %q differed, but not on every read, or only in numbers that still differed on more reads.", rp.Pair[0], rp.Pair[1]))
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
		if holds(a, rp.Evidence) {
			inA++
		}
		if holds(c, rp.Evidence) {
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

type templateOp int

const (
	opConcat templateOp = iota
	opAdd
	opMul
)

type templateProbe struct {
	op           templateOp
	aStart, aEnd int
	bStart, bEnd int
	origA, origB string
	attack       string
}

var templateProbePatterns = []struct {
	op templateOp
	re *regexp.Regexp
}{
	{opConcat, regexp.MustCompile(`zj.*?\{\{print "(\d+)" "(\d+)"\}\}.*?zj`)},
	{opAdd, regexp.MustCompile(`zj.*?\{\{(\d+)\|add:(\d+)\}\}.*?zj`)},
	{opMul, regexp.MustCompile(`zj.*?\{@math key="(\d+)" method="multiply" operand="(\d+)"/\}.*?zj`)},
	{opMul, regexp.MustCompile(`zj.*?(\d+)\s*\*\s*(\d+).*?zj`)},
}

var reNonAlnum = regexp.MustCompile(`[^A-Za-z0-9]+`)

func parseTemplateProbe(attack string) (templateProbe, bool) {
	for _, pat := range templateProbePatterns {
		idx := pat.re.FindStringSubmatchIndex(attack)
		if idx == nil {
			continue
		}
		aStart, aEnd := idx[2], idx[3]
		bStart, bEnd := idx[4], idx[5]
		origA, origB := attack[aStart:aEnd], attack[bStart:bEnd]
		if len(origA) == 0 || len(origA) > 9 || len(origB) == 0 || len(origB) > 9 {
			return templateProbe{}, false
		}
		if _, err := strconv.ParseInt(origA, 10, 64); err != nil {
			return templateProbe{}, false
		}
		if _, err := strconv.ParseInt(origB, 10, 64); err != nil {
			return templateProbe{}, false
		}
		return templateProbe{
			op:     pat.op,
			aStart: aStart, aEnd: aEnd,
			bStart: bStart, bEnd: bEnd,
			origA: origA, origB: origB,
			attack: attack,
		}, true
	}
	return templateProbe{}, false
}

func (p templateProbe) witness(poolA, poolB []string) (string, []string, bool) {
	suffix := ""
	if p.op == opAdd {
		suffix = "0"
	}
	var wa, wb string
	for _, c := range poolA {
		v := c + suffix
		if v != p.origA && v != p.origB {
			wa = v
			break
		}
	}
	for _, c := range poolB {
		v := c + suffix
		if v != p.origA && v != p.origB && v != wa {
			wb = v
			break
		}
	}
	if wa == "" || wb == "" {
		return "", nil, false
	}
	exp, ok := p.expected(wa, wb)
	if !ok {
		return "", nil, false
	}
	atk := p.attack[:p.aStart] + wa + p.attack[p.aEnd:p.bStart] + wb + p.attack[p.bEnd:]
	return atk, exp, true
}

func (p templateProbe) expected(wa, wb string) ([]string, bool) {
	if p.op == opConcat {
		return []string{wa + wb}, true
	}
	a, err := strconv.ParseInt(wa, 10, 64)
	if err != nil {
		return nil, false
	}
	b, err := strconv.ParseInt(wb, 10, 64)
	if err != nil {
		return nil, false
	}
	var val int64
	switch p.op {
	case opAdd:
		val = a + b
	case opMul:
		val = a * b
	}
	plain := strconv.FormatInt(val, 10)
	us := formatThousands(plain, ",")
	de := formatThousands(plain, ".")
	out := []string{plain}
	if !slices.Contains(out, us) {
		out = append(out, us)
	}
	if !slices.Contains(out, de) {
		out = append(out, de)
	}
	return out, true
}

func formatThousands(digits, sep string) string {
	if len(digits) <= 3 {
		return digits
	}
	var parts []string
	for len(digits) > 3 {
		parts = append(parts, digits[len(digits)-3:])
		digits = digits[:len(digits)-3]
	}
	parts = append(parts, digits)
	slices.Reverse(parts)
	return strings.Join(parts, sep)
}

func stripNonAlnum(s string) string {
	return reNonAlnum.ReplaceAllString(s, "")
}

func answerText(a answer) string {
	var b strings.Builder
	b.Write(a.a.Body)
	b.WriteByte('\n')
	for _, k := range slices.Sorted(maps.Keys(a.header)) {
		for _, v := range a.header[k] {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func evalMatched(text, attack string, expected []string) bool {
	if len(expected) == 0 {
		return false
	}
	if raw := stripNonAlnum(attack); raw != "" {
		text = strings.ReplaceAll(text, raw, "")
	}
	quoted := make([]string, len(expected))
	for i, e := range expected {
		quoted[i] = regexp.QuoteMeta(e)
	}
	re, err := regexp.Compile(`(?s)zj.*?(?:` + strings.Join(quoted, "|") + `).*?zj`)
	if err != nil {
		return false
	}
	return re.MatchString(text)
}

// templateEval re-checks ZAP 90035 (SSTI) render-test probes by sending two
// independent witness inputs that avoid URL-encoding hex collisions, followed
// by a harmless control when both witnesses evaluate (ADR 0093).
func (r *run) templateEval(ctx context.Context, rp *findings.Replay, path string) result {
	probe, ok := parseTemplateProbe(rp.Attack)
	if !ok {
		return keep("SiegeKit could not re-check this finding: the template probe could not be read.")
	}
	old, enc, ok := placed(rp, path, rp.Attack)
	if !ok {
		return keep("SiegeKit could not re-check this finding: the attack is not in the tool's request exactly once.")
	}
	agent := rp.Header.Get("User-Agent")
	atk1, exp1, ok1 := probe.witness([]string{"7319", "8647", "9157", "4783"}, []string{"8647", "7319", "9157", "4783"})
	atk2, exp2, ok2 := probe.witness([]string{"6143", "9421", "5839", "4397"}, []string{"9421", "6143", "5839", "4397"})
	if !ok1 || !ok2 {
		return keep("SiegeKit could not re-check this finding: failed to construct independent template witness inputs.")
	}
	p1, b1 := swap(path, rp.Body, enc(old), enc(atk1))
	p2, b2 := swap(path, rp.Body, enc(old), enc(atk2))

	r1, why, ok := r.send(ctx, rp, agent, p1, b1)
	if !ok {
		return keep("SiegeKit could not re-check this finding: its first witness request " + why + ".")
	}
	if r1.o == errkind.ServerError {
		return keep("SiegeKit could not re-check this finding: its first witness request returned a server error.")
	}
	r2, why, ok := r.send(ctx, rp, agent, p2, b2)
	if !ok {
		return keep("SiegeKit could not re-check this finding: its second witness request " + why + ".")
	}
	if r2.o == errkind.ServerError {
		return keep("SiegeKit could not re-check this finding: its second witness request returned a server error.")
	}

	m1 := evalMatched(answerText(r1), atk1, exp1)
	m2 := evalMatched(answerText(r2), atk2, exp2)
	if !m1 && !m2 {
		return result{
			o:     refuted,
			cause: report.RefutedNoEffect,
			why:   fmt.Sprintf("SiegeKit sent %s %s with two independent template witness inputs and neither produced evaluated output.", rp.Method, report.URLGapPath(path)),
		}
	}
	if m1 && m2 {
		ctl := control(old)
		cp, cb := swap(path, rp.Body, enc(old), enc(ctl))
		c, why, ok := r.send(ctx, rp, agent, cp, cb)
		if !ok {
			return keep("SiegeKit could not re-check this finding: its control request " + why + ".")
		}
		if c.o == errkind.ServerError {
			return keep("SiegeKit could not re-check this finding: its control request returned a server error.")
		}
		ct := answerText(c)
		if !evalMatched(ct, ctl, exp1) && !evalMatched(ct, ctl, exp2) {
			return result{
				o:   confirmed,
				why: fmt.Sprintf("SiegeKit confirmed this finding (ADR 0093): it sent %s %s with two independent template witness inputs and both produced evaluated output, while the harmless control %q did not.", rp.Method, report.URLGapPath(path), ctl),
			}
		}
		return keep(fmt.Sprintf("SiegeKit re-checked this finding and could not tell (ADR 0093): the harmless control %q also matched the template output pattern.", ctl))
	}
	return keep("SiegeKit re-checked this finding and could not tell (ADR 0093): only one of two template witness inputs produced evaluated output.")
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

// reStatusLine is evidence a tool took from the answer's status line,
// such as ZAP's SQL injection rule's "HTTP/1.1 500 Internal Server Error"
// when the attack made a server error (ADR 0091).
var reStatusLine = regexp.MustCompile(`^HTTP/\d(?:\.\d)? (\d{3})(?: |$)`)

// holds reports whether a holds the evidence where a tool can take it
// from: the status line, a header or the body.
func holds(a answer, ev string) bool {
	if m := reStatusLine.FindStringSubmatch(ev); m != nil {
		n, _ := strconv.Atoi(m[1]) // three digits
		return a.a.Status == errkind.Status(n)
	}
	for k, vs := range a.header {
		for _, v := range vs {
			if strings.Contains(k+": "+v, ev) {
				return true
			}
		}
	}
	return bytes.Contains(a.a.Body, []byte(ev))
}

// encoders are the ways a tool may have written a value into a request:
// a query or form value (Go QueryEscape and Java URLEncoder literal '*'),
// a path segment, as it is (a header or plain body), a JSON string's
// content.
var encoders = []func(string) string{
	url.QueryEscape,
	func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "%2A", "*") },
	url.PathEscape,
	func(s string) string { return s },
	jsonText,
}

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

// shownForms is every way a page can show each value back: as sent
// (query, path, JSON), HTML-escaped with any of the entities apps write
// for a quote, or JSON-escaped as \u0027.
func shownForms(values ...string) []string {
	var out []string
	for _, v := range values {
		h := html.EscapeString(v) // &#39; and &#34;
		for _, w := range []string{v, url.QueryEscape(v), url.PathEscape(v), jsonText(v), h, jsonHTML(v),
			strings.NewReplacer("&#39;", "&#x27;", "&#34;", "&#x22;").Replace(h),
			strings.NewReplacer("&#39;", "&apos;", "&#34;", "&quot;").Replace(h),
			strings.NewReplacer("'", `\u0027`, `"`, `\u0022`).Replace(v)} {
			if w != "" && !slices.Contains(out, w) {
				out = append(out, w)
			}
		}
	}
	return out
}

// strip removes each of forms from b, so an answer that shows a value
// back does not differ by it.
func strip(b []byte, forms []string) []byte {
	for _, w := range forms {
		if bytes.Contains(b, []byte(w)) {
			b = bytes.ReplaceAll(b, []byte(w), nil)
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
