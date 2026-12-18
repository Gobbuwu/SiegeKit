package authz

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
	"github.com/Gobbuwu/SiegeKit/internal/webform"
)

// MaxFlows caps multi-step workflow step-skipping tests per scan (DoD 1.12, ADR 0111).
const MaxFlows = 10

// Flow is a multi-step state-changing workflow detected in A's HAR: Create makes
// a fresh workflow instance, Prereqs run earlier gate steps that are NOT being
// tested for omission, Skipped is the prerequisite gate omitted, Final is the
// terminal workflow transition, and ReadPath/ReadHeader read A's object state.
type Flow struct {
	Create     Create
	Prereqs    []Step
	Skipped    Step
	Final      Write
	ReadPath   string
	ReadHeader http.Header
}

// Label describes the workflow step-skipping check for plans and confirmation lists.
func (f Flow) Label() string {
	return fmt.Sprintf("%s %s (skipping %s %s)", f.Final.Method, f.Final.op(report.URLGapPath(f.Final.Path)), f.Skipped.Method, report.URLGapPath(f.Skipped.Path))
}

var (
	flowGateWords = setOf("pay payment charge billing verify verification validate otp code mfa 2fa approve approval authorize authz review shipping delivery address kyc")
	flowEndWords  = setOf("complete finish finalize fulfil fulfill submit place commit execute confirm capture settle activate redeem apply")
)

func classifySubAction(sub string) (isGate, isEnd bool) {
	if sub == "" {
		return false, false
	}
	for _, seg := range strings.Split(sub, "/") {
		for _, w := range webform.Words(seg) {
			if flowEndWords[w] {
				isEnd = true
			} else if flowGateWords[w] {
				isGate = true
			}
		}
	}
	if isEnd {
		return false, true
	}
	return isGate, false
}

func subActionAfterID(rawPath, id string) string {
	segs := strings.Split(strings.Trim(pathOf(rawPath), "/"), "/")
	idx := -1
	for i, seg := range segs {
		u, err := url.PathUnescape(seg)
		if err == nil && u == id {
			idx = i
		}
	}
	if idx < 0 || idx+1 >= len(segs) {
		return ""
	}
	var rest []string
	for _, seg := range segs[idx+1:] {
		u, err := url.PathUnescape(seg)
		if err != nil || u == "" || reID.MatchString(u) {
			return ""
		}
		rest = append(rest, u)
	}
	return strings.Join(rest, "/")
}

func pathNounBeforeID(rawPath, id string) string {
	segs := strings.Split(strings.Trim(pathOf(rawPath), "/"), "/")
	nouns := segNouns(segs)
	for i := len(segs) - 1; i >= 0; i-- {
		if u, err := url.PathUnescape(segs[i]); err == nil && u == id {
			return nouns[i]
		}
	}
	return ""
}

func flowsFor(kept []pending, reads []recordedRead, creates []recordedCreate) (flows, overLimit []Flow) {
	seen := map[string]bool{}
	for _, rc := range creates {
		if _, _, _, gql := graphQLOp(rc.c.Body); gql || rc.c.RPC || len(rc.ids) == 0 || len(rc.ids[0].field) == 0 {
			continue
		}
		oldID := rc.ids[0].value
		cc := rc.c
		cc.Field, cc.OldID, cc.ClientID = rc.ids[0].field, oldID, rc.client[oldID]
		noun := createNoun(cc)

		var rd recordedRead
		bestReadScore := -1
		for _, r := range reads {
			if ActionReason(r.path) != "" || isPrefetch(r.header) || lastSegment(r.path) != oldID {
				continue
			}
			rn := pathNounBeforeID(r.path, oldID)
			if noun != "" && rn != "" && !nounsMatch(rn, noun) {
				continue
			}
			score := commonSegments(cc.Path, r.path)*100 + 1
			if nounsMatch(rn, noun) {
				score += 500
			}
			if r.header.Get("Rsc") == "" {
				score += 50
			}
			if score > bestReadScore {
				rd, bestReadScore = r, score
			}
		}
		if bestReadScore < 0 {
			continue
		}

		type seqStep struct {
			p      pending
			isGate bool
			isEnd  bool
		}
		var steps []seqStep
		for _, k := range kept {
			if k.index <= rc.index || k.w.RecordedStatus < 200 || k.w.RecordedStatus >= 300 ||
				k.w.Method == http.MethodDelete || k.w.Action != "" || k.w.GraphQL != "" || k.w.RPC != "" ||
				!writeInPath(k.w.Path, oldID) || lockoutReason(k.w.Method, k.w.Path) != "" {
				continue
			}
			if sn := pathNounBeforeID(k.w.Path, oldID); noun != "" && sn != "" && !nounsMatch(sn, noun) {
				continue
			}
			if fc := findCreate(k.w, k.index, creates); fc == nil || fc.Path != cc.Path || fc.OldID != oldID {
				continue
			}
			sub := subActionAfterID(k.w.Path, oldID)
			isGate, isEnd := classifySubAction(sub)
			if isGate || isEnd {
				steps = append(steps, seqStep{p: k, isGate: isGate, isEnd: isEnd})
			}
		}

		var gates []pending
		for _, st := range steps {
			if st.isGate {
				gates = append(gates, st.p)
				continue
			}
			if !st.isEnd || len(gates) == 0 {
				continue
			}
			window := gates
			if len(window) > maxSteps {
				window = window[len(window)-maxSteps:]
			}
			for skipIdx := len(window) - 1; skipIdx >= 0; skipIdx-- {
				skip := window[skipIdx]
				if shapeOf(skip.w.Path) == shapeOf(st.p.w.Path) {
					continue
				}
				key := shapeOf(st.p.w.Path) + " skip " + skip.w.Method + " " + shapeOf(skip.w.Path)
				if seen[key] {
					continue
				}
				seen[key] = true
				var prereqs []Step
				for j, g := range window {
					if j == skipIdx {
						continue
					}
					prereqs = append(prereqs, Step{Method: g.w.Method, Path: g.w.Path, Header: g.w.Header.Clone(), Body: g.w.Body})
				}
				fl := Flow{
					Create:     cc,
					Prereqs:    prereqs,
					Skipped:    Step{Method: skip.w.Method, Path: skip.w.Path, Header: skip.w.Header.Clone(), Body: skip.w.Body},
					Final:      st.p.w,
					ReadPath:   rd.path,
					ReadHeader: rd.header.Clone(),
				}
				if len(flows) >= MaxFlows {
					overLimit = append(overLimit, fl)
				} else {
					flows = append(flows, fl)
				}
			}
		}
	}
	return flows, overLimit
}

// FlowReplay is the result of replaying one multi-step workflow as account A on a
// fresh object copy with Skipped omitted.
type FlowReplay struct {
	Flow
	Sent                       string
	ReadPath                   string
	Recreated                  bool
	RecreateFailed             bool
	PrereqFailed               bool
	Read, ReadNamesCopy, Noisy bool
	Before, Again              Answer
	Control                    Answer
	Answer, After              Answer
	Settle                     Answer
	noise                      noiseSet
	Location                   string
	Redirect                   string
	Blocked                    bool
	CSRFSwapped                bool
}

// FlowResult aggregates CheckFlows outcomes across a run.
type FlowResult struct {
	Replays   []FlowReplay
	Tested    int
	Recreated int
	Rate429   int
	TooLarge  []string
}

// Gaps returns oversized-response, failed-recreate, and failed-prerequisite gaps.
func (r FlowResult) Gaps() []report.Gap {
	gs := tooLargeGaps(r.TooLarge)
	for _, rp := range r.Replays {
		switch {
		case rp.RecreateFailed:
			gs = append(gs, report.URLGap(report.GapNoAnswer, rp.Final.Path,
				fmt.Sprintf("%s workflow step-skip check (skipping %s %s): account A's create gave no new ID", rp.Final.Method, rp.Skipped.Method, report.URLGapPath(rp.Skipped.Path))))
		case rp.PrereqFailed:
			gs = append(gs, report.URLGap(report.GapNoAnswer, rp.Final.Path,
				fmt.Sprintf("%s workflow step-skip check (skipping %s %s): prerequisite step failed on A's copy", rp.Final.Method, rp.Skipped.Method, report.URLGapPath(rp.Skipped.Path))))
		}
	}
	return gs
}

// CheckFlows tests multi-step workflows on local targets by creating a fresh
// workflow instance as account A, sending non-skipped prerequisite steps, reading
// initial state, skipping fl.Skipped, sending fl.Final, and reading back A's
// object state twice to confirm step skipping (CWE-841, DoD 1.12, ADR 0111).
func CheckFlows(ctx context.Context, sess *egress.Session, flows []Flow, rate float64, mode target.Mode) (FlowResult, error) {
	if mode != target.Local || sess.Config().VerifyTLS {
		return FlowResult{}, errors.New("workflow step-skip checks run only on local targets")
	}
	if sess.Config().ReadOnly {
		return FlowResult{}, errors.New("workflow step-skip checks send state-changing requests: pass a write-enabled configuration")
	}
	var interval time.Duration
	if rate > 0 {
		interval = time.Duration(float64(time.Second) / rate)
	}
	res := FlowResult{}
	var lastHeader http.Header
	do := func(method, p string, h http.Header, body []byte) (Answer, error) {
		lastHeader = nil
		if err := sess.Pace(ctx, interval); err != nil {
			return Answer{}, err
		}
		a, o, err := sess.Send(ctx, method, p, h, body, MaxAnswer)
		if ctx.Err() != nil {
			return Answer{}, ctx.Err()
		}
		if o == errkind.TooLarge {
			res.TooLarge = appendOnce(res.TooLarge, report.URLGapPath(p))
		}
		if o == errkind.TryAgain {
			res.Rate429++
		}
		if egress.IsBlocked(err) {
			return Answer{}, err
		}
		if a == nil {
			return Answer{Err: errString(err)}, nil
		}
		lastHeader = a.Header
		if err != nil {
			return Answer{Status: a.Status, Err: errString(err)}, nil
		}
		return Answer{Status: a.Status, Body: a.Body}, nil
	}

	for _, fl := range flows {
		res.Tested++
		rp := FlowReplay{Flow: fl, Sent: fl.Final.Path, ReadPath: fl.ReadPath}
		cw := Write{Method: http.MethodPost, Path: fl.Create.Path, Header: fl.Create.Header, Body: fl.Create.Body}
		if fl.Create.ClientID {
			cw = cw.withID(fl.Create.OldID, freshID(fl.Create.OldID), "")
		}
		ca, err := do(http.MethodPost, cw.Path, cw.Header, cw.Body)
		if err != nil {
			return res, err
		}
		copyID, ok := newID(ca, fl.Create.Field, false)
		if !ok {
			rp.RecreateFailed = true
			res.Replays = append(res.Replays, rp)
			continue
		}
		rp.Recreated = true
		res.Recreated++

		noun := createNoun(fl.Create)
		sw := fl.Final.withID(fl.Create.OldID, copyID, noun)
		rp.Sent = sw.Path
		fw := fl.Final
		fw.Create = &fl.Create
		rp.ReadPath, rp.ReadNamesCopy = onCopy(fw, copyID, fl.ReadPath)

		prereqFailed := false
		for _, pr := range fl.Prereqs {
			pw := Write{Method: pr.Method, Path: pr.Path, Header: pr.Header, Body: pr.Body}.withID(fl.Create.OldID, copyID, noun)
			pa, err := do(pw.Method, pw.Path, pw.Header, pw.Body)
			if err != nil {
				return res, err
			}
			if !ok2xx(pa) {
				prereqFailed = true
				break
			}
		}
		if prereqFailed {
			rp.PrereqFailed = true
			res.Replays = append(res.Replays, rp)
			continue
		}

		readHeader := fl.ReadHeader.Clone()
		readHeader.Del("Content-Type")
		if ActionReason(rp.ReadPath) == "" {
			rp.Read = true
			if rp.Before, err = do(http.MethodGet, rp.ReadPath, readHeader, nil); err != nil {
				return res, err
			}
			o, err := observe(rp.Before, rp.ReadPath, true, func(p string) (Answer, error) {
				return do(http.MethodGet, p, readHeader, nil)
			})
			rp.Control, rp.Again, rp.noise, rp.Noisy = o.control, o.second, o.noise, !o.noiseOK
			if err != nil {
				return res, err
			}
		}

		h := sw.Header.Clone()
		body := sw.Body
		if fl.Final.CSRF {
			var swapped bool
			body, swapped, err = swapCSRF(sw, h, body, do, func() http.Header { return lastHeader })
			if err != nil {
				return res, err
			}
			rp.CSRFSwapped = swapped
		}
		if rp.Answer, err = do(sw.Method, sw.Path, h, body); err != nil {
			if egress.IsBlocked(err) {
				rp.Blocked = true
				res.Replays = append(res.Replays, rp)
			}
			return res, err
		}
		rp.Location = lastHeader.Get("Location")
		rp.Redirect = lastHeader.Get("X-Action-Redirect")

		if rp.Read && ok2xx(rp.Before) {
			if rp.After, err = do(http.MethodGet, rp.ReadPath, readHeader, nil); err != nil {
				res.Replays = append(res.Replays, rp)
				return res, err
			}
			if rp.afterRead() == readChanged {
				if rp.Settle, err = do(http.MethodGet, rp.ReadPath, readHeader, nil); err != nil {
					res.Replays = append(res.Replays, rp)
					return res, err
				}
			}
		}
		res.Replays = append(res.Replays, rp)
	}
	return res, nil
}

func swapCSRF(sw Write, h http.Header, body []byte, do func(string, string, http.Header, []byte) (Answer, error), getHeader func() http.Header) ([]byte, bool, error) {
	old := csrfValue(sw)
	if old == "" {
		return body, false, nil
	}
	page := "/"
	if ref, err := url.Parse(sw.Header.Get("Referer")); err == nil && ref.Path != "" && target.SendablePath(ref.EscapedPath()) && ActionReason(ref.EscapedPath()) == "" {
		page = ref.EscapedPath()
	}
	ph := h.Clone()
	ph.Del("Content-Type")
	pa, err := do(http.MethodGet, page, ph, nil)
	if err != nil {
		return body, false, err
	}
	tok, cookies := pageCSRF(pa, getHeader())
	swapped := false
	if tok != "" {
		body = bytes.ReplaceAll(body, []byte(old), []byte(tok))
		for k, vs := range h {
			for i, v := range vs {
				h[k][i] = strings.ReplaceAll(v, old, tok)
			}
		}
		swapped = true
	}
	if len(cookies) > 0 {
		h.Set("Cookie", mergeCookies(h.Get("Cookie"), cookies))
	}
	return body, swapped, nil
}

func (r FlowReplay) basis() basis {
	return observation{path: r.ReadPath, first: r.Before, control: r.Control, second: r.Again, noise: r.noise, noiseOK: !r.Noisy}.basis()
}

func (r FlowReplay) afterRead() readResult {
	if !r.Read || r.Noisy || !ok2xx(r.Before) || !aboutData(r.After) {
		return readInconclusive
	}
	if r.Recreated && !r.ReadNamesCopy {
		return readInconclusive
	}
	switch compare(r.Before, r.After, r.basis()) {
	case eChanged:
		return readChanged
	case eSame:
		return readUnchanged
	}
	return readInconclusive
}

func (r FlowReplay) read() readResult {
	if a := r.afterRead(); a != readChanged {
		return a
	}
	if !aboutData(r.Settle) || r.Settle.Status != r.After.Status {
		return readInconclusive
	}
	if contentChangeStayed(r.Before, r.After, r.Settle, r.noise) {
		return readChanged
	}
	if compare(r.Before, r.Settle, r.basis()) == eSame {
		return readUnchanged
	}
	return readInconclusive
}

func (r FlowReplay) took() bool {
	if ok2xx(r.Answer) {
		return !envelopeRefused(r.Answer.Body, "")
	}
	return r.Answer.Err == "" && r.Answer.Status >= 300 && r.Answer.Status < 400 &&
		r.Final.RecordedStatus >= 300 && r.Final.RecordedStatus < 400 && !toLogin(r.Location) && !echoed(r.Location, r.Sent, r.Final.Body)
}

func (r FlowReplay) judge() verdict {
	if r.RecreateFailed || r.PrereqFailed {
		return vRefused
	}
	if r.Blocked {
		return vUndetermined
	}
	if !r.took() {
		return vRefused
	}
	switch r.read() {
	case readChanged:
		return vAccepted
	case readUnchanged:
		return vRefused
	case readInconclusive:
		return vUndetermined
	}
	panic("authz: unknown read result")
}

// Severity returns the finding tier for a flow replay, or false if refused.
func (r FlowReplay) Severity() (findings.Severity, bool) {
	return severityOf(r.judge(), r.read())
}

func (r FlowReplay) variant() string {
	return "skip " + r.Skipped.Method + " " + shapeOf(report.URLGapPath(r.Skipped.Path))
}

func (r FlowReplay) fingerprint(origin string) string {
	return findings.FingerprintAt(origin+report.URLGapPath(r.Final.Path), "CWE-841", r.variant())
}

func (r FlowReplay) refutedBy() report.RefuteCause {
	if !r.RecreateFailed && !r.PrereqFailed && !r.Blocked && r.judge() == vRefused && r.took() {
		return report.RefutedByRead
	}
	return ""
}

// RecordFlowCandidates records flow replays refuted by A's unchanged read-back.
func RecordFlowCandidates(f *report.Finish, origin string, res FlowResult) {
	for _, r := range res.Replays {
		if c := r.refutedBy(); c != "" {
			f.Refute(c, report.URLGapPath(r.Final.Path), r.Final.Method+" skipping "+r.Skipped.Method+" "+report.URLGapPath(r.Skipped.Path), r.fingerprint(origin))
		}
	}
}

// FlowFindings turns accepted or undetermined workflow step-skipping replays
// into findings under access-control-write (CWE-841).
func FlowFindings(origin string, res FlowResult) []findings.Finding {
	var out []findings.Finding
	for _, r := range res.Replays {
		sev, ok := r.Severity()
		if !ok {
			continue
		}
		pathOnly := report.URLGapPath(r.Final.Path)
		f := findings.Finding{
			RuleID:   "workflow-step-skipped",
			Severity: sev,
			CWEs:     []string{"CWE-841"},
			Location: findings.Location{URI: origin + pathOnly},
			Family:   Family,
			Variant:  r.variant(),
			Answers:  answered(r.Answer, r.Before, r.Again, r.After, r.Settle),
			Sources:  []findings.Source{{Plugin: WriteID, RuleID: "workflow-step-skipped"}},
			Verdict:  findings.CheckByHand,
		}
		skipDesc := r.Skipped.Method + " " + report.URLGapPath(r.Skipped.Path)
		if r.judge() == vAccepted && sev == findings.High {
			f.Title = "A required workflow step can be skipped"
			f.Message = fmt.Sprintf("%s %s completed on a fresh copy of account A's workflow object even though SiegeKit skipped required earlier step %s (status %d). Account A's read of %s twice before and twice after showed the workflow state changed (status %d, %d bytes before; status %d, %d bytes after): workflow step-skipping (CWE-841).",
				r.Final.Method, pathOnly, skipDesc, r.Answer.Status, report.URLGapPath(r.ReadPath), r.Before.Status, len(r.Before.Body), r.After.Status, len(r.After.Body))
			f.Verdict = findings.Confirmed
		} else {
			f.Title = "A required workflow step may be skippable"
			why := fmt.Sprintf("got status %d without confirming state change on %s", r.Answer.Status, report.URLGapPath(r.ReadPath))
			switch {
			case r.Blocked:
				why = "was answered by the host block page that ended the check"
			case r.Read && r.Recreated && !r.ReadNamesCopy:
				why = fmt.Sprintf("got status %d and account A's read of %s does not name the copy", r.Answer.Status, report.URLGapPath(r.ReadPath))
			}
			f.Message = fmt.Sprintf("%s %s %s when SiegeKit skipped earlier step %s: check by hand whether skipping that step bypasses a required workflow transition (CWE-841).",
				r.Final.Method, pathOnly, why, skipDesc)
			f.ByHand(findings.OutcomeUnseen, fmt.Sprintf("Create a fresh object as account A, skip %s, send %s %s directly, and verify whether the workflow rejected the skipped step.", skipDesc, r.Final.Method, pathOnly))
		}
		f.ComputeFingerprint()
		out = append(out, f)
	}
	return out
}

func (r FlowResult) summary(w *Writes) string {
	var high, medium int
	for _, f := range FlowFindings("", r) {
		switch f.Severity {
		case findings.High:
			high++
		case findings.Medium:
			medium++
		}
	}
	s := fmt.Sprintf("tested %d multi-step workflow(s) as account A: %d workflow step-skipping(s) (%d high, %d medium)",
		r.Tested, high+medium, high, medium)
	var notes []string
	if r.Recreated > 0 {
		notes = append(notes, fmt.Sprintf("%d object(s) made for account A", r.Recreated))
	}
	if r.Rate429 > 0 {
		notes = append(notes, fmt.Sprintf("%d answer(s) were 429 (rate limited)", r.Rate429))
	}
	if w != nil && w.FlowsOverLimit > 0 {
		notes = append(notes, fmt.Sprintf("%d multi-step workflow check(s) over the %d-flow limit not replayed", w.FlowsOverLimit, MaxFlows))
	}
	if len(notes) > 0 {
		s += "; " + strings.Join(notes, "; ")
	}
	return s
}

// WriteSummaryWithExtras extends WriteSummaryWithPOSTReads when workflow
// step-skipping checks ran, while keeping runs without flows identical.
func (r WriteResult) WriteSummaryWithExtras(w *Writes, post POSTReadResult, flows FlowResult, loginName string) string {
	hasPOST := len(post.Replays) > 0 || (w != nil && len(w.POSTReads) > 0)
	hasFlows := len(flows.Replays) > 0 || (w != nil && len(w.Flows) > 0)
	if !hasFlows {
		return r.WriteSummaryWithPOSTReads(w, post, loginName)
	}
	flowSum := flows.summary(w)
	hasWrites := len(r.Replays) > 0 || (w != nil && len(w.Writes) > 0)
	if !hasWrites && !hasPOST {
		return flowSum
	}
	var wCopy *Writes
	if w != nil {
		cp := *w
		cp.FlowsOverLimit = 0 // already included in flowSum
		wCopy = &cp
	}
	return r.WriteSummaryWithPOSTReads(wCopy, post, loginName) + "; " + flowSum
}
