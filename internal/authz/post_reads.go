package authz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

// Outsider reads sent as POST (ADR 0109, DoD 1.18). Read-named DDP and
// JSON-RPC method calls from A's HAR recording are replayed as A, C, B and
// with no login, on local targets only, under access-control-write's
// confirmation. Responses are unwrapped from their RPC envelopes so HoldsData,
// compare, namesA and SecretFields inspect the actual payload rather than
// envelope status keys.

// POSTReadReplay is one read-named POST method call replayed as A, C, B and
// with no login. Raw wire answers stay on A/B/C/None/Control/Again for host
// block-page matching and status/byte reporting; u* hold envelope-unwrapped
// payloads for comparison.
type POSTReadReplay struct {
	POSTRead
	A, B, C, None  Answer
	Control, Again Answer
	uA, uB, uC     Answer
	uNone          Answer
	aRefused       bool
	bRefused       bool
	cRefused       bool
	noneRefused    bool
	obs            requestObservation
	BTested        bool
	CTested        bool
	stopped        bool
}

// POSTReadResult is what CheckPOSTReads did.
type POSTReadResult struct {
	Replays  []POSTReadReplay
	ATried   int
	AFailed  int
	BRefused int
	BTested  bool
	CTested  bool
	Rate429  int
	TooLarge []string
}

// Gaps names each POST-read replay whose answer exceeded MaxAnswer (ADR 0087).
func (r POSTReadResult) Gaps() []report.Gap { return tooLargeGaps(r.TooLarge) }

// unwrapRPCAnswer detects an envelope refusal inside a 2xx RPC answer and
// extracts the inner result into {"data": <result>} so statusKeys ("message",
// "result", "success") never hide payload data or collapse DDP's JSON string
// into a single opaque slot. When envRefused is true on a DDP answer, the inner
// DDP JSON object is surfaced so control-read slots read the error fields.
func unwrapRPCAnswer(a Answer, kind string) (unwrapped Answer, envRefused bool) {
	if a.Err != "" || !ok2xx(a) {
		return a, false
	}
	if envelopeRefused(a.Body, kind) {
		out := a
		if kind == rpcDDP {
			var outer map[string]any
			if decodeJSONUseNumber(a.Body, &outer) == nil {
				if s, ok := outer["message"].(string); ok && len(bytes.TrimSpace([]byte(s))) > 0 {
					out.Body = []byte(s)
				}
			}
		}
		return out, true
	}
	out := a
	switch kind {
	case rpcDDP:
		var outer map[string]any
		if decodeJSONUseNumber(a.Body, &outer) == nil {
			if s, ok := outer["message"].(string); ok {
				var inner map[string]any
				if decodeJSONUseNumber([]byte(s), &inner) == nil {
					b, err := json.Marshal(map[string]any{"data": inner["result"]})
					if err == nil {
						out.Body = b
					}
				}
			}
		}
	case rpcJSONRPC:
		var one map[string]any
		if decodeJSONUseNumber(a.Body, &one) == nil {
			if r, has := one["result"]; has {
				if b, err := json.Marshal(map[string]any{"data": r}); err == nil {
					out.Body = b
				}
			}
		} else {
			var batch []map[string]any
			if decodeJSONUseNumber(a.Body, &batch) == nil && len(batch) > 0 {
				res := make(map[string]any, len(batch))
				for i, item := range batch {
					if e, has := item["error"]; has && e != nil {
						continue
					}
					if r, has := item["result"]; has {
						res[strconv.Itoa(i)] = r
					}
				}
				if len(res) > 0 {
					if b, err := json.Marshal(map[string]any{"data": res}); err == nil {
						out.Body = b
					}
				}
			}
		}
	case rpcGraphQL:
		var one map[string]any
		if decodeJSONUseNumber(a.Body, &one) == nil {
			if d, has := one["data"]; has {
				if b, err := json.Marshal(map[string]any{"data": d}); err == nil {
					out.Body = b
				}
			}
		} else {
			var batch []map[string]any
			if decodeJSONUseNumber(a.Body, &batch) == nil && len(batch) > 0 {
				res := make(map[string]any, len(batch))
				for i, item := range batch {
					ib, err := json.Marshal(item)
					if err != nil || graphQLRefused(ib) {
						continue
					}
					if d, has := item["data"]; has {
						res[strconv.Itoa(i)] = d
					}
				}
				if len(res) > 0 {
					if b, err := json.Marshal(map[string]any{"data": res}); err == nil {
						out.Body = b
					}
				}
			}
		}
	case rpcRawDDP:
		if inner, _, ok := wsDDPInner(a.Body); ok {
			if r, has := inner["result"]; has {
				if b, err := json.Marshal(map[string]any{"data": r}); err == nil {
					out.Body = b
				}
			}
		}
	case rpcSocketIO:
		if _, _, _, payload, ok := parseSocketIOPacket(a.Body); ok && len(payload) > 0 {
			var data any
			switch {
			case len(payload) == 2 && payload[0] == nil:
				data = payload[1]
			case len(payload) == 1:
				data = payload[0]
			default:
				data = payload
			}
			if b, err := json.Marshal(map[string]any{"data": data}); err == nil {
				out.Body = b
			}
		}
	case rpcWSJSON:
		var one map[string]any
		if decodeJSONUseNumber(a.Body, &one) == nil {
			for _, k := range []string{"result", "data", "payload"} {
				if v, has := one[k]; has {
					if b, err := json.Marshal(map[string]any{"data": v}); err == nil {
						out.Body = b
					}
					return out, false
				}
			}
			cleaned := map[string]any{}
			for k, v := range one {
				if strings.EqualFold(k, "id") || strings.EqualFold(k, "reqId") || strings.EqualFold(k, "requestId") {
					continue
				}
				cleaned[k] = v
			}
			if b, err := json.Marshal(map[string]any{"data": cleaned}); err == nil {
				out.Body = b
			}
		}
	}
	return out, false
}

// rpcTurnedAway reports whether an unauthenticated RPC replay was refused:
// HTTP 401/403/3xx or a 2xx RPC envelope refusal.
func rpcTurnedAway(a Answer, kind string) bool {
	return refused(a) || (ok2xx(a) && envelopeRefused(a.Body, kind))
}

// seenLoggedInRPC reports whether C's answer proves its session is accepted:
// either standard HTTP status distinction (seenLoggedIn, e.g., 200 vs 401 on
// Rocket.Chat method.call) or HTTP 200 non-error for C vs HTTP 200 envelope
// refusal for no login (e.g., JSON-RPC endpoints that refuse unauthenticated
// calls inside HTTP 200). An expired C session getting HTTP 200 + RPC error
// everywhere never satisfies this.
func seenLoggedInRPC(c, none Answer, kind string) bool {
	if seenLoggedIn(c, none) {
		return true
	}
	return c.Err == "" && none.Err == "" && ok2xx(c) && ok2xx(none) &&
		!envelopeRefused(c.Body, kind) && envelopeRefused(none.Body, kind)
}

// rpcVariant tells apart distinct RPC methods posted to the same endpoint URL
// (such as /jsonrpc.php) in finding and candidate fingerprints.
func rpcVariant(path, method string) string {
	if method != "" && !strings.HasSuffix(unescaped(report.URLGapPath(path)), "/"+method) {
		return "method " + method
	}
	return ""
}

func postReadVariant(p POSTRead) string {
	if p.RPCKind == rpcGraphQL && p.MethodName != "" {
		return "operation " + p.MethodName
	}
	return rpcVariant(p.Path, p.MethodName)
}

func postReadOpLabel(p POSTRead, pathOnly string) string {
	if p.RPCKind == rpcGraphQL {
		return opLabel(pathOnly, p.MethodName, "")
	}
	return opLabel(pathOnly, "", p.MethodName)
}

type rpcTarget struct {
	read  POSTRead
	setup [][]byte
}

// CheckPOSTReads replays read-named POST method calls as A, C, B and with no
// login on local targets only (ADR 0109, DoD 1.18).
func CheckPOSTReads(ctx context.Context, sess *egress.Session, reqs []POSTRead, acc Accounts, rate float64, mode target.Mode) (POSTReadResult, error) {
	if mode != target.Local || sess.Config().VerifyTLS {
		return POSTReadResult{}, errors.New("POST read replay runs only on local targets (ADR 0109)")
	}
	if sess.Config().ReadOnly {
		return POSTReadResult{}, errors.New("POST read replay sends POST requests: pass a write-enabled configuration")
	}
	var interval time.Duration
	if rate > 0 {
		interval = time.Duration(float64(time.Second) / rate)
	}
	targets := make([]rpcTarget, len(reqs))
	for i, r := range reqs {
		targets[i] = rpcTarget{read: r}
	}
	return checkRPCReads(ctx, targets, acc, func(rt rpcTarget, method, p string, h http.Header, body []byte, res *POSTReadResult) (Answer, error) {
		if method == "" {
			method = http.MethodPost
		}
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
		if a != nil && a.Status == http.StatusTooManyRequests {
			res.Rate429++
		}
		if egress.IsBlocked(err) {
			return Answer{}, err
		}
		if a == nil {
			return Answer{Err: errString(err)}, nil
		}
		if err != nil {
			return Answer{Status: a.Status, Err: errString(err)}, nil
		}
		return Answer{Status: a.Status, Body: a.Body}, nil
	})
}

func checkRPCReads(ctx context.Context, targets []rpcTarget, acc Accounts, sendRPC func(rt rpcTarget, method, p string, h http.Header, body []byte, res *POSTReadResult) (Answer, error)) (POSTReadResult, error) {
	res := POSTReadResult{BTested: acc.B != nil, CTested: acc.C != nil}
	session := sessionNames(acc.B, acc.C)
	as := func(none, s http.Header) http.Header {
		h := none.Clone()
		for k, vs := range s {
			h[k] = append([]string(nil), vs...)
		}
		return h
	}
	for _, rt := range targets {
		r := rt.read
		rp := POSTReadReplay{POSTRead: r}
		rp.obs = requestObservation{path: r.Path, body: r.Body}
		var err error
		res.ATried++
		if rp.A, err = sendRPC(rt, r.Method, r.Path, r.Header, r.Body, &res); err != nil {
			return res, err
		}
		rp.uA, rp.aRefused = unwrapRPCAnswer(rp.A, r.RPCKind)
		rp.obs.first = rp.uA
		if !ok2xx(rp.A) || rp.aRefused {
			res.AFailed++
			res.Replays = append(res.Replays, rp)
			continue
		}
		none := without(r.Header, session)
		if acc.C != nil {
			if rp.C, err = sendRPC(rt, r.Method, r.Path, as(none, acc.C), r.Body, &res); err != nil {
				return res, err
			}
			rp.uC, rp.cRefused = unwrapRPCAnswer(rp.C, r.RPCKind)
			rp.CTested = true
		}
		if acc.B != nil {
			if rp.B, err = sendRPC(rt, r.Method, r.Path, as(none, acc.B), r.Body, &res); err != nil {
				return res, err
			}
			rp.uB, rp.bRefused = unwrapRPCAnswer(rp.B, r.RPCKind)
			rp.BTested = true
			if rpcTurnedAway(rp.B, r.RPCKind) {
				res.BRefused++
			}
		}
		if rp.None, err = sendRPC(rt, r.Method, r.Path, none, r.Body, &res); err != nil {
			return res, err
		}
		rp.uNone, rp.noneRefused = unwrapRPCAnswer(rp.None, r.RPCKind)

		compared := rp.needsAgain() || rp.sameUnwrapped(rp.uC, rp.cRefused) || rp.sameUnwrapped(rp.uB, rp.bRefused) || rp.sameUnwrapped(rp.uNone, rp.noneRefused)
		if (compared && hasRequestID(r.Path, r.Body)) || rp.needsAgain() {
			var rawCtrl, rawAgain Answer
			firstCall := true
			hasCtrl := compared && hasRequestID(r.Path, r.Body)
			o, err := observeRequest(rp.uA, r.Path, r.Body, compared, func(p string, body []byte) (Answer, error) {
				raw, sendErr := sendRPC(rt, r.Method, p, r.Header, body, &res)
				if sendErr != nil {
					return Answer{}, sendErr
				}
				isCtrl := hasCtrl && firstCall
				if isCtrl {
					rawCtrl = raw
					firstCall = false
				} else {
					rawAgain = raw
				}
				u, envRef := unwrapRPCAnswer(raw, r.RPCKind)
				if !isCtrl && envRef {
					u.Err = "rpc envelope refused"
				}
				return u, nil
			})
			rp.Control, rp.Again, rp.obs = rawCtrl, rawAgain, o
			if err != nil {
				if egress.IsBlocked(err) {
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

func (r POSTReadReplay) sameUnwrapped(uY Answer, yRefused bool) bool {
	return !r.aRefused && !yRefused && same(r.uA, uY)
}

func (r POSTReadReplay) needsAgain() bool {
	d := func(uY Answer, yRefused bool) bool {
		return !r.aRefused && !yRefused && ok2xx(r.uA) && ok2xx(uY) && r.uA.Status == uY.Status && !bytes.Equal(r.uA.Body, uY.Body) && sameShape(r.uA, uY)
	}
	return d(r.uC, r.cRefused) || d(r.uB, r.bRefused) || d(r.uNone, r.noneRefused)
}

func (r POSTReadReplay) vs(uY Answer, yRefused bool) evidence {
	switch {
	case !clearAnswer(uY):
		return eNone
	case !ok2xx(r.uA) || r.aRefused || !ok2xx(uY) || yRefused || r.uA.Status != uY.Status:
		return eChanged
	}
	b := r.obs.basis()
	if same(r.uA, uY) {
		switch {
		case !b.noID && !r.obs.noiseOK && !same(r.uA, r.obs.second):
			return eNone
		case b.holdsData(r.uA):
			return eSame
		}
		return eNone
	}
	switch {
	case !sameShape(r.uA, uY):
		return eChanged
	case !r.obs.noiseOK:
		return eNone
	}
	return compare(r.uA, uY, b)
}

func (r POSTReadReplay) aLike(uY Answer, yRefused bool) bool {
	return !r.aRefused && !yRefused && ok2xx(r.uA) && ok2xx(uY) && r.uA.Status == uY.Status && (same(r.uA, uY) || sameShape(r.uA, uY))
}

func (r POSTReadReplay) controlRead() bool { return r.Control.Status != 0 || r.Control.Err != "" }

func (r POSTReadReplay) noneWhy(uY Answer) (string, findings.Blocker) {
	b := r.obs.basis()
	switch {
	case r.stopped:
		return "the check stopped before the control and A's read after it", findings.OutcomeUnseen
	case !b.noID && !r.controlRead():
		return "no control read", findings.NoControl
	case !b.noID && r.controlRead() && !clearAnswer(r.obs.control):
		return "control not clear", findings.NoControl
	case !b.noID && r.controlRead() && !r.obs.controlUsable():
		return "control shows A's answer", findings.NoControl
	case !r.obs.noiseOK && !same(r.uA, r.obs.second):
		return "no second read of A's", findings.OutcomeUnseen
	case !same(r.uA, uY) && unseen(r.uA, uY, r.obs.noise):
		return "a value none of A's reads showed", findings.OutcomeUnseen
	}
	return "no value the app chose stayed the same between A's reads", findings.OutcomeUnseen
}

func (r POSTReadReplay) holds() bool {
	return ok2xx(r.uA) && !r.aRefused && HoldsData(r.uA.Body)
}

func (r POSTReadReplay) noneRefusedAccess() bool {
	return rpcTurnedAway(r.None, r.RPCKind)
}

func (r POSTReadReplay) CrossAccount() bool {
	return r.BTested && r.vs(r.uB, r.bRefused) == eSame && r.noneRefusedAccess() && r.holds()
}

func (r POSTReadReplay) Outsider() bool {
	return r.CTested && r.vs(r.uC, r.cRefused) == eSame && r.noneRefusedAccess() && r.holds()
}

func (r POSTReadReplay) BOnly(cWorks bool) bool {
	return cWorks && r.CrossAccount() && r.vs(r.uC, r.cRefused) == eChanged
}

func (r POSTReadReplay) NoLogin(loginName string) bool {
	return r.vs(r.uNone, r.noneRefused) == eSame && r.holds() && namesA(r.uA.Body, loginName)
}

func (r POSTReadReplay) NoLoginSecrets() []string {
	if !ok2xx(r.None) || r.noneRefused {
		return nil
	}
	for _, seg := range strings.Split(strings.ToLower(report.URLGapPath(r.Path)), "/") {
		if translationDirs[seg] {
			return nil
		}
	}
	return SecretFields(r.uNone.Body)
}

func (r POSTReadReplay) olderRule(loginName string) bool {
	return r.obs.basis().noID && (r.Outsider() || r.CrossAccount() || r.NoLogin(loginName))
}

func (r POSTReadReplay) cwe(noLogin bool) string {
	switch {
	case noLogin:
		return "CWE-306"
	case hasRequestID(r.Path, r.Body):
		return "CWE-639"
	}
	return "CWE-862"
}

func (r POSTReadReplay) fingerprint(origin string, noLogin bool) string {
	return findings.FingerprintAt(origin+report.URLGapPath(r.Path), r.cwe(noLogin), postReadVariant(r.POSTRead))
}

func (r POSTReadReplay) likeA(rawY, uY Answer) string {
	if bytes.Equal(r.uA.Body, uY.Body) {
		return fmt.Sprintf("with the same result as account A (status %d, %d bytes)", rawY.Status, len(rawY.Body))
	}
	return fmt.Sprintf("as it answered account A outside the values that differ between A's own reads (status %d, %d bytes; A's answer %d bytes)", rawY.Status, len(rawY.Body), len(r.A.Body))
}

func (r POSTReadReplay) refusalDesc(raw Answer, envRefused bool) string {
	if envRefused {
		return fmt.Sprintf("refused inside status %d (%d bytes)", raw.Status, len(raw.Body))
	}
	return fmt.Sprintf("status %d, %d bytes", raw.Status, len(raw.Body))
}

func (r POSTReadReplay) readVerdict() (findings.Verdict, findings.Blocker, string) {
	if hasRequestID(r.Path, r.Body) {
		return findings.Confirmed, "", ""
	}
	return findings.CheckByHand, findings.NoControl, "Send this POST method call as account A and as another account; check that the other account sees account A's own data, not an answer every account gets, such as default settings."
}

func (r POSTReadResult) cSent() bool {
	for _, rp := range r.Replays {
		if rp.CTested {
			return true
		}
	}
	return false
}

// CWorks reports whether C's session was seen to work in the POST-read replay
// (ADR 0051 item 4, ADR 0109).
func (r POSTReadResult) CWorks() bool {
	if !r.CTested {
		return false
	}
	for _, rp := range r.Replays {
		if rp.CTested && seenLoggedInRPC(rp.C, rp.None, rp.RPCKind) {
			return true
		}
	}
	return false
}

func (r POSTReadReplay) candidate(loginName string) (end, bool) {
	if !r.holds() {
		return end{}, false
	}
	var first end
	found := false
	for _, s := range []struct {
		who     string
		uY      Answer
		refused bool
		first   bool
	}{
		{whoName(AsC), r.uC, r.cRefused, r.CTested && r.noneRefusedAccess()},
		{whoName(AsB), r.uB, r.bRefused, r.BTested && r.noneRefusedAccess()},
		{whoName(AsNoLogin), r.uNone, r.noneRefused, namesA(r.uA.Body, loginName)},
	} {
		if !s.first || !r.aLike(s.uY, s.refused) {
			continue
		}
		e := end{detail: r.Method + " " + postReadOpLabel(r.POSTRead, report.URLGapPath(r.Path)) + " as " + s.who, noLogin: s.who == whoName(AsNoLogin)}
		switch r.vs(s.uY, s.refused) {
		case eSame:
			e.kind = endReported
		case eChanged:
			e.kind, e.cause = endRefuted, string(report.RefutedOtherData)
		default:
			why, b := r.noneWhy(s.uY)
			e.kind, e.cause, e.detail = endInconclusive, string(b), e.detail+": "+why
		}
		if !found || e.kind < first.kind {
			first, found = e, true
		}
		if e.kind == endReported {
			break
		}
	}
	return first, found
}

// RecordPOSTReadCandidates records refuted and inconclusive POST-read
// candidates in f with matching per-method fingerprints (ADR 0090, ADR 0092).
func RecordPOSTReadCandidates(f *report.Finish, origin string, res POSTReadResult, loginName string) {
	for _, r := range res.Replays {
		e, ok := r.candidate(loginName)
		if !ok {
			continue
		}
		switch e.kind {
		case endReported:
		case endInconclusive:
			f.Inconclusive(findings.Blocker(e.cause), report.URLGapPath(r.Path), e.detail, r.fingerprint(origin, e.noLogin))
		case endRefuted:
			f.Refute(report.RefuteCause(e.cause), report.URLGapPath(r.Path), e.detail, r.fingerprint(origin, e.noLogin))
		default:
			panic("authz: unknown POST-read candidate end")
		}
	}
}

// POSTReadFindings converts POST-read replays into findings under
// access-control-write (ADR 0109).
func POSTReadFindings(origin string, res POSTReadResult, cWorks bool, loginName string) []findings.Finding {
	return postReadFindings(origin, res, cWorks, loginName, WriteID)
}

func postReadFindings(origin string, res POSTReadResult, cWorks bool, loginName, pluginID string) []findings.Finding {
	var out []findings.Finding
	for _, r := range res.Replays {
		pathOnly := report.URLGapPath(r.Path)
		label := postReadOpLabel(r.POSTRead, pathOnly)
		loc := findings.Location{URI: origin + pathOnly}
		variant := postReadVariant(r.POSTRead)
		cwe := r.cwe(false)
		sev, note := findings.Medium, " The request holds no object ID and the answer does not name account A, so this may be an answer every account gets, such as default settings: check it by hand."
		if hasRequestID(r.Path, r.Body) || namesA(r.uA.Body, loginName) {
			sev, note = findings.High, ""
		}
		noneDesc := fmt.Sprintf("status %d", r.None.Status)
		if r.noneRefused {
			noneDesc = fmt.Sprintf("refused inside status %d", r.None.Status)
		}
		verdict, blocker, step := r.readVerdict()
		callKind := "POST method call"
		switch {
		case r.Method == "WS":
			callKind = "WebSocket message"
			if verdict == findings.CheckByHand {
				step = "Send this WebSocket message as account A and as another account; check that the other account sees account A's own data, not an answer every account gets, such as default settings."
			}
		case r.RPCKind == rpcGraphQL:
			callKind = "GraphQL query"
			if verdict == findings.CheckByHand {
				step = "Send this GraphQL query as account A and as another account; check that the other account sees account A's own data, not an answer every account gets, such as default settings."
			}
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
				Message:  fmt.Sprintf("%s %s answered account C (%s, an account outside every space account A shares) %s, while a request with no login was turned away (%s). Any logged-in account can likely read account A's data here: broken access control (OWASP API1 and API5).%s This is a heuristic, not proof: compare both answers yourself.%s", r.Method, label, SessionEnvC, r.likeA(r.C, r.uC), noneDesc, also, note),
				Severity: sev,
				CWEs:     []string{cwe},
				Location: loc,
				Family:   Family,
				Variant:  variant,
				Verdict:  verdict,
				Blocker:  blocker,
				Step:     step,
				Answers:  answered(r.A, r.B, r.C, r.None, r.Again),
			})
		case r.BOnly(cWorks):
			out = append(out, findings.Finding{
				RuleID:   "b-only-read",
				Title:    "Only account B can read this data",
				Message:  fmt.Sprintf("%s %s answered account B %s, while account C (%s, an account outside every space account A shares) did not get it (%s) and a request with no login was turned away (%s). B has access C lacks: expected if B is a member of a space A shares with it, such as a group, team, project or conversation; a flaw if B should not have it, such as a role or group the app trusts wrongly. Check it by hand.", r.Method, label, r.likeA(r.B, r.uB), SessionEnvC, r.refusalDesc(r.C, r.cRefused), noneDesc),
				Severity: findings.Low,
				CWEs:     []string{cwe},
				Location: loc,
				Family:   Family,
				Variant:  variant,
				Verdict:  findings.CheckByHand,
				Blocker:  findings.MaybeByDesign,
				Step:     stepBOnly,
				Answers:  answered(r.A, r.B, r.C, r.None, r.Again),
			})
		case r.CrossAccount():
			if r.CTested {
				switch {
				case !cWorks:
					note += " Account C was not compared: its session was not seen to work differently from a request with no login, so it may have expired (check " + SessionEnvC + ")."
				case !clearAnswer(r.C):
					note += fmt.Sprintf(" Account C was not compared: its replay got no clear answer (%s).", answerText(r.C))
				case r.vs(r.uC, r.cRefused) == eNone:
					note += " Account C's answer proved nothing either way (it showed A's status, but a value none of account A's reads showed, or no value that shows A's data), so this finding was not lowered: check C by hand."
				}
			}
			out = append(out, findings.Finding{
				RuleID:   "cross-account-read",
				Title:    "Another account can read this data",
				Message:  fmt.Sprintf("%s %s answered account B %s, while a request with no login was turned away (%s). Account B can likely read account A's data here: broken access control (OWASP API1 and API5). This is a heuristic, not proof: compare both answers yourself.%s", r.Method, label, r.likeA(r.B, r.uB), noneDesc, note),
				Severity: sev,
				CWEs:     []string{cwe},
				Location: loc,
				Family:   Family,
				Variant:  variant,
				Verdict:  verdict,
				Blocker:  blocker,
				Step:     step,
				Answers:  answered(r.A, r.B, r.None, r.Again),
			})
		case r.NoLogin(loginName):
			out = append(out, findings.Finding{
				RuleID:   "no-login-read",
				Title:    "Account data is readable with no login",
				Message:  fmt.Sprintf("%s %s answered a request with no login %s, and the answer holds A's login name. Anyone may be able to read this account's data: missing authentication (OWASP API2). Public pages or metadata can also name their author by design, so check it by hand.", r.Method, label, r.likeA(r.None, r.uNone)),
				Severity: findings.Medium,
				CWEs:     []string{r.cwe(true)},
				Location: loc,
				Family:   Family,
				Variant:  variant,
				Verdict:  findings.CheckByHand,
				Blocker:  findings.MaybeByDesign,
				Step:     fmt.Sprintf("Send this %s signed out and check whether it is meant to be public; if not, it needs a login.", callKind),
				Answers:  answered(r.A, r.None, r.Again),
			})
		}
		if fields := r.NoLoginSecrets(); len(fields) > 0 {
			out = append(out, findings.Finding{
				RuleID:   "no-login-secret",
				Title:    "Secrets are readable with no login",
				Message:  fmt.Sprintf("%s %s answered a request with no login (status %d, %d bytes) with fields named like secrets that hold a value: %s. Anyone can likely read them, such as password hashes, tokens or keys: excessive data exposure (OWASP API3). The values are not copied into this report; check the answer yourself.", r.Method, label, r.None.Status, len(r.None.Body), strings.Join(fields, ", ")),
				Severity: findings.High,
				CWEs:     []string{"CWE-200"},
				Location: loc,
				Family:   Family,
				Variant:  variant,
				Verdict:  findings.CheckByHand,
				Blocker:  findings.PatternOnly,
				Step:     fmt.Sprintf("Send this %s signed out and look at the fields this finding names; if they hold real secrets, such as password hashes, tokens or keys, remove them from the answer.", callKind),
				Answers:  answered(r.None),
			})
		}
	}
	for i := range out {
		out[i].Sources = []findings.Source{{Plugin: pluginID, RuleID: out[i].RuleID}}
		out[i].ComputeFingerprint()
	}
	return out
}

// CountPOSTReads counts the findings POSTReadFindings produces from res.
func CountPOSTReads(res POSTReadResult, cWorks bool, loginName string) (c Counts) {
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

// postReadSummary formats the POST-read replay clause for reports.
func (r POSTReadResult) summary(w *Writes, cWorks bool, loginName string) string {
	c := CountPOSTReads(r, cWorks, loginName)
	s := fmt.Sprintf("replayed %d read-named method call(s) sent as POST", r.ATried)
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
		notes = append(notes, fmt.Sprintf("%d did not answer account A with data and were not sent further", r.AFailed))
	}
	if r.BTested && r.BRefused > 0 && r.BRefused == r.ATried-r.AFailed {
		notes = append(notes, "account B was refused on every POST read: check that its session in "+SessionEnv+" is still valid")
	}
	if r.Rate429 > 0 {
		notes = append(notes, fmt.Sprintf("%d answer(s) were 429 (rate limited) and say nothing about access, so coverage may be incomplete: lower the request rate and run again", r.Rate429))
	}
	if r.cSent() && !cWorks {
		notes = append(notes, "account C's session was not seen to work differently from a request with no login, so it may have expired (check "+SessionEnvC+"); no finding of account B's was lowered")
	}
	var older []string
	for _, rp := range r.Replays {
		if rp.olderRule(loginName) {
			older = appendOnce(older, rp.Label())
		}
	}
	if len(older) > 0 {
		notes = append(notes, olderRuleNote("the POST-read findings", older))
	}
	if w != nil {
		if w.POSTReadsDuplicate > 0 {
			notes = append(notes, fmt.Sprintf("%d duplicate POST read(s) not replayed", w.POSTReadsDuplicate))
		}
		if w.POSTReadsOverLimit > 0 {
			notes = append(notes, fmt.Sprintf("%d POST read(s) over the %d-read-call limit not replayed", w.POSTReadsOverLimit, MaxPOSTReads))
		}
	}
	if len(notes) > 0 {
		s += "; " + strings.Join(notes, "; ")
	}
	return s
}

// WriteSummaryWithPOSTReads extends WriteSummary when read-named POST method
// calls were present (ADR 0109). When none exist, it delegates to WriteSummary
// verbatim so existing summaries remain byte-identical.
func (r WriteResult) WriteSummaryWithPOSTReads(w *Writes, post POSTReadResult, loginName string) string {
	hasPOST := len(post.Replays) > 0 || (w != nil && len(w.POSTReads) > 0)
	if !hasPOST {
		return r.WriteSummary(w)
	}
	if post.CWorks() {
		r.CWorkedElsewhere = true
	}
	cWorks := r.CWorks() || post.CWorks()
	postSum := post.summary(w, cWorks, loginName)
	hasWrites := len(r.Replays) > 0 || (w != nil && len(w.Writes) > 0)
	if !hasWrites {
		var notes []string
		if w != nil {
			if w.Lockout > 0 {
				notes = append(notes, fmt.Sprintf("%d not replayed because they could log in, log out or lock an account out: %s", w.Lockout, strings.Join(w.LockoutPaths, ", ")))
			}
			for _, x := range []struct {
				n    int
				what string
			}{
				{w.NoBody, "with form fields but no body text in the HAR file"},
				{w.GraphQLReads, "GraphQL queries or subscriptions (reads)"},
				{w.ReadPOSTs, "POSTs whose path ends in a read word"},
				{w.Transport, "SockJS or Socket.IO polling requests (a socket session's messages)"},
			} {
				if x.n > 0 {
					notes = append(notes, fmt.Sprintf("%d %s not replayed", x.n, x.what))
				}
			}
		}
		if len(notes) == 0 {
			return postSum
		}
		return postSum + "; " + strings.Join(notes, "; ")
	}
	var wCopy *Writes
	if w != nil {
		cp := *w
		cp.RPCReads = 0
		cp.ReadNames = cp.readPOSTNames
		wCopy = &cp
	}
	return r.WriteSummary(wCopy) + "; " + postSum
}
