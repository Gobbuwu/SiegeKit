package authz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

const (
	// MaxWebSocketReads caps recorded WebSocket read calls replayed in one scan.
	MaxWebSocketReads = 50
	// MaxWebSocketEndpoints caps unique WebSocket URLs discovered from a HAR file.
	MaxWebSocketEndpoints = 10
	// MaxWebSocketSetup caps pre-call connection setup frames (e.g., DDP connect).
	maxWebSocketSetup = 4
)

const wsPluginID = "websocket"

// WSRead is one read-named outbound WebSocket message together with any
// connection-opening setup frames (such as DDP connect or Socket.IO namespace
// connect) from the same recorded WebSocket session.
type WSRead struct {
	POSTRead
	Setup [][]byte
}

// WebSocketHAR holds the WebSocket endpoints, captured target cookies (for
// CSWSH tests), and read-only method calls extracted from a HAR recording.
type WebSocketHAR struct {
	Endpoints          []string
	Cookies            http.Header
	Reads              []WSRead
	SkippedWrites      int
	SkippedControl     int
	Lockout            int
	Duplicate          int
	OverLimit          int
	EndpointsOverLimit int
	EndpointGaps       []report.Gap
	ReadGaps           []report.Gap
}

type wsHARMessage struct {
	Type   string `json:"type"`
	Opcode *int   `json:"opcode"`
	Data   string `json:"data"`
}

type wsHAREntry struct {
	Request struct {
		Method  string      `json:"method"`
		URL     string      `json:"url"`
		Headers []harHeader `json:"headers"`
	} `json:"request"`
	Response struct {
		Status int `json:"status"`
	} `json:"response"`
	Messages []wsHARMessage `json:"_webSocketMessages"`
}

func hasUpgradeWS(hs []harHeader) bool {
	for _, h := range hs {
		if strings.EqualFold(h.Name, "Upgrade") && strings.EqualFold(strings.TrimSpace(h.Value), "websocket") {
			return true
		}
	}
	return false
}

func mapWSScheme(scheme string) string {
	switch strings.ToLower(scheme) {
	case "ws":
		return "http"
	case "wss":
		return "https"
	default:
		return strings.ToLower(scheme)
	}
}

type wsMsgClass int

const (
	wsIgnore wsMsgClass = iota
	wsSetupControl
	wsControlOnly
	wsReadCall
	wsWriteCall
)

func classifyWSMessage(frame []byte) (cls wsMsgClass, rpcKind, methodName string, fields []string) {
	if arr, ok := sockJSArray(frame); ok && len(arr) != 1 {
		if len(arr) == 0 {
			return wsIgnore, "", "", nil
		}
		var readNames, readFields []string
		readKind := ""
		readCount, controlCount := 0, 0
		var writeKind, writeName string
		var writeFields []string
		hasWrite := false
		for _, elem := range arr {
			eCls, eKind, eName, eFields := classifyWSMessage([]byte(elem))
			switch eCls {
			case wsWriteCall:
				if !hasWrite || (lockoutReason(http.MethodPost, "/"+strings.Join(eFields, "/")+"/"+eName) != "" && lockoutReason(http.MethodPost, "/"+strings.Join(writeFields, "/")+"/"+writeName) == "") {
					hasWrite = true
					writeKind, writeName, writeFields = eKind, eName, eFields
				}
			case wsReadCall:
				readCount++
				if readKind == "" {
					readKind = eKind
				}
				if eName != "" {
					readNames = append(readNames, eName)
				}
				readFields = append(readFields, eFields...)
			case wsControlOnly:
				controlCount++
			}
		}
		switch {
		case hasWrite:
			return wsWriteCall, writeKind, writeName, writeFields
		case readCount == len(arr):
			return wsReadCall, readKind, strings.Join(readNames, ", "), readFields
		case controlCount == len(arr):
			return wsControlOnly, "", "", nil
		default:
			return wsIgnore, "", "", nil
		}
	}
	if inner, _, ok := wsDDPInner(frame); ok {
		msg, _ := inner["msg"].(string)
		switch msg {
		case "connect":
			return wsSetupControl, "", "", nil
		case "ping", "pong", "sub", "unsub":
			return wsControlOnly, "", "", nil
		case "method":
			name, _ := inner["method"].(string)
			if name == "" {
				return wsIgnore, "", "", nil
			}
			if !readName(name) {
				return wsWriteCall, rpcRawDDP, name, nil
			}
			return wsReadCall, rpcRawDDP, name, nil
		default:
			return wsIgnore, "", "", nil
		}
	}
	if pktType, _, _, payload, ok := parseSocketIOPacket(frame); ok {
		switch pktType {
		case '0': // Socket.IO CONNECT (/namespace)
			return wsSetupControl, "", "", nil
		case '1': // DISCONNECT
			return wsControlOnly, "", "", nil
		case '2': // EVENT
			if len(payload) == 0 {
				return wsIgnore, "", "", nil
			}
			ev, _ := payload[0].(string)
			if ev == "" {
				return wsIgnore, "", "", nil
			}
			if !readName(ev) {
				return wsWriteCall, rpcSocketIO, ev, nil
			}
			return wsReadCall, rpcSocketIO, ev, nil
		default:
			return wsIgnore, "", "", nil
		}
	}
	s := strings.TrimSpace(string(frame))
	if s == "2" || s == "3" || strings.HasPrefix(s, "0") {
		return wsControlOnly, "", "", nil
	}
	var m map[string]any
	if json.Unmarshal([]byte(s), &m) == nil {
		if name, ok := jsonRPCMethod(m); ok {
			if !readName(name) {
				return wsWriteCall, rpcWSJSON, name, nil
			}
			return wsReadCall, rpcWSJSON, name, nil
		}
		if name, ok := actionJSONMethod(m); ok {
			var fs []string
			for k := range m {
				fs = append(fs, k)
			}
			if !readName(name) {
				return wsWriteCall, rpcWSJSON, name, fs
			}
			return wsReadCall, rpcWSJSON, name, fs
		}
	}
	var batch []map[string]any
	if json.Unmarshal([]byte(s), &batch) == nil && len(batch) > 0 {
		var names []string
		for _, b := range batch {
			name, ok := jsonRPCMethod(b)
			if !ok {
				return wsIgnore, "", "", nil
			}
			if !readName(name) {
				return wsWriteCall, rpcWSJSON, name, nil
			}
			names = append(names, name)
		}
		return wsReadCall, rpcWSJSON, strings.Join(names, ", "), nil
	}
	return wsIgnore, "", "", nil
}

// ParseWebSocketHAR extracts WebSocket endpoints, target Cookies, and read-only
// outbound text messages (DDP, SockJS DDP, Socket.IO, JSON-RPC, action JSON)
// from a HAR recording (DoD 1.14, ADR 0113).
func ParseWebSocketHAR(data []byte, t *target.URL) (*WebSocketHAR, error) {
	if len(data) > MaxHARSize {
		return nil, fmt.Errorf("the HAR file is larger than %d MiB", MaxHARSize>>20)
	}
	var f struct {
		Log struct {
			Entries []wsHAREntry `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("not a HAR file: %v", err)
	}
	out := &WebSocketHAR{Cookies: http.Header{}}
	seenEP := map[string]bool{}
	seenQ := map[string]bool{}
	seenCookie := map[string]bool{}

	for _, e := range f.Log.Entries {
		r := e.Request
		u, err := url.Parse(r.URL)
		if err != nil || u.User != nil {
			continue
		}
		scheme := mapWSScheme(u.Scheme)
		if scheme != "http" && scheme != "https" {
			continue
		}
		o, err := target.Parse(scheme + "://" + u.Host + "/")
		if err != nil || o.Origin() != t.Origin() {
			continue
		}
		for _, kv := range r.Headers {
			if strings.EqualFold(kv.Name, "Cookie") {
				val := strings.TrimSpace(kv.Value)
				if val != "" && !seenCookie[val] {
					seenCookie[val] = true
					out.Cookies.Add("Cookie", val)
				}
			}
		}
		isWS := strings.EqualFold(u.Scheme, "ws") || strings.EqualFold(u.Scheme, "wss") ||
			len(e.Messages) > 0 || e.Response.Status == http.StatusSwitchingProtocols || hasUpgradeWS(r.Headers)
		if !isWS {
			continue
		}
		p := u.EscapedPath()
		if p == "" {
			p = "/"
		}
		if !target.SendablePath(p) {
			continue
		}
		if u.RawQuery != "" {
			p += "?" + u.RawQuery
		}
		epGap := report.URLGapPath(p)
		if !seenEP[p] {
			seenEP[p] = true
			if len(out.Endpoints) < MaxWebSocketEndpoints {
				out.Endpoints = append(out.Endpoints, p)
			} else {
				out.EndpointsOverLimit++
				out.EndpointGaps = append(out.EndpointGaps, report.URLGap(report.GapOverLimit, epGap,
					fmt.Sprintf("WebSocket endpoint not tested: over the %d-endpoint limit", MaxWebSocketEndpoints)))
			}
		}
		hd := replayHeaders(r.Headers)
		var connSetup [][]byte
		for _, m := range e.Messages {
			if m.Type != "" && !strings.EqualFold(m.Type, "send") {
				continue
			}
			if m.Opcode != nil && *m.Opcode != 1 {
				continue
			}
			frame := []byte(m.Data)
			cls, rpcKind, methodName, fields := classifyWSMessage(frame)
			switch cls {
			case wsSetupControl:
				if wsSetupIsLockout(frame) {
					out.Lockout++
					continue
				}
				if len(connSetup) < maxWebSocketSetup {
					connSetup = append(connSetup, slices.Clone(frame))
				}
				if _, _, _, _, isSIO := parseSocketIOPacket(frame); !isSIO {
					out.SkippedControl++
				}
			case wsControlOnly:
				out.SkippedControl++
			case wsWriteCall:
				if why := lockoutReason(http.MethodPost, epGap+"/"+strings.Join(fields, "/")+"/"+methodName); why != "" {
					out.Lockout++
				} else {
					out.SkippedWrites++
				}
			case wsReadCall:
				if why := lockoutReason(http.MethodPost, epGap+"/"+strings.Join(fields, "/")+"/"+methodName); why != "" {
					out.Lockout++
					continue
				}
				key := p + " " + methodName + " " + m.Data
				// Ignore DDP envelope call ID changes across duplicate calls.
				if rpcKind == rpcRawDDP {
					if inner, _, ok := wsDDPInner(frame); ok {
						delete(inner, "id")
						if norm, err := json.Marshal(inner); err == nil {
							key = p + " " + methodName + " " + string(norm)
						}
					}
				}
				if seenQ[key] {
					out.Duplicate++
					continue
				}
				seenQ[key] = true
				if len(out.Reads) >= MaxWebSocketReads {
					out.OverLimit++
					out.ReadGaps = append(out.ReadGaps, report.URLGap(report.GapOverLimit, epGap,
						fmt.Sprintf("WS %s (method %s) not replayed: over the %d-message limit", epGap, methodName, MaxWebSocketReads)))
					continue
				}
				setupCopy := make([][]byte, len(connSetup))
				for i, sf := range connSetup {
					setupCopy[i] = slices.Clone(sf)
				}
				out.Reads = append(out.Reads, WSRead{
					POSTRead: POSTRead{
						Method:     "WS",
						Path:       p,
						Header:     hd.Clone(),
						Body:       slices.Clone(frame),
						RPCKind:    rpcKind,
						MethodName: methodName,
					},
					Setup: setupCopy,
				})
			}
		}
	}
	return out, nil
}

func wsSetupIsLockout(frame []byte) bool {
	isAuthKey := func(k string) bool {
		if lockoutWord(k) != "" || csrfName(k) || reSecretParam.MatchString(k) {
			return true
		}
		switch strings.ToLower(k) {
		case "auth", "authenticate", "authorization", "credential", "credentials", "jwt", "bearer", "cookie":
			return true
		}
		return false
	}
	var walk func(v any, depth int) bool
	walk = func(v any, depth int) bool {
		if depth > 8 {
			return false
		}
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				if isAuthKey(k) {
					return true
				}
				if k == "msg" {
					if s, ok := val.(string); ok && s == "connect" {
						continue
					}
				}
				if walk(val, depth+1) {
					return true
				}
			}
		case []any:
			for _, e := range x {
				if walk(e, depth+1) {
					return true
				}
			}
		case string:
			if lockoutWord(x) != "" {
				return true
			}
		}
		return false
	}
	if inner, _, ok := wsDDPInner(frame); ok {
		return walk(inner, 0)
	}
	if _, prefix, _, payload, ok := parseSocketIOPacket(frame); ok {
		nsp, _, _ := strings.Cut(prefix[2:], ",")
		if strings.HasPrefix(nsp, "/") && lockoutReason(http.MethodPost, nsp) != "" {
			return true
		}
		if len(payload) > 0 && walk(payload, 0) {
			return true
		}
	}
	return false
}

func wsRequestCallID(kind string, body []byte) string {
	switch kind {
	case rpcRawDDP:
		if inner, _, ok := wsDDPInner(body); ok {
			id, _ := inner["id"].(string)
			return id
		}
	case rpcSocketIO:
		if _, _, ackID, _, ok := parseSocketIOPacket(body); ok {
			return ackID
		}
	case rpcWSJSON:
		var m map[string]any
		if json.Unmarshal(body, &m) == nil {
			if id, ok := m["id"]; ok && id != nil {
				return fmt.Sprint(id)
			}
		}
	}
	return ""
}

func matchesWSReply(kind, reqID string, resp []byte) (reply bool, pongPayload []byte) {
	s := strings.TrimSpace(string(resp))
	if s == "2" {
		return false, []byte("3")
	}
	if s == "" || s == "o" || s == "h" || s == "3" || strings.HasPrefix(s, "0") {
		return false, nil
	}
	switch kind {
	case rpcRawDDP:
		inner, _, ok := wsDDPInner(resp)
		if !ok {
			return false, nil
		}
		msg, _ := inner["msg"].(string)
		switch msg {
		case "ping":
			return false, []byte(`{"msg":"pong"}`)
		case "server_id", "connected", "pong":
			return false, nil
		case "result", "error", "nosub":
			if reqID != "" {
				if id, has := inner["id"].(string); has && id != reqID {
					return false, nil
				}
			}
			return true, nil
		default:
			return false, nil
		}
	case rpcSocketIO:
		pktType, _, ackID, payload, ok := parseSocketIOPacket(resp)
		if !ok {
			return false, nil
		}
		switch pktType {
		case '0':
			return false, nil
		case '4':
			return true, nil
		case '3':
			if reqID != "" && ackID != "" && ackID != reqID {
				return false, nil
			}
			return true, nil
		case '2':
			if len(payload) > 0 {
				return true, nil
			}
		}
		return false, nil
	case rpcWSJSON:
		var batch []map[string]any
		if json.Unmarshal([]byte(s), &batch) == nil && len(batch) > 0 {
			return true, nil
		}
		var m map[string]any
		if json.Unmarshal([]byte(s), &m) != nil {
			return false, nil
		}
		if t, _ := m["type"].(string); t == "ping" {
			return false, []byte(`{"type":"pong"}`)
		}
		if reqID != "" {
			if id, has := m["id"]; has && id != nil && fmt.Sprint(id) != reqID {
				return false, nil
			}
		}
		return true, nil
	}
	return false, nil
}

// CheckWebSocketReads replays recorded read-named WebSocket messages as A, C, B
// and with no login on local targets only (DoD 1.14, ADR 0113).
func CheckWebSocketReads(ctx context.Context, sess *egress.Session, reads []WSRead, acc Accounts, rate float64, mode target.Mode) (POSTReadResult, error) {
	if mode != target.Local || sess.Config().VerifyTLS {
		return POSTReadResult{}, errors.New("WebSocket message replay runs only on local targets (ADR 0113)")
	}
	if sess.Config().ReadOnly {
		return POSTReadResult{}, errors.New("WebSocket message replay requires a non-read-only local session")
	}
	var interval time.Duration
	if rate > 0 {
		interval = time.Duration(float64(time.Second) / rate)
	}
	targets := make([]rpcTarget, len(reads))
	for i, wr := range reads {
		targets[i] = rpcTarget{read: wr.POSTRead, setup: wr.Setup}
	}
	return checkRPCReads(ctx, targets, acc, func(rt rpcTarget, _ string, p string, h http.Header, body []byte, res *POSTReadResult) (Answer, error) {
		if err := sess.Pace(ctx, interval); err != nil {
			return Answer{}, err
		}
		u, o, err := sess.Upgrade(ctx, p, h, MaxAnswer)
		if u != nil && u.Conn != nil {
			defer u.Conn.Close()
		}
		if ctx.Err() != nil {
			return Answer{}, ctx.Err()
		}
		if egress.IsBlocked(err) {
			return Answer{}, err
		}
		if o == errkind.TooLarge {
			res.TooLarge = appendOnce(res.TooLarge, report.URLGapPath(p))
		}
		if u != nil && u.Status == http.StatusTooManyRequests {
			res.Rate429++
		}
		if u == nil || u.Conn == nil {
			if u == nil {
				return Answer{Err: errString(err)}, nil
			}
			if err != nil {
				return Answer{Status: u.Status, Err: errString(err)}, nil
			}
			return Answer{Status: u.Status, Body: u.Body}, nil
		}

		callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		for _, sf := range rt.setup {
			if err := u.Conn.WriteText(callCtx, sf); err != nil {
				return Answer{Err: errString(err)}, nil
			}
		}
		if err := u.Conn.WriteText(callCtx, body); err != nil {
			return Answer{Err: errString(err)}, nil
		}
		reqID := wsRequestCallID(rt.read.RPCKind, body)
		for range 16 {
			msg, readErr := u.Conn.ReadText(callCtx, MaxAnswer)
			if readErr != nil {
				if ctx.Err() != nil {
					return Answer{}, ctx.Err()
				}
				if errors.Is(readErr, io.EOF) {
					return Answer{Status: http.StatusForbidden}, nil
				}
				if errors.Is(readErr, egress.ErrTooLarge) {
					res.TooLarge = appendOnce(res.TooLarge, report.URLGapPath(p))
				}
				return Answer{Err: errString(readErr)}, nil
			}
			if ok, pong := matchesWSReply(rt.read.RPCKind, reqID, msg); pong != nil {
				_ = u.Conn.WriteText(callCtx, pong)
				continue
			} else if ok {
				return Answer{Status: http.StatusOK, Body: msg}, nil
			}
		}
		return Answer{Err: "the WebSocket closed or sent no matching reply"}, nil
	})
}

// WebSocketReadFindings converts WebSocket message replays into findings under
// the websocket plugin (ADR 0113).
func WebSocketReadFindings(origin string, res POSTReadResult, cWorks bool, loginName string) []findings.Finding {
	return postReadFindings(origin, res, cWorks, loginName, wsPluginID)
}

// RecordWebSocketReadCandidates records refuted and inconclusive WebSocket
// read candidates in f with matching per-method fingerprints.
func RecordWebSocketReadCandidates(f *report.Finish, origin string, res POSTReadResult, loginName string) {
	RecordPOSTReadCandidates(f, origin, res, loginName)
}

// WebSocketReadSummary summarizes what CheckWebSocketReads tested and skipped.
func WebSocketReadSummary(res POSTReadResult, w *WebSocketHAR, cWorks bool, loginName string) string {
	c := CountPOSTReads(res, cWorks, loginName)
	s := fmt.Sprintf("replayed %d WebSocket read message(s)", res.ATried)
	switch {
	case res.BTested && res.CTested:
		s += fmt.Sprintf(": %d readable by account C or B, %d only by account B (low)", c.Cross, c.BOnly)
	case res.CTested:
		s += fmt.Sprintf(": %d readable by account C; account B not tested (%s not set)", c.Cross, SessionEnv)
	case res.BTested:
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
	if res.AFailed > 0 {
		notes = append(notes, fmt.Sprintf("%d did not answer account A with data and were not sent further", res.AFailed))
	}
	if res.BTested && res.BRefused > 0 && res.BRefused == res.ATried-res.AFailed {
		notes = append(notes, "account B was refused on every WebSocket message: check that its session in "+SessionEnv+" is still valid")
	}
	if res.Rate429 > 0 {
		notes = append(notes, fmt.Sprintf("%d answer(s) were 429 (rate limited) and say nothing about access, so coverage may be incomplete: lower the request rate and run again", res.Rate429))
	}
	if res.cSent() && !cWorks {
		notes = append(notes, "account C's session was not seen to work differently from a request with no login, so it may have expired (check "+SessionEnvC+"); no finding of account B's was lowered")
	}
	if w != nil {
		if w.Lockout > 0 {
			notes = append(notes, fmt.Sprintf("%d WebSocket message(s) not replayed because their names match lockout or login words", w.Lockout))
		}
		if w.SkippedWrites > 0 {
			notes = append(notes, fmt.Sprintf("%d write WebSocket message(s) not replayed", w.SkippedWrites))
		}
		if w.Duplicate > 0 {
			notes = append(notes, fmt.Sprintf("%d duplicate WebSocket message(s) not replayed", w.Duplicate))
		}
		if w.OverLimit > 0 {
			notes = append(notes, fmt.Sprintf("%d WebSocket message(s) over the %d-message limit not replayed", w.OverLimit, MaxWebSocketReads))
		}
	}
	if len(notes) > 0 {
		s += "; " + strings.Join(notes, "; ")
	}
	return s
}
