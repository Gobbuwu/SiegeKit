package authz

// Write replay (ADR 0049, ARTEX item 2). The access-control-write check
// replays the POST, PUT, PATCH and DELETE requests of a HAR file recorded
// as account A, as account B and with no login, on local targets only.
// Before each replay it makes a fresh object of A's by sending A's
// recorded create again, so the replay changes that copy and not the one
// A recorded. Each replay is accepted (the app took it: ADR 0049 item 1,
// and for a Server Action its outcome or A's read of its page, ADR 0074),
// refused, or undetermined when the evidence is partial (ADR 0074 card
// 8). An accepted replay is high when A's own read changed and medium
// otherwise; an undetermined one is medium, to check by hand. It changes
// data in the app for real.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
	"github.com/Gobbuwu/SiegeKit/internal/webform"
)

// WriteID, WriteName and Family describe the check in plans and reports.
const (
	WriteID   = "access-control-write"
	WriteName = "Write access between accounts"
)

// MaxWrites is how many recorded writes are replayed (ADR 0049 item 5).
// Sent with no login, as C and as B, each replay is at most 15 requests
// (ADR 0074 item 7 and card 9).
const MaxWrites = 50

// MaxPOSTReads is how many read-named method calls sent as POST are replayed
// under access-control-write (ADR 0109, DoD 1.18).
const MaxPOSTReads = 50

// POSTRead is a recorded read-named method call sent as POST (DDP or
// JSON-RPC) replayed as accounts A, C, B and with no login under the write
// check's confirmation (ADR 0109).
type POSTRead struct {
	Method     string // "POST"
	Path       string
	Header     http.Header
	Body       []byte
	RPCKind    string
	MethodName string // call.methods[0], or joined for a read-only batch
}

// Label is how plans, listings and messages name the call.
func (p POSTRead) Label() string {
	if p.RPCKind == rpcGraphQL {
		return p.Method + " " + opLabel(report.URLGapPath(p.Path), p.MethodName, "")
	}
	return p.Method + " " + opLabel(report.URLGapPath(p.Path), "", p.MethodName)
}

// writeMethods are the recorded methods this check replays.
var writeMethods = map[string]bool{http.MethodPost: true, http.MethodPut: true, http.MethodPatch: true, http.MethodDelete: true}

// Write is a recorded request that changes data.
type Write struct {
	Method string
	Path   string // path and query on the target's origin
	Header http.Header
	Body   []byte
	// Create is A's recorded request that made this write's object, nil
	// when no recorded create's answer holds an ID the write uses.
	Create *Create
	// RecordedStatus is the answer A got in the recording.
	RecordedStatus int
	// RecordedRedirect and RecordedBody are a Server Action's recorded
	// answer: its x-action-redirect header and its body, the outcome the
	// replay's is compared with (Accepted, ADR 0074).
	RecordedRedirect string
	RecordedBody     []byte
	// Action is the Next.js Server Action ID of the request (its
	// Next-Action header), empty for other requests. Every Server Action
	// of a page posts to the page's URL, so the ID tells them apart.
	Action string
	// PageRead is a recorded GET of a POST's own path, when the recording
	// has one: the page a Server Action posts to. A reads it before and
	// after the action, for when the action's outcome does not tell
	// (Accepted).
	PageRead       string
	PageReadHeader http.Header
	// Shown are the IDs a Server Action's body names at ID-named fields,
	// outside its URL, that an answer of its page (PageRead's path) held
	// in the recording before the action: the objects it acts on, as A's
	// page showed them (issue #119).
	Shown []string
	// CSRF: the write carries an anti-forgery token from A's session, in
	// a header or the body. A refusal of B's or the no-login replay may
	// come from that token, not from access control (ADR 0049).
	CSRF bool
	// GraphQL names the mutation of a GraphQL request ("mutation" when it
	// has no name), empty for other requests. GraphQL answers a refused
	// operation with 200 and an "errors" list, so Accepted reads the body.
	GraphQL string
	// RPC names the method of a method call sent as POST (DDP or JSON-RPC,
	// RPCKind; ADR 0050), empty for other requests. Its IDs are looked for
	// in the call's params, and a 2xx answer can report a refusal inside.
	RPC, RPCKind string
	// ClientID is the new object's ID that this write's own body chose
	// (its recorded answer gave it back): each replay sends a fresh one
	// there, since the app ignores a second object with that ID (ADR 0050).
	ClientID string
	//Tried: not in the recording. SiegeKit tries this method on an object
	// account A read or made, because the recording did not use it there
	// (ADR 0049 item 2c).
	Tried bool
	// FromSpec: unrecorded write derived from an explicit --openapi spec with
	// a matching recorded read-back of account A's object (ADR 0111, DoD 1.11).
	FromSpec bool
	// SpecRoute is the OpenAPI path template (with server basePath) for FromSpec writes.
	SpecRoute string
	// Steps are A's earlier recorded writes that named this write's object
	// in their body, such as the basket items before a checkout; A sends
	// them again before each replay (ADR 0049 item 2d).
	Steps []Step
	// Parent is a recorded GET of the object a POST with Steps acts on
	// (the basket of a checkout): A reads it twice before the replay, to
	// see that it is stable, and once after.
	Parent       string
	ParentHeader http.Header
}

// Step is one of A's earlier recorded writes, sent again as A.
type Step struct {
	Method, Path string
	Header       http.Header
	Body         []byte
}

// Label is the write as people read it: method and path, plus the
// GraphQL mutation, since every GraphQL write shares one path.
func (w Write) Label() string {
	return w.Method + " " + w.op(w.Path)
}

// op is path with the write's operation: its GraphQL mutation, method
// call or Server Action.
func (w Write) op(path string) string {
	if w.Action != "" {
		return path + " (Server Action " + w.Action + ")"
	}
	return opLabel(path, w.GraphQL, w.RPC)
}

// Create is a recorded POST whose answer gave the ID a later write uses.
type Create struct {
	Path   string
	Header http.Header
	Body   []byte
	Field  []string // keys leading to the ID in the create's JSON answer
	OldID  string   // the ID in the recorded answer
	// RPC: a method call; Field is read in the call's result (ADR 0050).
	// RPCMethod is its method's name.
	RPC       bool
	RPCMethod string
	// ClientID: the create's body chose OldID; A sends it with a fresh ID.
	ClientID bool
}

// Writes is what ParseWrites took from a HAR file.
type Writes struct {
	Writes []Write
	// Lockout counts writes never replayed because they could lock an
	// account out or log one in (ADR 0049 item 4); LockoutPaths names
	// them, each once.
	Lockout      int
	LockoutPaths []string
	NoBody       int // the HAR file holds form fields but not the body text
	Duplicate    int
	OverLimit    int // past MaxWrites
	// Gaps names each write left out past MaxWrites and each try left out
	// past MaxTries, with no query (ADR 0087).
	Gaps []report.Gap
	// GraphQLReads counts GraphQL queries and subscriptions sent with
	// POST: they read, so they are not replayed as writes.
	GraphQLReads int
	// RPCReads counts method calls sent as POST whose method name reads
	// (ADR 0050), and ReadPOSTs POSTs whose path ends in a read verb:
	// ReadPOSTs are not replayed, while POSTReads holds the deduplicated
	// read-named RPC method calls (up to MaxPOSTReads) replayed under
	// access-control-write (ADR 0109). ReadNames names the first
	// maxReadNames of them.
	RPCReads, ReadPOSTs int
	ReadNames           []string
	readPOSTNames       []string
	POSTReads           []POSTRead
	POSTReadsDuplicate  int
	POSTReadsOverLimit  int
	// Transport counts SockJS and Socket.IO polling requests: they carry
	// a socket session's messages, bound to that session's ID in the URL,
	// so they are not replayed (ADR 0050).
	Transport int
	// TriesOverLimit counts tries left out past MaxTries.
	TriesOverLimit int
	// SpecOverLimit counts OpenAPI writes left out past MaxSpecWrites (ADR 0111).
	SpecOverLimit int
	// Flows holds multi-step workflows extracted for step-skipping replay (ADR 0111).
	Flows []Flow
	// FlowsOverLimit counts workflows left out past MaxFlows.
	FlowsOverLimit int
	// Skipped records writes left out (such as lockout words) for ledger.json.
	Skipped  []SkippedRoute
	reads    []recordedRead
	creates  []recordedCreate
	ids      *idSet
	specSnap *specRollback
}

func (w *Writes) addSkipped(method, p string, cause report.UntestedCause, detail string) {
	if len(w.Skipped) >= report.MaxLedgerRoutes {
		return
	}
	sr := SkippedRoute{Method: method, Path: report.URLGapPath(p), Cause: cause, Detail: detail}
	if !slices.Contains(w.Skipped, sr) {
		w.Skipped = append(w.Skipped, sr)
	}
}

// Counts returns the recorded HAR writes, unrecorded tries on A's objects, and
// OpenAPI-derived writes on A's objects.
func (w *Writes) Counts() (recorded, tried, fromSpec int) {
	for _, x := range w.Writes {
		switch {
		case x.FromSpec:
			fromSpec++
		case x.Tried:
			tried++
		default:
			recorded++
		}
	}
	return recorded, tried, fromSpec
}

type harWriteFile struct {
	Log struct {
		Entries []harWriteEntry `json:"entries"`
	} `json:"log"`
}

type harWriteEntry struct {
	Request struct {
		Method   string       `json:"method"`
		URL      string       `json:"url"`
		Headers  []harHeader  `json:"headers"`
		PostData *harPostBody `json:"postData"`
	} `json:"request"`
	Response struct {
		Status  int         `json:"status"`
		Headers []harHeader `json:"headers"`
		Content struct {
			MimeType string `json:"mimeType"`
			Text     string `json:"text"`
			Encoding string `json:"encoding"`
		} `json:"content"`
	} `json:"response"`
}

type harPostBody struct {
	MimeType string            `json:"mimeType"`
	Text     *string           `json:"text"`
	Params   []json.RawMessage `json:"params"`
}

// pending is a recorded write and its place in the HAR file.
type pending struct {
	index int
	w     Write
}

// recordedCreate is a recorded POST with the IDs its answer holds.
type recordedCreate struct {
	index  int
	c      Create
	ids    []idField
	client map[string]bool // IDs the create's own body chose
}

type idField struct {
	field []string
	value string
}

// ParseWrites reads the writes of a HAR file recorded as account A: its
// POST, PUT, PATCH and DELETE requests to the target's origin, in order,
// without duplicates, at most MaxWrites, leaving out those that could lock
// an account out. For each it looks for the recorded create of its object
// (ADR 0049 item 2).
func ParseWrites(data []byte, t *target.URL) (*Writes, error) {
	if len(data) > MaxHARSize {
		return nil, fmt.Errorf("the HAR file is larger than %d MiB", MaxHARSize>>20)
	}
	var f harWriteFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("not a HAR file: %v", err)
	}
	w := &Writes{ids: newIDSet()}
	seen := map[string]bool{}
	seenPOSTReads := map[string]bool{}
	var creates []recordedCreate
	var kept []pending
	var reads []recordedRead
	for i, e := range f.Log.Entries {
		r := e.Request
		method := strings.ToUpper(r.Method)
		if u, err := url.Parse(r.URL); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.User == nil {
			if o, err := target.Parse(u.Scheme + "://" + u.Host + "/"); err == nil && o.Origin() == t.Origin() {
				var bodyPD *harPostData
				if r.PostData != nil && r.PostData.Text != nil {
					bodyPD = &harPostData{Text: *r.PostData.Text}
				}
				w.ids.harvest(u.RawQuery, bodyPD, string(recordedAnswer(e)))
			}
		}
		if method == http.MethodGet {
			if rd, ok := objectRead(i, r.URL, r.Headers, e.Response.Status, e.Response.Headers, e.Response.Content.MimeType, e.Response.Content.Text, e.Response.Content.Encoding, t); ok {
				reads = append(reads, rd)
			}
			continue
		}
		if !writeMethods[method] {
			continue
		}
		u, err := url.Parse(r.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
			continue
		}
		o, err := target.Parse(u.Scheme + "://" + u.Host + "/")
		if err != nil || o.Origin() != t.Origin() {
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
		// A socket transport first: its session ID is random and can
		// split into a lockout word (gate run 45139300556).
		if socketTransport(p) {
			w.Transport++
			continue
		}
		if why := lockoutReason(method, p); why != "" {
			w.Lockout++
			w.addSkipped(method, p, report.UntestedLockoutWrite, why)
			name := method + " " + strings.SplitN(p, "?", 2)[0]
			if !containsString(w.LockoutPaths, name) {
				w.LockoutPaths = append(w.LockoutPaths, name)
			}
			continue
		}
		var body []byte
		hd := replayHeaders(r.Headers)
		if pd := r.PostData; pd != nil {
			switch {
			case pd.Text != nil:
				body = []byte(*pd.Text)
			case len(pd.Params) > 0:
				w.NoBody++
				continue
			}
			if pd.MimeType != "" && len(body) > 0 {
				hd.Set("Content-Type", pd.MimeType)
			}
		}
		if len(body) == 0 {
			hd.Del("Content-Type")
		}
		wr := Write{Method: method, Path: p, Header: hd, Body: body, CSRF: carriesCSRF(hd, body), RecordedStatus: e.Response.Status,
			Action: hd.Get("Next-Action")}
		if wr.Action != "" {
			for _, kv := range e.Response.Headers {
				if http.CanonicalHeaderKey(kv.Name) == "X-Action-Redirect" {
					wr.RecordedRedirect = kv.Value
				}
			}
			wr.RecordedBody = recordedAnswer(e)
		}
		if kind, name, fields, ok := graphQLOp(body); ok {
			if kind != "mutation" {
				w.GraphQLReads++
				continue
			}
			// A GraphQL login names itself in its fields, not its path
			// (Wiki.js: authentication.login, measured 2026-11-21).
			if why := lockoutReason(method, pathOf(p)+"/"+strings.Join(fields, "/")+"/"+name); why != "" {
				w.Lockout++
				w.addSkipped(method, pathOf(p), report.UntestedLockoutWrite, why)
				label := method + " " + pathOf(p) + " (GraphQL " + name + ")"
				if !containsString(w.LockoutPaths, label) {
					w.LockoutPaths = append(w.LockoutPaths, label)
				}
				continue
			}
			wr.GraphQL = name
		} else if call, isRPC := rpcOp(body); isRPC {
			// A method call names itself in its body: the lockout words
			// apply to its method names too (ADR 0050).
			locked := false
			for _, m := range call.methods {
				if why := lockoutReason(method, pathOf(p)+"/"+m); why != "" {
					w.Lockout++
					w.addSkipped(method, pathOf(p), report.UntestedLockoutWrite, why)
					label := method + " " + opLabel(pathOf(p), "", m)
					if !containsString(w.LockoutPaths, label) {
						w.LockoutPaths = append(w.LockoutPaths, label)
					}
					locked = true
					break
				}
			}
			if locked {
				continue
			}
			all, first := call.reads()
			if all {
				w.RPCReads++
				methodName := strings.Join(call.methods, ", ")
				w.addReadName(method + " " + opLabel(report.URLGapPath(p), "", call.methods[0]))
				if method == http.MethodPost {
					prKey := method + " " + p + " " + string(body)
					if seenPOSTReads[prKey] {
						w.POSTReadsDuplicate++
					} else {
						seenPOSTReads[prKey] = true
						if len(w.POSTReads) == MaxPOSTReads {
							w.POSTReadsOverLimit++
							w.Gaps = append(w.Gaps, report.URLGap(report.GapOverLimit, p, fmt.Sprintf("%s %s not replayed: over the %d-read-call limit", method, opLabel(report.URLGapPath(p), "", methodName), MaxPOSTReads)))
						} else {
							w.POSTReads = append(w.POSTReads, POSTRead{
								Method:     method,
								Path:       p,
								Header:     hd.Clone(),
								Body:       body,
								RPCKind:    call.kind,
								MethodName: methodName,
							})
						}
					}
				}
				continue
			}
			wr.RPC, wr.RPCKind = first, call.kind
		} else if method == http.MethodPost && readPath(p) {
			w.ReadPOSTs++
			name := method + " " + report.URLGapPath(p)
			w.addReadName(name)
			if len(w.readPOSTNames) < maxReadNames && !containsString(w.readPOSTNames, name) {
				w.readPOSTNames = append(w.readPOSTNames, name)
			}
			continue
		}
		if method == http.MethodPost {
			depth := 3
			if wr.GraphQL != "" {
				// GraphQL nests one level more: data, the mutation, its
				// payload; and one more again under a namespace (Wiki.js 2:
				// data.pages.create.page.id, measured 2026-11-21).
				depth = 4
				if _, _, fields, _ := graphQLOp(body); len(fields) >= 2 {
					depth = 5
				}
			}
			if ids := answerIDs(e.Response.Status, e.Response.Content.Text, e.Response.Content.Encoding, depth, wr.RPC); len(ids) > 0 {
				client := clientIDs(body, ids)
				for v := range client {
					// An ID seen earlier in the recording names an object
					// that exists: this POST changes it (ADR 0050).
					if seenBefore(f.Log.Entries[:i], v) {
						delete(client, v)
					}
				}
				for _, id := range ids {
					if client[id.value] {
						wr.ClientID = id.value
						break
					}
				}
				creates = append(creates, recordedCreate{index: i, c: Create{Path: p, Header: hd.Clone(), Body: body, RPC: wr.RPC != "", RPCMethod: wr.RPC}, ids: ids, client: client})
			}
		}
		// A Server Action names itself in its Next-Action header, not its
		// body: two actions of one page called with the same arguments send
		// the same body (the owner's fifth review of PR #99).
		key := method + " " + p + " " + wr.Action + " " + string(body)
		if seen[key] {
			w.Duplicate++
			continue
		}
		seen[key] = true
		if len(kept) == MaxWrites {
			w.OverLimit++
			w.Gaps = append(w.Gaps, report.URLGap(report.GapOverLimit, p, fmt.Sprintf("%s not replayed: over the %d-write limit", method, MaxWrites)))
			continue
		}
		kept = append(kept, pending{index: i, w: wr})
	}
	for j, k := range kept {
		k.w.Create = findCreate(k.w, k.index, creates)
		k.w.Steps, k.w.Parent, k.w.ParentHeader = stepsFor(k.w, k.index, kept[:j], reads)
		if k.w.Method == http.MethodPost && k.w.Parent == "" {
			k.w.PageRead, k.w.PageReadHeader = pageRead(k.w, reads)
		}
		if k.w.Action != "" && k.w.PageRead != "" {
			k.w.Shown = shownIDs(k.w, t, f.Log.Entries[:k.index])
		}
		w.Writes = append(w.Writes, k.w)
	}
	tries, left := triesFor(w.Writes, reads, creates)
	w.Writes = append(w.Writes, tries...)
	w.TriesOverLimit = len(left)
	for _, l := range left {
		w.Gaps = append(w.Gaps, report.URLGap(report.GapOverLimit, l.Path, fmt.Sprintf("%s on account A's object, not tried: over the %d-try limit", l.Method, MaxTries)))
	}
	w.reads = reads
	w.creates = creates
	flows, flowLeft := flowsFor(kept, reads, creates)
	w.Flows = flows
	w.FlowsOverLimit = len(flowLeft)
	for _, fl := range flowLeft {
		w.Gaps = append(w.Gaps, report.URLGap(report.GapOverLimit, fl.Final.Path, fmt.Sprintf("%s workflow step-skip check (skipping %s %s), not run: over the %d-flow limit", fl.Final.Method, fl.Skipped.Method, report.URLGapPath(fl.Skipped.Path), MaxFlows)))
	}
	return w, nil
}

// seenBefore reports whether s is in an earlier entry's URL, request body
// or answer.
func seenBefore(entries []harWriteEntry, s string) bool {
	b := []byte(s)
	for _, e := range entries {
		if strings.Contains(e.Request.URL, s) || e.Request.PostData != nil && e.Request.PostData.Text != nil && strings.Contains(*e.Request.PostData.Text, s) {
			return true
		}
		if bytes.Contains(recordedAnswer(e), b) {
			return true
		}
	}
	return false
}

// maxReadNames is how many reads sent as POST the result names.
const maxReadNames = 5

func (w *Writes) addReadName(s string) {
	if len(w.ReadNames) < maxReadNames && !containsString(w.ReadNames, s) {
		w.ReadNames = append(w.ReadNames, s)
	}
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// idNames are the answer keys taken as the new object's ID, in the order
// they are preferred: "number" is Gitea's issue number, which its URLs use
// instead of the ID (prototype, 2026-11-21).
var idNames = []string{"id", "_id", "uuid", "guid", "number"}

func idRank(key string) int {
	k := strings.ToLower(key)
	for i, n := range idNames {
		if k == n {
			return i
		}
	}
	return -1
}

// answerIDs returns the ID fields of a 2xx JSON answer: keys named like
// idNames whose value is a whole number or a short string without "/" or
// spaces, in objects at most maxDepth deep (3, or 4 for GraphQL; not
// inside arrays), nearest first and by idNames order. For a method call
// (rpcMethod, its name) they are read in the call's result, and a call
// named as a create whose result is the ID itself gives that ID (ADR 0050).
func answerIDs(status int, text, encoding string, maxDepth int, rpcMethod string) []idField {
	if status < 200 || status >= 300 || text == "" {
		return nil
	}
	b := []byte(text)
	if encoding == "base64" {
		d, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			return nil
		}
		b = d
	}
	var v any
	if json.Unmarshal(bytes.TrimSpace(b), &v) != nil {
		return nil
	}
	v = unbatch(v)
	if rpcMethod != "" {
		v = rpcResult(v)
		if id, ok := scalarID(v); ok && createName(rpcMethod) {
			return []idField{{field: []string{resultField}, value: id}}
		}
	}
	var out []idField
	level := []struct {
		obj  map[string]any
		path []string
	}{}
	if m, ok := v.(map[string]any); ok {
		level = append(level, struct {
			obj  map[string]any
			path []string
		}{m, nil})
	}
	for depth := 0; depth < maxDepth && len(level) > 0; depth++ {
		next := level[:0:0]
		for _, l := range level {
			keys := make([]string, 0, len(l.obj))
			for k := range l.obj {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(i, j int) bool {
				ri, rj := idRank(keys[i]), idRank(keys[j])
				if (ri < 0) != (rj < 0) {
					return ri >= 0
				}
				if ri != rj {
					return ri < rj
				}
				return keys[i] < keys[j]
			})
			for _, k := range keys {
				p := append(append([]string(nil), l.path...), k)
				if idRank(k) >= 0 {
					if s, ok := idValue(l.obj[k]); ok {
						out = append(out, idField{field: p, value: s})
					}
				}
				if m, ok := l.obj[k].(map[string]any); ok {
					next = append(next, struct {
						obj  map[string]any
						path []string
					}{m, p})
				}
			}
		}
		level = next
	}
	return out
}

// idValue is v as an ID: a whole number, or a string of 1 to 128
// characters with no "/" and no space.
func idValue(v any) (string, bool) {
	switch x := v.(type) {
	case float64:
		if x >= 0 && x == math.Trunc(x) && x < 1<<53 {
			return strconv.FormatInt(int64(x), 10), true
		}
	case string:
		if x != "" && len(x) <= 128 && !strings.ContainsAny(x, "/ \t\r\n") {
			return x, true
		}
	}
	return "", false
}

// findCreate returns the recorded create before index whose answer holds
// an ID the write uses (a path segment, a query value, or a body value at
// an ID-named key equal to it). When several do, it takes the one whose
// path shares the most leading segments with the write's, then the latest:
// in a browser recording on Juice Shop, a new address and a new card both
// got ID 7, and DELETE /api/Addresss/7 came after the card (measured
// 2026-11-21, ADR 0049).
func findCreate(w Write, index int, creates []recordedCreate) *Create {
	uses := writeIDs(w)
	var best *Create
	bestScore := -1
	for i := len(creates) - 1; i >= 0; i-- {
		c := creates[i]
		if c.index >= index {
			continue
		}
		for _, id := range c.ids {
			if !uses[id.value] {
				continue
			}
			s := commonSegments(c.c.Path, w.Path)
			if w.namesAs(id.value, createNoun(c.c)) {
				// A place in the write names the create's kind of object
				// ("addressId" for POST /api/Addresss/): it wins over a
				// create that only shares the number (ADR 0054).
				s += 500
			}
			if w.RPC != "" && c.c.RPCMethod != "" && sameNoun(w, id.value, c.c.RPCMethod) {
				// Method calls share one path: the create whose name has the
				// noun of the key that holds the ID wins (ADR 0050).
				s += 1000
			}
			if s > bestScore {
				cc := c.c
				cc.Field, cc.OldID, cc.ClientID = id.field, id.value, c.client[id.value]
				best, bestScore = &cc, s
			}
			break
		}
	}
	return best
}

// commonSegments counts the leading path segments a and b share, in any
// case.
func commonSegments(a, b string) int {
	as := strings.Split(strings.Trim(pathOf(a), "/"), "/")
	bs := strings.Split(strings.Trim(pathOf(b), "/"), "/")
	n := 0
	for n < len(as) && n < len(bs) && strings.EqualFold(as[n], bs[n]) {
		n++
	}
	return n
}

// writeIDs are the values a write could name its object by.
func writeIDs(w Write) map[string]bool {
	m := map[string]bool{}
	p, q, _ := strings.Cut(w.Path, "?")
	for _, seg := range strings.Split(p, "/") {
		s, err := url.PathUnescape(seg)
		if err != nil {
			s = seg
		}
		if s != "" {
			m[s] = true
		}
	}
	for _, kv := range queryPairs(q) {
		if kv[1] != "" {
			m[kv[1]] = true
		}
	}
	if scope, _, ok := idScope(w.Body); ok {
		walkIDKeys(scope, 0, func(_ map[string]any, _ string, s string) { m[s] = true })
	}
	return m
}

// idKey: a body key that names an object: an idNames key or one ending in
// "id" ("BasketId", "issue_id").
func idKey(k string) bool {
	l := strings.ToLower(k)
	return idRank(k) >= 0 || strings.HasSuffix(l, "id") || strings.HasSuffix(l, "_id")
}

// walkIDKeys calls fn for each ID-like value at an ID-named key in v.
func walkIDKeys(v any, depth int, fn func(obj map[string]any, key, value string)) {
	if depth > 8 {
		return
	}
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if idKey(k) {
				if s, ok := idValue(e); ok {
					fn(x, k, s)
				}
			}
			walkIDKeys(e, depth+1, fn)
		}
	case []any:
		for _, e := range x {
			walkIDKeys(e, depth+1, fn)
		}
	}
}

// withID is w with oldID replaced by newID in its path segments, query
// values, and JSON (a method call's params only) or form body values at
// ID-named keys, at the places that name an object of kind noun (replacer;
// every place when noun is empty).
func (w Write) withID(oldID, newID, noun string) Write {
	out := w
	out.Header = w.Header.Clone()
	keep := w.replacer(oldID, noun)
	out.Path = pathWithID(w.Path, oldID, newID, keep)
	ct := strings.ToLower(w.Header.Get("Content-Type"))
	scope, encode, isJSON := idScope(w.Body)
	switch {
	case isJSON:
		walkIDKeys(scope, 0, func(obj map[string]any, k, s string) {
			if s != oldID || !keep(nounOf(k)) {
				return
			}
			if _, isNum := obj[k].(float64); isNum {
				if n, err := strconv.ParseInt(newID, 10, 64); err == nil {
					obj[k] = n
					return
				}
			}
			obj[k] = newID
		})
		if b, err := encode(); err == nil {
			out.Body = b
		}
	case strings.HasPrefix(ct, "application/x-www-form-urlencoded"):
		if vals, err := url.ParseQuery(string(w.Body)); err == nil {
			for k, vs := range vals {
				for i, x := range vs {
					if idKey(k) && x == oldID && keep(nounOf(k)) {
						vals[k][i] = newID
					}
				}
			}
			out.Body = []byte(vals.Encode())
		}
	}
	return out
}

// pathWithID is p with oldID replaced by newID in its path segments and
// query values, at the places keep allows (withID).
func pathWithID(path, oldID, newID string, keep func(place string) bool) string {
	// mapIDs reads every place the way hasID and controlPath do: a query
	// pair that does not decode hides no other (fresh review round 2 of PR
	// #105, R2-4).
	return mapIDs(path, func(noun, v string) (string, bool) {
		return newID, v == oldID && keep(noun)
	})
}

// csrfWords mark an anti-forgery token in a header or field name, in any
// case and without "-" and "_": Gitea's _csrf and X-Csrf-Token (measured
// 2026-11-21), Rails' authenticity_token, Django's csrfmiddlewaretoken,
// ASP.NET's __RequestVerificationToken.
var csrfWords = []string{"csrf", "xsrf", "authenticitytoken", "requestverificationtoken"}

func csrfName(name string) bool {
	n := strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(name))
	for _, w := range csrfWords {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}

// carriesCSRF reports whether a recorded write holds a CSRF token: a
// header so named, or a form, multipart or JSON field so named.
func carriesCSRF(h http.Header, body []byte) bool {
	for k := range h {
		if csrfName(k) {
			return true
		}
	}
	if len(body) == 0 {
		return false
	}
	lower := bytes.ToLower(body)
	for _, w := range []string{"csrf", "xsrf", "authenticity_token", "requestverificationtoken"} {
		if bytes.Contains(lower, []byte(w)) {
			return true
		}
	}
	return false
}

// lockoutWords are path words of requests never replayed: they log in or
// out, register, or change passwords, second factors, tokens or sessions,
// so a replay could lock account A or B out (ADR 0049 item 4).
var lockoutWords = map[string]bool{
	"logout": true, "logoff": true, "signout": true, "login": true, "logon": true, "signin": true,
	"register": true, "registration": true, "signup": true,
	"password": true, "passwords": true, "passwd": true, "pwd": true,
	"2fa": true, "mfa": true, "totp": true, "otp": true, "twofactor": true, "webauthn": true, "passkey": true, "passkeys": true,
	"token": true, "tokens": true, "apikey": true, "apikeys": true, "session": true, "sessions": true,
}

// accountNouns: a DELETE whose last path word (IDs left out) is one of
// these deletes an account.
var accountNouns = map[string]bool{"user": true, "users": true, "account": true, "accounts": true, "me": true, "self": true, "profile": true}

// lockoutReason says why a write is never replayed, or "".
func lockoutReason(method, p string) string {
	pathPart, query, _ := strings.Cut(p, "?")
	var last string
	for _, seg := range strings.Split(pathPart, "/") {
		s, err := url.PathUnescape(seg)
		if err != nil {
			s = seg
		}
		if s == "" {
			continue
		}
		if w := lockoutWord(s); w != "" {
			return "its path names " + w
		}
		if !reID.MatchString(s) {
			last = strings.ToLower(s)
		}
	}
	for _, kv := range queryPairs(query) {
		for _, s := range kv {
			if w := lockoutWord(s); w != "" {
				return "its query names " + w
			}
		}
	}
	if method == http.MethodDelete && accountNouns[last] {
		return "it deletes an account"
	}
	return ""
}

// lockoutWord returns the lockout word s names, or "": s whole without
// "-", "_" and ".", or any of its words split at those and at camelCase.
func lockoutWord(s string) string {
	joined := strings.NewReplacer("-", "", "_", "", ".", "").Replace(strings.ToLower(s))
	if lockoutWords[joined] {
		return joined
	}
	ws := webform.Words(s)
	for i, w := range ws {
		if lockoutWords[w] {
			return w
		}
		if i+1 < len(ws) && lockoutWords[w+ws[i+1]] {
			return w + ws[i+1]
		}
	}
	return ""
}

// Who replayed a write.
const (
	AsB       = "B"
	AsC       = "C"
	AsNoLogin = "no login"
)

// WriteReplay is one write replayed as C, as B or with no login.
type WriteReplay struct {
	Write
	Index int // the write's place in the list WriteCheck was given
	Who   string
	Sent  string // the path as sent, with the re-created object's ID
	// Recreated: A's create was sent again and the write used its new
	// object. RecreateFailed: it was sent and gave no ID, so the write
	// used A's recorded object.
	Recreated, RecreateFailed bool
	// Read: A read ReadPath twice before and once after: the same URL for
	// a PUT, PATCH or DELETE, the object's recorded read for a POST with
	// Steps, the page of a Server Action. Noisy: A's two reads before
	// (Before and Again) could not be compared (an error or another
	// status), so a change after the write proves nothing; noise is the
	// slots whose values differed between them (contentNoise, issue #95).
	Read, Noisy                  bool
	ReadPath                     string
	Before, Again, Answer, After Answer
	noise                        noiseSet
	// Control is the control answer to ReadPath, read on a path with an
	// ID (basis, ADR 0074 card 9).
	Control Answer
	// Settle: when After differs from Before, A reads ReadPath once more,
	// and only a change that Settle shows too counts: a value that differs
	// only on some answers (a render time, a "seconds ago") can match on
	// the two reads before and still differ after (measured on Gitea's
	// footer, issue #95).
	Settle Answer
	// Redirect is the write answer's x-action-redirect header and
	// SetCookie whether it set a cookie (a Server Action's outcome,
	// Accepted and cRefused).
	Redirect  string
	SetCookie bool
	// Reads counts A's reads of ReadPath for this replay.
	Reads int
	// MethodCheck: what comparing a PUT, PATCH or DELETE's HTML answer
	// with the page a GET of its URL gets as the same sender (Page, read
	// twice to see its noise) proved (issue #95, ADR 0074 card 8).
	MethodCheck methodCheck
	// ReadNamesCopy: the copy was made and A's read path names it (its ID
	// put in the way the write's path gets it). A read of a page that does
	// not name the copy shows nothing about it staying unchanged (card 8).
	ReadNamesCopy bool
	// ReadSkipped: the page's URL names an action, so A's read of it is
	// not sent (ADR 0048).
	ReadSkipped bool
	// Blocked: the write was sent and its answer was the block page that
	// ended the check, so whether it took is not known.
	Blocked   bool
	Page      Answer
	PageReads int
	// pageBasis is what the method check's comparison rested on, and
	// pageCompared whether its two GETs could be compared at all.
	pageBasis    basis
	pageCompared bool
	// StepsSent counts A's earlier writes sent again before this replay.
	StepsSent int
	// NotSent says why this identity was not sent, or "".
	NotSent string
	// Gone: not sent because A's page no longer shows an object the
	// write names (goneFrom): no replay could show access (issue #119).
	Gone bool
	// CleanedUp: A deleted the copy after the replay.
	CleanedUp bool
	// CSRFSwapped: the replay carried a CSRF token fetched as its sender.
	CSRFSwapped bool
	Location    string // the write answer's Location header
}

// WriteResult is what WriteCheck did.
type WriteResult struct {
	Replays   []WriteReplay
	Recreated int // objects re-created for A
	CleanedUp int // of those, deleted again by A after the replay
	// PlainCreates are writes not sent as B: they create an object that
	// names no ID or login, which B may make as its own.
	PlainCreates     []string
	BTested          bool
	CTested          bool
	CWorkedElsewhere bool // set when C's session was proven working by POST-read replay in the same run (ADR 0109)
	StepsSent        int  // A's earlier writes sent again before replays
	// TooLarge holds the path, with no query, of each request an answer
	// to was over MaxAnswer, so not read (ADR 0087).
	TooLarge []string
}

// Gaps names each request an answer to was too large to read (ADR 0087).
//
// A replay not sent because its object was gone (Gone) is a gap too, with
// the fingerprint its finding would have had on origin, so a run
// comparison lists that finding as not checked again (ADR 0092).
func (r WriteResult) Gaps(origin string) []report.Gap {
	gs := tooLargeGaps(r.TooLarge)
	for _, rp := range r.Replays {
		if rp.Gone {
			g := report.URLGap(report.GapObjectGone, rp.Path, rp.Method+rp.op("")+" as "+whoName(rp.Who)+": not tested, account A's page no longer shows the object it names")
			g.Fingerprint = rp.fingerprint(origin)
			gs = append(gs, g)
		}
	}
	return gs
}

// plainCreate: a POST whose path holds no ID and not A's login name, and
// whose body has no ID-named key with an ID value. B sending it makes B's
// own object, which apps allow by design.
func plainCreate(w Write, loginName string) bool {
	if w.Method != http.MethodPost || hasID(w.Path) {
		return false
	}
	if loginName != "" {
		for _, seg := range strings.Split(pathOf(w.Path), "/") {
			s, err := url.PathUnescape(seg)
			if err != nil {
				s = seg
			}
			if strings.EqualFold(s, loginName) {
				return false
			}
		}
	}
	found := false
	if scope, _, ok := idScope(w.Body); ok {
		walkIDKeys(scope, 0, func(_ map[string]any, _ string, v string) {
			// The new object's own ID, chosen by the client, names no
			// other object (ADR 0050).
			if !(freshSelfID && v == w.ClientID) {
				found = true
			}
		})
	} else if strings.HasPrefix(strings.ToLower(w.Header.Get("Content-Type")), "application/x-www-form-urlencoded") {
		for _, kv := range queryPairs(string(w.Body)) {
			if _, ok := idValue(kv[1]); ok && idKey(kv[0]) {
				found = true
			}
		}
	}
	return !found
}

// WriteCheck replays each write with no login, then as account C, then as
// account B (acc, each nil for none), one request at a time, at most rate
// per second (ADR 0074 item 5, amending ADR 0051). It changes data, so
// it runs only on local targets with a session whose configuration allows
// writes (ADR 0049).
func WriteCheck(ctx context.Context, sess *egress.Session, ws []Write, acc Accounts, loginName string, rate float64, mode target.Mode) (WriteResult, error) {
	if mode != target.Local {
		return WriteResult{}, errors.New("the write replay runs only on local targets")
	}
	if sess.Config().ReadOnly {
		return WriteResult{}, errors.New("the write replay sends POST, PUT, PATCH and DELETE: a read-only configuration cannot")
	}
	var interval time.Duration
	if rate > 0 {
		interval = time.Duration(float64(time.Second) / rate)
	}
	res := WriteResult{BTested: acc.B != nil, CTested: acc.C != nil}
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
		if egress.IsBlocked(err) {
			return Answer{}, err // the replay ends; what it read so far is kept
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
	session := sessionNames(acc.B, acc.C)
	sessionOf := map[string]http.Header{AsB: acc.B, AsC: acc.C}
	for i, w := range ws {
		// onRecorded names the account whose replay was accepted on A's
		// recorded object, which it may have changed or deleted.
		onRecorded, onRecordedTook := "", ""
		plain := plainCreate(w, loginName)
		// No login goes first, then C, then B: no login is sent on every
		// write, so each write sent as C pairs with one sent with no login
		// and shows whether C's session works (CWorks), and an acceptance
		// as C, which can change A's recorded object, never keeps the
		// request with no login from being sent (issue #95). An acceptance
		// with no login does not stop C and B.
		order := []string{AsNoLogin, AsB}
		if acc.C != nil {
			order = []string{AsNoLogin, AsC, AsB}
		}
		for _, who := range order {
			if who != AsNoLogin && (sessionOf[who] == nil || plain) {
				if sessionOf[who] != nil {
					res.PlainCreates = appendOnce(res.PlainCreates, w.Method+" "+pathOf(w.Path))
				}
				continue
			}
			rp := WriteReplay{Write: w, Index: i, Who: who, Sent: w.Path}
			sw := w
			var copyID string
			if w.Create != nil {
				cw := Write{Method: http.MethodPost, Path: w.Create.Path, Header: w.Create.Header, Body: w.Create.Body}
				if w.Create.ClientID {
					// The create chose its object's ID: a fresh one, or the
					// app ignores the copy (ADR 0050).
					cw = cw.withID(w.Create.OldID, freshID(w.Create.OldID), "")
				}
				ca, err := do(http.MethodPost, cw.Path, cw.Header, cw.Body)
				if err != nil {
					return res, err
				}
				if id, ok := newID(ca, w.Create.Field, w.Create.RPC); ok {
					sw = w.withID(w.Create.OldID, id, createNoun(*w.Create))
					rp.Recreated, rp.Sent, copyID = true, sw.Path, id
					res.Recreated++
				} else {
					rp.RecreateFailed = true
				}
			}
			if w.ClientID != "" && freshSelfID {
				sw = sw.withID(w.ClientID, freshID(w.ClientID), "")
				rp.Sent = sw.Path
			}
			if !rp.Recreated && onRecorded != "" {
				rp.NotSent = whoName(onRecorded) + "'s replay " + onRecordedTook + " on account A's recorded object, which it may have changed or deleted"
				res.Replays = append(res.Replays, rp)
				continue
			}
			readHeader := sw.Header.Clone()
			readHeader.Del("Content-Type")
			// A prepares its object again with its earlier writes, as in
			// the recording (ADR 0049 item 2d).
			for _, st := range w.Steps {
				if _, err := do(st.Method, st.Path, st.Header, st.Body); err != nil {
					return res, err
				}
				rp.StepsSent++
				res.StepsSent++
			}
			rp.Read, rp.ReadPath = w.Method != http.MethodPost, sw.Path
			if (w.Method == http.MethodPost || w.FromSpec) && w.Parent != "" {
				rp.Read, rp.ReadPath = true, w.Parent
				readHeader = w.ParentHeader.Clone()
				readHeader.Del("Content-Type")
			} else if w.Method == http.MethodPost && w.PageRead != "" && w.Action != "" {
				rp.Read, rp.ReadPath = true, w.PageRead
				readHeader = w.PageReadHeader.Clone()
				readHeader.Del("Content-Type")
			}
			if rp.Read && rp.Recreated {
				rp.ReadPath, rp.ReadNamesCopy = onCopy(w, copyID, rp.ReadPath)
			}
			if rp.Read && ActionReason(rp.ReadPath) != "" {
				// A GET whose URL names an action is never sent (ADR 0048),
				// so this replay can reach medium only.
				rp.Read, rp.ReadSkipped = false, true
			}
			var err error
			if rp.Read {
				// Two reads before on every write that reads: a page can
				// change on its own (a nonce, a render time), and only the
				// slots that stayed the same can show a change.
				// The control between them (observe, ADR 0074 item 15).
				if rp.Before, err = do(http.MethodGet, rp.ReadPath, readHeader, nil); err != nil {
					return res, err
				}
				o, err := observe(rp.Before, rp.ReadPath, mode == target.Local, func(p string) (Answer, error) {
					return do(http.MethodGet, p, readHeader, nil)
				})
				rp.Control, rp.Again = o.control, o.second
				if err != nil {
					return res, err
				}
				rp.Reads = 2
				rp.noise, rp.Noisy = o.noise, !o.noiseOK
				if id := rp.goneFrom(); id != "" {
					rp.Gone = true
					rp.NotSent = "account A's page " + pathOf(rp.ReadPath) + " no longer shows the object it names (ID " + id + "), which the recording showed there before the write: A's recording changed or deleted it and SiegeKit could not make a copy, so no replay could show access to it"
					res.Replays = append(res.Replays, rp)
					continue
				}
			}
			h := without(sw.Header, session)
			for k, vs := range sessionOf[who] {
				h[k] = append([]string(nil), vs...)
			}
			body := sw.Body
			if w.CSRF {
				var swapped bool
				body, swapped, err = swapCSRF(sw, h, body, do, func() http.Header { return lastHeader })
				if err != nil {
					return res, err
				}
				rp.CSRFSwapped = swapped
			}
			if rp.Answer, err = do(sw.Method, sw.Path, h, body); err != nil {
				if egress.IsBlocked(err) { // the write was sent: keep it, undetermined
					rp.Blocked = true
					res.Replays = append(res.Replays, rp)
				}
				return res, err
			}
			// The write was sent: a stop on a later read keeps the replay, so
			// the summary still lists what it may have changed (the
			// independent review of PR #99).
			sent := func(err error) (WriteResult, error) {
				res.Replays = append(res.Replays, rp)
				return res, err
			}
			rp.Location = lastHeader.Get("Location")
			rp.Redirect = lastHeader.Get("X-Action-Redirect")
			rp.SetCookie = len(lastHeader.Values("Set-Cookie")) > 0
			if rp.Read && ok2xx(rp.Before) {
				if rp.After, err = do(http.MethodGet, rp.ReadPath, readHeader, nil); err != nil {
					return sent(err)
				}
				rp.Reads++
				if rp.afterRead() == readChanged {
					if rp.Settle, err = do(http.MethodGet, rp.ReadPath, readHeader, nil); err != nil {
						return sent(err)
					}
					rp.Reads++
				}
			}
			// A PUT, PATCH or DELETE answered with an HTML page: the sender
			// reads the URL twice, and the same page outside what differs
			// between those two GETs means the app ignored the method
			// (Next.js renders a page for any method, issue #95). Not when
			// A's read changed: that is the proof, whatever the answer. Not
			// for other answers: a JSON API that answers a PUT with the
			// stored object, as its GET does, took the write.
			if sw.Method != http.MethodPost && ok2xx(rp.Answer) && isPage(rp.Answer.Body) &&
				ActionReason(sw.Path) == "" && rp.read() != readChanged {
				gh := h.Clone()
				gh.Del("Content-Type")
				// Undetermined until compare proves either: a stop on these
				// reads keeps the replay unclear, not accepted (fresh review
				// round 1 of PR #103).
				rp.MethodCheck = methodUnclear
				if rp.Page, err = do(http.MethodGet, sw.Path, gh, nil); err != nil {
					return sent(err)
				}
				// The sender's control between its two GETs (observe, ADR
				// 0074 item 15).
				o, err := observe(rp.Page, sw.Path, mode == target.Local, func(p string) (Answer, error) {
					return do(http.MethodGet, p, gh, nil)
				})
				if err != nil {
					return sent(err)
				}
				rp.PageReads = 2
				// Compared both ways (compare): the same page means the
				// method was ignored, another page means the write took,
				// and anything partial is undetermined (ADR 0074 cards 8
				// and 9).
				e := eNone
				rp.pageBasis, rp.pageCompared = o.basis(), o.noiseOK
				if o.noiseOK {
					e = compare(rp.Page, rp.Answer, rp.pageBasis)
				}
				rp.MethodCheck = map[evidence]methodCheck{eSame: methodIgnored, eChanged: methodOther, eNone: methodUnclear}[e]
			}
			// A deletes the copy it made, so A's create works again for the
			// next replay on apps that refuse a second identical object
			// (ADR 0049 item 2).
			if rp.Recreated && strings.HasSuffix(pathOf(sw.Path), "/"+url.PathEscape(copyID)) &&
				!(w.Method == http.MethodDelete && rp.judge() == vAccepted) {
				dh := sw.Header.Clone()
				dh.Del("Content-Type")
				ca, err := do(http.MethodDelete, pathOf(sw.Path), dh, nil)
				if err != nil {
					return sent(err)
				}
				rp.CleanedUp = ok2xx(ca)
				if rp.CleanedUp {
					res.CleanedUp++
				}
			}
			if who != AsNoLogin && rp.changedRecorded() {
				onRecorded, onRecordedTook = who, rp.tookText()
			}
			res.Replays = append(res.Replays, rp)
		}
	}
	return res, nil
}

// unbatch returns the one answer of a batch of one (a GraphQL client that
// batches, such as Wiki.js 2's Apollo client, answers a single operation
// as a list of one, measured 2026-11-21), or v itself.
func unbatch(v any) any {
	if l, ok := v.([]any); ok && len(l) == 1 {
		if _, isObj := l[0].(map[string]any); isObj {
			return l[0]
		}
	}
	return v
}

// newID reads the re-created object's ID from A's create answer (in the
// call's result for a method call).
func newID(a Answer, field []string, rpc bool) (string, bool) {
	if !ok2xx(a) || len(field) == 0 {
		return "", false
	}
	var v any
	if json.Unmarshal(bytes.TrimSpace(a.Body), &v) != nil {
		return "", false
	}
	v = unbatch(v)
	if rpc {
		v = rpcResult(v)
		if len(field) == 1 && field[0] == resultField {
			return scalarID(v)
		}
	}
	for _, k := range field {
		m, ok := v.(map[string]any)
		if !ok {
			return "", false
		}
		v = m[k]
	}
	return idValue(v)
}

// judge is the replay's verdict, decided here only. Accepted: a 2xx answer,
// or a redirect when A's own recorded write was answered with a redirect
// too and this one does not lead to a login page. Server-rendered forms
// answer a successful write with 303 (4 of 13 Gitea web writes, measured
// 2026-11-21, ADR 0049). A 2xx answer that reports a refusal inside is
// not accepted: GraphQL errors, a "success" that is false, or a method
// call's error (ADR 0050). A Next.js Server Action answers a refusal with
// 200 and the form's state, so its outcome decides (issue #95, ADR 0074,
// outcomeMatch): an outcome the same as A's recorded one, every value
// compared exactly, is accepted; another status, redirect or an error (the
// action threw) is refused. An outcome the same only after placeholders
// is accepted when A's read of the page changed and is otherwise
// undetermined: such a comparison never decides on its own (card 7). When
// only the value differs, or A's recorded outcome says nothing or cannot
// be read, A's read decides: a change that stays is accepted, none is
// refused, and a read that proves nothing leaves the replay undetermined.
func (r WriteReplay) judge() verdict {
	if r.Blocked {
		return vUndetermined // the write was sent and its answer was a block page
	}
	if r.MethodCheck == methodUnclear {
		if r.keptByRead() {
			return vRefused
		}
		return vUndetermined
	}
	if !r.took() {
		return vRefused
	}
	if r.FromSpec {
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
	if r.Action == "" {
		if r.keptByRead() {
			return vRefused
		}
		return vAccepted
	}
	switch r.outcomeMatch() {
	case mOther:
		return vRefused
	case mSame:
		return vAccepted
	case mPartial:
		// The same only where it was not compared exactly: A's read decides
		// an acceptance, and nothing decides a refusal.
		if r.read() == readChanged {
			return vAccepted
		}
		return vUndetermined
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

// match is what a Server Action replay's outcome and A's recorded one say
// about each other: the one point where comparing them may decide.
type match int

const (
	mNone    match = iota // nothing to compare: A's says nothing, or one cannot be read
	mSame                 // the same, every value compared exactly and in full
	mPartial              // the same only after placeholders (IDs, numbers, times, references)
	mValue                // only the return value differs
	mOther                // another status or redirect, or an error: refused
)

func (r WriteReplay) outcomeMatch() match {
	po, ok := actionOutcome(r.Answer.Status, r.Redirect, r.Answer.Body)
	if ok && po.err {
		return mOther // the action threw
	}
	ro, rok := actionOutcome(errkind.Status(r.RecordedStatus), r.RecordedRedirect, r.RecordedBody)
	switch {
	case !rok || ro.empty() || !ok:
		return mNone
	case ro.status != po.status:
		return mOther
	case ro.redirect != po.redirect || ro.err != po.err:
		return mValue // only another status or the replay's own error refuses (ADR 0074 card 8)
	case ro.value != po.value:
		return mValue
	case ro.raw != po.raw || ro.refs || po.refs:
		return mPartial
	}
	return mSame
}

// verdict is what became of a replay. Every use of it handles all three
// (TestVerdictConsumers), so an undetermined replay is never dropped as
// refused or lifted as accepted (the independent review of PR #99 found
// four paths that did).
type verdict int

const (
	vRefused      verdict = iota
	vAccepted             // reported: high when A's read changed, else medium
	vUndetermined         // a Server Action's 2xx that may have been refused: medium
	verdicts              // the number of verdicts, for the tests
)

// changedData reports whether the replay may have changed data: the
// person resets it (ADR 0049 item 6), and a later sender meets another
// state of A's recorded object.
func (v verdict) changedData() bool {
	switch v {
	case vRefused:
		return false
	case vAccepted, vUndetermined:
		return true
	}
	panic("authz: unknown verdict")
}

// tookText says what became of the replay, for a finding's message and
// the summary.
func (v verdict) tookText() string {
	switch v {
	case vRefused:
		return "was refused"
	case vAccepted:
		return "was accepted"
	case vUndetermined:
		return "got a success answer that SiegeKit could not tell from a refusal"
	}
	panic("authz: unknown verdict")
}

// severityOf is the tier of a replay with verdict v whose A read gave rd
// (ADR 0049 item 1, ADR 0074): high when accepted and A's read changed,
// medium when accepted otherwise or undetermined, none when refused.
func severityOf(v verdict, rd readResult) (findings.Severity, bool) {
	switch v {
	case vRefused:
		return 0, false
	case vAccepted:
		if rd == readChanged {
			return findings.High, true
		}
		return findings.Medium, true
	case vUndetermined:
		return findings.Medium, true
	}
	panic("authz: unknown verdict")
}

// readResult is what A's read of the page shows about a replay, decided
// in one place (read) for the verdict, the severity and the method check.
type readResult int

const (
	// readInconclusive: no read, reads before that cannot be compared or
	// are not 2xx, a read after (or its settle read) not about the data
	// (aboutData: anything but a 2xx, 400, 404 or 410, or a block that
	// ended the check), or a settle read with another status than the read
	// after.
	readInconclusive readResult = iota
	readUnchanged
	readChanged
	readResults // the number of results, for the tests
)

// afterRead compares only A's read after with the reads before: changed
// here means A reads the page once more (Settle) before it counts.
func (r WriteReplay) afterRead() readResult {
	if !r.Read || r.Noisy || !ok2xx(r.Before) || !aboutData(r.After) {
		return readInconclusive
	}
	switch compare(r.Before, r.After, r.basis()) {
	case eChanged:
		return readChanged
	case eSame:
		return r.unchanged()
	}
	return readInconclusive
}

// read is A's read of the page: a change counts when the settle read is
// about the data, has the read after's status and shows the change too (a
// value that differs on every read, such as a render time, does not stay).
func (r WriteReplay) read() readResult {
	if a := r.afterRead(); a != readChanged {
		return a
	}
	if !aboutData(r.Settle) || r.Settle.Status != r.After.Status {
		return readInconclusive
	}
	if contentChangeStayed(r.Before, r.After, r.Settle, r.noise) {
		return readChanged
	}
	// The change did not stay: unchanged only when the settle read is the
	// page before, compared exactly.
	if compare(r.Before, r.Settle, r.basis()) == eSame {
		return r.unchanged()
	}
	return readInconclusive
}

// unchanged is an exact "no change", unless A's read is of a page that
// does not name the copy the write went to (card 8).
func (r WriteReplay) unchanged() readResult {
	if r.Recreated && !r.ReadNamesCopy {
		return readInconclusive
	}
	return readUnchanged
}

// onCopy is A's read path p with the copy's ID put in place of the
// recorded object's, at the places the write's own ID replacement uses
// (withID), and whether p names the copy then. A PUT, PATCH or DELETE
// reads its own path, which has the copy's ID already: it names the copy
// when the recorded write's path named the object.
func onCopy(w Write, copyID, p string) (string, bool) {
	keep := w.replacer(w.Create.OldID, createNoun(*w.Create))
	if q := pathWithID(w.Path, w.Create.OldID, copyID, keep); p == q && q != w.Path {
		return p, true
	}
	q := pathWithID(p, w.Create.OldID, copyID, keep)
	return q, q != p
}

// aboutData reports whether a read of A's page is an answer about its
// data: a 2xx, or one of the 4xx answers that say what became of the
// object, 404 and 410 (gone) and 400. A's read is the request that got a
// 2xx twice before the write, so a 400 now is not a bad request but the
// app's answer about the object: Juice Shop (revision 266448a, the gate's
// image) gives C's PUT of A's address C's user ID (server.ts:482,
// lib/insecurity.ts:178) and answers A's read of an address that is not
// A's with 400 (routes/address.ts:18-22); measured: 200 twice before C's
// PUT of /api/Addresss/10, 400 twice after it, and the same for B (gate
// run 46294818214). Every other answer says something about A's request, not
// the data, and proves nothing: a failed request, a redirect (often to a
// login page), 401 and 407 (A's login), 403 (a block or a session check),
// 429, any other 4xx, and a 5xx (the independent review of PR #99: two
// 429s read as a change that stayed). An answer it leaves out makes the
// replay undetermined at worst, never refused: the reads before are 2xx,
// so such an answer was a change before.
func aboutData(a Answer) bool {
	if a.Err != "" {
		return false
	}
	switch a.Status {
	case http.StatusBadRequest, http.StatusNotFound, http.StatusGone:
		return true
	}
	return a.Status >= 200 && a.Status < 300
}

// methodCheck is what the method check proved: not run (another method
// or answer, or A's read changed), the same page as a GET (the app
// ignored the method: refused), another page (the write took), or neither
// (undetermined).
type methodCheck int

const (
	methodNotChecked methodCheck = iota
	methodIgnored
	methodOther
	methodUnclear
)

// keptByRead reports whether a DELETE whose method check proved nothing
// left account A's object in place: A read the DELETE's own URL twice
// before and after it, and the read showed no change, with a value that
// shows A's data matched outside the noise (readUnchanged). The method
// check compares the sender's own pages, and an outsider's page of A's
// object holds none of A's data, so it can never prove the method was
// ignored (issue #119: Porchlet's workspace page answers C's DELETE and
// GETs with the same not-found page). A PUT or PATCH replays A's own
// values, so an unchanged read says nothing about it and it stays
// undetermined.
func (r WriteReplay) keptByRead() bool {
	return (r.MethodCheck == methodUnclear || (r.Tried && r.Action == "" && !r.FromSpec && r.took())) &&
		r.Method == http.MethodDelete && r.Read &&
		pathOf(r.ReadPath) == pathOf(r.Sent) && r.read() == readUnchanged
}

// took reports whether the answer itself says the write was taken: a 2xx
// answer that reports no refusal inside, or a redirect as A got, and not a
// page that ignored the method.
func (r WriteReplay) took() bool {
	if r.MethodCheck == methodIgnored {
		return false
	}
	if ok2xx(r.Answer) {
		if r.GraphQL != "" && graphQLRefused(r.Answer.Body) {
			return false
		}
		return !envelopeRefused(r.Answer.Body, r.RPCKind)
	}
	return r.Answer.Err == "" && r.Answer.Status >= 300 && r.Answer.Status < 400 &&
		r.RecordedStatus >= 300 && r.RecordedStatus < 400 && !toLogin(r.Location) && !echoed(r.Location, r.Sent, r.Body)
}

// shownIDs are the IDs w's body names at ID-named fields (a JSON body's,
// a form's or a multipart form's), outside its path and query, that an
// answer of the target at its page's path held in entries, the recording
// before w: any method, as a Server Action's answer renders the page
// (Porchlet's file list was in no GET's answer, only in the upload
// action's, gate-free trace run 48373642232). An ID that is only in an
// action's return value makes the write a named gap, never a refutation
// or a finding.
func shownIDs(w Write, t *target.URL, entries []harWriteEntry) []string {
	inURL := map[string]bool{}
	p, q, _ := strings.Cut(w.Path, "?")
	for _, seg := range strings.Split(p, "/") {
		v, err := url.PathUnescape(seg)
		if err != nil {
			v = seg
		}
		inURL[v] = true
	}
	for _, kv := range queryPairs(q) {
		inURL[kv[1]] = true
	}
	var answers [][]byte // each answer at the page's path, decoded once
	for _, e := range entries {
		u, err := url.Parse(e.Request.URL)
		if err != nil || u.User != nil || u.EscapedPath() != pathOf(w.PageRead) {
			continue
		}
		if o, err := target.Parse(u.Scheme + "://" + u.Host + "/"); err == nil && o.Origin() == t.Origin() {
			answers = append(answers, recordedAnswer(e))
		}
	}
	var out []string
	for _, id := range bodyIDs(w) {
		if !inURL[id] && !slices.Contains(out, id) && slices.ContainsFunc(answers, func(a []byte) bool { return bytes.Contains(a, []byte(id)) }) {
			out = append(out, id)
		}
	}
	return out
}

// recordedAnswer is a recorded entry's answer body, decoded.
func recordedAnswer(e harWriteEntry) []byte {
	if e.Response.Content.Encoding == "base64" {
		if d, err := base64.StdEncoding.DecodeString(e.Response.Content.Text); err == nil {
			return d
		}
	}
	return []byte(e.Response.Content.Text)
}

// bodyIDs are the ID-like values at ID-named fields (idKey, idValue) of
// w's body: JSON, a form or a multipart form.
func bodyIDs(w Write) []string {
	var out []string
	add := func(k, v string) {
		if idKey(k) {
			if id, ok := idValue(v); ok {
				out = append(out, id)
			}
		}
	}
	if scope, _, ok := idScope(w.Body); ok {
		walkIDKeys(scope, 0, func(_ map[string]any, _ string, v string) { out = append(out, v) })
		return out
	}
	mt, params, _ := mime.ParseMediaType(w.Header.Get("Content-Type"))
	switch mt {
	case "multipart/form-data":
		mr := multipart.NewReader(bytes.NewReader(w.Body), params["boundary"])
		for {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			if part.FileName() == "" {
				if b, err := io.ReadAll(io.LimitReader(part, 129)); err == nil {
					add(part.FormName(), string(b))
				}
			}
		}
	case "application/x-www-form-urlencoded":
		vals, _ := url.ParseQuery(string(w.Body))
		for k, vs := range vals {
			for _, v := range vs {
				add(k, v)
			}
		}
	}
	return out
}

// goneFrom is an ID of Shown that neither of A's two reads of the page
// before this replay holds, or "": the object A's recording acted on is no
// longer on the page that showed it, and no copy was made, so nothing the
// replay does to it could show (issue #119: Porchlet's file delete, whose
// file A's recording deleted; the upload that made it is a multipart
// Server Action whose body the HAR file leaves out). Only when both reads
// got a 2xx: another answer does not show the page.
func (r WriteReplay) goneFrom() string {
	if !r.Read || r.Recreated || !ok2xx(r.Before) || !ok2xx(r.Again) {
		return ""
	}
	for _, id := range r.Shown {
		if !bytes.Contains(r.Before.Body, []byte(id)) && !bytes.Contains(r.Again.Body, []byte(id)) {
			return id
		}
	}
	return ""
}

// pageRead is the page a Server Action posts to, for the state rule: the
// POST's own URL, query included, as Next.js posts to the browser's URL
// (a ?tab= can show another part of the page; the independent review of
// PR #99), when A's recording read that path (with A's headers of the
// first such GET). A page load counts, and so does a Next.js navigation
// (RSC: 1 with no Next-Router-Prefetch), the request a client-side link
// makes for the same page (issue #119: Porchlet's project page is reached
// only by a link); A reads it as a page, without the router's headers. A
// prefetch does not count: it is the route's skeleton and never changes.
func pageRead(w Write, reads []recordedRead) (string, http.Header) {
	var nav http.Header
	for _, rd := range reads {
		if rd.path != pathOf(w.Path) || ActionReason(rd.path) != "" {
			continue
		}
		switch {
		case rd.header.Get("Rsc") == "":
			return pageReadPath(w, rd.path), rd.header
		case nav == nil && navigation(rd.header):
			nav = pageHeader(rd.header)
		}
	}
	if nav != nil {
		return pageReadPath(w, pathOf(w.Path)), nav
	}
	return "", nil
}

// pageReadPath is the POST's own URL, or its path alone when its query
// names an action (ADR 0048).
func pageReadPath(w Write, p string) string {
	if ActionReason(w.Path) == "" {
		return w.Path
	}
	return p
}

// navigation reports whether h is a Next.js client-side navigation's
// request for a page: RSC: 1 and no prefetch header.
func navigation(h http.Header) bool {
	return isRSC(h) && !isPrefetch(h) && h.Get("Next-Router-Segment-Prefetch") == ""
}

// routerHeaders are the Next.js router's request headers, with the
// navigation's Accept: with them a GET gets the page's RSC payload,
// without them its HTML.
var routerHeaders = map[string]bool{"Rsc": true, "Next-Router-State-Tree": true, "Next-Router-Prefetch": true, "Next-Router-Segment-Prefetch": true, "Next-Url": true, "Next-Hmr-Refresh": true, "Accept": true}

// pageHeader is a navigation's headers as a page load's.
func pageHeader(h http.Header) http.Header { return without(h, routerHeaders) }

// echoed reports whether a redirect only goes where the request asked: its
// target is a value of the request's query or form body. Gitea's
// /-/fetch-redirect answers anyone with 303 to its "redirect" field and
// changes nothing (4 false medium findings before this rule, measured
// 2026-11-21, ADR 0049).
func echoed(loc, sent string, body []byte) bool {
	if loc == "" {
		return false
	}
	_, q, _ := strings.Cut(sent, "?")
	for _, raw := range []string{q, string(body)} {
		for _, kv := range queryPairs(raw) {
			v := kv[1]
			if v != "" && (v == loc || strings.HasSuffix(loc, v) && strings.HasPrefix(v, "/")) {
				return true
			}
		}
	}
	return false
}

// toLogin reports whether a redirect leads to a login page
// (webform.LoginPage), or nowhere: a redirect with no Location, or one
// that does not parse, does not show that the write was taken.
func toLogin(loc string) bool {
	_, err := url.Parse(loc)
	return loc == "" || err != nil || webform.LoginPage(loc)
}

// Severity is the replay's tier (ADR 0049 item 1), and false when it is
// not reported: high when the write was accepted and A's read changed
// outside its noise (a PUT, PATCH or DELETE's own URL, a POST's object that
// A's earlier writes prepared, ADR 0054, or a Server Action's page), medium
// for any other accepted replay and for an undetermined one (ADR 0074).
func (r WriteReplay) Severity() (findings.Severity, bool) {
	if r.NotSent != "" {
		return 0, false
	}
	return severityOf(r.judge(), r.read())
}

// refutedBy is why a sent replay that passed the first sign of a write
// taken was refused after SiegeKit tested it further, or "" (ADR 0090): a
// PUT, PATCH or DELETE whose page was the one a GET of its URL gets (the
// method check), or a Server Action's success answer after which A's read
// showed no change (judge: only an unchanged read refuses an action that
// took and whose outcome did not refuse it). A refusal the answer itself
// says is the normal negative, not a candidate; an accepted or
// undetermined replay is reported.
func (r WriteReplay) refutedBy() report.RefuteCause {
	switch {
	case r.NotSent != "" || r.judge() != vRefused:
		return ""
	case r.MethodCheck == methodIgnored:
		return report.RefutedMethodIgnored
	case r.keptByRead():
		return report.RefutedByRead
	case r.FromSpec && r.took():
		return report.RefutedByRead
	case r.Action != "" && r.took() && r.outcomeMatch() != mOther:
		return report.RefutedByRead
	}
	return ""
}

// RecordWriteCandidates records in f each replay of res that SiegeKit
// refuted (refutedBy), at the recorded write's path (ADR 0090), with the
// fingerprint its finding would have had on origin (ADR 0092). Write
// replays have no inconclusive candidates: an undetermined one is a
// check-by-hand finding, and one not tested because its object was gone
// is a gap (Gaps).
func RecordWriteCandidates(f *report.Finish, origin string, res WriteResult) {
	for _, r := range res.Replays {
		if c := r.refutedBy(); c != "" {
			f.Refute(c, r.Path, r.Method+r.op("")+" as "+whoName(r.Who), r.fingerprint(origin))
		}
	}
}

// cRefused reports whether C's replay was refused in a way that says
// something about access: it was sent, got a clear answer (clearAnswer)
// that was not accepted, and carried C's own CSRF token if the write needs
// one (ADR 0051 item 3). A Server Action's undetermined replay is no
// refusal, and neither is a refusal whose answer set a cookie: C's session
// may have changed during the request, such as a refresh that failed and
// logged it out (the owner's sixth review of PR #99).
func (r WriteReplay) cRefused() bool {
	if r.Action != "" && r.SetCookie {
		return false
	}
	return r.NotSent == "" && clearAnswer(r.Answer) && r.judge() == vRefused && (!r.CSRF || r.CSRFSwapped)
}

// tookText says what became of the replay, for a finding's message.
func (r WriteReplay) tookText() string {
	if r.Blocked {
		return "was sent, but its answer was the block page that ended the check, so SiegeKit could not tell whether it took"
	}
	return r.judge().tookText()
}

// undeterminedProof says why an undetermined replay could not be decided,
// from its real cause (fresh review round 3 of PR #99).
func (r WriteReplay) undeterminedProof() string {
	if r.Blocked {
		return "Its answer was replaced by the block page, so SiegeKit could not see what it did: it may have changed account A's data. Check it by hand."
	}
	if r.MethodCheck == methodUnclear {
		var why string
		switch {
		case r.PageReads < 2:
			why = "the GETs that compare it with that page were stopped"
		case !r.pageCompared:
			why = fmt.Sprintf("the two GETs of that page did not both get the same 2xx answer status (the first got %s)", answerText(r.Page))
		case unseen(r.Page, r.Answer, r.pageBasis.noise):
			why = "SiegeKit could not compare the two exactly (a part of the page differs on every read)"
		default:
			why = "nothing proved either way: " + r.pageBasis.noDataText()
		}
		return fmt.Sprintf("The %s got an HTML page, as a GET of its URL does, and %s, so the app may have ignored the method and refused nothing, or taken the write: check it by hand.", r.Method, why)
	}
	if r.FromSpec {
		note := r.readNote()
		if r.read() == readUnchanged {
			note = "did not change,"
		}
		return fmt.Sprintf("This unrecorded OpenAPI request answered with status %d, and account A's read-back %s so SiegeKit could not verify whether it changed data. Check it by hand.", r.Answer.Status, note)
	}
	var what string
	switch r.outcomeMatch() {
	case mPartial:
		what = "this one's answer matches account A's recorded answer only where SiegeKit could not compare it exactly (an ID, a number, a time or a reference to another part of the answer), so it may be the same success or a refusal"
	case mValue:
		what = "this one's redirect or return value differs from account A's recorded one, which may be the replay's own new object or value, or a refusal"
	default:
		what = "this one's answer says nothing about what it did (no redirect and no value, as in account A's recorded answer)"
	}
	seen := "proved nothing either way (" + r.readNote() + ")"
	if r.read() == readUnchanged {
		seen = "showed no change"
	}
	return "A Next.js Server Action answers a refusal with 200 too, and " + what + ", and account A's read of its page " + seen + ": it may have been refused. Check it by hand."
}

func (r WriteReplay) basis() basis {
	return observation{path: r.ReadPath, first: r.Before, control: r.Control, second: r.Again, noise: r.noise, noiseOK: !r.Noisy}.basis()
}

// olderRule is the reads, on paths with no ID, that the older data rule
// (basis) decided for this replay: A's read showing no change, and the
// method check finding the page the same (ADR 0074 card 9).
func (r WriteReplay) olderRule() []string {
	var out []string
	if r.Read && !hasID(r.ReadPath) && r.read() == readUnchanged {
		out = append(out, "GET "+pathOf(r.ReadPath))
	}
	if r.MethodCheck == methodIgnored && r.pageBasis.noID {
		out = append(out, "GET "+pathOf(r.Sent))
	}
	return out
}

// readNote says why A's read of the page proved nothing (readInconclusive).
func (r WriteReplay) readNote() string {
	switch {
	case r.Blocked:
		return "the write's own answer was a block page, which ended the check"
	case r.ReadSkipped:
		return "the page's URL names an action, so account A's read of it is not sent"
	case !r.Read:
		return "the recording has no read of the page the action posts to"
	case r.Noisy || !ok2xx(r.Before):
		return fmt.Sprintf("the two reads before the replay could not be compared (%s, then %s)", answerText(r.Before), answerText(r.Again))
	case !aboutData(r.After):
		return "the read after the replay got no answer about the data (" + answerText(r.After) + ")"
	case compare(r.Before, r.After, r.basis()) == eNone && !unseen(r.Before, r.After, r.noise):
		return r.basis().noDataText() + ", so the read proved nothing either way"
	case compare(r.Before, r.After, r.basis()) == eNone:
		return "the read after the replay showed, in a part of the page that differs between account A's own reads, a value neither of them showed, so SiegeKit could not tell a change from that part's noise"
	case r.Recreated && !r.ReadNamesCopy && (compare(r.Before, r.After, r.basis()) == eSame || compare(r.Before, r.Settle, r.basis()) == eSame):
		return "account A's read is of a page that does not name the copy the replay went to, so no change there says nothing about the copy"
	default:
		return fmt.Sprintf("the read after the replay changed, and the next read got another answer (%s, then %s)", answerText(r.After), answerText(r.Settle))
	}
}

// changedRecorded reports whether the replay was accepted, or undetermined,
// on account A's recorded object, which it may have changed or deleted: a
// later sender meets another state of it.
func (r WriteReplay) changedRecorded() bool {
	return r.NotSent == "" && !r.Recreated && r.judge().changedData() && (r.Method != http.MethodPost || hasID(r.Path))
}

// noLoginChanged reports whether the request with no login, sent first,
// was accepted on A's recorded object of write i: C and B then met another
// state of it, so C's answer there says nothing about C's session or
// access (the owner's fourth review of PR #99).
func (r WriteResult) noLoginChanged(i int) bool {
	for _, rp := range r.Replays {
		if rp.Index == i && rp.Who == AsNoLogin && rp.changedRecorded() {
			return true
		}
	}
	return false
}

// pairs gives, for each write sent both as C and with no login on the same
// state of A's object, C's answer and no login's.
func (r WriteResult) pairs() [][2]Answer {
	c := map[int]Answer{}
	for _, rp := range r.Replays {
		if rp.Who == AsC && rp.NotSent == "" {
			c[rp.Index] = rp.Answer
		}
	}
	var out [][2]Answer
	for _, rp := range r.Replays {
		if a, ok := c[rp.Index]; ok && rp.Who == AsNoLogin && rp.NotSent == "" && !rp.changedRecorded() {
			out = append(out, [2]Answer{a, rp.Answer})
		}
	}
	return out
}

// CWorks reports whether C's session was seen to work in the write
// replay: for one write sent both as C and with no login on the same state
// of A's object, C got an answer a logged-out client does not
// (seenLoggedIn, ADR 0051 item 4).
func (r WriteResult) CWorks() bool {
	if !r.CTested {
		return false
	}
	if r.CWorkedElsewhere {
		return true
	}
	for _, p := range r.pairs() {
		if seenLoggedIn(p[0], p[1]) {
			return true
		}
	}
	return false
}

// cCompared reports whether any write was sent both as C and with no
// login on the same state of A's object, so that CWorks had a pair to
// compare.
func (r WriteResult) cCompared() bool { return len(r.pairs()) > 0 }

// cNote says why C's session was not seen to work: no write was sent both
// as C and with no login, or every pair got the same status (issue #95).
func (r WriteResult) cNote() string {
	if !r.cCompared() {
		for _, rp := range r.Replays {
			if rp.Who == AsC && rp.NotSent == "" && r.noLoginChanged(rp.Index) {
				return "account C was not compared with a request with no login: on every write sent both ways, the request with no login, sent first, was accepted on account A's recorded object and C met another state of it"
			}
		}
		return "account C was not compared with a request with no login: no write was sent both ways"
	}
	return "account C got the same status as a request with no login on every write sent both ways, so its session may have expired (check " + SessionEnvC + ")"
}

// WriteFindings turns the accepted replays into findings at the recorded
// write's URL, without the query. With account C (ADR 0051), C's accepted
// replay is reported as B's is; B's accepted replay is low when C's was
// refused, and folded into C's finding when C's was accepted too.
func WriteFindings(origin string, res WriteResult) []findings.Finding {
	var out []findings.Finding
	cWorks := res.CWorks()
	byC := map[int]WriteReplay{}
	for _, r := range res.Replays {
		if r.Who == AsC {
			byC[r.Index] = r
		}
	}
	for _, r := range res.Replays {
		sev, ok := r.Severity()
		if !ok {
			continue
		}
		rc, hasC := byC[r.Index]
		_, cOK := rc.Severity()
		alsoB, bAccepted := "", false
		switch {
		case r.Who == AsB && hasC && cOK && !(rc.judge() == vUndetermined && sev > mustSev(rc)):
			continue // folded into C's finding below
		case r.Who == AsC:
			for _, rb := range res.Replays {
				if rb.Who == AsB && rb.Index == r.Index {
					if bSev, bOK := rb.Severity(); bOK && !(r.judge() == vUndetermined && bSev > sev) {
						alsoB, bAccepted = " Account B's replay "+rb.tookText()+" as well.", rb.judge() == vAccepted
						if bSev > sev && r.judge() == vAccepted { // B's proof lifts only a C replay that was accepted
							// B's replay showed the change; C's did not.
							sev, r = bSev, rb
							alsoB = " Account B's replay was accepted too, and the proof below is from B's replay; account C's replay " + rc.tookText() + ", but SiegeKit could not see A's data change after it."
						}
					}
				}
			}
		}
		pathOnly, _, _ := strings.Cut(r.Path, "?")
		label := r.op(pathOnly)
		// Each operation is its own finding: every Server Action of a page
		// posts to the page's URL (issue #95).
		f := findings.Finding{Severity: sev, Location: findings.Location{URI: origin + pathOnly}, Family: Family, Variant: actionVariant(r.Write),
			Answers: answered(r.Answer, r.Before, r.Again, r.After, r.Settle)}
		readOf := "the same URL"
		switch {
		case r.Parent != "" && r.ReadPath == r.Parent && !r.FromSpec:
			readOf = pathOf(r.ReadPath) + ", which A's earlier recorded writes prepared"
		case pathOf(r.ReadPath) != pathOf(r.Sent):
			readOf = pathOf(r.ReadPath)
		}
		proof := fmt.Sprintf("Account A read %s twice before the replay and twice after: it changed (status %d, %d bytes before; status %d, %d bytes after), outside any part that differed between the two reads before, and the second read after showed the same.", readOf, r.Before.Status, len(r.Before.Body), r.After.Status, len(r.After.Body))
		took := r.tookText()
		switch {
		case r.judge() == vUndetermined:
			proof = r.undeterminedProof()
		case sev != findings.High:
			proof = "SiegeKit could not see account A's data change (only a write whose URL or object A can read is checked, and a value that differs between A's two reads before shows nothing), and some apps allow this by design, such as a comment on a public item: check it by hand."
		}
		how := "recorded as account A and sent"
		if r.FromSpec {
			how = "from the OpenAPI spec (not in the recording) and sent"
		} else if r.Tried {
			how = "not in the recording but tried by SiegeKit on an object account A read or made, sent"
		}
		obj := "account A's recorded object"
		if r.Recreated {
			obj = "a copy of account A's object that SiegeKit made first with A's recorded create"
		}
		cwe := cweFor(r.Who == AsNoLogin, r.Path)
		// An undetermined replay proved nothing either way: its finding
		// says what may be, not what likely is (issue #119). B's accepted
		// replay, folded in, shows another account can; whether any
		// logged-in account can still rests on C's.
		likely, title, noLoginTitle := "can likely", "Another account can change this data", "Data can be changed with no login"
		if r.judge() == vUndetermined {
			likely, title, noLoginTitle = "may be able to", "Another account may be able to change this data", "Data may be changeable with no login"
			if bAccepted {
				title = "Another account can change this data"
			}
		}
		switch {
		case alsoB != "" || r.Who == AsC:
			f.RuleID, f.Title, f.CWEs = "cross-account-write", title, []string{cwe}
			f.Message = fmt.Sprintf("%s %s, %s as account C (%s, an account outside every space account A shares) on %s, %s (status %d). Any logged-in account %s change or delete account A's data: broken access control (OWASP API1 and API5).%s %s", r.Method, label, how, SessionEnvC, obj, rc.tookText(), rc.Answer.Status, likely, alsoB, proof)
		case r.Who == AsB && res.CTested && cWorks && hasC && rc.cRefused() && !res.noLoginChanged(r.Index):
			f.Severity, f.RuleID, f.Title, f.CWEs = findings.Low, "b-only-write", "Only account B can change this data", []string{cwe}
			f.Message = fmt.Sprintf("%s %s, %s as account B on %s, %s (status %d), while account C (%s, an account outside every space account A shares) was refused (status %d). B has access C lacks: expected if B is a member of a space A shares with it, such as a group, team, project or conversation; a flaw if B should not have it, such as a role or group the app trusts wrongly. Check it by hand. %s", r.Method, label, how, obj, took, r.Answer.Status, SessionEnvC, rc.Answer.Status, proof)
		case r.Who == AsB:
			note := ""
			if res.CTested {
				switch {
				case !cWorks:
					note = " Account C was not compared: " + res.cNote() + "."
				case !hasC:
					note = " Account C was not compared: this write was not sent as account C."
				case rc.NotSent != "":
					note = " Account C was not compared: " + rc.NotSent + "."
				case res.noLoginChanged(r.Index):
					note = " Account C was not compared: the request with no login, sent first, was accepted on account A's recorded object, so account C met another state of it."
				case rc.CSRF && !rc.CSRFSwapped:
					note = " Account C was not compared: no page gave account C its own CSRF token, so its refusal says nothing about access control."
				case rc.judge() == vUndetermined:
					note = " Account C's replay is reported on its own: it got a success answer that SiegeKit could not tell from a refusal."
				case rc.Action != "" && rc.SetCookie:
					note = " Account C was not compared: its answer set a cookie, so its session may have changed during the request (such as a refresh that logged it out) and its refusal says nothing about access control."
				default:
					note = fmt.Sprintf(" Account C was not compared: its replay got no clear answer (%s).", answerText(rc.Answer))
				}
			}
			f.RuleID, f.Title, f.CWEs = "cross-account-write", title, []string{cwe}
			f.Message = fmt.Sprintf("%s %s, %s as account B on %s, %s (status %d). Account B %s change or delete account A's data: broken access control (OWASP API1 and API5). %s%s", r.Method, label, how, obj, took, r.Answer.Status, likely, proof, note)
		default:
			f.RuleID, f.Title, f.CWEs = "no-login-write", noLoginTitle, []string{cwe}
			f.Message = fmt.Sprintf("%s %s, %s with no login on %s, %s (status %d). Anyone may be able to change this data: missing authentication (OWASP API2). %s", r.Method, label, how, obj, took, r.Answer.Status, proof)
		}
		// The verdict follows the proof above (ADR 0089): only A's read
		// that changed and stayed changed decides a write.
		switch {
		case f.RuleID == "b-only-write":
			f.ByHand(findings.MaybeByDesign, stepBOnly)
		case r.judge() == vUndetermined || sev != findings.High:
			f.ByHand(findings.OutcomeUnseen, "Sign in as account A, open the object this write names, make the same request as the other account or with no login, and check whether A's data changed.")
		default:
			f.Verdict = findings.Confirmed
		}
		out = append(out, f)
	}
	for i := range out {
		out[i].Sources = []findings.Source{{Plugin: WriteID, RuleID: out[i].RuleID}}
		out[i].ComputeFingerprint()
	}
	return out
}

// fingerprint is the fingerprint r's finding has, or would have had: a
// refuted or untested replay carries it, so a run comparison tells it from
// a fixed one (ADR 0092). The rules of one sender share it (the key holds
// the weakness, not the rule).
func (r WriteReplay) fingerprint(origin string) string {
	return findings.FingerprintAt(origin+pathOf(r.Path), cweFor(r.Who == AsNoLogin, r.Path), actionVariant(r.Write))
}

// replayOf is the sent replay of write i as who, or nil.
func (r WriteResult) replayOf(who string, i int) *WriteReplay {
	for k := range r.Replays {
		if rp := &r.Replays[k]; rp.Who == who && rp.Index == i && rp.NotSent == "" {
			return rp
		}
	}
	return nil
}

// WriteSummary says in one line what was replayed and what may have
// changed, so the person knows what to reset (ADR 0049 item 6).
func (r WriteResult) WriteSummary(w *Writes) string {
	var high, medium, low, sent int
	for _, f := range WriteFindings("", r) {
		switch f.Severity {
		case findings.High:
			high++
		case findings.Medium:
			medium++
		case findings.Low:
			low++
		}
	}
	var acceptedOps, undeterminedOps, recreatedAt, notSent, notSentUndetermined, recreateFailed, gone []string
	goneN := 0
	for _, rp := range r.Replays {
		if rp.NotSent != "" {
			op := rp.Method + " " + rp.op(pathOf(rp.Path))
			if rp.Gone {
				goneN++
				gone = appendOnce(gone, op)
				continue
			}
			if c := r.replayOf(AsC, rp.Index); c != nil && c.judge() == vUndetermined {
				notSentUndetermined = appendOnce(notSentUndetermined, op)
			} else {
				notSent = appendOnce(notSent, op)
			}
			continue
		}
		sent++
		label := fmt.Sprintf("%s as %s", Write{Method: rp.Method, Path: pathOf(rp.Sent), GraphQL: rp.GraphQL, RPC: rp.RPC, Action: rp.Action}.Label(), whoName(rp.Who))
		switch rp.judge() {
		case vAccepted:
			acceptedOps = appendOnce(acceptedOps, label)
		case vUndetermined:
			undeterminedOps = appendOnce(undeterminedOps, label)
		case vRefused:
		}
		if rp.Recreated && rp.Create != nil {
			recreatedAt = appendOnce(recreatedAt, "POST "+pathOf(rp.Create.Path))
		}
		if rp.RecreateFailed {
			recreateFailed = appendOnce(recreateFailed, rp.Method+" "+pathOf(rp.Path))
		}
	}
	var who string
	switch {
	case r.BTested && r.CTested:
		who = "as account C, as account B and with no login"
	case r.CTested:
		who = "as account C and with no login (" + SessionEnv + " not set: account B is not tested)"
	case r.BTested:
		who = "as account B and with no login (" + SessionEnvC + " not set: account C is not tested)"
	default:
		who = "with no login (" + SessionEnv + " and " + SessionEnvC + " not set: accounts B and C are not tested)"
	}
	recorded, tried, fromSpec := uniqueWrites(r.Replays)
	more := ""
	if tried > 0 {
		more = fmt.Sprintf(" and %d not in it (PUT, PATCH or DELETE on objects account A read or made)", tried)
	}
	if fromSpec > 0 {
		more += fmt.Sprintf(" and %d from the OpenAPI spec", fromSpec)
	}
	s := fmt.Sprintf("replayed %d write(s) from the HAR file%s %s (%d replay(s)): %d high, %d medium", recorded, more, who, sent, high, medium)
	if r.CTested {
		s += fmt.Sprintf(", %d low (accepted for account B only)", low)
	}
	if len(acceptedOps) > 0 {
		s += fmt.Sprintf("; %d accepted and may have changed data: %s", len(acceptedOps), strings.Join(acceptedOps, ", "))
	} else {
		s += "; none was accepted"
	}
	if len(undeterminedOps) > 0 {
		// Undetermined replays may have changed data too: the person resets
		// what they touched as well (ADR 0049 item 6).
		s += fmt.Sprintf("; %d got a success answer that SiegeKit could not tell from a refusal and may have changed data: %s", len(undeterminedOps), strings.Join(undeterminedOps, ", "))
	}
	if r.Recreated > 0 {
		s += fmt.Sprintf("; %d object(s) made for account A", r.Recreated)
		if len(recreatedAt) > 0 {
			s += " with " + strings.Join(recreatedAt, ", ")
		}
		if r.CleanedUp > 0 {
			s += fmt.Sprintf(", %d of them deleted again by A", r.CleanedUp)
		}
	}
	if r.StepsSent > 0 {
		s += fmt.Sprintf("; %d of account A's earlier recorded writes sent again first, to prepare the object of a later one", r.StepsSent)
	}
	var notes []string
	var older []string
	for _, rp := range r.Replays {
		if rp.NotSent == "" {
			for _, p := range rp.olderRule() {
				older = appendOnce(older, p)
			}
		}
	}
	if len(older) > 0 {
		notes = append(notes, olderRuleNote("the reads that showed no change after a write", older))
	}
	if len(recreateFailed) > 0 {
		notes = append(notes, "A's create gave no new ID for "+strings.Join(recreateFailed, ", ")+", so A's recorded object was used")
	}
	if len(r.PlainCreates) > 0 {
		notes = append(notes, "not sent as "+accountsName(r)+" because they make a new object that names no ID or login: "+strings.Join(r.PlainCreates, ", "))
	}
	if goneN > 0 {
		notes = append(notes, fmt.Sprintf("%d replay(s) not tested, because account A's page no longer shows the object they name (A's recording changed or deleted it, and SiegeKit could not make a copy), listed under the gaps: %s", goneN, strings.Join(gone, ", ")))
	}
	if len(notSent) > 0 {
		// Only B can be left out for another sender's replay: no login
		// goes first and C second.
		notes = append(notes, "not sent as account B, because account C's replay was accepted on A's recorded object: "+strings.Join(notSent, ", "))
	}
	if len(notSentUndetermined) > 0 {
		notes = append(notes, "not sent as account B, because account C's replay got a success answer that SiegeKit could not tell from a refusal, on A's recorded object, which it may have changed: "+strings.Join(notSentUndetermined, ", "))
	}
	if r.CTested && !r.CWorks() && slices.ContainsFunc(r.Replays, func(rp WriteReplay) bool { return rp.Who == AsC && rp.NotSent == "" }) {
		notes = append(notes, r.cNote()+"; no finding of account B's was lowered")
	}
	if w != nil {
		if w.Lockout > 0 {
			notes = append(notes, fmt.Sprintf("%d not replayed because they could log in, log out or lock an account out: %s", w.Lockout, strings.Join(w.LockoutPaths, ", ")))
		}
		for _, x := range []struct {
			n    int
			what string
		}{{w.NoBody, "with form fields but no body text in the HAR file"}, {w.GraphQLReads, "GraphQL queries or subscriptions (reads)"}, {w.RPCReads, "method calls sent as POST whose method name reads"}, {w.ReadPOSTs, "POSTs whose path ends in a read word"}, {w.Transport, "SockJS or Socket.IO polling requests (a socket session's messages)"}, {w.Duplicate, "duplicates"}, {w.OverLimit, fmt.Sprintf("over the %d-write limit", MaxWrites)}, {w.TriesOverLimit, fmt.Sprintf("tries on A's objects over the %d-try limit", MaxTries)}, {w.SpecOverLimit, fmt.Sprintf("writes from the OpenAPI spec over the %d-spec-write limit", MaxSpecWrites)}, {w.FlowsOverLimit, fmt.Sprintf("multi-step workflow checks over the %d-flow limit", MaxFlows)}} {
			if x.n > 0 {
				notes = append(notes, fmt.Sprintf("%d %s not replayed", x.n, x.what))
			}
		}
		if len(w.ReadNames) > 0 {
			notes = append(notes, "reads sent as POST include "+strings.Join(w.ReadNames, ", "))
		}
	}
	swapped, stale := csrfWrites(r.Replays)
	if swapped > 0 {
		notes = append(notes, fmt.Sprintf("%d write(s) were sent with the sender's own CSRF token, taken from a page", swapped))
	}
	if stale > 0 {
		notes = append(notes, fmt.Sprintf("%d write(s) were sent with account A's CSRF token because no page gave the sender one, so a refusal of them says nothing about access control", stale))
	}
	if len(notes) == 0 {
		return s
	}
	return s + "; " + strings.Join(notes, "; ")
}

// csrfWrites counts the CSRF-carrying writes sent with the sender's own
// token (swapped) and those sent with A's because no token was found.
func csrfWrites(rs []WriteReplay) (swapped, stale int) {
	sw, st := map[string]bool{}, map[string]bool{}
	for _, r := range rs {
		if !r.CSRF || r.NotSent != "" {
			continue
		}
		k := r.Method + " " + r.Path + " " + string(r.Body)
		if r.CSRFSwapped {
			sw[k] = true
		} else {
			st[k] = true
		}
	}
	return len(sw), len(st)
}

// accountsName names the accounts besides A that the write replay used.
func accountsName(r WriteResult) string {
	switch {
	case r.BTested && r.CTested:
		return "accounts B and C"
	case r.CTested:
		return "account C"
	}
	return "account B"
}

func whoName(who string) string {
	switch who {
	case AsB:
		return "account B"
	case AsC:
		return "account C"
	}
	return "no login"
}

func pathOf(p string) string {
	s, _, _ := strings.Cut(p, "?")
	return s
}

func appendOnce(list []string, s string) []string {
	if containsString(list, s) {
		return list
	}
	return append(list, s)
}

func uniqueWrites(rs []WriteReplay) (recorded, tried, fromSpec int) {
	m := map[string]bool{}
	for _, r := range rs {
		k := r.Method + " " + r.Path + " " + string(r.Body)
		if m[k] {
			continue
		}
		m[k] = true
		switch {
		case r.FromSpec:
			fromSpec++
		case r.Tried:
			tried++
		default:
			recorded++
		}
	}
	return recorded, tried, fromSpec
}

// csrfValue returns A's recorded CSRF token: a CSRF-named header's value,
// or a CSRF-named form, multipart or JSON field's value.
func csrfValue(w Write) string {
	// Names in sorted order: a map's order changes each run, and a write
	// can hold two CSRF-named values.
	for _, k := range slices.Sorted(maps.Keys(w.Header)) {
		if vs := w.Header[k]; csrfName(k) && len(vs) > 0 && vs[0] != "" {
			return vs[0]
		}
	}
	if m := reMultipartCSRF.FindSubmatch(w.Body); m != nil {
		return string(m[1])
	}
	var v map[string]any
	if json.Unmarshal(w.Body, &v) == nil {
		for _, k := range slices.Sorted(maps.Keys(v)) {
			if s, ok := v[k].(string); ok && csrfName(k) && s != "" {
				return s
			}
		}
		return ""
	}
	for _, kv := range queryPairs(string(w.Body)) {
		if csrfName(kv[0]) && kv[1] != "" {
			return kv[1]
		}
	}
	return ""
}

var (
	reMultipartCSRF = regexp.MustCompile(`(?i)name="[^"]*csrf[^"]*"\r?\n\r?\n([^\r\n]+)`)
	reMetaCSRF      = regexp.MustCompile(`(?i)<meta[^>]+name="[^"]*csrf[^"]*"[^>]+content="([^"]+)"`)
	reScriptCSRF    = regexp.MustCompile(`(?i)csrf_?token["']?\s*[:=]\s*["']([^"']{8,})["']`)
	reInputCSRF     = regexp.MustCompile(`(?i)<input[^>]+name="[^"]*(?:csrf|authenticity_token|requestverificationtoken)[^"]*"[^>]+value="([^"]+)"`)
)

// pageCSRF returns the CSRF token a page gives its viewer (a meta tag or a
// hidden field, else a CSRF-named cookie) and the cookies it sets.
func pageCSRF(a Answer, h http.Header) (string, []*http.Cookie) {
	var cookies []*http.Cookie
	if h != nil {
		cookies = (&http.Response{Header: h}).Cookies()
	}
	if m := reMetaCSRF.FindSubmatch(a.Body); m != nil {
		return string(m[1]), cookies
	}
	if m := reInputCSRF.FindSubmatch(a.Body); m != nil {
		return string(m[1]), cookies
	}
	if m := reScriptCSRF.FindSubmatch(a.Body); m != nil {
		return string(m[1]), cookies
	}
	for _, c := range cookies {
		if csrfName(c.Name) && c.Value != "" {
			return c.Value, cookies
		}
	}
	return "", cookies
}

// mergeCookies sets the new cookies in a Cookie header, replacing those of
// the same name.
func mergeCookies(header string, set []*http.Cookie) string {
	var out []string
	names := map[string]bool{}
	for _, c := range set {
		names[c.Name] = true
	}
	for _, part := range strings.Split(header, ";") {
		name, _, _ := strings.Cut(strings.TrimSpace(part), "=")
		if name != "" && !names[name] {
			out = append(out, strings.TrimSpace(part))
		}
	}
	for _, c := range set {
		if c.MaxAge >= 0 && c.Value != "" {
			out = append(out, c.Name+"="+c.Value)
		}
	}
	return strings.Join(out, "; ")
}

// graphQLOp reads a GraphQL-over-HTTP request body: a JSON object, or a
// batch of them, with a "query" string. kind is "mutation" when the
// operation it runs (operationName, else the first one) is a mutation,
// else "query" or "subscription"; name is the mutation's name, or its
// first fields when it has none (Wiki.js sends anonymous mutations such as
// "pages.update"); fields are every operation's first fields, for the
// never-replayed list. A body without query text, such as a persisted
// query sent by its hash, is not recognised (ok false) and stays a write.
func graphQLOp(body []byte) (kind, name string, fields []string, ok bool) {
	var one map[string]any
	if json.Unmarshal(body, &one) == nil {
		return graphQLDoc(one)
	}
	var batch []map[string]any
	if json.Unmarshal(body, &batch) != nil || len(batch) == 0 {
		return "", "", nil, false
	}
	kind = "query"
	for _, b := range batch {
		k, n, f, isGQL := graphQLDoc(b)
		if !isGQL {
			return "", "", nil, false
		}
		fields = append(fields, f...)
		if k == "mutation" && kind != "mutation" {
			kind, name = k, n
		}
	}
	return kind, name, fields, true
}

var (
	reGraphQLFragment = regexp.MustCompile(`\bfragment[\s,]+[_A-Za-z][_0-9A-Za-z]*[\s,]+on\b`)
	reGraphQLOp       = regexp.MustCompile(`(?:^|[\s,}])(query|mutation|subscription)\b\s*([_A-Za-z][_0-9A-Za-z]*)?`)
	reGraphQLName     = regexp.MustCompile(`^\s*([_A-Za-z][_0-9A-Za-z]*)(?:\s*:\s*([_A-Za-z][_0-9A-Za-z]*))?`)
)

// sanitizeGraphQLDoc blanks GraphQL string literals ("..." and """..."""),
// strips #... comments, and masks "fragment <name> on" declarations so
// operations inside strings, comments, or fragment names do not misclassify.
func sanitizeGraphQLDoc(q string) string {
	b := []byte(q)
	for i := 0; i < len(b); {
		switch {
		case i+2 < len(b) && b[i] == '"' && b[i+1] == '"' && b[i+2] == '"':
			b[i], b[i+1], b[i+2] = ' ', ' ', ' '
			i += 3
			for i < len(b) {
				if i+3 < len(b) && b[i] == '\\' && b[i+1] == '"' && b[i+2] == '"' && b[i+3] == '"' {
					b[i], b[i+1], b[i+2], b[i+3] = ' ', ' ', ' ', ' '
					i += 4
					continue
				}
				if i+2 < len(b) && b[i] == '"' && b[i+1] == '"' && b[i+2] == '"' {
					b[i], b[i+1], b[i+2] = ' ', ' ', ' '
					i += 3
					break
				}
				if b[i] != '\n' && b[i] != '\r' {
					b[i] = ' '
				}
				i++
			}
		case b[i] == '"':
			b[i] = ' '
			i++
			for i < len(b) {
				if b[i] == '\n' || b[i] == '\r' {
					break
				}
				if b[i] == '\\' {
					b[i] = ' '
					i++
					if i < len(b) && b[i] != '\n' && b[i] != '\r' {
						b[i] = ' '
						i++
					}
					continue
				}
				ch := b[i]
				b[i] = ' '
				i++
				if ch == '"' {
					break
				}
			}
		case b[i] == '#':
			for i < len(b) && b[i] != '\n' {
				b[i] = ' '
				i++
			}
		default:
			i++
		}
	}
	return reGraphQLFragment.ReplaceAllStringFunc(string(b), func(m string) string {
		return strings.Repeat(" ", len(m))
	})
}

func graphQLNamedDoc(m map[string]any) (kind, opName string, fields []string, ok bool) {
	q, isString := m["query"].(string)
	if !isString || strings.TrimSpace(q) == "" {
		return "", "", nil, false
	}
	q = sanitizeGraphQLDoc(q)
	if strings.TrimSpace(q) == "" {
		return "", "", nil, false
	}
	want, _ := m["operationName"].(string)
	ops := reGraphQLOp.FindAllStringSubmatchIndex(q, -1)
	if len(ops) == 0 {
		if strings.HasPrefix(strings.TrimSpace(q), "{") {
			fields = firstFields(q)
			opName = strings.Join(fields, ".")
			return "query", opName, fields, true
		}
		return "", "", nil, false
	}
	op := ops[0]
	for _, o := range ops {
		if want != "" && o[4] >= 0 && q[o[4]:o[5]] == want {
			op = o
			break
		}
	}
	kind = q[op[2]:op[3]]
	fields = firstFields(q[op[1]:])
	switch {
	case op[4] >= 0:
		opName = q[op[4]:op[5]]
	case want != "":
		opName = want
	case len(fields) > 0:
		opName = strings.Join(fields, ".")
	default:
		opName = kind
	}
	return kind, opName, fields, true
}

func graphQLDoc(m map[string]any) (kind, name string, fields []string, ok bool) {
	kind, opName, fields, ok := graphQLNamedDoc(m)
	if !ok || kind != "mutation" {
		return kind, "", fields, ok
	}
	return kind, opName, fields, true
}

// firstFields reads an operation's selection set from its start (after
// the operation's name): the first field, and, when that field takes no
// arguments and has a selection set of its own, the first field inside it
// (a namespace such as Wiki.js's "pages" { "update" }). A first field with
// arguments is the operation itself, and what it selects is its answer
// ("deletePaste(id: 1) { result }" gives "deletePaste"). Aliases give the
// field's own name.
func firstFields(q string) []string {
	i := 0
	skipParens := func() bool {
		for i < len(q) && (q[i] == ' ' || q[i] == '\n' || q[i] == '\t' || q[i] == '\r' || q[i] == ',') {
			i++
		}
		if i >= len(q) || q[i] != '(' {
			return false
		}
		{
			depth := 0
			for ; i < len(q); i++ {
				if q[i] == '(' {
					depth++
				} else if q[i] == ')' {
					depth--
					if depth == 0 {
						i++
						break
					}
				}
			}
		}
		return true
	}
	skipParens() // variable definitions
	var out []string
	for len(out) < 2 {
		j := strings.IndexByte(q[i:], '{')
		if j < 0 || strings.TrimSpace(q[i:i+j]) != "" && len(out) > 0 {
			break
		}
		i += j + 1
		mm := reGraphQLName.FindStringSubmatch(q[i:])
		if mm == nil {
			break
		}
		f := mm[1]
		if mm[2] != "" {
			f = mm[2]
		}
		out = append(out, f)
		i += len(mm[0])
		if skipParens() {
			break
		}
	}
	return out
}

// graphQLRefused reports whether a 2xx GraphQL answer refused the
// operation. GraphQL over HTTP answers errors with 200, and apps report
// refusals in two ways: an "errors" list with no data (no value other than
// null and __typename anywhere in "data"), or a result in the data
// itself: a "succeeded" or "success" field that is false (Wiki.js 2:
// "responseResult": {"succeeded": false}, measured 2026-11-21) or a
// non-empty "userErrors" or "errors" list (Shopify's and Saleor's
// documented style; not measured).
func graphQLRefused(body []byte) bool {
	var batch []json.RawMessage
	if json.Unmarshal(body, &batch) == nil && len(batch) > 0 {
		for _, b := range batch {
			if !graphQLRefused(b) {
				return false
			}
		}
		return true
	}
	var a struct {
		Data   any               `json:"data"`
		Errors []json.RawMessage `json:"errors"`
	}
	if json.Unmarshal(body, &a) != nil {
		return false
	}
	if len(a.Errors) > 0 && !hasValue(a.Data, 0) {
		return true
	}
	return payloadRefused(a.Data, 0)
}

// hasValue reports whether v holds a value other than null and
// __typename.
func hasValue(v any, depth int) bool {
	if depth > 16 {
		return true
	}
	switch x := v.(type) {
	case nil:
		return false
	case map[string]any:
		for k, e := range x {
			if k != "__typename" && hasValue(e, depth+1) {
				return true
			}
		}
		return false
	case []any:
		for _, e := range x {
			if hasValue(e, depth+1) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

// payloadRefused finds a refusal reported inside the data.
func payloadRefused(v any, depth int) bool {
	if depth > 16 {
		return false
	}
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			switch strings.ToLower(k) {
			case "succeeded", "success":
				if b, isBool := e.(bool); isBool && !b {
					return true
				}
			case "usererrors", "errors":
				if l, isList := e.([]any); isList && len(l) > 0 {
					return true
				}
			}
			if payloadRefused(e, depth+1) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if payloadRefused(e, depth+1) {
				return true
			}
		}
	}
	return false
}

// actionVariant tells apart the Server Actions of one page in a finding's
// key (ADR 0074 item 7) by the names of the form fields they send, not by
// their ID: Next.js makes new IDs on every clean build and at least every
// 14 days (data-security.md in Next.js 16.4.6, measured), so a key with the
// ID would show every Server Action finding as fixed and new after a
// rebuild. Fields that carry an action's ID ($ACTION_...) are left out.
// Actions that send the same fields, or no form, share a finding.
func actionVariant(w Write) string {
	if w.Action == "" {
		return ""
	}
	var names []string
	mt, params, _ := mime.ParseMediaType(w.Header.Get("Content-Type"))
	switch mt {
	case "multipart/form-data":
		mr := multipart.NewReader(bytes.NewReader(w.Body), params["boundary"])
		for {
			p, err := mr.NextPart()
			if err != nil {
				break
			}
			names = append(names, p.FormName())
			_, _ = io.Copy(io.Discard, p)
		}
	case "application/x-www-form-urlencoded":
		vals, _ := url.ParseQuery(string(w.Body))
		for k := range vals {
			names = append(names, k)
		}
	}
	names = slices.DeleteFunc(names, func(n string) bool { return n == "" || strings.Contains(n, "$ACTION_") })
	slices.Sort(names)
	names = slices.Compact(names)
	if len(names) == 0 {
		return "Server Action"
	}
	return "Server Action form " + strings.Join(names, ",")
}

// outcome is what a Next.js action handler says it did: its status, where
// it redirected (path and query with ID-shaped parts as :id), the action's
// return value (IDs as :id), and whether it answered an error.
type outcome struct {
	status          errkind.Status
	redirect, value string
	err             bool
	// raw is the redirect and value as answered, before placeholders;
	// refs: the value holds a reference to another row of the answer.
	raw  string
	refs bool
}

// empty: the outcome says nothing about what the action did (no redirect,
// no error and no value), as for an action that returns nothing.
func (o outcome) empty() bool {
	return o.redirect == "" && !o.err && (o.value == "" || o.value == `"$undefined"` || o.value == "null")
}

// actionOutcome reads a Server Action's answer: its status, its
// x-action-redirect header ("URL;type") and its flight rows, whose row 0
// names the row of the action's return value ("a": "$@<row>"), an E row
// there being an error. ok is false when the answer cannot be read so.
func actionOutcome(status errkind.Status, redirect string, body []byte) (outcome, bool) {
	o := outcome{status: status, raw: redirect + "\n"}
	if redirect != "" {
		u, typ, _ := strings.Cut(redirect, ";")
		pu, err := url.Parse(u)
		if err != nil {
			return o, false
		}
		segs := strings.Split(pu.Path, "/")
		for i, sg := range segs {
			if isID(sg) {
				segs[i] = ":id"
			}
		}
		q := pu.Query()
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		var qs []string
		for _, k := range keys {
			for _, v := range q[k] {
				if isID(v) {
					v = ":id"
				}
				qs = append(qs, k+"="+v)
			}
		}
		o.redirect = strings.Join(segs, "/") + "?" + strings.Join(qs, "&") + ";" + typ
	}
	rows := map[string]string{}
	for _, ln := range strings.Split(string(body), "\n") {
		if id, rest, ok := strings.Cut(ln, ":"); ok {
			rows[id] = rest
		}
	}
	var head map[string]any
	if r0, ok := rows["0"]; ok && json.Unmarshal([]byte(r0), &head) != nil && o.redirect == "" {
		return o, false
	}
	// An error counts only in the value slot: an E row elsewhere is a
	// streamed part of the page, not the action's answer.
	a, _ := head["a"].(string)
	if !strings.HasPrefix(a, "$@") {
		return o, true
	}
	val := rows[strings.TrimPrefix(a, "$@")]
	if strings.HasPrefix(val, "E{") {
		o.err = true
		return o, true
	}
	if o.redirect == "" {
		var v any
		if json.Unmarshal([]byte(val), &v) != nil {
			return o, false
		}
		o.raw += val
		b, _ := json.Marshal(normValue(v, &o.refs))
		o.value = string(b)
	}
	return o, true
}

// normValue puts a placeholder for every part of a value that differs
// from call to call even when the action did the same thing: :id for an
// ID-shaped string (the replay's own new object), :time for a timestamp,
// :n for a non-zero number (a counter or a new row's number), also one
// written as text, and :ref, setting *refs, for a reference to another row
// of a React flight answer ("$2", "$@3"; React moves a string of 1,024 or
// more characters to its own row so) or another value React encodes ("$D"
// a Date, "$n" a BigInt). "$$" is a literal dollar, "$undefined" nothing.
// Zero stays as it is: an action that refuses quietly often says so with a
// zero count ({updated: 0}) where A's call changed one row. A value equal
// to A's only after placeholders is never proof on its own (ADR 0074 card
// 7): A's read decides.
func normValue(v any, refs *bool) any {
	switch x := v.(type) {
	case float64:
		if x != 0 {
			return ":n"
		}
	case string:
		if refs != nil && strings.HasPrefix(x, "$") && !strings.HasPrefix(x, "$$") && x != "$undefined" {
			*refs = true
			return ":ref"
		}
		if reNumText.MatchString(x) { // a number written as text takes the number rule
			if strings.Trim(x, "0") == "" {
				return v
			}
			return ":n"
		}
		if isID(x) {
			return ":id"
		}
		if reTime.MatchString(x) {
			return ":time"
		}
	case []any:
		for i := range x {
			x[i] = normValue(x[i], refs)
		}
	case map[string]any:
		for k := range x {
			x[k] = normValue(x[k], refs)
		}
	}
	return v
}

// reTime matches an ISO 8601 date and time, as JavaScript's
// Date.toISOString and most JSON encoders write one.
var reTime = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?$`)

// reNumText matches a number written as text.
var reNumText = regexp.MustCompile(`^[0-9]+$`)

// mustSev is a reported replay's severity.
func mustSev(r WriteReplay) findings.Severity { sev, _ := r.Severity(); return sev }
