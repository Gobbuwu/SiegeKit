package authz

// Write replay (ADR 0049, ARTEX item 2). The access-control-write check
// replays the POST, PUT, PATCH and DELETE requests of a HAR file recorded
// as account A, as account B and with no login, on local targets only.
// Before each replay it makes a fresh object of A's by sending A's
// recorded create again, so the replay changes that copy and not the one
// A recorded. A replay that answers 2xx is reported: high when it was a
// PUT, PATCH or DELETE and A's own read of the same URL changed, medium
// otherwise. It changes data in the app for real.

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
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/target"
	"github.com/Gobbuwu/SiegeKit/internal/webform"
)

// WriteID, WriteName and Family describe the check in plans and reports.
const (
	WriteID   = "access-control-write"
	WriteName = "Write access between accounts"
)

// MaxWrites is how many recorded writes are replayed (ADR 0049 item 5).
// With account B and no login, each replay is at most 4 requests (A's
// create, A's read before, the write, A's read after): 400 at most.
const MaxWrites = 50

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
	// RecordedSignals are the headers of A's recorded answer that say a
	// write succeeded (successSignals), for Accepted (issue #95).
	RecordedSignals http.Header
	// RecordedBody: A's recorded answer (PROTOTYPE: outcome rule S2).
	RecordedBody []byte
	// Action is the Next.js Server Action ID of the request (its
	// Next-Action header), empty for other requests. Every Server Action
	// of a page posts to the page's URL, so the ID tells them apart.
	Action string
	// PageRead is a recorded GET of a POST's own path, when the recording
	// has one: the page a Server Action or form posts to. A reads it before
	// and after a Server Action whose recorded answer had no success header,
	// or had x-action-revalidated, which a session refresh can send too
	// (needsRead, Accepted).
	PageRead       string
	PageReadHeader http.Header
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
	// Tried: not in the recording. SiegeKit tries this method on an object
	// account A read or made, because the recording did not use it there
	// (ADR 0049 item 2c).
	Tried bool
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
	// GraphQLReads counts GraphQL queries and subscriptions sent with
	// POST: they read, so they are not replayed as writes.
	GraphQLReads int
	// RPCReads counts method calls sent as POST whose method name reads
	// (ADR 0050), and ReadPOSTs POSTs whose path ends in a read verb: they
	// are not replayed. ReadNames names the first maxReadNames of them.
	RPCReads, ReadPOSTs int
	ReadNames           []string
	// Transport counts SockJS and Socket.IO polling requests: they carry
	// a socket session's messages, bound to that session's ID in the URL,
	// so they are not replayed (ADR 0050).
	Transport int
	// TriesOverLimit counts tries left out past MaxTries.
	TriesOverLimit int
}

// Recorded and Tried count the writes from the recording and those
// SiegeKit adds on A's objects.
func (w *Writes) Recorded() (recorded, tried int) {
	for _, x := range w.Writes {
		if x.Tried {
			tried++
		} else {
			recorded++
		}
	}
	return recorded, tried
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
	w := &Writes{}
	seen := map[string]bool{}
	var creates []recordedCreate
	var kept []pending
	var reads []recordedRead
	for i, e := range f.Log.Entries {
		r := e.Request
		method := strings.ToUpper(r.Method)
		if method == http.MethodGet {
			if rd, ok := objectRead(i, r.URL, r.Headers, e.Response.Status, e.Response.Content.Text, e.Response.Content.Encoding, t); ok {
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
			RecordedSignals: successSignals(e.Response.Headers), Action: hd.Get("Next-Action")}
		if wr.Action != "" {
			wr.RecordedBody = []byte(e.Response.Content.Text)
			if e.Response.Content.Encoding == "base64" {
				if d, err := base64.StdEncoding.DecodeString(e.Response.Content.Text); err == nil {
					wr.RecordedBody = d
				}
			}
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
				w.addReadName(method + " " + opLabel(pathOf(p), "", call.methods[0]))
				continue
			}
			wr.RPC, wr.RPCKind = first, call.kind
		} else if method == http.MethodPost && readPath(p) {
			w.ReadPOSTs++
			w.addReadName(method + " " + pathOf(p))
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
		w.Writes = append(w.Writes, k.w)
	}
	tries, over := triesFor(w.Writes, reads, creates)
	w.Writes = append(w.Writes, tries...)
	w.TriesOverLimit = over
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
		text := []byte(e.Response.Content.Text)
		if e.Response.Content.Encoding == "base64" {
			if d, err := base64.StdEncoding.DecodeString(e.Response.Content.Text); err == nil {
				text = d
			}
		}
		if bytes.Contains(text, b) {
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
		if s, err := url.PathUnescape(seg); err == nil && s != "" {
			m[s] = true
		}
	}
	if vals, err := url.ParseQuery(q); err == nil {
		for _, vs := range vals {
			for _, v := range vs {
				m[v] = true
			}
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
	p, q, hasQ := strings.Cut(w.Path, "?")
	segs := strings.Split(p, "/")
	nouns := segNouns(segs)
	for i, seg := range segs {
		if s, err := url.PathUnescape(seg); err == nil && s == oldID && keep(nouns[i]) {
			segs[i] = url.PathEscape(newID)
		}
	}
	out.Path = strings.Join(segs, "/")
	if hasQ {
		if vals, err := url.ParseQuery(q); err == nil {
			changed := false
			for k, vs := range vals {
				for i, v := range vs {
					if v == oldID && keep(nounOf(k)) {
						vals[k][i], changed = newID, true
					}
				}
			}
			if changed {
				q = vals.Encode()
			}
		}
		out.Path += "?" + q
	}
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
		if err != nil || s == "" {
			continue
		}
		if w := lockoutWord(s); w != "" {
			return "its path names " + w
		}
		if !reID.MatchString(s) {
			last = strings.ToLower(s)
		}
	}
	if vals, err := url.ParseQuery(query); err == nil {
		for _, k := range slices.Sorted(maps.Keys(vals)) { // a map's order changes each run
			for _, s := range append([]string{k}, vals[k]...) {
				if w := lockoutWord(s); w != "" {
					return "its query names " + w
				}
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
	// Steps. Noisy: A's two reads before (Before and Again) differed in a
	// way that cannot be lined up word by word, so a change after the
	// write proves nothing; noise marks the words that differed when they
	// could be (pageNoise, issue #95).
	Read, Noisy                  bool
	ReadPath                     string
	Before, Again, Answer, After Answer
	noise                        []bool
	// Settle: when After differs from Before, A reads ReadPath once more.
	// A value that differs only on some answers (a render time, a
	// "seconds ago") can match on the two reads before and still differ
	// after; the words that differ between After and Settle are noise
	// too, and After and Settle that cannot be lined up prove nothing
	// (measured on Gitea's footer, issue #95).
	Settle      Answer
	settleNoise []bool
	unsettled   bool
	cnoise      map[string]bool // PROTOTYPE (M1)
	// cookieRevalidated: the write's answer set a cookie and said
	// x-action-revalidated: 1, which is then no proof (cookieRevalidation).
	cookieRevalidated bool
	rawRedirect       string // PROTOTYPE
	setCookie         bool   // PROTOTYPE
	// Reads counts A's reads of ReadPath for this replay.
	Reads int
	// Signals are the write answer's success headers (successSignals).
	Signals http.Header
	// MethodIgnored: the PUT, PATCH or DELETE got the page a GET of its URL
	// gets as the same sender (Page), so the app ignored the method
	// (sameButNoise, issue #95).
	MethodIgnored bool
	Page          Answer
	PageReads     int
	// StepsSent counts A's earlier writes sent again before this replay.
	StepsSent int
	// NotSent says why this identity was not sent, or "".
	NotSent string
	// CleanedUp: A deleted the copy after the replay.
	CleanedUp bool
	// CSRFSwapped: the replay carried a CSRF token fetched as its sender.
	CSRFSwapped bool
	Location    string // the write answer's Location header
}

// WriteResult is what WriteCheck did.
type WriteResult struct {
	Replays   []WriteReplay
	Requests  int // requests the target answered
	Recreated int // objects re-created for A
	CleanedUp int // of those, deleted again by A after the replay
	// PlainCreates are writes not sent as B: they create an object that
	// names no ID or login, which B may make as its own.
	PlainCreates []string
	BTested      bool
	CTested      bool
	StepsSent    int // A's earlier writes sent again before replays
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
			if s, err := url.PathUnescape(seg); err == nil && strings.EqualFold(s, loginName) {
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
	} else if vals, err := url.ParseQuery(string(w.Body)); err == nil && strings.HasPrefix(strings.ToLower(w.Header.Get("Content-Type")), "application/x-www-form-urlencoded") {
		for k, vs := range vals {
			for _, x := range vs {
				if _, ok := idValue(x); ok && idKey(k) {
					found = true
				}
			}
		}
	}
	return !found
}

// WriteCheck replays the writes as account C, with no login and as
// account B (acc, each nil for none; without C, B goes before no login),
// one request at a time, at most rate per second. C goes first, so nothing
// B changes can make C's replay fail (ADR 0051). It changes data, so it runs only on local targets with a
// configuration that allows writes (ADR 0049).
func WriteCheck(ctx context.Context, cfg egress.Config, ws []Write, acc Accounts, loginName string, rate float64, mode target.Mode) (WriteResult, error) {
	if mode != target.Local {
		return WriteResult{}, errors.New("the write replay runs only on local targets")
	}
	if cfg.ReadOnly {
		return WriteResult{}, errors.New("the write replay sends POST, PUT, PATCH and DELETE: a read-only configuration cannot")
	}
	var interval time.Duration
	if rate > 0 {
		interval = time.Duration(float64(time.Second) / rate)
	}
	res := WriteResult{BTested: acc.B != nil, CTested: acc.C != nil}
	var last time.Time
	var lastHeader http.Header
	do := func(method, p string, h http.Header, body []byte) (Answer, error) {
		lastHeader = nil
		if !last.IsZero() {
			if err := sleep(ctx, interval-now().Sub(last)); err != nil {
				return Answer{}, err
			}
		}
		last = now()
		a, err := send(ctx, cfg, method, p, h, body, MaxAnswer)
		if ctx.Err() != nil {
			return Answer{}, ctx.Err()
		}
		if a != nil {
			res.Requests++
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
		onRecorded := ""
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
				rp.NotSent = whoName(onRecorded) + "'s replay was accepted on account A's recorded object, which it may have changed or deleted"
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
			if w.Method == http.MethodPost && w.Parent != "" {
				rp.Read, rp.ReadPath = true, w.Parent
				readHeader = w.ParentHeader.Clone()
				readHeader.Del("Content-Type")
			} else if w.Method == http.MethodPost && w.PageRead != "" && w.Action != "" && (WriteReplay{Write: w}).needsRead() {
				rp.Read, rp.ReadPath = true, w.PageRead
				readHeader = w.PageReadHeader.Clone()
				readHeader.Del("Content-Type")
			}
			if rp.Read && ActionReason(rp.ReadPath) != "" {
				// A GET whose URL names an action is never sent (ADR 0048),
				// so this replay can reach medium only.
				rp.Read = false
			}
			var err error
			if rp.Read {
				// Two reads before on every write that reads: a page can
				// change on every answer (a nonce), and then only the words
				// that stayed the same can show a change. A streamed page
				// can also come in more than one layout (Porchlet's
				// workspace page: two, at random), so A reads it until two
				// reads line up, at most maxBaseReads times (issue #95).
				var reads []Answer
				for paired := false; !paired && len(reads) < maxBaseReads; {
					a, err := do(http.MethodGet, rp.ReadPath, readHeader, nil)
					if err != nil {
						return res, err
					}
					for _, b := range reads {
						if pageM1() || linedUp(b, a) {
							rp.Before, rp.Again, paired = b, a, true
							break
						}
					}
					reads = append(reads, a)
				}
				if rp.Before.Status == 0 {
					rp.Before, rp.Again = reads[0], reads[1]
				}
				rp.Reads = len(reads)
				var ok bool
				rp.noise, ok = pageNoise(rp.Before, rp.Again)
				if pageM1() {
					rp.noise = nil
					rp.cnoise, ok = contentNoise(rp.Before, rp.Again)
				}
				rp.Noisy = !ok
			}
			h := without(sw.Header, session)
			for k, vs := range sessionOf[who] {
				h[k] = append([]string(nil), vs...)
			}
			body := sw.Body
			if w.CSRF {
				if old := csrfValue(sw); old != "" {
					page := "/"
					// The form's page, unless its URL names an action (ADR
					// 0048): then the start page, which carries the token on
					// apps that keep it in a meta tag or cookie.
					if ref, err := url.Parse(sw.Header.Get("Referer")); err == nil && ref.Path != "" && target.SendablePath(ref.EscapedPath()) && ActionReason(ref.EscapedPath()) == "" {
						page = ref.EscapedPath()
					}
					ph := h.Clone()
					ph.Del("Content-Type")
					pa, err := do(http.MethodGet, page, ph, nil)
					if err != nil {
						return res, err
					}
					tok, cookies := pageCSRF(pa, lastHeader)
					if tok != "" {
						body = bytes.ReplaceAll(body, []byte(old), []byte(tok))
						for k, vs := range h {
							for i, v := range vs {
								h[k][i] = strings.ReplaceAll(v, old, tok)
							}
						}
						rp.CSRFSwapped = true
					}
					if len(cookies) > 0 {
						h.Set("Cookie", mergeCookies(h.Get("Cookie"), cookies))
					}
				}
			}
			if rp.Answer, err = do(sw.Method, sw.Path, h, body); err != nil {
				return res, err
			}
			rp.Location = lastHeader.Get("Location")
			rp.Signals = signalsOf(lastHeader)
			rp.rawRedirect = lastHeader.Get("X-Action-Redirect")
			rp.setCookie = len(lastHeader.Values("Set-Cookie")) > 0
			rp.cookieRevalidated = cookieRevalidation(rp.Signals, len(lastHeader.Values("Set-Cookie")) > 0)
			if rp.Read && ok2xx(rp.Before) {
				if rp.After, err = do(http.MethodGet, rp.ReadPath, readHeader, nil); err != nil {
					return res, err
				}
				rp.Reads++
				// An HTML page in another layout than the reads before, with
				// the same status: A reads again, at most maxLayoutReads more times,
				// for one that lines up. A change of layout that stays is a
				// change.
				for n := 0; !pageM1() && n < maxLayoutReads && isPage(rp.Before.Body) && rp.After.Status == rp.Before.Status && !linedUp(rp.Before, rp.After); n++ {
					if rp.After, err = do(http.MethodGet, rp.ReadPath, readHeader, nil); err != nil {
						return res, err
					}
					rp.Reads++
				}
				if rp.changedOnce() {
					if rp.Settle, err = do(http.MethodGet, rp.ReadPath, readHeader, nil); err != nil {
						return res, err
					}
					rp.Reads++
					// The settle read can come in the other layout too: A
					// reads again as for After (the owner's review of PR #99).
					for n := 0; !pageM1() && n < maxLayoutReads && isPage(rp.After.Body) && rp.Settle.Status == rp.After.Status && !linedUp(rp.After, rp.Settle); n++ {
						if rp.Settle, err = do(http.MethodGet, rp.ReadPath, readHeader, nil); err != nil {
							return res, err
						}
						rp.Reads++
					}
					var ok bool
					rp.settleNoise, ok = pageNoise(rp.After, rp.Settle)
					rp.unsettled = !ok
					if pageM1() {
						rp.settleNoise = nil
						rp.unsettled = rp.Settle.Err != "" || rp.Settle.Status == 0 || rp.Settle.Status != rp.After.Status
					}
				}
			}
			// A PUT, PATCH or DELETE answered with an HTML page: the sender
			// reads the URL, and the same page means the app ignored the
			// method (Next.js renders a page for any method, issue #95). Not
			// when A's read changed: that is the proof, whatever the answer.
			// Not for other answers: a JSON API that answers a PUT with the
			// stored object, as its GET does, took the write.
			if sw.Method != http.MethodPost && ok2xx(rp.Answer) && isPage(rp.Answer.Body) &&
				ActionReason(sw.Path) == "" && !rp.readChanged() {
				gh := h.Clone()
				gh.Del("Content-Type")
				// A streamed page can come in more than one layout (Porchlet's
				// workspace page: two, at random, for GET and DELETE alike),
				// so the sender reads it until one lines up, at most
				// maxPageReads times, while the status stays the same.
				var protoP2 Answer // PROTOTYPE (measurement only)
				for rp.PageReads < maxPageReads && !rp.MethodIgnored {
					if rp.Page, err = do(http.MethodGet, sw.Path, gh, nil); err != nil {
						return res, err
					}
					rp.PageReads++
					rp.MethodIgnored = sameButNoise(rp.Answer, rp.Page)
					if pageM1() {
						// Two GETs show what the page changes on its own.
						p2, err := do(http.MethodGet, sw.Path, gh, nil)
						if err != nil {
							return res, err
						}
						rp.PageReads++
						protoP2 = p2
						noise, ok := contentNoise(rp.Page, p2)
						rp.MethodIgnored = ok && rp.Answer.Err == "" && rp.Answer.Status == rp.Page.Status && isPage(rp.Page.Body) &&
							!contentChanged(rp.Answer, rp.Page, noise) && contentHasUnits(rp.Answer, noise)
						break
					}
					if rp.Page.Status != rp.Answer.Status {
						break
					}
				}
				if protoHidden != "" && rp.MethodIgnored {
					protoHiddenLog("method-ignored %s %s who=%s hiddenDiff=[%s]", sw.Method, sw.Path, rp.Who, cut80(hiddenDiffer(rp.Page, protoP2, rp.Answer)))
				}
			}
			if protoHidden != "" && rp.Read && rp.acceptedAny() {
				protoHiddenLog("write %s %s action=%s who=%s reads=%d pageReads=%d accepted=%v visibleChanged=%v changedOnce=%v visible=[%s] hidden=[%s]", sw.Method, sw.Path, rp.Action, rp.Who, rp.Reads, rp.PageReads, rp.Accepted(), rp.readChanged(), rp.changedOnce(), cut80(visibleChange(rp.Before, rp.Again, rp.After)), cut80(hiddenChange(rp.Before, rp.Again, rp.After, rp.Settle)))
			}
			if protoHidden != "" {
				protoHiddenLog("replay %s %s action=%s who=%s read=%v reads=%d pageReads=%d accepted=%v", sw.Method, sw.Path, rp.Action, rp.Who, rp.Read, rp.Reads, rp.PageReads, rp.Accepted())
			}
			if protoHidden != "" && rp.Action != "" && rp.undetermined() {
				protoHiddenLog("undetermined %s %s action=%s who=%s read=%v before=%d after=%d/%q settle=%d noisy=%v unsettled=%v", sw.Method, sw.Path, rp.Action, rp.Who, rp.Read, rp.Before.Status, rp.After.Status, rp.After.Err, rp.Settle.Status, rp.Noisy, rp.unsettled)
			}
			// A deletes the copy it made, so A's create works again for the
			// next replay on apps that refuse a second identical object
			// (ADR 0049 item 2).
			if rp.Recreated && strings.HasSuffix(pathOf(sw.Path), "/"+url.PathEscape(copyID)) &&
				!(w.Method == http.MethodDelete && rp.Accepted()) {
				dh := sw.Header.Clone()
				dh.Del("Content-Type")
				ca, err := do(http.MethodDelete, pathOf(sw.Path), dh, nil)
				if err != nil {
					return res, err
				}
				rp.CleanedUp = ok2xx(ca)
				if rp.CleanedUp {
					res.CleanedUp++
				}
			}
			if who != AsNoLogin && rp.changedRecorded() {
				onRecorded = who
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

// Accepted reports whether the app took the replayed write: a 2xx answer,
// or a redirect when A's own recorded write was answered with a redirect
// too and this one does not lead to a login page. Server-rendered forms
// answer a successful write with 303 (4 of 13 Gitea web writes, measured
// 2026-11-21, ADR 0049). A 2xx answer that reports a refusal inside is
// not accepted: GraphQL errors, a "success" that is false, or a method
// call's error (ADR 0050). A Next.js Server Action answers a refusal with
// 200 and the form's state, so it needs more (issue #95, ADR 0074): one
// of the success headers A's recorded answer had (x-action-redirect,
// x-action-revalidated), or, when A's answer had none, a change in A's
// read of the page. A read that proves nothing either way, before or
// after the write, falls back to the 2xx rule (medium): it is no proof of
// a refusal (the owner's third review of PR #99).
func (r WriteReplay) Accepted() bool {
	if !r.acceptedAny() {
		return false
	}
	if r.Action == "" {
		return true
	}
	if f := os.Getenv("SIEGEKIT_PROTO_LOG"); f != "" {
		ro, ok1 := actionOutcome(r.RecordedStatus, r.recordedRedirect(), r.RecordedBody)
		po, ok2 := actionOutcome(r.Answer.Status, r.rawRedirect, r.Answer.Body)
		if fh, err := os.OpenFile(f, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil { // #nosec G304 G703 -- TEMPORARY: the measurement workflow's own log path
			fmt.Fprintf(fh, "%s %s recorded{ok=%v empty=%v %q %q len=%d} replay{ok=%v %q %q status=%d len=%d} read{read=%v inconclusive=%v changed=%v}\n",
				r.Action, whoName(r.Who), ok1, ro.empty(), ro.redirect, ro.value, len(r.RecordedBody), ok2, po.redirect, po.value, r.Answer.Status, len(r.Answer.Body), r.Read, r.readInconclusive(), r.readChanged())
			_ = fh.Close()
		}
	}
	switch protoAccept {
	case "S1": // A's view alone
		return !r.readInconclusive() && r.readChanged()
	case "S2", "S2L", "S3": // Next.js outcome as a whole, A's view when the outcome says nothing
		ro, ok1 := actionOutcome(r.RecordedStatus, r.recordedRedirect(), r.RecordedBody)
		po, ok2 := actionOutcome(r.Answer.Status, r.rawRedirect, r.Answer.Body)
		if ok1 && ok2 && !ro.empty() {
			if protoAccept == "S3" && ro != po { // or A's view changed
				return !r.readInconclusive() && r.readChanged()
			}
			return ro == po
		}
		return !r.readInconclusive() && r.readChanged()
	}
	if r.hadSignal() {
		if r.anySignal() {
			return true
		}
		// x-action-revalidated: 1 on an answer that set a cookie proves
		// nothing, so A's read decides (the owner's sixth review of PR #99).
		if !r.cookieRevalidated || !revalidated(r.RecordedSignals.Get("X-Action-Revalidated")) {
			return false
		}
	}
	return r.readInconclusive() || r.readChanged()
}

// needsRead reports whether A reads a Server Action's page around the
// replay: when A's recorded answer had no success header, or had
// x-action-revalidated, which the replay's answer may carry only because
// a cookie changed (cookieRevalidation). A redirect header cannot come
// from a cookie, so an action that had one needs no read.
func (r WriteReplay) needsRead() bool {
	if protoAccept == "S1" || protoAccept == "S2" || protoAccept == "S3" {
		return true
	}
	if protoAccept == "S2L" { // read only when the outcome says nothing
		o, ok := actionOutcome(r.RecordedStatus, r.recordedRedirect(), r.RecordedBody)
		return !ok || o.empty()
	}
	return !r.hadSignal() || revalidated(r.RecordedSignals.Get("X-Action-Revalidated"))
}

// cookieRevalidation drops x-action-revalidated: 1 from an answer's
// signals when the answer set a cookie, and reports whether it did. Next.js
// 16.4.6 sends 1 whenever the request changed a cookie, in the action or in
// middleware (action-handler.js, isCookieRevalidated), such as a Supabase
// session refresh, also on a refused action (measured on the gate's app and
// Porchlet with account C's session expired, ADR 0074 item 3). 2 comes
// only from refresh() and stays.
func cookieRevalidation(h http.Header, setCookie bool) bool {
	if setCookie && h.Get("X-Action-Revalidated") == "1" {
		h.Del("X-Action-Revalidated")
		return true
	}
	return false
}

// readInconclusive reports whether A's read of the page cannot tell a
// change from none: there is no read, the reads before differ on their own
// or are not 2xx, the read after failed, or the settle read did not line
// up with it (another status, such as a 429 or a 500, or a layout that
// stayed).
func (r WriteReplay) readInconclusive() bool {
	return !r.Read || r.Noisy || !ok2xx(r.Before) || r.After.Err != "" || r.After.Status == 0 || r.unsettled
}

// hadSignal: A's recorded answer had a success header.
func (r WriteReplay) hadSignal() bool {
	for k, vs := range r.RecordedSignals {
		if len(vs) > 0 && (k != "X-Action-Revalidated" || revalidated(vs[0])) {
			return true
		}
	}
	return false
}

// revalidated reports whether an x-action-revalidated value says the action
// revalidated something: Next.js 16.4.6 sends 1 (static and dynamic data,
// also when the action changed a cookie) or 2 (dynamic only), and no header
// otherwise; its router reads any other value as nothing revalidated
// (action-handler.js, server-action-reducer.js).
func revalidated(v string) bool { return v == "1" || v == "2" }

// anySignal: the replay carries one of the success headers A's
// recorded answer had, not leading to a login page.
func (r WriteReplay) anySignal() bool {
	for k := range r.RecordedSignals {
		v := r.Signals.Get(k)
		switch k {
		case "X-Action-Revalidated":
			if revalidated(v) {
				return true
			}
		case "Refresh":
			if v != "" {
				return true
			}
		default:
			if signalTo(v) {
				return true
			}
		}
	}
	return false
}

// acceptedAny is the rule before card 1: a 2xx answer that reports no
// refusal inside, or a redirect as A got, and not a page that ignored the
// method.
func (r WriteReplay) acceptedAny() bool {
	if r.MethodIgnored {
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

// maxPageReads is how many times the sender reads a PUT, PATCH or DELETE's
// URL to see whether the app ignored the method: as many as A's reads
// after a write (1 + maxLayoutReads), so a page that comes in two layouts
// half the time each (Porchlet's workspace page, 7 and 9 in 16 reads) is
// missed once in 256 replays, not once in 16 as with 4 (PR #99).
const maxPageReads = 8

// maxBaseReads is how many times A reads a page before a replay for two
// reads that line up; maxLayoutReads how many more times after it for a
// read in the layout of those (a streamed page with two layouts that come
// at random misses with odds 1 in 2^(maxLayoutReads+1)).
const (
	maxBaseReads   = 3
	maxLayoutReads = 7
)

// signalNames are answer headers that say a write succeeded and where the
// app sends the browser next.
var signalNames = []string{"Location", "X-Action-Redirect", "X-Action-Revalidated", "Hx-Redirect", "Hx-Location", "Refresh"}

// successSignals keeps a recorded answer's signal headers.
func successSignals(hs []harHeader) http.Header {
	h := http.Header{}
	setCookie := false
	for _, kv := range hs {
		k := http.CanonicalHeaderKey(kv.Name)
		if slices.Contains(signalNames, k) && kv.Value != "" {
			h.Set(k, kv.Value)
		}
		setCookie = setCookie || k == "Set-Cookie"
	}
	cookieRevalidation(h, setCookie)
	return h
}

// signalsOf keeps an answer's signal headers.
func signalsOf(in http.Header) http.Header {
	h := http.Header{}
	for _, k := range signalNames {
		if v := in.Get(k); v != "" {
			h.Set(k, v)
		}
	}
	return h
}

// signalTo reports whether a redirect-type header leads somewhere other
// than a login page. x-action-redirect is "URL;type".
func signalTo(v string) bool {
	if v == "" {
		return false
	}
	u, _, _ := strings.Cut(v, ";")
	return !toLogin(u)
}

// readChanged reports whether A's read after the write differs from the
// reads before it, outside their noise.
func (r WriteReplay) readChanged() bool {
	if pageM1() {
		return r.changedOnce() && !r.unsettled && contentChangeStayed(r.Before, r.After, r.Settle, r.cnoise)
	}
	return r.changedOnce() && !r.unsettled && changedFrom(r.Before, orNoise(r.noise, r.settleNoise), r.After)
}

// changedOnce reports whether After differs from Before outside the words
// that differed between the two reads before.
func (r WriteReplay) changedOnce() bool {
	if pageM1() {
		return r.Read && !r.Noisy && ok2xx(r.Before) && r.After.Err == "" && r.After.Status != 0 && contentChanged(r.Before, r.After, r.cnoise)
	}
	return r.Read && !r.Noisy && ok2xx(r.Before) && r.After.Err == "" && r.After.Status != 0 && changedFrom(r.Before, r.noise, r.After)
}

// orNoise marks a word as noise when either a or b does; nil is no noise.
func orNoise(a, b []bool) []bool {
	if a == nil {
		return b
	}
	if b == nil || len(a) != len(b) {
		return a
	}
	out := make([]bool, len(a))
	for i := range a {
		out[i] = a[i] || b[i]
	}
	return out
}

// pageRead is the page a Server Action posts to, for the state rule: the
// POST's own URL, query included, as Next.js posts to the browser's URL
// (a ?tab= can show another part of the page; the independent review of
// PR #99), when A's recording read that path (with A's headers of the
// first such GET).
func pageRead(w Write, reads []recordedRead) (string, http.Header) {
	for _, rd := range reads {
		// A page, not an RSC request of it (a Next.js prefetch is the
		// route's skeleton and never changes).
		if rd.path == pathOf(w.Path) && ActionReason(rd.path) == "" && rd.header.Get("Rsc") == "" {
			if ActionReason(w.Path) == "" {
				return w.Path, rd.header
			}
			return rd.path, rd.header
		}
	}
	return "", nil
}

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
		vals, err := url.ParseQuery(raw)
		if err != nil {
			continue
		}
		for _, vs := range vals {
			for _, v := range vs {
				if v != "" && (v == loc || strings.HasSuffix(loc, v) && strings.HasPrefix(v, "/")) {
					return true
				}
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
// outside its noise (a PUT, PATCH or DELETE's own URL, or a POST's object
// that A's earlier writes prepared, ADR 0054), medium for any other
// accepted replay.
func (r WriteReplay) Severity() (findings.Severity, bool) {
	if r.NotSent != "" || !r.Accepted() {
		return 0, false
	}
	if r.readChanged() {
		return findings.High, true
	}
	return findings.Medium, true
}

// cRefused reports whether C's replay was refused in a way that says
// something about access: it was sent, got a clear answer (clearAnswer)
// that was not accepted, and carried C's own CSRF token if the write needs
// one (ADR 0051 item 3).
// A refusal whose answer set a cookie with x-action-revalidated: 1 may come
// from C's session changing during the request (a refresh that failed and
// logged it out), so it is not clear either (independent review of the
// owner's sixth review fix).
func (r WriteReplay) cRefused() bool {
	if protoAccept == "S1" || protoAccept == "S2" || protoAccept == "S2L" || protoAccept == "S3" {
		if r.Action != "" && (r.setCookie || r.undetermined()) {
			return false
		}
	}
	return r.NotSent == "" && clearAnswer(r.Answer) && !r.Accepted() && (!r.CSRF || r.CSRFSwapped) && !r.cookieRevalidated
}

// changedRecorded reports whether the replay was accepted on account A's
// recorded object, which it may have changed or deleted: a later sender
// meets another state of it.
func (r WriteReplay) changedRecorded() bool {
	return r.NotSent == "" && !r.Recreated && r.Accepted() && (r.Method != http.MethodPost || hasID(r.Path))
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
		alsoB := ""
		switch {
		case r.Who == AsB && hasC && cOK:
			continue // folded into C's finding below
		case r.Who == AsC:
			for _, rb := range res.Replays {
				if rb.Who == AsB && rb.Index == r.Index {
					if bSev, bOK := rb.Severity(); bOK {
						alsoB = " Account B's replay was accepted too."
						if bSev > sev {
							// B's replay showed the change; C's did not.
							sev, r = bSev, rb
							alsoB = " Account B's replay was accepted too, and the proof below is from B's replay; account C's replay was accepted, but SiegeKit could not see A's data change after it."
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
		case r.Parent != "" && r.ReadPath == r.Parent:
			readOf = pathOf(r.ReadPath) + ", which A's earlier recorded writes prepared"
		case pathOf(r.ReadPath) != pathOf(r.Sent):
			readOf = pathOf(r.ReadPath)
		}
		proof := fmt.Sprintf("Account A read %s twice before the replay and twice after: it changed (status %d, %d bytes before; status %d, %d bytes after), outside any part that differed between the two reads before or the two after.", readOf, r.Before.Status, len(r.Before.Body), r.After.Status, len(r.After.Body))
		if sev != findings.High {
			proof = "SiegeKit could not see account A's data change (only a write whose URL or object A can read is checked, and a page that differs on every read in more than a few values shows nothing), and some apps allow this by design, such as a comment on a public item: check it by hand."
			if r.cookieRevalidated {
				proof += " Its answer set a cookie with x-action-revalidated: 1, which Next.js sends for any cookie change, such as a session refresh, also when the action refused."
			}
		}
		how := "recorded as account A and sent"
		if r.Tried {
			how = "not in the recording but tried by SiegeKit on an object account A read or made, sent"
		}
		obj := "account A's recorded object"
		if r.Recreated {
			obj = "a copy of account A's object that SiegeKit made first with A's recorded create"
		}
		cwe := "CWE-862"
		if hasID(r.Path) {
			cwe = "CWE-639"
		}
		switch {
		case alsoB != "" || r.Who == AsC:
			f.RuleID, f.Title, f.CWEs = "cross-account-write", "Another account can change this data", []string{cwe}
			f.Message = fmt.Sprintf("%s %s, %s as account C (%s, an account outside every space account A shares) on %s, was accepted (status %d). Any logged-in account can likely change or delete account A's data: broken access control (OWASP API1 and API5).%s %s", r.Method, label, how, SessionEnvC, obj, rc.Answer.Status, alsoB, proof)
		case r.Who == AsB && res.CTested && cWorks && hasC && rc.cRefused() && !res.noLoginChanged(r.Index):
			f.Severity, f.RuleID, f.Title, f.CWEs = findings.Low, "b-only-write", "Only account B can change this data", []string{cwe}
			f.Message = fmt.Sprintf("%s %s, %s as account B on %s, was accepted (status %d), while account C (%s, an account outside every space account A shares) was refused (status %d). B has access C lacks: expected if B is a member of a space A shares with it, such as a group, team, project or conversation; a flaw if B should not have it, such as a role or group the app trusts wrongly. Check it by hand. %s", r.Method, label, how, obj, r.Answer.Status, SessionEnvC, rc.Answer.Status, proof)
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
				case rc.cookieRevalidated:
					note = " Account C was not compared: its answer set a cookie with x-action-revalidated: 1, so its session changed during the request (such as a refresh) and its refusal says nothing about access control."
				default:
					note = fmt.Sprintf(" Account C was not compared: its replay got no clear answer (%s).", answerText(rc.Answer))
				}
			}
			f.RuleID, f.Title, f.CWEs = "cross-account-write", "Another account can change this data", []string{cwe}
			f.Message = fmt.Sprintf("%s %s, %s as account B on %s, was accepted (status %d). Account B can likely change or delete account A's data: broken access control (OWASP API1 and API5). %s%s", r.Method, label, how, obj, r.Answer.Status, proof, note)
		default:
			f.RuleID, f.Title, f.CWEs = "no-login-write", "Data can be changed with no login", []string{"CWE-306"}
			f.Message = fmt.Sprintf("%s %s, %s with no login on %s, was accepted (status %d). Anyone may be able to change this data: missing authentication (OWASP API2). %s", r.Method, label, how, obj, r.Answer.Status, proof)
		}
		out = append(out, f)
	}
	for i := range out {
		out[i].Sources = []findings.Source{{Plugin: WriteID, RuleID: out[i].RuleID}}
		out[i].ComputeFingerprint()
	}
	return out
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
	var accepted, recreatedAt, notSent, recreateFailed []string
	for _, rp := range r.Replays {
		if rp.NotSent != "" {
			notSent = appendOnce(notSent, rp.Method+" "+rp.op(pathOf(rp.Path)))
			continue
		}
		sent++
		if rp.Accepted() {
			accepted = appendOnce(accepted, fmt.Sprintf("%s as %s", Write{Method: rp.Method, Path: pathOf(rp.Sent), GraphQL: rp.GraphQL, RPC: rp.RPC, Action: rp.Action}.Label(), whoName(rp.Who)))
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
	recorded, tried := uniqueWrites(r.Replays)
	more := ""
	if tried > 0 {
		more = fmt.Sprintf(" and %d not in it (PUT, PATCH or DELETE on objects account A read or made)", tried)
	}
	s := fmt.Sprintf("replayed %d write(s) from the HAR file%s %s (%d replay(s)): %d high, %d medium", recorded, more, who, sent, high, medium)
	if r.CTested {
		s += fmt.Sprintf(", %d low (accepted for account B only)", low)
	}
	if len(accepted) > 0 {
		s += fmt.Sprintf("; %d accepted and may have changed data: %s", len(accepted), strings.Join(accepted, ", "))
	} else {
		s += "; none was accepted"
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
	if len(recreateFailed) > 0 {
		notes = append(notes, "A's create gave no new ID for "+strings.Join(recreateFailed, ", ")+", so A's recorded object was used")
	}
	if len(r.PlainCreates) > 0 {
		notes = append(notes, "not sent as "+accountsName(r)+" because they make a new object that names no ID or login: "+strings.Join(r.PlainCreates, ", "))
	}
	if len(notSent) > 0 {
		// Only B can be left out: no login goes first and C second.
		notes = append(notes, "not sent as account B, because account C's replay was accepted on A's recorded object: "+strings.Join(notSent, ", "))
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
		}{{w.NoBody, "with form fields but no body text in the HAR file"}, {w.GraphQLReads, "GraphQL queries or subscriptions (reads)"}, {w.RPCReads, "method calls sent as POST whose method name reads"}, {w.ReadPOSTs, "POSTs whose path ends in a read word"}, {w.Transport, "SockJS or Socket.IO polling requests (a socket session's messages)"}, {w.Duplicate, "duplicates"}, {w.OverLimit, fmt.Sprintf("over the %d-write limit", MaxWrites)}, {w.TriesOverLimit, fmt.Sprintf("tries on A's objects over the %d-try limit", MaxTries)}} {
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

func uniqueWrites(rs []WriteReplay) (recorded, tried int) {
	m := map[string]bool{}
	for _, r := range rs {
		k := r.Method + " " + r.Path + " " + string(r.Body)
		if m[k] {
			continue
		}
		m[k] = true
		if r.Tried {
			tried++
		} else {
			recorded++
		}
	}
	return recorded, tried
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
	if vals, err := url.ParseQuery(string(w.Body)); err == nil {
		for _, k := range slices.Sorted(maps.Keys(vals)) {
			if vs := vals[k]; csrfName(k) && len(vs) > 0 && vs[0] != "" {
				return vs[0]
			}
		}
	}
	var v map[string]any
	if json.Unmarshal(w.Body, &v) == nil {
		for _, k := range slices.Sorted(maps.Keys(v)) {
			if s, ok := v[k].(string); ok && csrfName(k) && s != "" {
				return s
			}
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
	reGraphQLComment = regexp.MustCompile(`#[^\n]*`)
	reGraphQLOp      = regexp.MustCompile(`(?:^|[\s}])(query|mutation|subscription)\b\s*([_A-Za-z][_0-9A-Za-z]*)?`)
	reGraphQLName    = regexp.MustCompile(`^\s*([_A-Za-z][_0-9A-Za-z]*)(?:\s*:\s*([_A-Za-z][_0-9A-Za-z]*))?`)
)

func graphQLDoc(m map[string]any) (kind, name string, fields []string, ok bool) {
	q, isString := m["query"].(string)
	if !isString || strings.TrimSpace(q) == "" {
		return "", "", nil, false
	}
	q = reGraphQLComment.ReplaceAllString(q, "")
	want, _ := m["operationName"].(string)
	ops := reGraphQLOp.FindAllStringSubmatchIndex(q, -1)
	if len(ops) == 0 {
		// The shorthand "{ field }" is a query.
		if strings.HasPrefix(strings.TrimSpace(q), "{") {
			return "query", "", firstFields(q), true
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
	if kind != "mutation" {
		return kind, "", fields, true
	}
	switch {
	case op[4] >= 0:
		name = q[op[4]:op[5]]
	case len(fields) > 0:
		name = strings.Join(fields, ".")
	default:
		name = "mutation"
	}
	return kind, name, fields, true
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

// PROTOTYPE (measurement only): the Server Action acceptance rules on the
// owner's redesign card, chosen by SIEGEKIT_PROTO_ACCEPT (S0 = current).
var protoAccept = os.Getenv("SIEGEKIT_PROTO_ACCEPT")

func (r WriteReplay) recordedRedirect() string {
	return r.RecordedSignals.Get("X-Action-Redirect")
}

// undetermined: neither the outcome nor A's view tells (S1, S2).
func (r WriteReplay) undetermined() bool {
	if !r.acceptedAny() {
		return false
	}
	if protoAccept == "S2" || protoAccept == "S2L" || protoAccept == "S3" {
		ro, ok1 := actionOutcome(r.RecordedStatus, r.recordedRedirect(), r.RecordedBody)
		_, ok2 := actionOutcome(r.Answer.Status, r.rawRedirect, r.Answer.Body)
		if ok1 && ok2 && !ro.empty() {
			return false
		}
	}
	return r.readInconclusive()
}

// outcome is what a Next.js action handler says it did: its status, where
// it redirected (path and query with ID-shaped parts as :id), the action's
// return value (IDs as :id), and whether it answered an error.
type outcome struct {
	status          int
	redirect, value string
	err             bool
}

func (o outcome) empty() bool {
	return o.redirect == "" && !o.err && (o.value == "" || o.value == `"$undefined"` || o.value == "null")
}

func actionOutcome(status int, redirect string, body []byte) (outcome, bool) {
	o := outcome{status: status}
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
		id, rest, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		rows[id] = rest
		if strings.HasPrefix(rest, "E{") {
			o.err = true
		}
	}
	if r0, ok := rows["0"]; ok && o.redirect == "" {
		var head map[string]any
		if json.Unmarshal([]byte(r0), &head) != nil {
			return o, false
		}
		if a, ok := head["a"].(string); ok && strings.HasPrefix(a, "$@") {
			var v any
			if json.Unmarshal([]byte(rows[strings.TrimPrefix(a, "$@")]), &v) != nil {
				return o, false
			}
			b, _ := json.Marshal(normIDs(v))
			o.value = string(b)
		}
	}
	return o, true
}

func normIDs(v any) any {
	switch x := v.(type) {
	case string:
		if isID(x) {
			return ":id"
		}
	case []any:
		for i := range x {
			x[i] = normIDs(x[i])
		}
	case map[string]any:
		for k := range x {
			x[k] = normIDs(x[k])
		}
	}
	return v
}
