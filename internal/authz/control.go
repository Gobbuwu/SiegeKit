package authz

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The control protocol (ADR 0074 cards 9 and item 15). One place reads
// where a URL names an ID (mapIDs), swaps it for one that does not exist
// (controlPath) and maps it back in the control's answer (controlValues),
// and one function reads A's page, the control and A's page again in that
// order (observe). Every decision point (a read replay, a write's reads
// before, the method check) goes through observe, so a fix to the
// protocol reaches all of them (fresh review rounds 1 and 2 of PR #105:
// the clock before the control and the bad query pair were each fixed at
// one point only). TestControlOnly fails when another file calls these
// helpers.

// mapIDs is the one reading of where a URL names a value: each path
// segment, unescaped, with the noun of the segment before it (segNouns),
// and each query pair's value, split at & and ; and unescaped, with its
// key's noun (nounOf). A pair that does not decode is read raw, so it
// hides no other pair. f returns a new value for a place, or false to keep
// the place's raw text; the URL is rebuilt with every other byte as it
// was.
func mapIDs(p string, f func(noun, v string) (string, bool)) string {
	pathPart, query, hasQ := strings.Cut(p, "?")
	segs := strings.Split(pathPart, "/")
	nouns := segNouns(segs)
	for i, seg := range segs {
		v := seg
		if u, err := url.PathUnescape(seg); err == nil {
			v = u
		}
		if n, ok := f(nouns[i], v); ok {
			segs[i] = url.PathEscape(n)
		}
	}
	out := strings.Join(segs, "/")
	if !hasQ {
		return out
	}
	var b strings.Builder
	start := 0
	for i := 0; i <= len(query); i++ {
		if i < len(query) && query[i] != '&' && query[i] != ';' {
			continue
		}
		kv := query[start:i]
		if k, v, ok := strings.Cut(kv, "="); ok {
			key, val := k, v
			if u, err := url.QueryUnescape(k); err == nil {
				key = u
			}
			if u, err := url.QueryUnescape(v); err == nil {
				val = u
			}
			if n, ok := func() (string, bool) {
				if isPaginationQueryKey(key) {
					return "", false
				}
				return f(nounOf(key), val)
			}(); ok {
				kv = k + "=" + url.QueryEscape(n)
			}
		}
		b.WriteString(kv)
		if i < len(query) {
			b.WriteByte(query[i])
		}
		start = i + 1
	}
	return out + "?" + b.String()
}

// isPaginationQueryKey reports whether query parameter k selects a page window
// or count rather than identifying an object (e.g. Rocket.Chat commands.list).
func isPaginationQueryKey(k string) bool {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "page", "limit", "offset", "count", "size", "per_page", "perpage":
		return true
	}
	return false
}

// hasID reports whether the path or query holds what looks like an object
// ID: a number, a UUID or a long hex string.
func hasID(p string) bool {
	found := false
	mapIDs(p, func(_, v string) (string, bool) {
		found = found || reID.MatchString(v)
		return "", false
	})
	return found
}

// controlSwap is p with every ID swapped for one of the same kind that
// does not exist (a number from 987654321, a UUID from a fixed one, a long
// hex string from ff…fe), and each swap as [swapped, original]; "" when p
// names no ID. Each distinct ID gets its own swapped value, never one of
// the URL's IDs, and a repeated ID the same one, so mapping the control's
// values back (controlValues) gives each echoed ID back to its own place:
// with one value for two IDs, an echo of the second was taken for A's
// data (fresh review round 3 of PR #105).
func controlSwap(p string) (string, [][2]string) {
	ids := map[string]bool{}
	mapIDs(p, func(_, v string) (string, bool) {
		if reID.MatchString(v) {
			ids[strings.ToLower(v)] = true
		}
		return "", false
	})
	if len(ids) == 0 {
		return "", nil
	}
	var swaps [][2]string
	to := map[string]string{}
	taken := map[string]bool{}
	cp := mapIDs(p, func(_, s string) (string, bool) {
		if !reID.MatchString(s) {
			return "", false
		}
		if t, ok := to[s]; ok {
			return t, true
		}
		var t string
		for k := 0; t == "" || ids[strings.ToLower(t)] || taken[t]; k++ {
			switch {
			case len(s) == 36 && strings.Count(s, "-") == 4:
				t = fmt.Sprintf("00000000-0000-4000-8000-%012x", 0xd0e5d+k)
			case strings.Trim(s, "0123456789") == "":
				t = strconv.Itoa(987654321 + k)
			default:
				t = strings.Repeat("f", len(s)-4) + fmt.Sprintf("%04x", 0xfffe-k)
			}
		}
		to[s], taken[t] = t, true
		swaps = append(swaps, [2]string{t, s})
		return t, true
	})
	return cp, swaps
}

// controlPath is controlSwap's URL.
func controlPath(p string) string {
	cp, _ := controlSwap(p)
	return cp
}

// controlValues is every value of the control answer k to A's request for
// path p, or nil when it is not a clear answer (clearAnswer): an error, a
// 429 or a 5xx says nothing about what an object's page shows. Each ID the
// control swapped is mapped back to A's in its values, so the ID the page
// echoes is not taken for A's data (fresh review round 2 of PR #105,
// R2-1).
func controlValues(p string, k Answer) map[string]bool {
	if !clearAnswer(k) {
		return nil
	}
	_, swaps := controlSwap(p)
	var pairs []string
	for _, sw := range swaps {
		pairs = append(pairs, canonID(sw[0]), canonID(sw[1]))
	}
	back := strings.NewReplacer(pairs...) // every swap at once
	vals := map[string]bool{}
	for _, vs := range slots(k.Body) {
		for v := range vs {
			vals[back.Replace(canonID(v))] = true
		}
	}
	return vals
}

// reHexID finds a UUID or a long hex string inside a value.
var reHexID = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,}`)

// canonID is v with every UUID and long hex string in lower case, the one
// form the control's values and A's are compared in: a page may echo an
// ID in another case than its URL names it, and an echo must not read as
// A's data (fresh review round 3 of PR #105).
func canonID(v string) string {
	return reHexID.ReplaceAllStringFunc(v, strings.ToLower)
}

// observation is A's two reads of one URL with the control read between
// them: the noise of the two reads spans the moment the control was read,
// so a clock that moves before the control is noise, not a value the
// control lacks (fresh review round 1 of PR #105, M4; round 2, R2-2).
type observation struct {
	path                   string
	first, control, second Answer
	noise                  noiseSet
	noiseOK                bool
}

// observe reads, after A's first read of p, the control (only when guess:
// a local target, ADR 0074 item 15, and p names an ID) and then p again.
// On an error it returns what it read so far.
func observe(first Answer, p string, guess bool, get func(path string) (Answer, error)) (o observation, err error) {
	o = observation{path: p, first: first}
	if cp := controlPath(p); guess && cp != "" {
		if o.control, err = get(cp); err != nil {
			return o, err
		}
	}
	if o.second, err = get(p); err != nil {
		return o, err
	}
	o.noise, o.noiseOK = contentNoise(first, o.second)
	return o, nil
}

// basis is what a comparison with the first read rests on.
func (o observation) basis() basis {
	return basisFor(o.path, o.noise, controlValues(o.path, o.control))
}

// controlUsable reports whether the control tells A's data apart: it got
// a clear answer and does not show every value of A's outside the noise.
// A control that shows A's own answer means the swapped value selects
// nothing (a cache-buster, or a page that is the same for every ID); one
// with no clear answer, or none read (a deployed target), says nothing.
func (o observation) controlUsable() bool {
	return clearAnswer(o.control) && o.basis().holdsData(o.first)
}

// decodeJSONUseNumber decodes a single JSON value from b, keeping numbers as
// json.Number so 64-bit object IDs never lose precision.
func decodeJSONUseNumber(b []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return io.ErrUnexpectedEOF
	}
	return nil
}

// mapRPCParams visits object-ID places in a DDP or JSON-RPC call's params:
//   - When params is a positional array, params[0] when it is an ID-shaped
//     scalar (string or integer json.Number matching isID), plus any ID-named
//     fields (idKey, excluding time fields) in nested objects. Positional
//     scalars in params[1:] (such as loadHistory's count=50) are never swapped.
//   - When params is an object, any ID-named fields (idKey, excluding time
//     fields) whose value is an ID-shaped scalar.
func mapRPCParams(params any, f func(noun, v string) (string, bool)) (changed bool) {
	walkScalar := func(noun string, v any) (any, bool) {
		switch x := v.(type) {
		case string:
			if isID(x) {
				if n, ok := f(noun, x); ok {
					return n, true
				}
			}
		case json.Number:
			s := x.String()
			if isID(s) {
				if n, ok := f(noun, s); ok {
					if strings.Trim(n, "0123456789") == "" {
						return json.Number(n), true
					}
					return n, true
				}
			}
		}
		return v, false
	}
	var walkObj func(v any, depth int)
	walkObj = func(v any, depth int) {
		if depth > 8 {
			return
		}
		switch x := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			for _, k := range keys {
				e := x[k]
				if idKey(k) && !reTimeKey.MatchString(k) {
					if nv, ok := walkScalar(nounOf(k), e); ok {
						x[k] = nv
						changed = true
						continue
					}
				}
				walkObj(e, depth+1)
			}
		case []any:
			for _, e := range x {
				walkObj(e, depth+1)
			}
		}
	}
	switch ps := params.(type) {
	case []any:
		if len(ps) > 0 {
			if nv, ok := walkScalar("", ps[0]); ok {
				ps[0] = nv
				changed = true
			}
		}
		for _, e := range ps {
			walkObj(e, 1)
		}
	case map[string]any:
		walkObj(ps, 0)
	}
	return changed
}

// mapGraphQLInlineArgs visits ID-named inline scalar arguments in GraphQL
// query text (for example `invoice(id: 101)` or `note(noteId: "...")`),
// skipping comments, string literals, aliases (`a: field`), and variable
// definitions (`$id: ID!`).
func mapGraphQLInlineArgs(query string, f func(noun, v string) (string, bool)) (string, bool) {
	if query == "" {
		return "", false
	}
	isIdentStart := func(b byte) bool {
		return b == '_' || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
	}
	isIdentPart := func(b byte) bool {
		return isIdentStart(b) || (b >= '0' && b <= '9')
	}
	isSpace := func(b byte) bool {
		return b == ' ' || b == '\t' || b == '\r' || b == '\n'
	}
	var out strings.Builder
	changed := false
	i := 0
	for i < len(query) {
		switch {
		case query[i] == '#':
			start := i
			for i < len(query) && query[i] != '\n' {
				i++
			}
			out.WriteString(query[start:i])
			continue
		case i+2 < len(query) && query[i] == '"' && query[i+1] == '"' && query[i+2] == '"':
			start := i
			i += 3
			for i+2 < len(query) && !(query[i] == '"' && query[i+1] == '"' && query[i+2] == '"' && query[i-1] != '\\') {
				i++
			}
			if i+2 < len(query) {
				i += 3
			} else {
				i = len(query)
			}
			out.WriteString(query[start:i])
			continue
		case query[i] == '"':
			start := i
			i++
			for i < len(query) {
				if query[i] == '\\' && i+1 < len(query) {
					i += 2
					continue
				}
				if query[i] == '"' {
					i++
					break
				}
				i++
			}
			out.WriteString(query[start:i])
			continue
		case isIdentStart(query[i]):
			prev := byte(0)
			if i > 0 {
				prev = query[i-1]
			}
			start := i
			for i < len(query) && isIdentPart(query[i]) {
				i++
			}
			name := query[start:i]
			if prev == '$' || prev == '.' || !idKey(name) || reTimeKey.MatchString(name) {
				out.WriteString(name)
				continue
			}
			j := i
			for j < len(query) && isSpace(query[j]) {
				j++
			}
			if j >= len(query) || query[j] != ':' {
				out.WriteString(name)
				continue
			}
			j++
			for j < len(query) && isSpace(query[j]) {
				j++
			}
			if j >= len(query) {
				out.WriteString(name)
				continue
			}
			switch {
			case query[j] >= '0' && query[j] <= '9':
				vs := j
				for j < len(query) && query[j] >= '0' && query[j] <= '9' {
					j++
				}
				if j < len(query) && (query[j] == '.' || query[j] == 'e' || query[j] == 'E' || isIdentStart(query[j])) {
					out.WriteString(name)
					continue
				}
				val := query[vs:j]
				if isID(val) {
					if repl, ok := f(nounOf(name), val); ok {
						out.WriteString(query[start:vs])
						out.WriteString(repl)
						i = j
						changed = true
						continue
					}
				}
			case query[j] == '"':
				vs := j + 1
				k := vs
				plain := true
				for k < len(query) && query[k] != '"' {
					if query[k] == '\\' {
						plain = false
						break
					}
					k++
				}
				if plain && k < len(query) {
					val := query[vs:k]
					if isID(val) {
						if repl, ok := f(nounOf(name), val); ok && !strings.ContainsAny(repl, `"\\`) {
							out.WriteString(query[start:vs])
							out.WriteString(repl)
							out.WriteByte('"')
							i = k + 1
							changed = true
							continue
						}
					}
				}
			}
			out.WriteString(name)
			continue
		default:
			out.WriteByte(query[i])
			i++
		}
	}
	if !changed {
		return "", false
	}
	return out.String(), true
}

func mapGraphQLDocObj(m map[string]any, f func(noun, v string) (string, bool)) bool {
	q, isQuery := m["query"].(string)
	if !isQuery || strings.TrimSpace(q) == "" {
		return false
	}
	changed := false
	switch vs := m["variables"].(type) {
	case map[string]any:
		if mapRPCParams(vs, f) {
			changed = true
		}
	case string:
		if strings.TrimSpace(vs) != "" {
			var parsed map[string]any
			if decodeJSONUseNumber([]byte(vs), &parsed) == nil && mapRPCParams(parsed, f) {
				if enc, err := json.Marshal(parsed); err == nil {
					m["variables"] = string(enc)
					changed = true
				}
			}
		}
	}
	if nq, ok := mapGraphQLInlineArgs(q, f); ok {
		m["query"] = nq
		changed = true
	}
	return changed
}

// mapGraphQLURL visits object IDs inside a GraphQL GET URL's ?query= and
// ?variables= parameters, leaving path segments and non-GraphQL URLs alone.
func mapGraphQLURL(path string, f func(noun, v string) (string, bool)) (mappedPath string, isGraphQL bool) {
	pathPart, rawQ, hasQ := strings.Cut(path, "?")
	if !hasQ || rawQ == "" {
		return "", false
	}
	qVal := ""
	hasGraphQLQuery := false
	vals := strings.Split(rawQ, "&")
	for _, kv := range vals {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if uk, err := url.QueryUnescape(k); err == nil && uk == "query" {
			if uv, err := url.QueryUnescape(v); err == nil {
				qVal = uv
				if _, _, _, isG := graphQLDoc(map[string]any{"query": qVal}); isG {
					hasGraphQLQuery = true
				}
			}
		}
	}
	if !hasGraphQLQuery {
		return "", false
	}
	changed := false
	for i, kv := range vals {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		uk, err := url.QueryUnescape(k)
		if err != nil {
			continue
		}
		switch uk {
		case "query":
			if nq, ok := mapGraphQLInlineArgs(qVal, f); ok {
				vals[i] = k + "=" + url.QueryEscape(nq)
				changed = true
			}
		case "variables":
			if uv, err := url.QueryUnescape(v); err == nil {
				var parsed map[string]any
				if decodeJSONUseNumber([]byte(uv), &parsed) == nil && mapRPCParams(parsed, f) {
					if enc, err := json.Marshal(parsed); err == nil {
						vals[i] = k + "=" + url.QueryEscape(string(enc))
						changed = true
					}
				}
			}
		}
	}
	if !changed {
		return path, true
	}
	return pathPart + "?" + strings.Join(vals, "&"), true
}

// mapBodyIDs visits object-ID places in a DDP, SockJS DDP, Socket.IO,
// JSON-RPC, WS action JSON, or GraphQL payload (never touching envelope call
// IDs) and returns the re-encoded payload when f replaced at least one value.
func mapBodyIDs(body []byte, f func(noun, v string) (string, bool)) ([]byte, bool) {
	if len(body) == 0 {
		return nil, false
	}
	if pktType, prefix, _, payload, ok := parseSocketIOPacket(body); ok && pktType == '2' && len(payload) > 1 {
		args := payload[1:]
		if !mapRPCParams(args, f) {
			return nil, false
		}
		return encodeSocketIOPacket(prefix, payload)
	}
	if inner, sockJS, ok := wsDDPInner(body); ok {
		if msg, _ := inner["msg"].(string); msg == "method" {
			if name, _ := inner["method"].(string); name != "" && mapRPCParams(inner["params"], f) {
				return encodeWSDDP(inner, sockJS)
			}
		}
		return nil, false
	}
	var outer map[string]any
	if decodeJSONUseNumber(body, &outer) == nil {
		if s, isStr := outer["message"].(string); isStr {
			var inner map[string]any
			if decodeJSONUseNumber([]byte(s), &inner) == nil {
				if msg, _ := inner["msg"].(string); msg == "method" {
					if name, _ := inner["method"].(string); name != "" {
						if !mapRPCParams(inner["params"], f) {
							return nil, false
						}
						b, err := json.Marshal(inner)
						if err != nil {
							return nil, false
						}
						outer["message"] = string(b)
						out, err := json.Marshal(outer)
						return out, err == nil
					}
				}
			}
		}
		if _, isJSONRPC := jsonRPCMethod(outer); isJSONRPC {
			if !mapRPCParams(outer["params"], f) {
				return nil, false
			}
			out, err := json.Marshal(outer)
			return out, err == nil
		}
		if _, isAction := actionJSONMethod(outer); isAction {
			sub := map[string]any{}
			for k, v := range outer {
				switch strings.ToLower(k) {
				case "id", "reqid", "requestid", "correlationid", "action", "type", "event", "op", "command", "method", "jsonrpc", "msg":
					continue
				}
				sub[k] = v
			}
			if !mapRPCParams(sub, f) {
				return nil, false
			}
			for k, v := range sub {
				outer[k] = v
			}
			out, err := json.Marshal(outer)
			return out, err == nil
		}
		if mapGraphQLDocObj(outer, f) {
			out, err := json.Marshal(outer)
			return out, err == nil
		}
		return nil, false
	}
	var batch []map[string]any
	if decodeJSONUseNumber(body, &batch) != nil || len(batch) == 0 {
		return nil, false
	}
	allRPC := true
	allGQL := true
	for _, b := range batch {
		if _, ok := jsonRPCMethod(b); !ok {
			allRPC = false
		}
		if _, isGQL := b["query"].(string); !isGQL {
			allGQL = false
		}
	}
	if !allRPC && !allGQL {
		return nil, false
	}
	changed := false
	for _, b := range batch {
		if allRPC && mapRPCParams(b["params"], f) {
			changed = true
		} else if allGQL && mapGraphQLDocObj(b, f) {
			changed = true
		}
	}
	if !changed {
		return nil, false
	}
	out, err := json.Marshal(batch)
	return out, err == nil
}

func isSocketIOQuery(p string) bool {
	_, rawQ, hasQ := strings.Cut(p, "?")
	if !hasQ || rawQ == "" {
		return false
	}
	q, err := url.ParseQuery(rawQ)
	return err == nil && q.Get("EIO") != "" && q.Get("transport") != ""
}

// hasRequestID reports whether path or an RPC/GraphQL request body holds an
// object ID (ADR 0109, ADR 0112, ADR 0113).
func hasRequestID(path string, body []byte) bool {
	found := false
	if _, isGQL := mapGraphQLURL(path, func(_, _ string) (string, bool) {
		found = true
		return "", false
	}); isGQL {
		pathOnly, _, _ := strings.Cut(path, "?")
		if hasID(pathOnly) {
			return true
		}
		if found {
			return true
		}
	} else if isSocketIOQuery(path) {
		pathOnly, _, _ := strings.Cut(path, "?")
		if hasID(pathOnly) {
			return true
		}
	} else if hasID(path) {
		return true
	}
	mapBodyIDs(body, func(_, _ string) (string, bool) {
		found = true
		return "", false
	})
	return found
}

// controlRequestSwap swaps every object ID in path and in an RPC or GraphQL
// body for a deterministic non-existent value of the same shape, returning
// the control path, control body, and [swapped, original] pairs (ADR 0109,
// ADR 0112, ADR 0113).
func controlRequestSwap(path string, body []byte) (cPath string, cBody []byte, swaps [][2]string, ok bool) {
	ids := map[string]bool{}
	_, isGQLPath := mapGraphQLURL(path, func(_, v string) (string, bool) {
		ids[strings.ToLower(v)] = true
		return "", false
	})
	isSIOPath := !isGQLPath && isSocketIOQuery(path)
	if isGQLPath || isSIOPath {
		pathOnly, _, _ := strings.Cut(path, "?")
		mapIDs(pathOnly, func(_, v string) (string, bool) {
			if reID.MatchString(v) {
				ids[strings.ToLower(v)] = true
			}
			return "", false
		})
	} else {
		mapIDs(path, func(_, v string) (string, bool) {
			if reID.MatchString(v) {
				ids[strings.ToLower(v)] = true
			}
			return "", false
		})
	}
	mapBodyIDs(body, func(_, v string) (string, bool) {
		ids[strings.ToLower(v)] = true
		return "", false
	})
	if len(ids) == 0 {
		return "", nil, nil, false
	}
	to := map[string]string{}
	taken := map[string]bool{}
	swapVal := func(s string) string {
		if t, has := to[s]; has {
			return t
		}
		var t string
		for k := 0; t == "" || ids[strings.ToLower(t)] || taken[t]; k++ {
			switch {
			case len(s) == 36 && strings.Count(s, "-") == 4:
				t = fmt.Sprintf("00000000-0000-4000-8000-%012x", 0xd0e5d+k)
			case strings.Trim(s, "0123456789") == "":
				t = strconv.Itoa(987654321 + k)
			default:
				pad := max(len(s)-4, 4)
				t = strings.Repeat("f", pad) + fmt.Sprintf("%04x", 0xfffe-k)
			}
		}
		to[s], taken[t] = t, true
		swaps = append(swaps, [2]string{t, s})
		return t
	}
	switch {
	case isGQLPath:
		pathOnly, _, _ := strings.Cut(path, "?")
		cPathOnly := mapIDs(pathOnly, func(_, s string) (string, bool) {
			if !reID.MatchString(s) {
				return "", false
			}
			return swapVal(s), true
		})
		swappedURL, _ := mapGraphQLURL(path, func(_, s string) (string, bool) {
			return swapVal(s), true
		})
		_, swappedQ, _ := strings.Cut(swappedURL, "?")
		cPath = cPathOnly + "?" + swappedQ
	case isSIOPath:
		pathOnly, rawQ, _ := strings.Cut(path, "?")
		cPathOnly := mapIDs(pathOnly, func(_, s string) (string, bool) {
			if !reID.MatchString(s) {
				return "", false
			}
			return swapVal(s), true
		})
		cPath = cPathOnly + "?" + rawQ
	default:
		cPath = mapIDs(path, func(_, s string) (string, bool) {
			if !reID.MatchString(s) {
				return "", false
			}
			return swapVal(s), true
		})
	}
	if nb, changed := mapBodyIDs(body, func(_, s string) (string, bool) {
		return swapVal(s), true
	}); changed {
		cBody = nb
	} else {
		cBody = body
	}
	return cPath, cBody, swaps, len(swaps) > 0
}

// requestControlValues maps control answer values back through swaps, mirroring
// controlValues for URL + RPC-body observations.
func requestControlValues(swaps [][2]string, k Answer) map[string]bool {
	if !clearAnswer(k) {
		return nil
	}
	var pairs []string
	for _, sw := range swaps {
		pairs = append(pairs, canonID(sw[0]), canonID(sw[1]))
	}
	back := strings.NewReplacer(pairs...)
	vals := map[string]bool{}
	for _, vs := range slots(k.Body) {
		for v := range vs {
			vals[back.Replace(canonID(v))] = true
		}
	}
	return vals
}

// requestObservation is A's two reads of an RPC POST request with the control
// read between them (ADR 0109).
type requestObservation struct {
	path                   string
	body                   []byte
	swaps                  [][2]string
	first, control, second Answer
	noise                  noiseSet
	noiseOK                bool
}

// observeRequest reads the control (swapped ID in path or RPC params, when
// guess is true) and A's second read, learning noise across the control read.
func observeRequest(first Answer, path string, body []byte, guess bool, send func(path string, body []byte) (Answer, error)) (o requestObservation, err error) {
	o = requestObservation{path: path, body: body, first: first}
	if cPath, cBody, swaps, ok := controlRequestSwap(path, body); guess && ok {
		o.swaps = swaps
		if o.control, err = send(cPath, cBody); err != nil {
			return o, err
		}
	}
	if o.second, err = send(path, body); err != nil {
		return o, err
	}
	o.noise, o.noiseOK = contentNoise(first, o.second)
	return o, nil
}

func (o requestObservation) basis() basis {
	if !hasRequestID(o.path, o.body) {
		return basis{noise: o.noise, noID: true}
	}
	return basis{noise: o.noise, control: requestControlValues(o.swaps, o.control)}
}

func (o requestObservation) controlUsable() bool {
	return clearAnswer(o.control) && o.basis().holdsData(o.first)
}

// rePrefixedID matches a separator-prefixed sequential identifier such as
// "room-102" or "room_007" (1-9 trailing digits). Requiring '-' or '_' avoids
// matching version or route names such as "v1", "login2", or "oauth2".
var rePrefixedID = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9-]{0,23}[-_])(\d{1,9})$`)

// controlGuessSwap is p with every reID and every separator-prefixed
// sequential ID (rePrefixedID, excluding UUIDs and 16+ hex strings) swapped
// for a non-existent control value of the same kind, preserving raw matrix
// parameters verbatim without percent-encoding ';' (ADR 0110).
func controlGuessSwap(p string) (string, [][2]string) {
	pathPart, query, hasQ := strings.Cut(p, "?")
	segs := strings.Split(pathPart, "/")

	ids := map[string]bool{}
	collect := func(base string) {
		if reID.MatchString(base) || rePrefixedID.MatchString(base) {
			ids[strings.ToLower(base)] = true
		}
	}
	for _, seg := range segs {
		rawBase, _, _ := strings.Cut(seg, ";")
		base := rawBase
		if u, err := url.PathUnescape(rawBase); err == nil {
			base = u
		}
		collect(base)
	}
	if hasQ {
		mapIDs("?"+query, func(_, v string) (string, bool) {
			collect(v)
			return "", false
		})
	}
	if len(ids) == 0 {
		return "", nil
	}

	var swaps [][2]string
	to := map[string]string{}
	taken := map[string]bool{}
	swapVal := func(base string) (string, bool) {
		isStd := reID.MatchString(base)
		var pref []string
		if !isStd {
			pref = rePrefixedID.FindStringSubmatch(base)
			if pref == nil {
				return "", false
			}
		}
		if t, ok := to[base]; ok {
			return t, true
		}
		var t string
		for k := 0; t == "" || ids[strings.ToLower(t)] || taken[t]; k++ {
			switch {
			case !isStd:
				t = pref[1] + strconv.Itoa(987654321+k)
			case len(base) == 36 && strings.Count(base, "-") == 4:
				t = fmt.Sprintf("00000000-0000-4000-8000-%012x", 0xd0e5d+k)
			case strings.Trim(base, "0123456789") == "":
				t = strconv.Itoa(987654321 + k)
			default:
				t = strings.Repeat("f", len(base)-4) + fmt.Sprintf("%04x", 0xfffe-k)
			}
		}
		to[base], taken[t] = t, true
		swaps = append(swaps, [2]string{t, base})
		return t, true
	}

	for i, seg := range segs {
		rawBase, rawMat, hasMat := strings.Cut(seg, ";")
		base := rawBase
		if u, err := url.PathUnescape(rawBase); err == nil {
			base = u
		}
		if t, ok := swapVal(base); ok {
			s := url.PathEscape(t)
			if hasMat {
				s += ";" + rawMat
			}
			segs[i] = s
		}
	}
	out := strings.Join(segs, "/")
	if !hasQ {
		return out, swaps
	}
	swappedQ := mapIDs("?"+query, func(_, v string) (string, bool) {
		return swapVal(v)
	})
	return out + swappedQ, swaps
}

// guessObservation holds A's read, the control read, and A's second read for
// an ID-guessing candidate path (ADR 0110).
type guessObservation struct {
	path                   string
	swaps                  [][2]string
	first, control, second Answer
	noise                  noiseSet
	noiseOK                bool
}

// observeGuess reads the non-existent control ID and A's second read for a
// guessed path through send.
func observeGuess(first Answer, path string, send func(path string) (Answer, error)) (guessObservation, error) {
	o := guessObservation{path: path, first: first}
	if !ok2xx(first) {
		return o, nil
	}
	cPath, swaps := controlGuessSwap(path)
	o.swaps = swaps
	var err error
	if cPath != "" {
		if o.control, err = send(cPath); err != nil {
			return o, err
		}
	}
	if o.second, err = send(path); err != nil {
		return o, err
	}
	o.noise, o.noiseOK = contentNoise(first, o.second)
	return o, nil
}

func (o guessObservation) basis() basis {
	if len(o.swaps) == 0 {
		// Never fall back to noID on a guessed ID: without a control swap,
		// nothing is proven as object-specific data.
		return basis{noise: o.noise}
	}
	return basis{noise: o.noise, control: requestControlValues(o.swaps, o.control)}
}

func (o guessObservation) controlUsable() bool {
	return clearAnswer(o.control) && o.basis().holdsData(o.first)
}
