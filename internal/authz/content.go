package authz

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
)

// A unit is one thing an answer shows, in a slot: an HTML page's text
// (slot: the text without its numbers) and its form controls' values
// (slot: the control's name), a JSON answer's leaf values (slot: the key
// path), or a React flight row's data (slot: the row's tag and key path),
// in an RSC answer or streamed inside a Next.js page's
// self.__next_f.push scripts (slot: "rsc:" first), where a client
// component's props are even when it does not render them (ADR 0074).
// Markup, other scripts, styles and React's pending Suspense fallbacks are
// not shown content, so a nonce, a per-request ID or a streaming order
// cannot differ in units.
type unit struct{ slot, value string }

// contentUnits counts the units of a body.
func contentUnits(b []byte) map[unit]int {
	u := map[unit]int{}
	t := bytes.TrimLeft(b, " \t\r\n")
	if len(t) > 0 && (t[0] == '{' || t[0] == '[') {
		// Every JSON value to the end of the body (one document, or NDJSON
		// rows), or none: a body that is JSON only at its start is text.
		if vs, ok := jsonValues(b); ok {
			for _, v := range vs {
				jsonUnits("", v, u)
			}
			return u
		}
	}
	if reFlightRow.Match(t) {
		flightUnits(t, u)
		return u
	}
	shown := map[string]bool{}
	htmlUnits(b, u, shown) // a page, a fragment or plain text (one text)
	if f := streamedRows(b); f != "" {
		streamedUnits(f, shown, u)
	}
	return u
}

func jsonUnits(path string, v any, u map[unit]int) {
	switch x := v.(type) {
	case map[string]any:
		if len(x) == 0 {
			u[unit{path, "{}"}]++
		}
		for k, e := range x {
			jsonUnits(path+"."+k, e, u)
		}
	case []any:
		if len(x) == 0 {
			u[unit{path, "[]"}]++
		}
		for _, e := range x {
			jsonUnits(path+"[]", e, u)
		}
	default:
		s, _ := json.Marshal(x)
		u[unit{path, string(s)}]++
	}
}

// htmlUnits adds a page's text and form values. Text runs end at a tag;
// comments do not split them (React puts <!-- --> between adjacent text).
func htmlUnits(b []byte, u map[unit]int, shown map[string]bool) {
	s := string(b)
	var text strings.Builder
	flush := func() {
		t := squash(html.UnescapeString(text.String()))
		if t != "" {
			u[unit{"text:" + reDigits.ReplaceAllString(t, "#"), t}]++
			shown[t] = true
		}
		text.Reset()
	}
	fallback := 0 // depth inside a pending Suspense boundary (<!--$?-->)
	depth := 0    // Suspense boundaries opened inside it
	for len(s) > 0 {
		i := strings.IndexByte(s, '<')
		if i < 0 {
			if fallback == 0 {
				text.WriteString(s)
			}
			break
		}
		if fallback == 0 {
			text.WriteString(s[:i])
		}
		s = s[i:]
		if strings.HasPrefix(s, "<!--") {
			end := strings.Index(s[4:], "-->")
			if end < 0 {
				break
			}
			c := s[4 : 4+end]
			s = s[4+end+3:]
			switch {
			case fallback > 0 && strings.HasPrefix(c, "$"):
				depth++
			case fallback > 0 && c == "/$":
				if depth == 0 {
					fallback = 0
				} else {
					depth--
				}
			case fallback == 0 && c == "$?":
				flush()
				fallback = 1
			}
			continue
		}
		name, attrs, rest, ok := htmlTag(s)
		if !ok {
			if fallback == 0 {
				text.WriteByte('<')
			}
			s = s[1:]
			continue
		}
		s = rest
		if fallback > 0 {
			continue
		}
		flush()
		for _, v := range attrs {
			shown[squash(v)] = true
		}
		switch name {
		case "script", "style", "template", "textarea", "title":
			end := strings.Index(strings.ToLower(s), "</"+name)
			if end < 0 {
				end = len(s)
			}
			if name == "textarea" || name == "title" {
				t := strings.TrimSpace(html.UnescapeString(s[:end]))
				u[unit{name + ":" + attrs["name"], t}]++
				shown[squash(t)] = true
			}
			s = s[end:]
		case "input":
			if v, ok := attrs["value"]; ok {
				u[unit{"input:" + attrs["name"], v}]++
			}
			if _, ok := attrs["checked"]; ok {
				u[unit{"checked:" + attrs["name"], attrs["value"]}]++
			}
		case "option":
			if _, ok := attrs["selected"]; ok {
				u[unit{"selected", attrs["value"]}]++
			}
		}
	}
	flush()
}

// squash joins a text's words with one space.
func squash(s string) string { return strings.Join(strings.Fields(s), " ") }

// streamedUnits adds the data of the flight rows a Next.js page streams in
// its scripts that the page's HTML does not show: a client component's
// props it renders only later (ADR 0074). The rows are another encoding of
// the same render, and Next.js streams them in more than one shape for the
// same page (one payload, or a first payload and a second one after a
// not-found, with the page's metadata in it: measured on Porchlet, where
// both shapes show the same HTML). So a value counts once, in the slot of
// the prop it is in, whatever its place in the tree; a value the HTML
// shows as text or an attribute is left out, as are React's own values
// (element types and keys, "$" references, null and booleans), values in
// no prop (a row that is a bare value: on Porchlet a number the layout
// sets, 2841 in one and 2892 in the other) and rows that are not JSON.
// Text rows (T) count as they are.
func streamedUnits(f string, shown map[string]bool, u map[unit]int) {
	var walk func(v any, key string)
	walk = func(v any, key string) {
		switch x := v.(type) {
		case []any:
			if len(x) == 4 && x[0] == "$" {
				walk(x[3], key) // an element: only its props
				return
			}
			for _, e := range x {
				walk(e, key)
			}
		case map[string]any:
			for k, e := range x {
				walk(e, k)
			}
		case string:
			if key == "" {
				return
			}
			if strings.HasPrefix(x, "$") {
				if !strings.HasPrefix(x, "$$") {
					return
				}
				x = x[1:] // React escapes a string that starts with "$"
			}
			if !shown[squash(x)] {
				b, _ := json.Marshal(x)
				u[unit{"rsc:" + key, string(b)}] = 1
			}
		case json.Number:
			if key != "" && !shown[x.String()] {
				u[unit{"rsc:" + key, x.String()}] = 1
			}
		}
	}
	for _, r := range flightRows(f) {
		m := reFlightRow.FindStringSubmatchIndex(r)
		if m == nil {
			continue
		}
		switch tag, rest := r[m[4]:m[5]], r[m[1]:]; tag {
		case "T":
			u[unit{"rsc:T", rest}] = 1
		case "":
			var v any
			d := json.NewDecoder(strings.NewReader(rest))
			d.UseNumber()
			if d.Decode(&v) == nil {
				walk(v, "")
			}
		}
	}
}

// reFlightRow is the start of a row of React's flight format (an RSC
// answer, text/x-component): a hex row ID, a colon and an optional tag.
var reFlightRow = regexp.MustCompile(`^([0-9a-f]+):([A-Z]*)`)

// flightUnits adds the leaf values of each flight row's JSON, in the slot
// of its tag and key path (the row ID left out: it is a place in the
// stream, not data). A line that starts no row continues the one before
// (a text row with a line break); a row that is not JSON is one value.
func flightUnits(b []byte, u map[unit]int) {
	for _, r := range flightRows(string(b)) {
		m := reFlightRow.FindStringSubmatchIndex(r)
		if m == nil {
			if r = strings.TrimSpace(r); r != "" {
				u[unit{"row", r}]++
			}
			continue
		}
		tag, rest := r[m[4]:m[5]], r[m[1]:]
		// Only model rows (no tag) and text rows (T) carry the app's data;
		// the other tags are the protocol's own rows (I imports, H hints, C a
		// stream's end, whose ID differs on every answer, D debug, W console,
		// E an error digest; measured on Porchlet, ADR 0074).
		if tag != "" && tag != "T" {
			continue
		}
		var v any
		d := json.NewDecoder(strings.NewReader(rest))
		d.UseNumber()
		if d.Decode(&v) == nil {
			jsonUnits(tag+":", v, u)
		} else {
			u[unit{"row:" + tag, rest}]++
		}
	}
}

// flightRows splits a flight answer into rows: a line that starts no row
// continues the one before (a text row with a line break).
func flightRows(s string) []string {
	var rows []string
	for l := range strings.SplitSeq(s, "\n") {
		if m := reFlightRow.FindStringIndex(l); m != nil || len(rows) == 0 {
			rows = append(rows, l)
		} else {
			rows[len(rows)-1] += "\n" + l
		}
	}
	return rows
}

// reDigits: a text's slot is the text with its numbers left out, so a
// count, a time or a date that changes stays in its slot ("views #").
var reDigits = regexp.MustCompile(`[0-9]+`)

// htmlTag reads a start or end tag at s[0] == '<': its lower-case name (an
// end tag's starts with "/"), its attributes and what follows it.
func htmlTag(s string) (name string, attrs map[string]string, rest string, ok bool) {
	i := 1
	if i < len(s) && (s[i] == '/' || s[i] == '!' || s[i] == '?') {
		i++
	}
	j := i
	for j < len(s) && (s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z' || s[j] >= '0' && s[j] <= '9' || s[j] == '-' || s[j] == ':') {
		j++
	}
	if j == i {
		return "", nil, "", false
	}
	name = strings.ToLower(s[1:j])
	attrs = map[string]string{}
	for j < len(s) {
		for j < len(s) && strings.IndexByte(" \t\r\n/", s[j]) >= 0 {
			j++
		}
		if j >= len(s) {
			break
		}
		if s[j] == '>' {
			return name, attrs, s[j+1:], true
		}
		k := j
		for j < len(s) && strings.IndexByte(" \t\r\n/>=", s[j]) < 0 {
			j++
		}
		key := strings.ToLower(s[k:j])
		for j < len(s) && strings.IndexByte(" \t\r\n", s[j]) >= 0 {
			j++
		}
		val := ""
		if j < len(s) && s[j] == '=' {
			j++
			for j < len(s) && strings.IndexByte(" \t\r\n", s[j]) >= 0 {
				j++
			}
			if j < len(s) && (s[j] == '"' || s[j] == '\'') {
				q := s[j]
				e := strings.IndexByte(s[j+1:], q)
				if e < 0 {
					return "", nil, "", false
				}
				val = s[j+1 : j+1+e]
				j += e + 2
			} else {
				k := j
				for j < len(s) && strings.IndexByte(" \t\r\n>", s[j]) < 0 {
					j++
				}
				val = s[k:j]
			}
		}
		if key == "" {
			j++
			continue
		}
		attrs[key] = html.UnescapeString(val)
	}
	return "", nil, "", false
}

// slots groups an answer's units by slot.
func slots(b []byte) map[string]map[string]int {
	out := map[string]map[string]int{}
	for k, n := range contentUnits(b) {
		if out[k.slot] == nil {
			out[k.slot] = map[string]int{}
		}
		out[k.slot][k.value] = n
	}
	return out
}

func sameValues(x, y map[string]int) bool {
	if len(x) != len(y) {
		return false
	}
	for v, n := range x {
		if y[v] != n {
			return false
		}
	}
	return true
}

// differingSlots lists the slots whose values differ between x and y.
func differingSlots(x, y map[string]map[string]int) map[string]bool {
	d := map[string]bool{}
	for k, v := range x {
		if !sameValues(v, y[k]) {
			d[k] = true
		}
	}
	for k, v := range y {
		if !sameValues(v, x[k]) {
			d[k] = true
		}
	}
	return d
}

// noiseSet is the slots whose values differ between two of A's reads
// with nothing done in between. Only the values that differed are left
// out: the values both reads showed (stable) are compared exactly, so one
// ticking number does not hide the other numbers of its slot (fresh review
// round 3 of PR #99; ADR 0074 card 7). A value neither read showed is
// never noise, whatever it looks like (card 9: no noise by shape).
type noiseSet map[string]slotNoise

type slotNoise struct {
	stable map[string]int  // values (with their counts) both reads showed
	seen   map[string]bool // every value either read showed
	lo, hi int             // how many values the slot held on the two reads
}

// diff says how z differs from A's reads in this noisy slot: the stable
// values z lacks, and whether its count is outside A's two. "" is no
// difference.
func (n slotNoise) diff(z map[string]int) string {
	var miss []string
	for v, c := range n.stable {
		if z[v] < c {
			miss = append(miss, fmt.Sprintf("%q*%d", v, c-z[v]))
		}
	}
	slices.Sort(miss)
	if t := total(z); t < n.lo || t > n.hi {
		miss = append(miss, fmt.Sprintf("count %d", t))
	}
	return strings.Join(miss, " ")
}

// contentNoise is the noise between two reads with nothing done in
// between. ok is false when the reads cannot be compared: an error,
// another status, or an answer that is not 2xx, which says nothing about
// the data and so is no base to compare with (card 9).
func contentNoise(x, y Answer) (noise noiseSet, ok bool) {
	if !ok2xx(x) || !ok2xx(y) || x.Status != y.Status {
		return nil, false
	}
	sx, sy := slots(x.Body), slots(y.Body)
	noise = noiseSet{}
	for k := range differingSlots(sx, sy) {
		st, seen := map[string]int{}, map[string]bool{}
		for v, c := range sx[k] {
			seen[v] = true
			if d := min(c, sy[k][v]); d > 0 {
				st[v] = d
			}
		}
		for v := range sy[k] {
			seen[v] = true
		}
		a, b := total(sx[k]), total(sy[k])
		noise[k] = slotNoise{stable: st, seen: seen, lo: min(a, b), hi: max(a, b)}
	}
	return noise, true
}

// basis is what a comparison with A's read rests on (ADR 0074 card 9):
// the noise between A's two reads, and which of A's values show whose
// data the answer holds.
//
// On a path that names an ID (hasID), that is decided by a control
// answer: A's request with every ID swapped for one that does not exist
// (controlPath). A value of A's the control does not show is about the
// object the ID names; a value it shows too (a layout, the framework's
// props, the user's own name in a header) is the same for any object and
// proves nothing. With no control answer (its read failed or was not
// clear), nothing proves A's data.
//
// A path with no ID has no control: there the older data model decides
// (appValues), and a byte-identical answer counts as A's. That model can
// take values the framework writes for data (fresh review round 2 of PR
// #103), so every route it decided is named in the check's summary.
type basis struct {
	noise noiseSet
	noID  bool
	// control is every value the control answer showed, nil when there is
	// none.
	control map[string]bool
}

// basisFor is the basis of a comparison on path p.
func basisFor(p string, noise noiseSet, control map[string]bool) basis {
	return basis{noise: noise, noID: !hasID(p), control: control}
}

// data reports which of base's values show whose data it holds.
func (b basis) data(base []byte) func(slot, v string) bool {
	switch {
	case b.noID:
		return appValues(base)
	case b.control == nil:
		return func(string, string) bool { return false }
	}
	return func(_, v string) bool {
		switch v {
		case "null", "true", "false", "[]", "{}":
			return false // the format's own values, as appValues
		}
		return !b.control[v]
	}
}

// holdsData: a byte-identical answer proves it is A's when the route has
// no ID (the older rule), or when a value of A's is data by the control
// outside the noise, as in compare: a value only one of A's reads showed
// in a noisy slot (a clock that moved between them) is not data, as the
// control, read between those reads, may have shown that slot at another
// moment (fresh review round 1 of PR #105, M4).
func (b basis) holdsData(a Answer) bool {
	if b.noID {
		return true
	}
	data := b.data(a.Body)
	for k, vs := range slots(a.Body) {
		n, noisy := b.noise[k]
		for v := range vs {
			if (!noisy || n.stable[v] > 0) && data(k, v) {
				return true
			}
		}
	}
	return false
}

// noDataText says why a comparison that found no difference proved
// nothing, for messages.
func (b basis) noDataText() string {
	switch {
	case b.noID:
		return "no value the app chose (not a status field or one the framework writes) matched outside what differs between account A's own reads"
	case b.control == nil:
		return "the control read (account A's request for an ID that does not exist) got no clear answer, so no value could show account A's data"
	}
	return "no value that shows account A's data (one the control answer, for an ID that does not exist, does not show) matched outside what differs between account A's own reads"
}

// controlPath is p with every ID in its path and query (reID) swapped for
// one of the same kind that does not exist, or "" when p names no ID.
func controlPath(p string) string {
	cp, _ := controlSwap(p)
	return cp
}

// controlSwap is controlPath with each swap made, as [swapped, original].
func controlSwap(p string) (string, [][2]string) {
	if !hasID(p) {
		return "", nil
	}
	var swaps [][2]string
	swap := func(s string) string {
		var t string
		nilIDs := os.Getenv("SIEGEKIT_ZZ_NIL_IDS") != "" // zz-measure (option D2), removed before merge
		switch {
		case len(s) == 36 && strings.Count(s, "-") == 4:
			t = "00000000-0000-4000-8000-0000000d0e5d"
			if nilIDs {
				t = "00000000-0000-0000-0000-000000000000"
			}
		case strings.Trim(s, "0123456789") == "":
			t = "987654321"
			if nilIDs {
				t = "-1"
			}
		default:
			t = strings.Repeat("f", len(s)-1) + "e"
			if nilIDs {
				t = strings.Repeat("0", len(s))
			}
		}
		if strings.EqualFold(t, s) { // never the ID itself
			last := "0"
			if strings.HasSuffix(t, "0") {
				last = "1"
			}
			t = t[:len(t)-1] + last
		}
		swaps = append(swaps, [2]string{t, s})
		return t
	}
	pathPart, query, hasQ := strings.Cut(p, "?")
	segs := strings.Split(pathPart, "/")
	for i, s := range segs {
		if reID.MatchString(s) {
			segs[i] = swap(s)
		}
	}
	out := strings.Join(segs, "/")
	if hasQ {
		// Pairs split at & and ;, as queryPairs (and hasID) read them.
		var b strings.Builder
		start := 0
		for i := 0; i <= len(query); i++ {
			if i < len(query) && query[i] != '&' && query[i] != ';' {
				continue
			}
			kv := query[start:i]
			if k, v, ok := strings.Cut(kv, "="); ok {
				if u, err := url.QueryUnescape(v); err == nil {
					v = u
				}
				if reID.MatchString(v) {
					kv = k + "=" + swap(v)
				}
			}
			b.WriteString(kv)
			if i < len(query) {
				b.WriteByte(query[i])
			}
			start = i + 1
		}
		out += "?" + b.String()
	}
	return out, swaps
}

// controlValues is every value of the control answer k to A's request
// for path p, or nil when it is not a clear answer (clearAnswer): an
// error, a 429 or a 5xx says nothing about what an object's page shows.
// Each ID the control swapped is mapped back to A's in its values, so the
// ID the page echoes is not taken for A's data (fresh review round 2 of PR
// #105, R2-1).
func controlValues(p string, k Answer) map[string]bool {
	if !clearAnswer(k) {
		return nil
	}
	_, swaps := controlSwap(p)
	vals := map[string]bool{}
	for _, vs := range slots(k.Body) {
		for v := range vs {
			for _, sw := range swaps {
				v = strings.ReplaceAll(v, sw[0], sw[1])
			}
			vals[v] = true
		}
	}
	return vals
}

// evidence is what comparing an answer y with base, one of the two reads
// with nothing done in between that noise came from, proves (ADR 0074
// cards 8 and 9). It is the one place every access-control decision that
// compares content reads: A's read unchanged or changed, the method
// check, and the read check's "same as A".
type evidence int

const (
	// eNone: nothing proved either way. y shows, in a noisy slot, a value
	// neither of the two reads showed, which may be noise or may hide a
	// change, or no data value (basis.data) matched outside the noise.
	eNone evidence = iota
	// eSame: no difference, every value of y in a noisy slot is one the
	// two reads showed, and at least one data value matched outside the
	// noise.
	eSame
	// eChanged: an exact difference: another status, a slot outside the
	// noise with other values, or a noisy slot without a value both reads
	// showed or with a count outside theirs.
	eChanged
)

func compare(base, y Answer, b basis) evidence {
	if base.Status != y.Status {
		return eChanged
	}
	sb, sy := slots(base.Body), slots(y.Body)
	for k := range differingSlots(sb, sy) {
		if n, noisy := b.noise[k]; !noisy || n.diff(sy[k]) != "" {
			return eChanged
		}
	}
	if unseenValue(sb, sy, b.noise) {
		return eNone
	}
	data := b.data(base.Body)
	for k, vs := range sb {
		n, noisy := b.noise[k]
		for v := range vs {
			if (!noisy || n.stable[v] > 0) && data(k, v) {
				return eSame
			}
		}
	}
	return eNone
}

// unseen reports whether compare's eNone came from a value neither of A's
// reads showed (true) or from no data value matching (false), for
// messages.
func unseen(base, y Answer, noise noiseSet) bool {
	return unseenValue(slots(base.Body), slots(y.Body), noise)
}

// unseenValue: y shows, in a slot that differs from base, a value neither
// of A's reads showed in that noisy slot.
func unseenValue(sb, sy map[string]map[string]int, noise noiseSet) bool {
	for k := range differingSlots(sb, sy) {
		n := noise[k]
		for v := range sy[k] {
			if !n.seen[v] {
				return true
			}
		}
	}
	return false
}

// appValues reports which of a body's values the app chose, the only
// values a match of which shows whose data an answer holds: the text and
// form values of a page, and in JSON and React flight answers a string or
// number in a named field (a JSON key or a component's prop), not a status
// field (statusSlot). Values the format or framework writes itself never
// count: null, booleans and empty containers, and in flight rows React's
// element types and keys, its "$" references and every value outside an
// element's props, such as the build ID and the router's tree in row 0:
// a React app's data reaches the browser only as props or text rows
// (fresh review round 1 of PR #103).
func appValues(b []byte) func(slot, v string) bool {
	plain := func(slot, v string) bool {
		switch v {
		case "null", "true", "false", "[]", "{}":
			return false
		}
		return !statusSlot(slot)
	}
	t := bytes.TrimLeft(b, " \t\r\n")
	if len(t) > 0 && (t[0] == '{' || t[0] == '[') {
		if _, ok := jsonValues(b); ok {
			return plain
		}
	}
	if !reFlightRow.Match(t) {
		return func(string, string) bool { return true }
	}
	props := map[unit]bool{}
	var walk func(v any, path, key string, in bool)
	walk = func(v any, path, key string, in bool) {
		switch x := v.(type) {
		case []any:
			if len(x) == 4 && x[0] == "$" {
				walk(x[3], path+"[]", "", true) // an element: only its props
				return
			}
			for _, e := range x {
				walk(e, path+"[]", key, in)
			}
		case map[string]any:
			for k, e := range x {
				walk(e, path+"."+k, k, in)
			}
		case string:
			if !in {
				return
			}
			if key != "" && (!strings.HasPrefix(x, "$") || strings.HasPrefix(x, "$$")) {
				j, _ := json.Marshal(x)
				props[unit{path, string(j)}] = true
			}
		case json.Number:
			if in && key != "" {
				props[unit{path, x.String()}] = true
			}
		}
	}
	for _, r := range flightRows(string(t)) {
		m := reFlightRow.FindStringSubmatchIndex(r)
		if m == nil || m[5] > m[4] {
			continue // a text row's lines and its other rows are not JSON props
		}
		var v any
		d := json.NewDecoder(strings.NewReader(r[m[1]:]))
		d.UseNumber()
		if d.Decode(&v) == nil {
			walk(v, ":", "", false)
		}
	}
	return func(slot, v string) bool {
		switch {
		case strings.HasPrefix(slot, "row"):
			return true // a row that is not JSON: as text
		case strings.HasPrefix(slot, "T:"):
			return plain(slot, v) // a text row
		}
		return props[unit{slot, v}] && plain(slot, v)
	}
}

// statusSlot: a JSON or flight slot whose key is a status field
// (statusKeys), such as ok or message: it says how a request went, not
// whose data the answer holds (fresh review round 4 of PR #99).
func statusSlot(k string) bool {
	var key string
	switch {
	case strings.HasPrefix(k, "rsc:"):
		key = k[len("rsc:"):]
	case strings.HasPrefix(k, ".") || strings.HasPrefix(k, ":.") || strings.HasPrefix(k, "T:."):
		key = k[strings.LastIndex(k, ".")+1:]
	default:
		return false
	}
	for strings.HasSuffix(key, "[]") {
		key = strings.TrimSuffix(key, "[]")
	}
	return statusKeys[strings.ToLower(key)]
}

// contentChangeStayed: a slot shows other values after than before,
// outside the noise, and the settle read shows the same: in a slot outside
// the noise the same values as after, in a noisy slot the same difference.
// A slot that differs on every answer, such as a render time, does not
// stay.
func contentChangeStayed(before, after, settle Answer, noise noiseSet) bool {
	if after.Status != before.Status {
		return settle.Status == after.Status
	}
	sb, sa, ss := slots(before.Body), slots(after.Body), slots(settle.Body)
	for k := range differingSlots(sb, sa) {
		n, noisy := noise[k]
		switch {
		case !noisy:
			if sameValues(sa[k], ss[k]) {
				return true
			}
		case n.diff(sa[k]) != "" && n.diff(sa[k]) == n.diff(ss[k]):
			return true
		}
	}
	return false
}

// sameShape: the same slots with as many values each, so y can be x with
// some values changed (then A reads again to see which are noise).
func sameShape(x, y Answer) bool {
	sx, sy := slots(x.Body), slots(y.Body)
	if len(sx) != len(sy) {
		return false
	}
	for k, v := range sx {
		w, ok := sy[k]
		if !ok || total(v) != total(w) {
			return false
		}
	}
	return true
}

func total(v map[string]int) (n int) {
	for _, c := range v {
		n += c
	}
	return n
}

var reNextF = regexp.MustCompile(`self\.__next_f\.push\(\[1,("(?:[^"\\]|\\.)*")\]\)`)

// streamedRows joins the flight rows Next.js streams in an HTML page's
// self.__next_f.push scripts, in their order.
func streamedRows(b []byte) string {
	var f strings.Builder
	for _, m := range reNextF.FindAllSubmatch(b, -1) {
		var str string
		if json.Unmarshal(m[1], &str) == nil {
			f.WriteString(str)
		}
	}
	return f.String()
}

// isPage reports whether a body is an HTML page: a PUT, PATCH or DELETE
// answered with one may be a page that ignored the method (Next.js renders
// a page for any method, issue #95).
func isPage(b []byte) bool {
	b = bytes.TrimLeft(b, " \t\r\n")
	n := min(len(b), 14)
	h := bytes.ToLower(b[:n])
	return bytes.HasPrefix(h, []byte("<!doctype html")) || bytes.HasPrefix(h, []byte("<html"))
}

// jsonValues decodes every JSON value in b up to its end. It is false when
// any part of b is not JSON.
func jsonValues(b []byte) ([]any, bool) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var vs []any
	for {
		var v any
		switch err := d.Decode(&v); {
		case err == io.EOF:
			return vs, len(vs) > 0
		case err != nil:
			return nil, false
		}
		vs = append(vs, v)
	}
}
