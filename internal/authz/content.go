package authz

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/htmltag"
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
			// ASCII-only lower case keeps every byte where it is, so the
			// index cuts s at the same place (strings.ToLower changes
			// lengths: an invalid byte grows to 3, "İ" shrinks).
			end := strings.Index(string(htmltag.Lower([]byte(s))), "</"+name)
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
			u[unit{"rsc:T", flightText(rest)}] = 1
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
// answer, text/x-component): a hex row ID, a colon and an optional
// one-byte tag. The tags are React's own (processBinaryChunk in
// packages/react-client/src/ReactFlightClient.js, React v19.2.0): A to Z,
// "#", "r" and "x" end at a line break, and the length-framed ones
// (flightFramed) include lower-case o, s, l, g and m; any other byte
// starts a model row's JSON.
var reFlightRow = regexp.MustCompile(`^([0-9a-f]+):([A-Z#rxoslgm]?)`)

// flightFramed are the tags of rows framed by a length in hex and a comma
// instead of a line break: T is text, the others binary data (an
// ArrayBuffer, typed arrays, a DataView), the same source.
const flightFramed = "TAOoUSsLlGgMmV"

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
		// Only model rows (no tag) and length-framed rows (text and binary
		// data) carry the app's data; the other tags are the protocol's
		// own rows (I imports, H hints, C a stream's end, whose ID differs
		// on every answer, D debug, W console, E an error digest; measured
		// on Porchlet, ADR 0074).
		switch {
		case tag == "":
		case strings.Contains(flightFramed, tag):
			// Text or binary data the app sent, never JSON.
			u[unit{"row:" + tag, flightText(rest)}]++
			continue
		default:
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

// flightRows splits a flight answer into rows. A length-framed row
// (id:T<hex length>,<text>, or a binary row, flightFramed) takes exactly
// its length in bytes, line breaks included, and the next row follows it
// on the same line: React's client reads the next row ID right after the
// length (ROW_CHUNK_BY_LENGTH, same source) (fresh
// review round 3 of PR #105: a decoder on "400,<text>" read the number and
// dropped the text, so two answers with other long texts compared the
// same). Any other line that starts no row continues the one before.
func flightRows(s string) []string {
	var rows []string
	for s != "" {
		if m := reFlightText.FindStringSubmatchIndex(s); m != nil {
			if n, ok := hexLen(s[m[2]:m[3]], len(s)-m[1]); ok {
				end := m[1] + n
				rows = append(rows, s[:end])
				s = strings.TrimPrefix(s[end:], "\n")
				continue
			}
		}
		l, after, _ := strings.Cut(s, "\n")
		if reFlightRow.MatchString(l) || len(rows) == 0 {
			rows = append(rows, l)
		} else {
			rows[len(rows)-1] += "\n" + l
		}
		s = after
	}
	return rows
}

// hexLen is a row's length in hex (reFlightText's digits), when it is at
// most limit, read digit by digit as React reads it, so it never overflows.
func hexLen(h string, limit int) (int, bool) {
	n := 0
	for _, c := range h {
		d := strings.IndexRune("0123456789abcdef", c)
		if d < 0 {
			return 0, false
		}
		if n = n*16 + d; n > limit {
			return 0, false
		}
	}
	return n, true
}

// reFlightText is the head of a length-framed row, with its length in
// hex.
var reFlightText = regexp.MustCompile(`^[0-9a-f]+:[` + flightFramed + `]([0-9a-f]+),`)

// flightText is a length-framed row's payload, after its length.
func flightText(rest string) string {
	_, t, _ := strings.Cut(rest, ",")
	return t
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
		return !b.control[canonID(v)] // as controlValues stores them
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

// Likeness is how two groups of reads of one request compare (ADR 0091):
// each group sent the same way, the two with one thing changed, such as
// the User-Agent or a value.
type Likeness int

const (
	// Alike: the same status, and in every slot a read of one group shows
	// what a read of the other shows. What varies varies within the
	// groups too: noise.
	Alike Likeness = iota
	// DigitsSplit: like Alike, but in a slot no read of one group shows
	// what a read of the other shows, and they would if numbers were
	// left out: render times that fell apart on these reads, or a count
	// of results. More reads tell which.
	DigitsSplit
	// Unclear: a read failed or varied in status, or a slot's values
	// differ between the groups, no read of one showing what a read of the
	// other shows, but not as one stable value on each side.
	Unclear
	// Unlike: every read of one group got one status and every read of
	// the other another, or a slot shows one value on every read of one
	// group and another, in its words, on every read of the other.
	Unlike
)

// CompareGroups compares the reads xs with the reads ys on their status
// and content, read as access-control reads it (slots), and on markup as
// sameMarkup reads it. Unlike access-control's comparison it needs no value to show
// whose data an answer holds, and compares answers of any status.
func CompareGroups(xs, ys []Answer) Likeness {
	if len(xs) == 0 || len(ys) == 0 {
		return Unclear
	}
	for _, a := range slices.Concat(xs, ys) {
		if a.Err != "" {
			return Unclear
		}
	}
	switch sx, sy := statusesOf(xs), statusesOf(ys); {
	case len(sx) > 1 || len(sy) > 1:
		return Unclear
	case sx[0] != sy[0]:
		return Unlike
	}
	sxs, sys := slotsOf(xs), slotsOf(ys)
	if len(xs) > 1 && len(ys) > 1 {
		dropOnce(slices.Concat(sxs, sys))
	}
	keys := map[string]bool{}
	for _, s := range slices.Concat(sxs, sys) {
		for k := range s {
			keys[k] = true
		}
	}
	res := Alike
	for k := range keys {
		vx, vy := slotValues(sxs, k, nil), slotValues(sys, k, nil)
		switch {
		case overlap(vx, vy):
			// A read of each group showed the same: nothing here tells
			// the groups apart.
		case overlap(slotValues(sxs, k, noDigits), slotValues(sys, k, noDigits)):
			// When multi-read numeric ranges overlap across all positions
			// (e.g. Gitea's two HTML render timers), differing numbers are
			// intra-group noise; otherwise treat as a split to confirm with more reads.
			if len(xs) > 1 && len(ys) > 1 && digitsOverlap(sxs, sys, k) {
				break
			}
			res = max(res, DigitsSplit)
		case len(vx) == 1 && len(vy) == 1:
			return Unlike
		default:
			res = Unclear
		}
	}
	if res == Alike && !sameMarkup(xs, ys) {
		return Unclear
	}
	return res
}

// sameMarkup checks what the slots do not read, markup: when each group's
// answers are the same to the byte, the two groups' must be too;
// otherwise their raw byte-length ranges must overlap (preserving constant-length
// random JSON challenges or tokens with varying digit runs), falling back to
// digit-normalized length overlap when raw lengths only miss by timing digit widths
// (such as 9ms vs 10ms).
func sameMarkup(xs, ys []Answer) bool {
	if sameBytes(xs) && sameBytes(ys) {
		return bytes.Equal(xs[0].Body, ys[0].Body)
	}
	lx, hx := lengthRange(xs)
	ly, hy := lengthRange(ys)
	if hx >= ly && hy >= lx {
		return true
	}
	lx, hx = markupLengthRange(xs)
	ly, hy = markupLengthRange(ys)
	return hx >= ly && hy >= lx
}

func sameBytes(as []Answer) bool {
	for _, a := range as[1:] {
		if !bytes.Equal(a.Body, as[0].Body) {
			return false
		}
	}
	return true
}

func lengthRange(as []Answer) (lo, hi int) {
	lo, hi = len(as[0].Body), len(as[0].Body)
	for _, a := range as[1:] {
		lo, hi = min(lo, len(a.Body)), max(hi, len(a.Body))
	}
	return lo, hi
}

var zeroByte = []byte("0")

func markupLengthRange(as []Answer) (lo, hi int) {
	n0 := len(reDigits.ReplaceAll(as[0].Body, zeroByte))
	lo, hi = n0, n0
	for _, a := range as[1:] {
		n := len(reDigits.ReplaceAll(a.Body, zeroByte))
		lo, hi = min(lo, n), max(hi, n)
	}
	return lo, hi
}

func statusesOf(as []Answer) []string {
	var out []string
	for _, a := range as {
		out = append(out, fmt.Sprint(a.Status))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func slotsOf(as []Answer) []map[string]map[string]int {
	out := make([]map[string]map[string]int, len(as))
	for i, a := range as {
		out[i] = slots(a.Body)
	}
	return out
}

// slotValues is each read's values in slot k, written as one string,
// without repeats. norm, when set, rewrites each value first, so values it
// makes equal are counted together.
func slotValues(reads []map[string]map[string]int, k string, norm func(string) string) []string {
	var out []string
	for _, s := range reads {
		n := map[string]int{}
		for v, c := range s[k] {
			if norm != nil {
				v = norm(v)
			}
			n[v] += c
		}
		var vs []string
		for v, c := range n {
			vs = append(vs, fmt.Sprintf("%q*%d", v, c))
		}
		slices.Sort(vs)
		out = append(out, strings.Join(vs, " "))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// dropOnce leaves out of reads every value only one read shows, such as a
// per-request token: it varies within a group as much as between them,
// as access-control leaves out the values that differ between A's two
// reads (ADR 0074 item 11). Values whose digit-stripped shape has another
// repeating value in the same slot (such as timing variants like "2ms"
// alongside repeated "0ms") are kept so numeric jitter is not turned into
// a missing slot or a bogus stable difference.
func dropOnce(reads []map[string]map[string]int) {
	seen := map[[2]string]int{}
	for _, s := range reads {
		for k, vs := range s {
			for v := range vs {
				seen[[2]string{k, v}]++
			}
		}
	}
	maxShape := map[[2]string]int{}
	for kv, n := range seen {
		sk := [2]string{kv[0], noDigits(kv[1])}
		maxShape[sk] = max(maxShape[sk], n)
	}
	for _, s := range reads {
		for k, vs := range s {
			for v := range vs {
				if seen[[2]string{k, v}] == 1 && maxShape[[2]string{k, noDigits(v)}] == 1 {
					delete(vs, v)
				}
			}
		}
	}
}

func overlap(x, y []string) bool {
	return slices.ContainsFunc(x, func(v string) bool { return slices.Contains(y, v) })
}

// noDigits writes every number in v as 0, so values that differ only in
// their numbers, such as two render times, are one (ADR 0091).
func noDigits(v string) string { return reDigits.ReplaceAllString(v, "0") }

func cmpNum(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if c := cmp.Compare(len(a), len(b)); c != 0 {
		return c
	}
	return cmp.Compare(a, b)
}

func cmpNums(a, b []string) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if c := cmpNum(a[i], b[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a), len(b))
}

func readShapeNums(s map[string]map[string]int, k string) (string, map[string][][]string) {
	n := map[string]int{}
	byShape := map[string][][]string{}
	for v, c := range s[k] {
		sh := noDigits(v)
		n[sh] += c
		nums := reDigits.FindAllString(v, -1)
		for range c {
			byShape[sh] = append(byShape[sh], nums)
		}
	}
	var vs []string
	for sh, c := range n {
		vs = append(vs, fmt.Sprintf("%q*%d", sh, c))
	}
	slices.Sort(vs)
	for sh := range byShape {
		slices.SortFunc(byShape[sh], cmpNums)
	}
	return strings.Join(vs, " "), byShape
}

func digitsOverlap(sxs, sys []map[string]map[string]int, k string) bool {
	gx := map[string][]map[string][][]string{}
	for _, s := range sxs {
		sig, bm := readShapeNums(s, k)
		gx[sig] = append(gx[sig], bm)
	}
	gy := map[string][]map[string][][]string{}
	for _, s := range sys {
		sig, bm := readShapeNums(s, k)
		gy[sig] = append(gy[sig], bm)
	}
	for sig, bx := range gx {
		by := gy[sig]
		if len(bx) < 2 || len(by) < 2 {
			continue
		}
		if shapesOverlap(bx, by) {
			return true
		}
	}
	return false
}

func shapesOverlap(bx, by []map[string][][]string) bool {
	for sh, list0 := range bx[0] {
		for i, nums0 := range list0 {
			for j, v0 := range nums0 {
				loX, hiX := v0, v0
				for _, r := range bx[1:] {
					if i >= len(r[sh]) || j >= len(r[sh][i]) || len(r[sh][i]) != len(nums0) {
						return false
					}
					v := r[sh][i][j]
					if cmpNum(v, loX) < 0 {
						loX = v
					}
					if cmpNum(v, hiX) > 0 {
						hiX = v
					}
				}
				loY, hiY := "", ""
				for yi, r := range by {
					if i >= len(r[sh]) || j >= len(r[sh][i]) || len(r[sh][i]) != len(nums0) {
						return false
					}
					v := r[sh][i][j]
					if yi == 0 {
						loY, hiY = v, v
						continue
					}
					if cmpNum(v, loY) < 0 {
						loY = v
					}
					if cmpNum(v, hiY) > 0 {
						hiY = v
					}
				}
				if cmpNum(hiX, loY) < 0 || cmpNum(hiY, loX) < 0 {
					return false
				}
			}
		}
	}
	return true
}
