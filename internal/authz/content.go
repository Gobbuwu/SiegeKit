package authz

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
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
	htmlUnits(b, u, shown, nil) // a page, a fragment or plain text (one text)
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
func htmlUnits(b []byte, u map[unit]int, shown map[string]bool, ord *[]unit) {
	s := string(b)
	add := func(k unit) { // TEMPORARY ord: option POS reads units in page order
		u[k]++
		if ord != nil {
			*ord = append(*ord, k)
		}
	}
	var text strings.Builder
	flush := func() {
		t := squash(html.UnescapeString(text.String()))
		if t != "" {
			add(unit{"text:" + reDigits.ReplaceAllString(t, "#"), t})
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
				add(unit{name + ":" + attrs["name"], t})
				shown[squash(t)] = true
			}
			s = s[end:]
		case "input":
			if v, ok := attrs["value"]; ok {
				add(unit{"input:" + attrs["name"], v})
			}
			if _, ok := attrs["checked"]; ok {
				add(unit{"checked:" + attrs["name"], attrs["value"]})
			}
		case "option":
			if _, ok := attrs["selected"]; ok {
				add(unit{"selected", attrs["value"]})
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
// round 3 of PR #99; ADR 0074 card 7).
type noiseSet map[string]slotNoise

type slotNoise struct {
	stable map[string]int  // values (with their counts) both reads showed
	seen   map[string]bool // every value either read showed
	lo, hi int             // how many values the slot held on the two reads
	// masks, option H (card 8), by shape (shape): the shapes that both
	// reads showed values of here, none of them stable, with the marks
	// (times and tokens) that differed between the two reads at the same
	// place. Such a mark differs on every read of A with nothing done in
	// between, such as a render time or a per-render key, so another value
	// there is noise too; every other part of the value, a date or an ID
	// beside the clock included, is compared exactly (fresh review round 1
	// of PR #103).
	masks map[string]mask
}

// mask: which of a shape's spans differed between A's two reads (vary),
// and the values both reads showed with those spans masked (keys).
type mask struct {
	vary []bool
	keys map[string]bool
}

// A span of a value: literal text (mark ""), a time (mark ⏱) or a token
// (mark ~).
type span struct{ text, mark string }

// Option H's shape of a value: its times as ⏱ (an ISO 8601 date and
// time, a time of day, or "N minutes ago"), its tokens as ~ (a run of 16
// or more letters, digits, _ or -, such as a per-render key or a UUID),
// and every other number kept as it is, so a count beside a render time
// is still compared.
var (
	reShapeTime = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?|\b\d{1,2}:\d{2}(?::\d{2}(?:\.\d+)?)?\b|\b\d+ (?:second|minute|hour|day|week|month|year)s? ago\b`)
	reToken     = regexp.MustCompile(`[A-Za-z0-9_-]{16,}`)
)

// spans splits v into its literal text, times and tokens.
func spans(v string) []span {
	var out []span
	lit := func(s string) {
		last := 0
		for _, m := range reToken.FindAllStringIndex(s, -1) {
			if m[0] > last {
				out = append(out, span{s[last:m[0]], ""})
			}
			out = append(out, span{s[m[0]:m[1]], "~"})
			last = m[1]
		}
		if last < len(s) {
			out = append(out, span{s[last:], ""})
		}
	}
	last := 0
	for _, m := range reShapeTime.FindAllStringIndex(v, -1) {
		lit(v[last:m[0]])
		out = append(out, span{v[m[0]:m[1]], "⏱"})
		last = m[1]
	}
	lit(v[last:])
	return out
}

func shape(v string) string { return masked(spans(v), nil) }

// masked joins spans with every mark masked where vary is nil, and only
// the marks vary names otherwise.
func masked(sp []span, vary []bool) string {
	var b strings.Builder
	for i, p := range sp {
		if p.mark != "" && (vary == nil || vary[i]) {
			b.WriteString(p.mark)
		} else {
			b.WriteString(p.text)
		}
	}
	return b.String()
}

// noiseOnly reports whether v is noise by its shape (option H): A's two
// reads showed only unstable values of its shape in this slot, and v is
// one of them outside the marks that differed between the two reads.
func (n slotNoise) noiseOnly(v string) bool {
	if protoRule == "E" || protoRule == "STRUCT" || ecLike() { // TEMPORARY
		return false
	}
	m, ok := n.masks[shape(v)]
	if !ok {
		return false
	}
	sp := spans(v)
	return len(sp) == len(m.vary) && m.keys[masked(sp, m.vary)]
}

// shapeMask is the mask of one shape from the unstable values of that
// shape on each of A's two reads (each value once per extra count), or
// false when they do not split into the same spans.
func shapeMask(xs, ys []string) (mask, bool) {
	sx, sy := make([][]span, len(xs)), make([][]span, len(ys))
	for i, v := range xs {
		sx[i] = spans(v)
	}
	for i, v := range ys {
		sy[i] = spans(v)
	}
	n := len(sx[0])
	for _, sp := range append(append([][]span{}, sx...), sy...) {
		if len(sp) != n {
			return mask{}, false
		}
	}
	m := mask{vary: make([]bool, n), keys: map[string]bool{}}
	for i := range n {
		if sx[0][i].mark == "" {
			continue
		}
		at := func(ss [][]span) []string {
			var t []string
			for _, sp := range ss {
				t = append(t, sp[i].text)
			}
			slices.Sort(t)
			return t
		}
		m.vary[i] = !slices.Equal(at(sx), at(sy))
	}
	inX := map[string]bool{}
	for _, sp := range sx {
		inX[masked(sp, m.vary)] = true
	}
	for _, sp := range sy {
		if k := masked(sp, m.vary); inX[k] {
			m.keys[k] = true
		}
	}
	return m, true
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
// between. ok is false when the reads cannot be compared (an error or
// another status).
func contentNoise(x, y Answer) (noise noiseSet, ok bool) {
	if x.Err != "" || y.Err != "" || x.Status != y.Status {
		return nil, false
	}
	if ecLike() && (!ok2xx(x) || !ok2xx(y)) { // TEMPORARY fix 58: no inconclusive base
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
		sn := slotNoise{stable: st, seen: seen, lo: min(a, b), hi: max(a, b), masks: map[string]mask{}}
		fixed, inX, inY := map[string]bool{}, map[string][]string{}, map[string][]string{}
		for v := range st {
			fixed[shape(v)] = true
		}
		for v, c := range sx[k] {
			for range c - st[v] {
				inX[shape(v)] = append(inX[shape(v)], v)
			}
		}
		for v, c := range sy[k] {
			for range c - st[v] {
				inY[shape(v)] = append(inY[shape(v)], v)
			}
		}
		for sh, xs := range inX {
			if ys := inY[sh]; len(ys) > 0 && !fixed[sh] {
				if m, ok := shapeMask(xs, ys); ok {
					sn.masks[sh] = m
				}
			}
		}
		noise[k] = sn
	}
	return noise, true
}

// evidence is what comparing an answer y with base, one of the two reads
// with nothing done in between that noise came from, proves (ADR 0074
// card 8). It is the one place every access-control decision that
// compares content reads: A's read unchanged or changed, the method
// check, and the read check's "same as A".
type evidence int

const (
	// eNone: nothing proved either way. y shows, in a noisy slot, a value
	// neither of the two reads showed, which may be noise or may hide a
	// change, or no data value outside the noise was compared.
	eNone evidence = iota
	// eSame: no difference, every value of y in a noisy slot is one the
	// two reads showed, and at least one data value (not a status field
	// such as ok or message) matched outside the noise.
	eSame
	// eChanged: an exact difference: another status, a slot outside the
	// noise with other values, or a noisy slot without a value both reads
	// showed or with a count outside theirs.
	eChanged
)

func compare(base, y Answer, noise noiseSet) evidence {
	switch protoRule { // TEMPORARY
	case "POS":
		if n, ok := noise[keyPos]; ok {
			return posCompare(base, y, n.seen)
		}
		return eNone
	case "STRUCT":
		if e, ok := structCompare(base, y); ok {
			return e
		}
	}
	if base.Status != y.Status {
		return eChanged
	}
	sb, sy := slots(base.Body), slots(y.Body)
	unseen := false
	for k := range differingSlots(sb, sy) {
		n, noisy := noise[k]
		if !noisy || n.diff(sy[k]) != "" {
			return eChanged
		}
		for v := range sy[k] {
			if !n.seen[v] && !n.noiseOnly(v) {
				unseen = true
			}
		}
	}
	if unseen {
		return eNone
	}
	app := appValues(base.Body)
	if ctrlOn() { // TEMPORARY
		head := app
		if !hybHead(noise) {
			app = ctrlApp(noise)
		}
		defer func() { noCtrlTrace(noise, base, sb, head) }()
	}
	for k, vs := range sb {
		n, noisy := noise[k]
		for v := range vs {
			if (!noisy || n.stable[v] > 0) && app(k, v) {
				return eSame
			}
		}
	}
	return eNone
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
	if n, ok := noise[keyPos]; ok && protoRule == "POS" { // TEMPORARY
		return posStayed(before, after, settle, n.seen)
	}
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

// ==== TEMPORARY prototypes ====

// TEMPORARY (PR #103 design-options measurement, removed before merge):
// four prototype rules behind SIEGEKIT_PROTO_RULE, each as small as it can
// be, measured beside the head's rule (H plus the round 1 fixes):
//
//   - E: no noise by shape (noiseOnly is never true).
//   - CTRL: a control answer in place of the "what is data" model: a value
//     proves whose data an answer holds only when a control answer (A's
//     request with every ID in its path or query swapped for one that does
//     not exist) does not show it. No ID, no control, no proof.
//   - POS: a third read of A after a delay, and noise by position: a unit is
//     a word at its place in the answer (an HTML text run, a form control, a
//     JSON or flight leaf, by order and path), and noise is every place
//     where any two of A's three reads differ. The data model is the head's.
//   - STRUCT: decide only on structured answers (JSON, React flight): an
//     HTML page compared with another that is not byte-identical outside
//     its nonce attributes proves nothing. Noise as E on structured answers.

var protoRule = os.Getenv("SIEGEKIT_PROTO_RULE")

// posDelay is the wait before A's third read under POS.
var posDelay = func() time.Duration {
	if ms, err := strconv.Atoi(os.Getenv("SIEGEKIT_PROTO_DELAY_MS")); err == nil {
		return time.Duration(ms) * time.Millisecond
	}
	return time.Second
}()

// Special noiseSet keys; no slot starts with a NUL byte.
const (
	keyPos  = "\x00pos"
	keyCtrl = "\x00ctrl"
)

// ---- STRUCT ----

func structured(b []byte) bool {
	t := bytes.TrimLeft(b, " \t\r\n")
	if len(t) > 0 && (t[0] == '{' || t[0] == '[') {
		if _, ok := jsonValues(b); ok {
			return true
		}
	}
	return reFlightRow.Match(t)
}

var reNonceAttr = regexp.MustCompile(`\snonce="[^"]*"`)

func structCompare(base, y Answer) (evidence, bool) {
	if structured(base.Body) && structured(y.Body) {
		return 0, false // compared as the head does, without shape noise
	}
	if base.Status != y.Status {
		return eChanged, true
	}
	if bytes.Equal(reNonceAttr.ReplaceAll(base.Body, nil), reNonceAttr.ReplaceAll(y.Body, nil)) {
		for k := range slots(base.Body) {
			if strings.HasPrefix(k, "text:") || strings.HasPrefix(k, "input:") || strings.HasPrefix(k, "textarea:") {
				return eSame, true
			}
		}
	}
	return eNone, true
}

// ---- POS ----

type punit struct {
	value string
	data  bool
}

// posUnits are an answer's words by place.
func posUnits(b []byte) map[string]punit {
	out := map[string]punit{}
	words := func(p, s string, data bool) {
		for j, w := range strings.Fields(s) {
			out[fmt.Sprintf("%s#%d", p, j)] = punit{w, data}
		}
	}
	t := bytes.TrimLeft(b, " \t\r\n")
	if len(t) > 0 && (t[0] == '{' || t[0] == '[') {
		if vs, ok := jsonValues(b); ok {
			for i, v := range vs {
				posJSON(fmt.Sprintf("j%d", i), "", v, false, true, words, out)
			}
			return out
		}
	}
	if reFlightRow.Match(t) {
		posFlight("f", string(t), words, out)
		return out
	}
	var ord []unit
	htmlUnits(b, map[unit]int{}, map[string]bool{}, &ord)
	for i, k := range ord {
		words(fmt.Sprintf("h%d:%s", i, strings.SplitN(k.slot, ":", 2)[0]), k.value, true)
	}
	if f := streamedRows(b); f != "" {
		posFlight("s", f, words, out)
	}
	return out
}

// posJSON walks a JSON value with array indices kept. flight marks the
// head's flight data rule (only element props with a key, no "$" refs);
// in tells whether the walk is inside an element's props.
func posJSON(p, key string, v any, flight, in bool, words func(string, string, bool), out map[string]punit) {
	plain := func(s string) bool { return !flight || (in && key != "") }
	switch x := v.(type) {
	case []any:
		if flight && len(x) == 4 && x[0] == "$" {
			for i, e := range x[:3] {
				posJSON(fmt.Sprintf("%s[%d]", p, i), "", e, flight, false, words, out)
			}
			posJSON(p+"[3]", "", x[3], flight, true, words, out)
			return
		}
		if len(x) == 0 {
			out[p] = punit{"[]", false}
		}
		for i, e := range x {
			posJSON(fmt.Sprintf("%s[%d]", p, i), key, e, flight, in, words, out)
		}
	case map[string]any:
		if len(x) == 0 {
			out[p] = punit{"{}", false}
		}
		for k, e := range x {
			posJSON(p+"."+k, k, e, flight, in, words, out)
		}
	case string:
		d := plain(x) && !statusKeys[strings.ToLower(key)]
		if flight && strings.HasPrefix(x, "$") && !strings.HasPrefix(x, "$$") {
			d = false
		}
		words(p, x, d)
		if strings.TrimSpace(x) == "" {
			out[p] = punit{strconv.Quote(x), false}
		}
	case json.Number:
		out[p] = punit{x.String(), plain("") && !statusKeys[strings.ToLower(key)]}
	default:
		s, _ := json.Marshal(x)
		out[p] = punit{string(s), false}
	}
}

func posFlight(prefix, f string, words func(string, string, bool), out map[string]punit) {
	for i, r := range flightRows(f) {
		p := fmt.Sprintf("%s%d", prefix, i)
		m := reFlightRow.FindStringSubmatchIndex(r)
		if m == nil {
			words(p+"row", r, true)
			continue
		}
		tag, rest := r[m[4]:m[5]], r[m[1]:]
		if tag != "" && tag != "T" {
			continue
		}
		if tag == "T" {
			words(p+"T", rest, true)
			continue
		}
		var v any
		d := json.NewDecoder(strings.NewReader(rest))
		d.UseNumber()
		if d.Decode(&v) == nil {
			posJSON(p, "", v, true, false, words, out)
		} else {
			words(p+"row", rest, true)
		}
	}
}

// posNoise3 is the places where any two of A's three reads differ; false
// when the three cannot be compared (an error or another status).
func posNoise3(x, y, z Answer) (map[string]bool, bool) {
	if x.Err != "" || y.Err != "" || z.Err != "" || x.Status != y.Status || y.Status != z.Status {
		return nil, false
	}
	us := []map[string]punit{posUnits(x.Body), posUnits(y.Body), posUnits(z.Body)}
	noisy := map[string]bool{}
	for i, a := range us {
		for p, u := range a {
			for j, b := range us {
				if i != j && b[p].value != u.value {
					noisy[p] = true
				}
				if _, ok := b[p]; !ok {
					noisy[p] = true
				}
			}
		}
	}
	return noisy, true
}

func posCompare(base, y Answer, noisy map[string]bool) evidence {
	if base.Status != y.Status {
		return eChanged
	}
	pb, py := posUnits(base.Body), posUnits(y.Body)
	data := false
	for p, u := range pb {
		if noisy[p] {
			continue
		}
		v, ok := py[p]
		if !ok || v.value != u.value {
			posTrace(pb, py, p)
			return eChanged
		}
		data = data || u.data
	}
	for p := range py {
		if _, ok := pb[p]; !ok && !noisy[p] {
			return eChanged
		}
	}
	if data {
		return eSame
	}
	return eNone
}

func posStayed(before, after, settle Answer, noisy map[string]bool) bool {
	if after.Status != before.Status {
		return settle.Status == after.Status
	}
	pb, pa, ps := posUnits(before.Body), posUnits(after.Body), posUnits(settle.Body)
	keys := map[string]bool{}
	for p := range pb {
		keys[p] = true
	}
	for p := range pa {
		keys[p] = true
	}
	for p := range keys {
		if noisy[p] {
			continue
		}
		b, bok := pb[p]
		a, aok := pa[p]
		s, sok := ps[p]
		if (bok != aok || b.value != a.value) && aok == sok && a.value == s.value {
			posDump(p, b.value, a.value, before, after, settle)
			return true
		}
	}
	return false
}

// withPos stores POS noise in a noiseSet.
func withPos(n noiseSet, noisy map[string]bool) noiseSet {
	if n == nil {
		n = noiseSet{}
	}
	n[keyPos] = slotNoise{seen: noisy}
	return n
}

// ---- CTRL ----

// ctrlPath is p with every ID in its path and query swapped for one that
// does not exist, or "" when p names no ID.
func ctrlPath(p string) string {
	if !hasID(p) {
		return ""
	}
	swap := func(s string) string {
		switch {
		case len(s) == 36 && strings.Count(s, "-") == 4:
			return "00000000-0000-4000-8000-0000000d0e5d"
		case strings.Trim(s, "0123456789") == "":
			return "987654321"
		}
		return strings.Repeat("f", len(s)-1) + "e"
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
		var qs []string
		for _, kv := range strings.Split(query, "&") {
			k, v, ok := strings.Cut(kv, "=")
			if ok && reID.MatchString(v) {
				v = swap(v)
			}
			if ok {
				qs = append(qs, k+"="+v)
			} else {
				qs = append(qs, k)
			}
		}
		out += "?" + strings.Join(qs, "&")
	}
	return out
}

// withCtrl stores the values of a control answer in a noiseSet; a missing
// control (no ID, an error) stores none, so no value is data.
func withCtrl(n noiseSet, k Answer, ok bool, where string) noiseSet {
	if n == nil {
		n = noiseSet{}
	}
	vals := map[string]bool{}
	if ok && k.Err == "" {
		for _, vs := range slots(k.Body) {
			for v := range vs {
				vals[v] = true
			}
		}
	}
	n[keyCtrl] = slotNoise{seen: vals, lo: map[bool]int{true: 1}[ok && k.Err == ""], stable: map[string]int{where: 1}}
	return n
}

// ctrlApp: under CTRL, a value is data when a control was read and does
// not show it (format literals never are).
func ctrlApp(n noiseSet) func(slot, v string) bool {
	c, ok := n[keyCtrl]
	return func(_ string, v string) bool {
		switch v {
		case "null", "true", "false", "[]", "{}":
			return false
		}
		return ok && c.lo == 1 && !c.seen[v]
	}
}

// ctrlHasData: a byte-identical answer proves A's data only when a value
// of base is data by the control.
func ctrlHasData(base Answer, n noiseSet) bool {
	if hybHead(n) { // the head: same bytes are A's answer
		return true
	}
	app := ctrlApp(n)
	for k, vs := range slots(base.Body) {
		for v := range vs {
			if app(k, v) {
				return true
			}
		}
	}
	return false
}

func ctrlOn() bool { return protoRule == "CTRL" || ecLike() }

// ecLike: EC, or HYB (EC, but on a comparison with no control answer, a
// route with no ID, the head's data model decides what is data).
func ecLike() bool { return protoRule == "EC" || protoRule == "HYB" }

// hybHead: under HYB, this comparison had no control answer, so the
// head's data model (appValues) decides.
func hybHead(n noiseSet) bool {
	c, ok := n[keyCtrl]
	return protoRule == "HYB" && !(ok && c.lo == 1)
}

// noCtrlTrace prints, on stderr, a comparison that had no control answer
// (no ID in its path) and that the head's data model would have taken as
// proof of A's data: the proof the control rule loses there.
func noCtrlTrace(noise noiseSet, base Answer, sb map[string]map[string]int, head func(string, string) bool) {
	c, ok := noise[keyCtrl]
	if ok && c.lo == 1 {
		return
	}
	where := "unknown"
	for w := range c.stable {
		where = w
	}
	for k, vs := range sb {
		n, noisy := noise[k]
		for v := range vs {
			if (!noisy || n.stable[v] > 0) && head(k, v) {
				fmt.Fprintf(os.Stderr, "PROTO-NOCTRL %s\n", where)
				return
			}
		}
	}
}

// noneUnseen: compare's eNone came from a value neither of A's reads
// showed (true) or from no data value matching (false); fix 63.
func noneUnseen(base, y Answer, noise noiseSet) bool {
	sb, sy := slots(base.Body), slots(y.Body)
	for k := range differingSlots(sb, sy) {
		n, noisy := noise[k]
		if !noisy {
			continue
		}
		for v := range sy[k] {
			if !n.seen[v] && !n.noiseOnly(v) {
				return true
			}
		}
	}
	return false
}

// posTrace prints where POS read a change (place kinds and counts only,
// no values), for tracing its findings on Porchlet.
func posTrace(pb, py map[string]punit, p string) {
	kind := func(m map[string]punit) (h, s int) {
		for q := range m {
			switch {
			case strings.HasPrefix(q, "h"):
				h++
			case strings.HasPrefix(q, "s"):
				s++
			}
		}
		return
	}
	bh, bs := kind(pb)
	yh, ys := kind(py)
	k := p
	if i := strings.IndexAny(p, "#.[:"); i > 0 {
		k = p[:i]
	}
	fmt.Fprintf(os.Stderr, "PROTO-POSDIFF at %s base html %d stream %d, other html %d stream %d\n", k, bh, bs, yh, ys)
}

// posDump writes, only when SIEGEKIT_PROTO_DUMP names a folder, the place
// and values POS read as "changed and stayed", with the three bodies, for
// tracing its Porchlet findings privately (TEMPORARY).
var posDumpN int

func posDump(p, b, a string, before, after, settle Answer) {
	d := os.Getenv("SIEGEKIT_PROTO_DUMP")
	if d == "" {
		return
	}
	posDumpN++
	f := fmt.Sprintf("%s/stay-%d", d, posDumpN)
	_ = os.WriteFile(f+".txt", []byte(fmt.Sprintf("place %s\nbefore %q\nafter %q\n", p, b, a)), 0o600)
	_ = os.WriteFile(f+"-before.body", before.Body, 0o600)
	_ = os.WriteFile(f+"-after.body", after.Body, 0o600)
	_ = os.WriteFile(f+"-settle.body", settle.Body, 0o600)
}
