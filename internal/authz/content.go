package authz

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"io"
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
// round 3 of PR #99; ADR 0074 card 7).
type noiseSet map[string]slotNoise

type slotNoise struct {
	stable map[string]int  // values (with their counts) both reads showed
	seen   map[string]bool // every value either read showed
	lo, hi int             // how many values the slot held on the two reads
	// shapes, option H (card 8): the shapes (shape) that both reads
	// showed values of here, none of them stable. A slot's values of such
	// a shape differ on every read of A with nothing done in between, such
	// as a render time or a per-render key, so another value of that
	// shape is noise too and says nothing about whose data the answer is.
	shapes map[string]bool
}

// Option H's shape of a value: its times as ⏱ (an ISO 8601 date and
// time, a time of day, or "N minutes ago"), its tokens as ~ (a run of 16
// or more letters, digits, _ or -, such as a per-render key or a UUID),
// and every other number kept as it is, so a count beside a render time
// is still compared.
var (
	reShapeTime = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?|\b\d{1,2}:\d{2}(?::\d{2}(?:\.\d+)?)?\b|\b\d+ (?:second|minute|hour|day|week|month|year)s? ago\b`)
	reToken     = regexp.MustCompile(`[A-Za-z0-9_-]{16,}`)
)

func shape(v string) string {
	return reToken.ReplaceAllString(reShapeTime.ReplaceAllString(v, "⏱"), "~")
}

// noiseOnly reports whether v has a shape that A's two reads showed only
// unstable values of in this slot (option H).
func (n slotNoise) noiseOnly(v string) bool {
	return protoH && n.shapes[shape(v)]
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
		sn := slotNoise{stable: st, seen: seen, lo: min(a, b), hi: max(a, b), shapes: map[string]bool{}}
		fixed, inX, inY := map[string]bool{}, map[string]bool{}, map[string]bool{}
		for v := range st {
			fixed[shape(v)] = true
		}
		for v, c := range sx[k] {
			if c > st[v] {
				inX[shape(v)] = true
			}
		}
		for v, c := range sy[k] {
			if c > st[v] {
				inY[shape(v)] = true
			}
		}
		for sh := range inX {
			if inY[sh] && !fixed[sh] {
				sn.shapes[sh] = true
			}
		}
		noise[k] = sn
	}
	return noise, true
}

// contentChanged: y has another status, or shows other values than x in
// a slot outside the noise, or in a noisy slot outside its noise.
func contentChanged(x, y Answer, noise noiseSet) bool {
	if x.Status != y.Status {
		return true
	}
	sy := slots(y.Body)
	for k := range differingSlots(slots(x.Body), sy) {
		if n, noisy := noise[k]; !noisy || n.diff(sy[k]) != "" {
			return true
		}
	}
	return false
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
	for k, vs := range sb {
		if statusSlot(k) {
			continue
		}
		if n, noisy := noise[k]; !noisy && len(vs) > 0 || noisy && len(n.stable) > 0 {
			return eSame
		}
	}
	return eNone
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

// contentHasUnits: a value outside the noise, so equal answers show the
// same data rather than nothing that can be told apart.
func contentHasUnits(x Answer, noise noiseSet) bool {
	for k := range slots(x.Body) {
		if n, noisy := noise[k]; !noisy || len(n.stable) > 0 {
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
