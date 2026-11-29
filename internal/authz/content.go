package authz

import (
	"bytes"
	"encoding/json"
	"html"
	"regexp"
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
		var v any
		d := json.NewDecoder(bytes.NewReader(b))
		d.UseNumber()
		if d.Decode(&v) == nil {
			jsonUnits("", v, u)
			return u
		}
	}
	if reFlightRow.Match(t) {
		flightUnits(t, u)
		return u
	}
	htmlUnits(b, u) // a page, a fragment or plain text (one text)
	if f := streamedRows(b); f != "" {
		r := map[unit]int{}
		flightUnits([]byte(f), r)
		for k, n := range r {
			u[unit{"rsc:" + k.slot, k.value}] += n
		}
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
func htmlUnits(b []byte, u map[unit]int) {
	s := string(b)
	var text strings.Builder
	flush := func() {
		t := strings.Join(strings.Fields(html.UnescapeString(text.String())), " ")
		if t != "" {
			u[unit{"text:" + reDigits.ReplaceAllString(t, "#"), t}]++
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
		switch name {
		case "script", "style", "template", "textarea", "title":
			end := strings.Index(strings.ToLower(s), "</"+name)
			if end < 0 {
				end = len(s)
			}
			if name == "textarea" || name == "title" {
				t := strings.TrimSpace(html.UnescapeString(s[:end]))
				u[unit{name + ":" + attrs["name"], t}]++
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

// reFlightRow is the start of a row of React's flight format (an RSC
// answer, text/x-component): a hex row ID, a colon and an optional tag.
var reFlightRow = regexp.MustCompile(`^([0-9a-f]+):([A-Z]*)`)

// flightUnits adds the leaf values of each flight row's JSON, in the slot
// of its tag and key path (the row ID left out: it is a place in the
// stream, not data). A line that starts no row continues the one before
// (a text row with a line break); a row that is not JSON is one value.
func flightUnits(b []byte, u map[unit]int) {
	var rows []string
	for l := range strings.SplitSeq(string(b), "\n") {
		if m := reFlightRow.FindStringIndex(l); m != nil || len(rows) == 0 {
			rows = append(rows, l)
		} else {
			rows[len(rows)-1] += "\n" + l
		}
	}
	for _, r := range rows {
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

// contentNoise is the slots whose values differ between two reads with
// nothing done in between. ok is false when the reads cannot be compared
// (an error or another status).
func contentNoise(x, y Answer) (noise map[string]bool, ok bool) {
	if x.Err != "" || y.Err != "" || x.Status != y.Status {
		return nil, false
	}
	return differingSlots(slots(x.Body), slots(y.Body)), true
}

// contentChanged: y has another status, or shows other values than x in
// a slot outside the noise.
func contentChanged(x, y Answer, noise map[string]bool) bool {
	if x.Status != y.Status {
		return true
	}
	for k := range differingSlots(slots(x.Body), slots(y.Body)) {
		if !noise[k] {
			return true
		}
	}
	return false
}

// contentChangeStayed: a slot outside the noise shows other values after
// than before, and the same values on the settle read as after. A slot
// that differs on every answer, such as a render time, does not stay.
func contentChangeStayed(before, after, settle Answer, noise map[string]bool) bool {
	if after.Status != before.Status {
		return settle.Status == after.Status
	}
	sb, sa, ss := slots(before.Body), slots(after.Body), slots(settle.Body)
	for k := range differingSlots(sb, sa) {
		if !noise[k] && sameValues(sa[k], ss[k]) {
			return true
		}
	}
	return false
}

// contentHasUnits: a slot outside the noise, so equal answers show the
// same data rather than nothing that can be told apart.
func contentHasUnits(x Answer, noise map[string]bool) bool {
	for k := range slots(x.Body) {
		if !noise[k] {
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
