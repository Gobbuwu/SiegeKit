package coderoutes

import (
	"bytes"
	"net/url"
	"slices"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

// The JavaScript and TypeScript extractor tokenizes each file (strings,
// template literals, comments and regular expression literals are told
// apart, so a route-shaped string in a comment or a regex is not read as
// code) and looks for two shapes:
//
//   - Rocket.Chat's REST API: API.v1.addRoute('name' or ['a', 'b'],
//     options, { get() {...}, post() {...} }) and the chained form
//     API.v1.get('name', options, handler).post(...), under /api/v1/
//     (API.default under /api/, API.experimental under /api/experimental/).
//   - Express: x.get('/path', handler), x.all('/path', ...),
//     x.route('/path').get(...), with a string path starting with "/".
//     A router mounted with app.use('/prefix', router) is not followed:
//     its routes are found without the prefix.
//
// The query parameters a handler reads are taken from this.queryParams
// (Rocket.Chat) and req.query (Express): member reads (.x, ['x']) and
// destructuring (const { a, b } = this.queryParams).

type jsTokKind int

const (
	tIdent jsTokKind = iota
	tString
	tTemplate     // a dynamic template literal piece (not a constant)
	tTemplateTail // a dynamic template literal piece after an earlier path piece
	tNumber
	tPunct
	tRegex
)

func isTemplateKind(k jsTokKind) bool { return k == tTemplate || k == tTemplateTail }

const maxTemplateNest = 64

type jsTok struct {
	kind jsTokKind
	text string // identifier, punctuation, or a string's value
}

type jsResult struct {
	routes     []found
	unresolved int
}

// jsScan adds the routes of one file to res.
func jsScan(src []byte, res *jsResult) {
	toks := tokenizeJS(src)
	scanRocketChat(toks, res)
	scanExpress(toks, res)
}

var jsRegexAfterWord = map[string]bool{
	"return": true, "typeof": true, "case": true, "do": true, "else": true, "in": true, "of": true,
	"new": true, "delete": true, "void": true, "throw": true, "yield": true, "await": true, "instanceof": true,
}

// tokenizeJS splits source into tokens. It never fails: input it cannot
// read ends the token list early.
func tokenizeJS(src []byte) []jsTok {
	t := &jsTokenizer{src: src}
	t.run(false)
	return t.out
}

type jsTokenizer struct {
	src  []byte
	i    int
	nest int
	out  []jsTok
}

func (t *jsTokenizer) regexAllowed() bool {
	if len(t.out) == 0 {
		return true
	}
	last := t.out[len(t.out)-1]
	switch last.kind {
	case tIdent:
		return jsRegexAfterWord[last.text]
	case tPunct:
		return last.text != ")" && last.text != "]" && last.text != "}"
	}
	return false
}

// run tokenizes until the end, or, with untilBrace, until the "}" that
// closes a template's ${.
func (t *jsTokenizer) run(untilBrace bool) {
	depth := 0
	src := t.src
	for t.i < len(src) {
		c := src[t.i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			t.i++
		case c == '/' && t.i+1 < len(src) && src[t.i+1] == '/':
			for t.i < len(src) && src[t.i] != '\n' {
				t.i++
			}
		case c == '/' && t.i+1 < len(src) && src[t.i+1] == '*':
			end := bytes.Index(src[t.i+2:], []byte("*/"))
			if end < 0 {
				t.i = len(src)
			} else {
				t.i += end + 4
			}
		case c == '\'' || c == '"':
			s, ok := t.quoted(c)
			if !ok {
				return
			}
			t.out = append(t.out, jsTok{tString, s})
		case c == '`':
			t.template()
		case c == '/' && t.regexAllowed():
			t.regex()
			t.out = append(t.out, jsTok{tRegex, ""})
		case isIdentStart(c):
			j := t.i
			for j < len(src) && isIdentPart(src[j]) {
				j++
			}
			t.out = append(t.out, jsTok{tIdent, string(src[t.i:j])})
			t.i = j
		case c >= '0' && c <= '9':
			j := t.i
			for j < len(src) && (isIdentPart(src[j]) || src[j] == '.') {
				j++
			}
			t.out = append(t.out, jsTok{tNumber, string(src[t.i:j])})
			t.i = j
		default:
			if untilBrace {
				if c == '{' {
					depth++
				} else if c == '}' {
					if depth == 0 {
						t.i++
						return
					}
					depth--
				}
			}
			// Keep "?." and "..." as one token; others one byte.
			if c == '.' && t.i+2 < len(src) && src[t.i+1] == '.' && src[t.i+2] == '.' {
				t.out = append(t.out, jsTok{tPunct, "..."})
				t.i += 3
				continue
			}
			if c == '?' && t.i+1 < len(src) && src[t.i+1] == '.' && !(t.i+2 < len(src) && src[t.i+2] >= '0' && src[t.i+2] <= '9') {
				t.out = append(t.out, jsTok{tPunct, "."})
				t.i += 2
				continue
			}
			t.out = append(t.out, jsTok{tPunct, string(c)})
			t.i++
		}
	}
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

func isIdentPart(c byte) bool { return isIdentStart(c) || c >= '0' && c <= '9' }

// quoted reads a '...' or "..." string at t.i and returns its value with
// simple escapes undone.
func (t *jsTokenizer) quoted(q byte) (string, bool) {
	var b strings.Builder
	i := t.i + 1
	for i < len(t.src) {
		c := t.src[i]
		switch {
		case c == '\\' && i+1 < len(t.src):
			n := t.src[i+1]
			switch n {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case '\n':
			default:
				b.WriteByte(n)
			}
			i += 2
		case c == q:
			t.i = i + 1
			return b.String(), true
		case c == '\n':
			t.i = i
			return b.String(), true // unterminated: stop the string here
		default:
			b.WriteByte(c)
			i++
		}
	}
	t.i = len(t.src)
	return b.String(), false
}

// template reads a template literal. A literal without ${...} emits one
// tString token. One with ${...} keeps its first non-empty literal piece as a
// tTemplate and later pieces as tTemplateTail (so trailing segments like
// /settings after `users/${id}` are not emitted as root paths), and tokenizes
// each ${...} expression inside balanced "{" and "}" punctuation tokens so
// outer call arguments stay balanced (ADR 0067, ADR 0104).
func (t *jsTokenizer) template() {
	var b strings.Builder
	dynamic := false
	seenText := false
	emitPiece := func(s string) {
		kind := tTemplate
		if seenText {
			kind = tTemplateTail
		} else if s != "" {
			seenText = true
		}
		t.out = append(t.out, jsTok{kind, s})
	}
	t.i++
	for t.i < len(t.src) {
		c := t.src[t.i]
		switch {
		case c == '\\' && t.i+1 < len(t.src):
			n := t.src[t.i+1]
			switch n {
			case 'n':
				b.WriteByte('\n')
				t.i += 2
			case 't':
				b.WriteByte('\t')
				t.i += 2
			case 'r':
				b.WriteByte('\r')
				t.i += 2
			case '\r':
				t.i += 2
				if t.i < len(t.src) && t.src[t.i] == '\n' {
					t.i++
				}
			case '\n':
				t.i += 2
			default:
				b.WriteByte(n)
				t.i += 2
			}
		case c == '`':
			t.i++
			if dynamic {
				emitPiece(b.String())
			} else {
				t.out = append(t.out, jsTok{tString, b.String()})
			}
			return
		case c == '$' && t.i+1 < len(t.src) && t.src[t.i+1] == '{':
			dynamic = true
			piece := b.String()
			if strings.Contains(piece, "?") && strings.HasSuffix(piece, "=") {
				piece += "1"
			}
			emitPiece(piece)
			b.Reset()
			t.i += 2
			t.out = append(t.out, jsTok{tPunct, "{"})
			if t.nest < maxTemplateNest {
				t.nest++
				t.run(true)
				t.nest--
			} else {
				t.skipUntilBrace()
			}
			t.out = append(t.out, jsTok{tPunct, "}"})
		default:
			b.WriteByte(c)
			t.i++
		}
	}
	if dynamic {
		emitPiece(b.String())
	} else {
		t.out = append(t.out, jsTok{tString, b.String()})
	}
}

// skipUntilBrace advances past an overly nested ${...} expression without
// recursing, stopping after its closing "}" or at EOF.
func (t *jsTokenizer) skipUntilBrace() {
	depth := 0
	for t.i < len(t.src) {
		c := t.src[t.i]
		switch c {
		case '\\':
			t.i += 2
		case '{':
			depth++
			t.i++
		case '}':
			t.i++
			if depth == 0 {
				return
			}
			depth--
		default:
			t.i++
		}
	}
}

// regex skips a regular expression literal at t.i.
func (t *jsTokenizer) regex() {
	i := t.i + 1
	class := false
	for i < len(t.src) {
		c := t.src[i]
		switch {
		case c == '\\':
			i += 2
			continue
		case c == '\n':
			t.i = i
			return
		case c == '[':
			class = true
		case c == ']':
			class = false
		case c == '/' && !class:
			i++
			for i < len(t.src) && isIdentPart(t.src[i]) {
				i++
			}
			t.i = i
			return
		}
		i++
	}
	t.i = len(t.src)
}

// matchClose returns the index of the token closing the bracket at i, or
// -1.
func matchClose(toks []jsTok, i int) int {
	open := toks[i].text
	close := map[string]string{"(": ")", "[": "]", "{": "}"}[open]
	depth := 0
	for j := i; j < len(toks); j++ {
		if toks[j].kind != tPunct {
			continue
		}
		switch toks[j].text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			depth--
			if depth == 0 {
				if toks[j].text != close {
					return -1
				}
				return j
			}
		}
	}
	return -1
}

// splitArgs returns the [start, end) token ranges of the arguments of the
// call whose "(" is at open and ")" at close.
func splitArgs(toks []jsTok, open, close int) [][2]int {
	var out [][2]int
	start, depth := open+1, 0
	for j := open + 1; j < close; j++ {
		if toks[j].kind != tPunct {
			continue
		}
		switch toks[j].text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			depth--
		case ",":
			if depth == 0 {
				out = append(out, [2]int{start, j})
				start = j + 1
			}
		}
	}
	if start < close {
		out = append(out, [2]int{start, close})
	}
	return out
}

// literalStrings returns the strings of an argument that is one string or
// an array of strings; ok is false for anything else.
func literalStrings(toks []jsTok, a [2]int) ([]string, bool) {
	n := a[1] - a[0]
	if n == 1 && toks[a[0]].kind == tString {
		return []string{toks[a[0]].text}, true
	}
	if n >= 2 && toks[a[0]].text == "[" && toks[a[1]-1].text == "]" {
		var out []string
		for j := a[0] + 1; j < a[1]-1; j++ {
			switch {
			case toks[j].kind == tString:
				out = append(out, toks[j].text)
			case toks[j].kind == tPunct && toks[j].text == ",":
			default:
				return nil, false
			}
		}
		return out, len(out) > 0
	}
	return nil, false
}

var rcBase = map[string]string{"v1": "/api/v1/", "default": "/api/", "experimental": "/api/experimental/"}

var jsHTTPMethods = map[string]string{"get": "GET", "post": "POST", "put": "PUT", "delete": "DELETE", "patch": "PATCH", "head": "HEAD", "options": "OPTIONS", "all": "*"}

// scanRocketChat finds API.<version> chains.
func scanRocketChat(toks []jsTok, res *jsResult) {
	for i := 0; i+3 < len(toks); i++ {
		if toks[i].kind != tIdent || toks[i].text != "API" || toks[i+1].text != "." || toks[i+2].kind != tIdent {
			continue
		}
		if i > 0 && toks[i-1].text == "." {
			continue // x.API.v1: not Rocket.Chat's
		}
		base, ok := rcBase[toks[i+2].text]
		if !ok {
			continue
		}
		j := i + 3
		for j+2 < len(toks) && toks[j].text == "." && toks[j+1].kind == tIdent {
			name := toks[j+1].text
			k := j + 2
			if toks[k].text == "<" { // TypeScript type arguments
				for k < len(toks) && toks[k].text != "(" {
					k++
				}
			}
			if k >= len(toks) || toks[k].text != "(" {
				break
			}
			end := matchClose(toks, k)
			if end < 0 {
				return
			}
			args := splitArgs(toks, k, end)
			switch {
			case name == "addRoute" && len(args) >= 2:
				rcAddRoute(toks, args, base, res)
			case jsHTTPMethods[name] == "GET" && len(args) >= 2:
				names, ok := literalStrings(toks, args[0])
				if !ok {
					res.unresolved++
					break
				}
				q := jsQueryParams(toks, args[len(args)-1])
				for _, n := range names {
					addJS(res, KindRocketChat, base+n, q)
				}
			}
			j = end + 1
		}
		i = j - 1
	}
}

// rcAddRoute reads addRoute(name(s), [options,] { get() {...}, ... }).
func rcAddRoute(toks []jsTok, args [][2]int, base string, res *jsResult) {
	last := args[len(args)-1]
	if toks[last[0]].text != "{" {
		return
	}
	// Keys of the methods object at its top level: get() / async get()
	// / get: function / get: { action() }.
	var getSpan *[2]int
	depth := 0
	for j := last[0]; j < last[1]; j++ {
		tk := toks[j]
		if tk.kind == tPunct {
			switch tk.text {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				depth--
			}
			continue
		}
		if depth != 1 || tk.kind != tIdent || tk.text != "get" || j+1 >= last[1] {
			continue
		}
		prev := toks[j-1]
		if !(prev.text == "{" || prev.text == "," || prev.text == "async") {
			continue
		}
		next := toks[j+1].text
		if next != "(" && next != ":" {
			continue
		}
		// The value runs to the next top-level comma of the object.
		end, d := j+1, 0
		for ; end < last[1]; end++ {
			if toks[end].kind == tPunct {
				switch toks[end].text {
				case "(", "[", "{":
					d++
				case ")", "]", "}":
					d--
				case ",":
					if d == 0 {
						goto done
					}
				}
				if d < 0 {
					break
				}
			}
		}
	done:
		getSpan = &[2]int{j, end}
		break
	}
	if getSpan == nil {
		return
	}
	names, ok := literalStrings(toks, args[0])
	if !ok {
		res.unresolved++
		return
	}
	q := jsQueryParams(toks, *getSpan)
	for _, n := range names {
		addJS(res, KindRocketChat, base+n, q)
	}
}

// scanExpress finds x.get('/path', ...), x.all('/path', ...) and
// x.route('/path').get(...).
func scanExpress(toks []jsTok, res *jsResult) {
	for i := 1; i+3 < len(toks); i++ {
		if toks[i].text != "." || toks[i+1].kind != tIdent || toks[i+2].text != "(" || toks[i-1].kind != tIdent && toks[i-1].text != ")" {
			continue
		}
		name := toks[i+1].text
		if isRCChain(toks, i) {
			continue
		}
		end := matchClose(toks, i+2)
		if end < 0 {
			return
		}
		args := splitArgs(toks, i+2, end)
		if len(args) == 0 {
			continue
		}
		paths, ok := literalStrings(toks, args[0])
		if ok {
			for _, p := range paths {
				if !strings.HasPrefix(p, "/") {
					ok = false
				}
			}
		}
		switch {
		case name == "route" && len(args) == 1 && ok:
			// x.route('/p').get(h).post(h)
			j := end + 1
			for j+2 < len(toks) && toks[j].text == "." && toks[j+1].kind == tIdent && toks[j+2].text == "(" {
				e := matchClose(toks, j+2)
				if e < 0 {
					return
				}
				if m := jsHTTPMethods[toks[j+1].text]; m == "GET" || m == "*" {
					q := jsQueryParams(toks, [2]int{j + 3, e})
					for _, p := range paths {
						addJS(res, KindExpress, p, q)
					}
				}
				j = e + 1
			}
		case (jsHTTPMethods[name] == "GET" || jsHTTPMethods[name] == "*") && len(args) >= 2:
			if !ok {
				// A path built at run time; count it only when it looks
				// like a route (a template or a "/" concatenation).
				if isTemplateKind(toks[args[0][0]].kind) || toks[args[0][0]].kind == tString && strings.HasPrefix(toks[args[0][0]].text, "/") {
					res.unresolved++
				}
				continue
			}
			q := jsQueryParams(toks, [2]int{args[1][0], args[len(args)-1][1]})
			for _, p := range paths {
				addJS(res, KindExpress, p, q)
			}
		}
	}
}

// isRCChain reports whether the "." at i continues an API.<version>
// chain (handled by scanRocketChat).
func isRCChain(toks []jsTok, i int) bool {
	// Walk back over ").name(...)" links to the chain's start.
	j := i - 1
	for j >= 0 {
		if toks[j].text == ")" {
			depth := 0
			for ; j >= 0; j-- {
				if toks[j].text == ")" {
					depth++
				} else if toks[j].text == "(" {
					depth--
					if depth == 0 {
						break
					}
				}
			}
			j-- // the method name
			if j < 1 || toks[j].kind != tIdent || toks[j-1].text != "." {
				return false
			}
			j -= 2
			continue
		}
		break
	}
	return j >= 2 && toks[j].kind == tIdent && rcBase[toks[j].text] != "" && toks[j-1].text == "." && toks[j-2].text == "API"
}

// jsQueryParams returns the query parameter names read in a handler's
// tokens: this.queryParams.x, req.query['x'], and
// { a, b: c, ...rest } = this.queryParams / req.query.
func jsQueryParams(toks []jsTok, span [2]int) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for j := span[0]; j+1 < span[1]; j++ {
		if toks[j].text != "." || toks[j+1].kind != tIdent || (toks[j+1].text != "queryParams" && toks[j+1].text != "query") {
			continue
		}
		k := j + 2
		// Skip a TypeScript cast: ... as { roomId: string }.
		if k+1 < span[1] && toks[k].text == "." && toks[k+1].kind == tIdent {
			add(toks[k+1].text)
			continue
		}
		if k+2 < span[1] && toks[k].text == "[" && toks[k+1].kind == tString && toks[k+2].text == "]" {
			add(toks[k+1].text)
			continue
		}
		// Destructuring: walk back from "this"/"req" over "=" to "}".
		b := j - 1
		if b >= span[0] && toks[b].kind == tIdent {
			b--
		}
		if b >= span[0] && toks[b].text == "await" {
			b--
		}
		if b < span[0] || toks[b].text != "=" {
			continue
		}
		b--
		if b < span[0] || toks[b].text != "}" {
			continue
		}
		// Find the matching "{".
		depth := 0
		open := -1
		for x := b; x >= span[0]; x-- {
			if toks[x].text == "}" {
				depth++
			} else if toks[x].text == "{" {
				depth--
				if depth == 0 {
					open = x
					break
				}
			}
		}
		if open < 0 {
			continue
		}
		depth = 0
		for x := open + 1; x < b; x++ {
			tk := toks[x]
			if tk.kind == tPunct {
				switch tk.text {
				case "{", "[", "(":
					depth++
				case "}", "]", ")":
					depth--
				}
				continue
			}
			if depth != 0 || tk.kind != tIdent && tk.kind != tString {
				continue
			}
			prev := toks[x-1].text
			if prev != "{" && prev != "," {
				continue // a renamed target or a default value
			}
			add(tk.text)
		}
	}
	return out
}

func addJS(res *jsResult, kind, path string, q []string) {
	ps, ok := normalizePath(path)
	if !ok {
		res.unresolved++
		return
	}
	for _, p := range ps {
		res.routes = append(res.routes, found{kind: kind, path: p, query: q})
	}
}

const maxSeedPathLen = 2048

// ScriptPaths extracts sorted, deduplicated site-relative GET URL paths (with
// any literal query string) from JavaScript source, keeping static pieces of
// template literals (ADR 0067 decision 7, ADR 0104). Paths that appear only in
// non-GET HTTP calls (.post, .put, .patch, .delete, or fetch with a non-GET
// method), static assets, invalid paths and action-named GETs (ADR 0048) are
// left out. If origin is non-empty, same-origin full URLs are stripped to their
// path and query.
func ScriptPaths(src []byte, origin string) []string {
	toks := tokenizeJS(src)
	nonGet := markNonGetArgTokens(toks)
	var getPaths []string
	for i, tk := range toks {
		if tk.kind != tString && tk.kind != tTemplate {
			continue
		}
		if nonGet[i] {
			continue
		}
		if p, ok := CleanSeedPath(tk.text, origin); ok {
			getPaths = append(getPaths, p)
		}
	}
	return DedupeSeedPaths(getPaths)
}

// CleanSeedPath validates and normalizes raw into a sendable, non-static,
// non-action site-relative GET path (with optional query, fragment stripped)
// for ZAP's shared URL list (ADR 0067 decision 7, ADR 0104).
func CleanSeedPath(raw, origin string) (string, bool) {
	s := raw
	if origin != "" && strings.HasPrefix(s, origin+"/") {
		s = s[len(origin):]
	}
	s, _, _ = strings.Cut(s, "#")
	if len(s) <= 1 || len(s) > maxSeedPathLen || !target.SendablePath(s) {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c >= 0x7f {
			return "", false
		}
		switch c {
		case '\\', '"', '\'', '`', '<', '>', '{', '}', '[', ']', '|', '^', '*':
			return "", false
		case '%':
			if i+2 >= len(s) || !isHexDigit(s[i+1]) || !isHexDigit(s[i+2]) {
				return "", false
			}
		}
	}
	pathPart, query, hasQuery := strings.Cut(s, "?")
	if pathPart == "/" {
		if !hasQuery || query == "" {
			return "", false
		}
	} else {
		c1 := pathPart[1]
		if !(c1 >= 'a' && c1 <= 'z' || c1 >= 'A' && c1 <= 'Z' || c1 >= '0' && c1 <= '9' || c1 == '_' || c1 == '-' || c1 == '.') {
			return "", false
		}
		for _, seg := range strings.Split(pathPart[1:], "/") {
			if seg == "." || seg == ".." {
				return "", false
			}
		}
	}
	if _, err := url.ParseRequestURI(s); err != nil {
		return "", false
	}
	if authz.IsStaticPath(s) || authz.ActionReason(s) != "" {
		return "", false
	}
	return s, true
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// DedupeSeedPaths sorts paths deterministically and keeps at most one URL per
// (path, sorted unique query-parameter key set), collapsing value-only query
// variants (such as language or sort selectors) while keeping distinct query
// parameters intact.
func DedupeSeedPaths(paths []string) []string {
	if len(paths) == 0 {
		return nil
	}
	sorted := slices.Clone(paths)
	slices.Sort(sorted)
	seen := make(map[string]bool, len(sorted))
	out := make([]string, 0, len(sorted))
	for _, p := range sorted {
		key := seedPathKey(p)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
	}
	return out
}

func seedPathKey(p string) string {
	pathPart, query, hasQuery := strings.Cut(p, "?")
	if !hasQuery || query == "" {
		return pathPart
	}
	parts := strings.FieldsFunc(query, func(r rune) bool { return r == '&' || r == ';' })
	keys := make([]string, 0, len(parts))
	for _, part := range parts {
		k, _, _ := strings.Cut(part, "=")
		keys = append(keys, k)
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)
	return pathPart + "?" + strings.Join(keys, "&")
}

func markNonGetArgTokens(toks []jsTok) []bool {
	nonGet := make([]bool, len(toks))
	if len(toks) == 0 {
		return nonGet
	}
	closeOf, firstComma := matchBrackets(toks)
	diff := make([]int, len(toks)+1)
	for i := 0; i < len(toks); i++ {
		switch {
		case i+2 < len(toks) && toks[i].kind == tPunct && toks[i].text == "." && toks[i+1].kind == tIdent && isNonGetMethod(toks[i+1].text) && toks[i+2].kind == tPunct && toks[i+2].text == "(":
			open := i + 2
			end := closeOf[open]
			if end <= open {
				continue
			}
			argEnd := firstComma[open]
			if argEnd < 0 {
				argEnd = end
			}
			if open+1 < argEnd {
				diff[open+1]++
				diff[argEnd]--
			}
		case i+1 < len(toks) && toks[i].kind == tIdent && toks[i].text == "fetch" && toks[i+1].kind == tPunct && toks[i+1].text == "(":
			open := i + 1
			end := closeOf[open]
			comma := firstComma[open]
			if end <= open || comma <= open {
				continue
			}
			if hasNonGetMethodOption(toks, comma+1, end, closeOf) && open+1 < comma {
				diff[open+1]++
				diff[comma]--
			}
		}
	}
	cur := 0
	for i := range nonGet {
		cur += diff[i]
		nonGet[i] = cur > 0
	}
	return nonGet
}

func matchBrackets(toks []jsTok) (closeOf, firstComma []int) {
	closeOf = make([]int, len(toks))
	firstComma = make([]int, len(toks))
	for i := range toks {
		closeOf[i] = -1
		firstComma[i] = -1
	}
	type frame struct {
		idx        int
		want       string
		firstComma int
	}
	var stack []frame
	for i, tk := range toks {
		if tk.kind != tPunct {
			continue
		}
		switch tk.text {
		case "(":
			stack = append(stack, frame{i, ")", -1})
		case "[":
			stack = append(stack, frame{i, "]", -1})
		case "{":
			stack = append(stack, frame{i, "}", -1})
		case ",":
			if len(stack) > 0 && stack[len(stack)-1].want == ")" && stack[len(stack)-1].firstComma < 0 {
				stack[len(stack)-1].firstComma = i
			}
		case ")", "]", "}":
			if len(stack) > 0 && stack[len(stack)-1].want == tk.text {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				closeOf[top.idx] = i
				if tk.text == ")" {
					firstComma[top.idx] = top.firstComma
				}
			} else {
				stack = nil
			}
		}
	}
	return closeOf, firstComma
}

func isNonGetMethod(name string) bool {
	switch strings.ToLower(name) {
	case "post", "put", "patch", "delete":
		return true
	}
	return false
}

func hasNonGetMethodOption(toks []jsTok, start, end int, closeOf []int) bool {
	for j := start; j < end; j++ {
		if toks[j].kind != tPunct {
			continue
		}
		switch toks[j].text {
		case ",":
			return false
		case "(", "[":
			cl := closeOf[j]
			if cl < 0 || cl >= end {
				return false
			}
			j = cl
		case "{":
			objEnd := closeOf[j]
			if objEnd < 0 || objEnd >= end {
				return false
			}
			for k := j + 1; k < objEnd; k++ {
				tk := toks[k]
				if tk.kind == tPunct {
					switch tk.text {
					case "(", "[", "{":
						cl := closeOf[k]
						if cl < 0 || cl >= objEnd {
							return false
						}
						k = cl
					}
					continue
				}
				if (tk.kind == tIdent || tk.kind == tString) && tk.text == "method" && k+2 < objEnd && toks[k+1].kind == tPunct && toks[k+1].text == ":" && toks[k+2].kind == tString {
					m := strings.ToUpper(strings.TrimSpace(toks[k+2].text))
					if m != "" && m != "GET" && m != "HEAD" {
						return true
					}
				}
			}
			j = objEnd
		}
	}
	return false
}
