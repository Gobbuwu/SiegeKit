package authz

import (
	"maps"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/errkind"
)

// TestContentRule: what an answer shows, compared outside the slots that
// differ between A's own reads (ADR 0074): the page-noise cases of the
// owner's and the independent reviews of PR #99, and past findings.
func TestContentRule(t *testing.T) {
	page := func(s string) Answer { return Answer{Status: 200, Body: []byte("<!DOCTYPE html>" + s)} }
	json := func(s string) Answer { return Answer{Status: 200, Body: []byte(s)} }
	// Same content (method ignored, or B got A's answer).
	for _, c := range []struct {
		name string
		x, y Answer
		want bool
	}{
		{"same", page(`<p>a</p>`), page(`<p>a</p>`), true},
		{"nonce", page(`<s nonce="d1BP6ubL90Ty+o9jGUOi1w==">x</s>`), page(`<s nonce="JvulLOsYqhAEeQpIwge54g==">x</s>`), true},                                // gitleaks:allow (nonces from a page, not secrets)
		{"script chunks", page(`<script>push("a")</script><p>item 7</p>`), page(`<script>push("a");</script><script>push("b")</script><p>item 7</p>`), true}, // Porchlet's two layouts
		{"suspense streamed", page(`<main><!--$?--><template id="B:0"></template><p>Loading…</p><!--/$--></main><div hidden id="S:0"><p>Members: 3</p></div>`), page(`<main><!--$--><p>Members: 3</p><!--/$--></main>`), true},
		{"flag", json(`{"deleted":false,"n":"d1BP6ubL90Ty+o9jGUOi1w=="}`), json(`{"deleted":true,"n":"d1BP6ubL90Ty+o9jGUOi1w=="}`), false}, // gitleaks:allow (a nonce, not a secret)
		{"name", page(`<p>Alice</p>`), page(`<p>Bob</p>`), false},
		{"input value", page(`<input name="name" value="Alice">`), page(`<input name="name" value="Bob">`), false},
		{"JSON keys in another order", json(`{"a":1,"b":[1,2]}`), json(`{"b":[2,1],"a":1}`), true},
		{"status", Answer{Status: 200, Body: []byte("a")}, Answer{Status: 404, Body: []byte("a")}, false},
		{"empty page", page(``), page(`<script>x</script>`), false}, // nothing shown: no proof
	} {
		got := compare(c.x, c.y, headBasis(nil)) == eSame
		if got != c.want {
			t.Errorf("%s: same %v, want %v", c.name, got, c.want)
		}
	}
	// A's reads before, after and settle.
	for _, c := range []struct {
		name                         string
		before, again, after, settle Answer
		changed                      bool
	}{
		// R2, R5, the independent review: rows in another order are data;
		// a change in them shows.
		{"rows shuffled, count changed", page("<li>alpha 3</li><li>beta 5</li>"), page("<li>beta 5</li><li>alpha 3</li>"), page("<li>alpha 4</li><li>beta 5</li>"), page("<li>beta 5</li><li>alpha 4</li>"), true},
		{"rows shuffled, nothing changed", page("<li>alpha 3</li><li>beta 5</li>"), page("<li>beta 5</li><li>alpha 3</li>"), page("<li>beta 5</li><li>alpha 3</li>"), page("<li>alpha 3</li><li>beta 5</li>"), false},
		{"row of IDs deleted", page("<li>0b6f2c1e</li><li>7c1d9e2f</li>"), page("<li>7c1d9e2f</li><li>0b6f2c1e</li>"), page("<li>7c1d9e2f</li>"), page("<li>7c1d9e2f</li>"), true},
		// The second review: a ticking timestamp in an attribute.
		{"timestamp in a URL", page(`<img src="a?X-Amz-Date=20261129T101530Z">`), page(`<img src="a?X-Amz-Date=20261129T101531Z">`), page(`<img src="a?X-Amz-Date=20261129T101532Z">`), page(`<img src="a?X-Amz-Date=20261129T101533Z">`), false},
		// Gitea's footer: the same on the reads before, new on each after.
		{"render time", page("<p>item 7</p><footer>1ms</footer>"), page("<p>item 7</p><footer>1ms</footer>"), page("<p>item 7</p><footer>2ms</footer>"), page("<p>item 7</p><footer>3ms</footer>"), false},
		{"render time and a change", page("<p>item 7</p><footer>1ms</footer>"), page("<p>item 7</p><footer>1ms</footer>"), page("<p>item 7 deleted</p><footer>2ms</footer>"), page("<p>item 7 deleted</p><footer>3ms</footer>"), true},
		{"views tick, likes change", page("<p>views 5</p><p>likes 6</p>"), page("<p>views 6</p><p>likes 6</p>"), page("<p>views 7</p><p>likes 7</p>"), page("<p>views 8</p><p>likes 7</p>"), true},
		{"random request ID", page("<p>a</p><p>req 3f9a</p>"), page("<p>a</p><p>req b81c</p>"), page("<p>a</p><p>req 77de</p>"), page("<p>a</p><p>req e012</p>"), false},
		{"JSON counter path", json(`{"items":1,"at":5}`), json(`{"items":1,"at":6}`), json(`{"items":0,"at":7}`), json(`{"items":0,"at":8}`), true},
		{"deleted: 404 after", page("<p>a</p>"), page("<p>a</p>"), Answer{Status: 404, Body: []byte("gone")}, Answer{Status: 404, Body: []byte("gone")}, true},
	} {
		noise, ok := contentNoise(c.before, c.again)
		got := ok && compare(c.before, c.after, headBasis(noise)) == eChanged && contentChangeStayed(c.before, c.after, c.settle, noise)
		if got != c.changed {
			t.Errorf("%s: changed %v, want %v (noise %v)", c.name, got, c.changed, noise)
		}
	}
}

// TestContentFlight: an RSC answer's rows, with React's per-request IDs.
// A per-request ID neither of A's reads showed is never noise (ADR 0074
// card 9), so such an answer proves nothing either way; one A's reads
// showed matches.
func TestContentFlight(t *testing.T) {
	a := Answer{Status: 200, Body: []byte("2:\"$Sreact.fragment\"\n0:{\"b\":\"ezyVN37x\",\"h\":[\"$\",\"$Ld\",\"6HdWcyd39-bKtwMW3MkNNv\"]}\n8:[\"$\",\"p\",null,{\"children\":\"Gate workspace bravo\"}]\n")}
	again := Answer{Status: 200, Body: []byte("2:\"$Sreact.fragment\"\n0:{\"b\":\"ezyVN37x\",\"h\":[\"$\",\"$Ld\",\"qTrFdTZMZolUZS5fVy\"]}\n8:[\"$\",\"p\",null,{\"children\":\"Gate workspace bravo\"}]\n")}
	c := Answer{Status: 200, Body: []byte("2:\"$Sreact.fragment\"\n0:{\"b\":\"ezyVN37x\",\"h\":[\"$\",\"$Ld\",\"JvulLOsYqhAEeQpIwg\"]}\n8:[\"$\",\"p\",null,{\"children\":\"Gate workspace bravo\"}]\n")}
	other := Answer{Status: 200, Body: []byte("2:\"$Sreact.fragment\"\n0:{\"b\":\"ezyVN37x\",\"h\":[\"$\",\"$Ld\",\"JvulLOsYqhAEeQpIwg\"]}\n8:[\"$\",\"p\",null,{\"children\":\"Gate workspace charlie\"}]\n")}
	noise, ok := contentNoise(a, again)
	if !ok || !sameShape(a, c) || compare(a, c, headBasis(noise)) != eNone || compare(a, again, headBasis(noise)) != eSame || compare(a, other, headBasis(noise)) != eChanged {
		t.Errorf("noise %v ok %v shape %v c %v again %v other %v", noise, ok, sameShape(a, c), compare(a, c, headBasis(noise)), compare(a, again, headBasis(noise)), compare(a, other, headBasis(noise)))
	}
}

// TestContentStreamedRows: a Next.js page streams its React rows inside
// self.__next_f.push scripts, where a client component's props are even
// when it does not render them (the gate's y4, ADR 0074): a change there
// shows. Only model (untagged) and text (T) rows are data: the stream-end
// row C, whose ID differs on every answer, and the other protocol rows do
// not (measured on Porchlet).
func TestContentStreamedRows(t *testing.T) {
	page := func(rows ...string) Answer {
		b := "<!DOCTYPE html><p>Workspace</p>"
		for _, r := range rows {
			b += `<script>self.__next_f.push([1,` + r + `])</script>`
		}
		return Answer{Status: 200, Body: []byte(b)}
	}
	before := page(`"5:[\"$\",\"$L6\",null,{\"count\":3}]\n"`, `"7:C\"a1b2\"\n"`, `"8:I[\"chunk-1.js\"]\n"`)
	for _, c := range []struct {
		name    string
		after   Answer
		changed bool
	}{
		{"props changed", page(`"5:[\"$\",\"$L6\",null,{\"count\":4}]\n"`, `"7:C\"a1b2\"\n"`, `"8:I[\"chunk-1.js\"]\n"`), true},
		{"text row changed", page(`"5:[\"$\",\"$L6\",null,{\"count\":3}]\n"`, `"9:T5,hello"`), true},
		{"stream end and imports differ", page(`"5:[\"$\",\"$L6\",null,{\"count\":3}]\n"`, `"7:C\"c3d4\"\n"`, `"8:I[\"chunk-2.js\"]\n"`), false},
	} {
		if got := compare(before, c.after, headBasis(nil)) == eChanged; got != c.changed {
			t.Errorf("%s: changed %v, want %v", c.name, got, c.changed)
		}
	}
}

// TestContentStreamedLayouts: Next.js streams one page in two shapes (the
// not-found page after a write, measured on Porchlet): the same HTML, but
// one shape repeats the page's metadata in a second payload and sets a
// bare number row to another value. Only a prop the HTML doesn't show is
// the page's data (ADR 0074).
func TestContentStreamedLayouts(t *testing.T) {
	page := func(rows ...string) Answer {
		b := `<!DOCTYPE html><head><meta name="robots" content="noindex"></head><p>Not found</p>`
		for _, r := range rows {
			b += `<script>self.__next_f.push([1,` + r + `])</script>`
		}
		return Answer{Status: 200, Body: []byte(b)}
	}
	one := page(`"5:[\"$\",\"$L6\",null,{\"count\":3}]\n19:2841\n"`)
	two := page(`"5:[\"$\",\"$L6\",null,{\"count\":3}]\n19:2892\n"`,
		`"3:[[\"$\",\"meta\",null,{\"name\":\"robots\",\"content\":\"noindex\"}],[\"$\",\"p\",null,{\"children\":\"Not found\"}]]\n"`)
	if compare(one, two, headBasis(nil)) != eSame {
		t.Error("two shapes of one page read as changed")
	}
	if compare(one, page(`"5:[\"$\",\"$L6\",null,{\"count\":4}]\n19:2841\n"`), headBasis(nil)) != eChanged {
		t.Error("a prop the HTML doesn't show changed and read as the same")
	}
}

// headBasis is the basis of a comparison on a path with no ID: the older
// data model decides (ADR 0074 card 9).
func headBasis(n noiseSet) basis { return basis{noise: n, noID: true} }

// TestControlPath: every ID in the path and query (reID) is swapped for
// one of its kind that does not exist, never for the ID itself, and a
// path with no ID has no control (ADR 0074 card 9).
func TestControlPath(t *testing.T) {
	for p, want := range map[string]string{
		"/api/Users":             "",
		"/rest/basket/1":         "/rest/basket/987654321",
		"/rest/basket/987654321": "/rest/basket/987654322",
		"/w/3fa85f64-5717-4562-b3fc-2c963f66afa6/notes": "/w/00000000-0000-4000-8000-0000000d0e5d/notes",
		"/o/0123456789abcdef0123":                       "/o/fffffffffffffffffffe",
		"/o/fffffffffffffffffffe":                       "/o/fffffffffffffffffffd",
		"/a?id=7&tab=x":                                 "/a?id=987654321&tab=x",
		"/a?id=%37&flag":                                "/a?id=987654321&flag",
		"/a/2/b/3":                                      "/a/987654321/b/987654322",
	} {
		if got := controlPath(p); got != want {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
}

// TestControlValues: only a clear answer is a control; its values are
// what any object's answer shows, so they are not A's data.
func TestControlValues(t *testing.T) {
	for _, k := range []Answer{{Status: 429}, {Status: 500, Body: []byte("x")}, {Err: "reset"}, {Status: 200, Err: "too large"}} {
		if controlValues("/n/42", k) != nil {
			t.Errorf("%+v is a control", k)
		}
	}
	b := basisFor("/n/42", nil, controlValues("/n/42", Answer{Status: 404, Body: []byte(`{"title":"Notes","error":"not found"}`)}))
	a := []byte(`{"title":"Notes","body":"alpha","ok":true}`)
	data, got := b.data(a), map[string]bool{}
	for k, vs := range slots(a) {
		for v := range vs {
			got[v] = data(k, v)
		}
	}
	if want := map[string]bool{`"Notes"`: false, `"alpha"`: true, "true": false}; !maps.Equal(got, want) {
		t.Errorf("data %v, want %v", got, want)
	}
	if basisFor("/n/42", nil, nil).holdsData(Answer{Status: 200, Body: []byte(`{"body":"alpha"}`)}) {
		t.Error("no control, yet A's data")
	}
	if !basisFor("/n", nil, nil).holdsData(Answer{Status: 200, Body: []byte(`{"body":"alpha"}`)}) {
		t.Error("no ID: the older rule takes a byte-identical answer as A's")
	}
}

// TestCompareGroups: the comparison the re-check of tools' findings uses
// (ADR 0091) reads content as access-control does, for answers of any
// status, takes what varies within the groups for noise, and is never
// Unlike on numbers alone.
func TestCompareGroups(t *testing.T) {
	a := func(st int, bs ...string) []Answer {
		var out []Answer
		for _, b := range bs {
			out = append(out, Answer{Status: errkind.Status(st), Body: []byte(b)})
		}
		return out
	}
	page := func(ms, text string) string { return "<p>" + text + "</p><p>Page: " + ms + "ms</p>" }
	timing := func(p, t string) string {
		return "<p>home</p><p>Page: <strong>" + p + "ms</strong> Template: <strong>" + t + "ms</strong></p>"
	}
	for _, c := range []struct {
		name   string
		xs, ys []Answer
		want   Likeness
	}{
		{"same redirect", a(301, "Moved", "Moved"), a(301, "Moved", "Moved"), Alike},
		{"same error page", a(500, "<p>oops</p>"), a(500, "<p>oops</p>"), Alike},
		{"other status", a(200, "x", "x"), a(401, "x", "x"), Unlike},
		{"status varies", append(a(200, "x"), a(500, "x")...), a(200, "x"), Unclear},
		{"other words", a(200, page("1", "home"), page("1", "home")), a(200, page("1", "crawler"), page("1", "crawler")), Unlike},
		{"render time overlaps", a(200, page("1", "home"), page("0", "home")), a(200, page("0", "home"), page("0", "home")), Alike},
		{"render time split", a(200, page("1", "home"), page("1", "home")), a(200, page("0", "home"), page("0", "home")), DigitsSplit},
		// Gitea, measured: "Page: 1ms, Template: 0ms" on each read of one
		// group, "0ms, 0ms" on each of the other. The two equal times are
		// one value counted twice, still a split only in numbers.
		{"render times apart", a(200, page("1", "home"), page("1", "home"), page("1", "home")), a(200, page("2", "home"), page("3", "home"), page("3", "home")), DigitsSplit},
		{"render times one-off values never confirm", a(200, page("1", "home"), page("1", "home"), page("1", "home")), a(200, page("2", "home"), page("3", "home"), page("4", "home")), DigitsSplit},
		{"gitea two timers one-off values never unclear", a(200, timing("2", "0"), timing("3", "0"), timing("1", "1")), a(200, timing("0", "0"), timing("0", "0"), timing("0", "0")), DigitsSplit},
		{"gitea two timers overlapping intervals alike", a(200, timing("1", "0"), timing("4", "1"), timing("2", "0")), a(200, timing("3", "1"), timing("2", "1"), timing("3", "0")), Alike},
		{"render time 1-digit vs 2-digit markup length", a(200, "<p>a: 10</p><p>b: 10</p><p>c: 1</p>", "<p>a: 1</p><p>b: 10</p><p>c: 10</p>", "<p>a: 10</p><p>b: 1</p><p>c: 10</p>"), a(200, "<p>a: 10</p><p>b: 1</p><p>c: 1</p>", "<p>a: 1</p><p>b: 10</p><p>c: 1</p>", "<p>a: 1</p><p>b: 1</p><p>c: 10</p>"), Alike},
		{"two times, one split", a(200, timing("1", "0")), a(200, timing("0", "0")), DigitsSplit},
		{"token on every read", a(200, `<input name="t" value="a1">`, `<input name="t" value="b2">`), a(200, `<input name="t" value="c3">`, `<input name="t" value="d4">`), Alike},
		{"token, one read each", a(200, `<input name="t" value="a1">`), a(200, `<input name="t" value="c3">`), Unlike},
		{"a word every read of one group shows", a(200, `<p>a</p>`, `<p>a</p>`, `<p>b</p>`), a(200, `<p>c</p>`, `<p>c</p>`), Unlike},
		{"words win over a token", a(200, `<input name="t" value="a1"><p>yes</p>`, `<input name="t" value="b2"><p>yes</p>`), a(200, `<input name="t" value="c3"><p>no</p>`, `<input name="t" value="d4"><p>no</p>`), Unlike},
		{"a read failed", []Answer{{Err: "timeout"}}, a(200, "x"), Unclear},
		{"markup only", a(200, `<p class="a">home</p>`), a(200, `<p class="b">home</p>`), Unclear},
		{"markup only, lengths apart", a(200, `<p class="a">home</p><i>x</i>`, `<p class="a">home</p><i>y</i>`), a(200, `<p class="bbbbbbbb">home</p><i>x</i>`, `<p class="bbbbbbbb">home</p><i>y</i>`), Unclear},
		{"json value", a(200, `{"token":"t1"}`, `{"token":"t1"}`), a(200, `{"error":"no"}`, `{"error":"no"}`), Unlike},
		{"constant-length json base64url challenge with multi-digit runs", a(200, `{"publicKey":{"challenge":"ab1234cd5678ef","timeout":300000}}`, `{"publicKey":{"challenge":"gh9012ij3456kl","timeout":300000}}`, `{"publicKey":{"challenge":"mn7890op1234qr","timeout":300000}}`), a(200, `{"publicKey":{"challenge":"st1u2v3w4x5y6z","timeout":300000}}`, `{"publicKey":{"challenge":"ab7c8d9e0f1g2h","timeout":300000}}`, `{"publicKey":{"challenge":"ij3k4l5m6n7o8p","timeout":300000}}`), Alike},
	} {
		if got := CompareGroups(c.xs, c.ys); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}
