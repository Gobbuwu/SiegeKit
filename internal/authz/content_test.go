package authz

import "testing"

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
		got := !contentChanged(c.x, c.y, nil) && contentHasUnits(c.x, nil)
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
		got := ok && contentChanged(c.before, c.after, noise) && contentChangeStayed(c.before, c.after, c.settle, noise)
		if got != c.changed {
			t.Errorf("%s: changed %v, want %v (noise %v)", c.name, got, c.changed, noise)
		}
	}
}

// TestContentFlight: an RSC answer's rows, with React's per-request IDs.
func TestContentFlight(t *testing.T) {
	a := Answer{Status: 200, Body: []byte("2:\"$Sreact.fragment\"\n0:{\"b\":\"ezyVN37x\",\"h\":[\"$\",\"$Ld\",\"6HdWcyd39-bKtwMW3MkNNv\"]}\n8:[\"$\",\"p\",null,{\"children\":\"Gate workspace bravo\"}]\n")}
	again := Answer{Status: 200, Body: []byte("2:\"$Sreact.fragment\"\n0:{\"b\":\"ezyVN37x\",\"h\":[\"$\",\"$Ld\",\"qTrFdTZMZolUZS5fVy\"]}\n8:[\"$\",\"p\",null,{\"children\":\"Gate workspace bravo\"}]\n")}
	c := Answer{Status: 200, Body: []byte("2:\"$Sreact.fragment\"\n0:{\"b\":\"ezyVN37x\",\"h\":[\"$\",\"$Ld\",\"JvulLOsYqhAEeQpIwg\"]}\n8:[\"$\",\"p\",null,{\"children\":\"Gate workspace bravo\"}]\n")}
	other := Answer{Status: 200, Body: []byte("2:\"$Sreact.fragment\"\n0:{\"b\":\"ezyVN37x\",\"h\":[\"$\",\"$Ld\",\"JvulLOsYqhAEeQpIwg\"]}\n8:[\"$\",\"p\",null,{\"children\":\"Gate workspace charlie\"}]\n")}
	noise, ok := contentNoise(a, again)
	if !ok || !sameShape(a, c) || contentChanged(a, c, noise) || !contentChanged(a, other, noise) {
		t.Errorf("noise %v ok %v shape %v changed %v other %v", noise, ok, sameShape(a, c), contentChanged(a, c, noise), contentChanged(a, other, noise))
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
		if got := contentChanged(before, c.after, nil); got != c.changed {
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
	if contentChanged(one, two, nil) {
		t.Error("two shapes of one page read as changed")
	}
	if !contentChanged(one, page(`"5:[\"$\",\"$L6\",null,{\"count\":4}]\n19:2841\n"`), nil) {
		t.Error("a prop the HTML doesn't show changed and read as the same")
	}
}
