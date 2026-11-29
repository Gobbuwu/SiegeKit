package authz

import "testing"

// TestSameButNoise: two answers are one page when only random-looking
// values differ, each replaced the same way; a changed name, flag or layout
// makes them two pages (issue #95).
func TestSameButNoise(t *testing.T) {
	page := func(body string) Answer { return Answer{Status: 200, Body: []byte(body)} }
	for _, c := range []struct {
		name string
		x, y string
		want bool
	}{
		{"same", `<p>a</p>`, `<p>a</p>`, true},
		{"nonce", `<s nonce="d1BP6ubL90Ty+o9jGUOi1w==">x</s><s nonce="d1BP6ubL90Ty+o9jGUOi1w==">`, `<s nonce="JvulLOsYqhAEeQpIwge54g==">x</s><s nonce="JvulLOsYqhAEeQpIwge54g==">`, true}, // gitleaks:allow (nonces and React IDs from a page, not secrets)
		// Porchlet: the nonce and React's per-request IDs.
		{"nonce and IDs", `n="d1BP6ubL90Ty+o9jGUOi1w==" "kAnTlOIUp1dw9U6hkULEiv" "kAnTlOIUp1dw9U6hkULEim"`, `n="JvulLOsYqhAEeQpIwge54g==" "qTrFdTZMZolUZS5fVyVebv" "qTrFdTZMZolUZS5fVyVebm"`, true}, // gitleaks:allow (nonces and React IDs from a page, not secrets)
		{"one token two ways", `"kAnTlOIUp1dw9U6hkULEiv" "kAnTlOIUp1dw9U6hkULEiv"`, `"qTrFdTZMZolUZS5fVyVebv" "JvulLOsYqhAEeQpIwge54g"`, false},                                                     // gitleaks:allow (nonces and React IDs from a page, not secrets)
		{"flag", `{"deleted":false,"n":"d1BP6ubL90Ty+o9jGUOi1w=="}`, `{"deleted":true,"n":"JvulLOsYqhAEeQpIwge54g=="}`, false},                                                                      // gitleaks:allow (nonces and React IDs from a page, not secrets)
		{"name", `<p>Alice</p>`, `<p>Bob</p>`, false},
		{"layout", `<s>push("a")</s>`, `<s>push("a");</s><s>push("b")</s>`, false},
	} {
		if got := sameButNoise(page(c.x), page(c.y)); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	if sameButNoise(Answer{Status: 200, Body: []byte("a")}, Answer{Status: 404, Body: []byte("a")}) {
		t.Error("different status: same")
	}
}

// TestIsPage: only an HTML page is read again for a layout that lines up.
func TestIsPage(t *testing.T) {
	for b, want := range map[string]bool{
		"<!DOCTYPE html><html>":   true,
		"\n  <!doctype HTML>":     true,
		"<html lang=\"en\">":      true,
		`{"data":{"id":1}}`:       false,
		"<?xml version=\"1.0\"?>": false,
		"":                        false,
	} {
		if got := isPage([]byte(b)); got != want {
			t.Errorf("isPage(%q) = %v, want %v", b, got, want)
		}
	}
}

// TestPageNoiseMoved: values that moved between A's two reads are data
// (rows in another order); a value that only ticked forward is noise, even
// when it looks random and its new value is already elsewhere on the page
// (a presigned URL's X-Amz-Date, the second review of PR #99).
func TestPageNoiseMoved(t *testing.T) {
	page := func(s string) Answer { return Answer{Status: 200, Body: []byte("<!DOCTYPE html>" + s)} }
	for _, c := range []struct {
		name, a, b string
		ok         bool
	}{
		{"rows of names swapped", "<li>alpha 3</li><li>beta 5</li>", "<li>beta 5</li><li>alpha 3</li>", false},
		{"rows of IDs swapped", "<li>0b6f2c1e-4a8d-4c3e</li><li>7c1d9e2f-3b4a-4d5c</li>", "<li>7c1d9e2f-3b4a-4d5c</li><li>0b6f2c1e-4a8d-4c3e</li>", false},
		{"timestamp ticked", `<img src="a?X-Amz-Date=20261129T101530Z"><img src="b?X-Amz-Date=20261129T101531Z">`, `<img src="a?X-Amz-Date=20261129T101531Z"><img src="b?X-Amz-Date=20261129T101531Z">`, true},
		{"counter with its new value elsewhere", "<p>views 5</p><p>likes 6</p>", "<p>views 6</p><p>likes 6</p>", true},
	} {
		if _, ok := pageNoise(page(c.a), page(c.b)); ok != c.ok {
			t.Errorf("%s: ok %v, want %v", c.name, ok, c.ok)
		}
	}
}
