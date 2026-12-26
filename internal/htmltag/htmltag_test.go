package htmltag

import (
	"bytes"
	"maps"
	"testing"
)

func TestLowerAndIsSpace(t *testing.T) {
	src := []byte("AbC-123! XYZ\xc3\x89")
	want := []byte("abc-123! xyz\xc3\x89")
	if got := Lower(src); !bytes.Equal(got, want) {
		t.Fatalf("Lower(%q) = %q, want %q", src, got, want)
	}
	for _, c := range []byte{' ', '\t', '\n', '\r', '\f'} {
		if !IsSpace(c) {
			t.Errorf("IsSpace(%q) = false, want true", c)
		}
	}
	for _, c := range []byte{'a', '=', '>', '/', '\v'} {
		if IsSpace(c) {
			t.Errorf("IsSpace(%q) = true, want false", c)
		}
	}
}

func TestRead(t *testing.T) {
	cases := []struct {
		name      string
		page      string
		start     int
		maxVal    int
		wantName  string
		wantAttrs map[string]string
		wantLong  map[string]string
		wantEnd   int
	}{
		{
			name:      "quoted unquoted empty entity lone equals and duplicate",
			page:      `<A href="https://a.example/x?q=1&amp;b=&#x27;2&#x27;" ID='first' data-k = unquoted = disabled data-K=second href="later" / >tail`,
			maxVal:    64,
			wantName:  "a",
			wantAttrs: map[string]string{"href": "https://a.example/x?q=1&b='2'", "id": "first", "data-k": "unquoted", "disabled": ""},
			wantEnd:   len(`<A href="https://a.example/x?q=1&amp;b=&#x27;2&#x27;" ID='first' data-k = unquoted = disabled data-K=second href="later" / >`),
		},
		{
			name:     "end tag returns empty name",
			page:     `</div>`,
			maxVal:   64,
			wantName: "",
			wantEnd:  1,
		},
		{
			name:     "stray lt at end returns empty name",
			page:     `<`,
			maxVal:   64,
			wantName: "",
			wantEnd:  1,
		},
		{
			name:      "overlong first attribute goes to long and blocks shorter second",
			page:      `lead <Form action="12345&amp;67890" action="/ok" data-x="ok">`,
			start:     len("lead "),
			maxVal:    5,
			wantName:  "form",
			wantAttrs: map[string]string{"data-x": "ok"},
			wantLong:  map[string]string{"action": "12345"},
			wantEnd:   len(`lead <Form action="12345&amp;67890" action="/ok" data-x="ok">`),
		},
		{
			name:      "unclosed quote at EOF",
			page:      `<img src="unterminated`,
			maxVal:    64,
			wantName:  "img",
			wantAttrs: map[string]string{"src": "unterminated"},
			wantEnd:   len(`<img src="unterminated`),
		},
		{
			name:      "unclosed tag trailing spaces at EOF",
			page:      `<div id=top   `,
			maxVal:    64,
			wantName:  "div",
			wantAttrs: map[string]string{"id": "top"},
			wantEnd:   len(`<div id=top   `),
		},
		{
			name:      "negative maxVal clamps to zero",
			page:      `<a href="abc">`,
			maxVal:    -1,
			wantName:  "a",
			wantAttrs: map[string]string{},
			wantLong:  map[string]string{"href": ""},
			wantEnd:   len(`<a href="abc">`),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.page)
			lower := Lower(raw)
			name, attrs, long, end := Read(raw, lower, tc.start, tc.maxVal)
			if name != tc.wantName || end != tc.wantEnd {
				t.Fatalf("Read() = (%q, end=%d), want (%q, end=%d)", name, end, tc.wantName, tc.wantEnd)
			}
			if !maps.Equal(attrs, tc.wantAttrs) {
				t.Errorf("attrs = %#v, want %#v", attrs, tc.wantAttrs)
			}
			if !maps.Equal(long, tc.wantLong) {
				t.Errorf("long = %#v, want %#v", long, tc.wantLong)
			}
		})
	}
}
