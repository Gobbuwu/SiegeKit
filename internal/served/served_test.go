package served

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

func TestLinks(t *testing.T) {
	page := `<!doctype html><html><head>
<!-- <script src="/commented.js"></script> -->
<link rel="stylesheet" href="/a.css"><LINK REL=modulepreload HREF=/m.js>
<link rel="icon" href="/favicon.ico"><link rel="manifest" href='/manifest.json'>
<link rel="preload" as="script" href="/p.js"><link rel="preload" as="image" href="/i.png">
<link rel="prefetch" as="fetch" href="/data.json"><link rel="preload stylesheet" as="style" href="/s.css">
<script>var s = '<script src="/in-string.js"></script>';</script>
<style>a{background:url("/x.png")} </style><script src="/in-style.js"></script>
<script type="module" src="/app.js?v=1&amp;x=2"></script>
<script src=""></script><script src = "  /spaced.js  " defer></script>
</head><body><img src="/img.png"></body></html>`
	got, long := Links([]byte(page))
	if len(long) != 0 {
		t.Errorf("long = %v", long)
	}
	want := []Link{
		{Style, "/a.css"}, {Script, "/m.js"}, {JSON, "/manifest.json"}, {Script, "/p.js"},
		{JSON, "/data.json"}, {Style, "/s.css"}, {Script, "/in-style.js"}, {Script, "/app.js?v=1&x=2"}, {Script, "/spaced.js"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("Links =\n%v\nwant\n%v", got, want)
	}
	// Pages are linked by <a href> and <area href> (ADR 0088).
	if got, _ := Links([]byte(`<a href="/login">x</a><a name=top></a><area href=/map><A HREF='/up'>`)); !slices.Equal(got, []Link{{Page, "/login"}, {Page, "/map"}, {Page, "/up"}}) {
		t.Errorf("page links: %v", got)
	}
	// Broken markup never panics and still finds what it can.
	for _, p := range []string{"<", "<script", "<script src=", `<script src="/x.js`, "<link rel=stylesheet href=/a.css", "<!--", "<script src=/a.js>"} {
		Links([]byte(p))
	}
	if got, _ := Links([]byte("<script src=/a.js>")); !slices.Equal(got, []Link{{Script, "/a.js"}}) {
		t.Errorf("unclosed script: %v", got)
	}
	// A reference over maxRef is returned cut to maxRef, not followed
	// (ADR 0087); one at maxRef is followed. A too-long first src is the
	// one a browser uses, so a second src is not taken in its place.
	at, over := "/"+strings.Repeat("a", maxRef-1), "/"+strings.Repeat("b", maxRef)
	got, long = Links([]byte(`<script src="` + over + `" src="/second.js"></script><link rel=stylesheet href=` + over + `><script src="` + at + `"></script><link rel=icon href="` + over + `"><img src="` + over + `">`))
	if cut := over[:maxRef]; !slices.Equal(got, []Link{{Script, at}}) || !slices.Equal(long, []Link{{Script, cut}, {Style, cut}}) {
		t.Errorf("long links: %v %v", long, got)
	}
}

func TestInlineScripts(t *testing.T) {
	page := `<!doctype html><html><head>
<!-- <script>fetch("/commented")</script> -->
<script>const a = "/api/one";</script>
<script type="module">fetch("/api/two")</script>
<script type="text/javascript; charset=utf-8">fetch("/api/three")</script>
<script src="/app.js">ignored()</script>
<script src="` + "/" + strings.Repeat("x", maxRef) + `">ignoredLong()</script>
<script type="application/ld+json">{"@id":"/not-js"}</script>
<script type="application/json">{"x":"/not-js"}</script>
<script type="` + strings.Repeat("a", maxRef+10) + `">const nope = "/cut-type";</script>
<script></script>
</head><body><script>const tail = "/api/four";</body></html>`
	raw := InlineScripts([]byte(page))
	got := make([]string, len(raw))
	for i, b := range raw {
		got[i] = string(b)
	}
	want := []string{
		`const a = "/api/one";`,
		`fetch("/api/two")`,
		`fetch("/api/three")`,
		`const tail = "/api/four";</body></html>`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("InlineScripts =\n%q\nwant\n%q", got, want)
	}
}

func TestSourceMapRef(t *testing.T) {
	if ref, long := SourceMapRef([]byte("//# sourceMappingURL=" + strings.Repeat("m", maxRef+1))); ref != strings.Repeat("m", maxRef) || !long {
		t.Errorf("long ref: %q %v", ref, long)
	}
	for in, want := range map[string]string{
		"a();\n//# sourceMappingURL=app.js.map\n":                "app.js.map",
		"a();\n//@ sourceMappingURL=old.map":                     "old.map",
		"a{}\n/*# sourceMappingURL=s.css.map */":                 "s.css.map",
		"x = 'sourceMappingURL=no.map'":                          "",
		"//# sourceMappingURL=":                                  "",
		"//# sourceMappingURL=a.map\n//# sourceMappingURL=b.map": "b.map",
		"sourceMappingURL=a.map":                                 "",
	} {
		if got, long := SourceMapRef([]byte(in)); got != want || long {
			t.Errorf("SourceMapRef(%q) = %q, want %q", in, got, want)
		}
	}
}

func FuzzLinks(f *testing.F) {
	f.Add([]byte(`<script src="/a.js"></script><link rel=stylesheet href=/b.css>`))
	f.Add([]byte(`<!-- x --><script>"</script"</script><link rel="preload" as="fetch" href='/c.json'>`))
	f.Add([]byte("//# sourceMappingURL=a.map"))
	f.Fuzz(func(t *testing.T, b []byte) {
		links, long := Links(b)
		for _, l := range long {
			if len(l.Ref) != maxRef {
				t.Fatalf("long link %d bytes", len(l.Ref))
			}
		}
		for _, l := range links {
			if l.Ref == "" || len(l.Ref) > maxRef || !slices.Contains([]Kind{Script, Style, JSON, Page}, l.Kind) {
				t.Fatalf("bad link %+v", l)
			}
		}
		if r, _ := SourceMapRef(b); len(r) > maxRef || strings.ContainsAny(r, " \t\r\n") {
			t.Fatalf("bad source map ref %q", r)
		}
		IsSourceMap(b)   // never panics
		InlineScripts(b) // never panics
	})
}

// site is a fake target: path -> answer.
type site map[string]*egress.Answer

func page(body string) *egress.Answer {
	return &egress.Answer{Status: 200, Header: http.Header{}, Body: []byte(body)}
}

func useSite(t *testing.T, s site) *[]string {
	t.Helper()
	var got []string
	hooks.Send = func(_ context.Context, cfg egress.Config, method, path string, _ http.Header, _ []byte, max int64) (*egress.Answer, error) {
		if method != http.MethodGet {
			t.Errorf("method %s", method)
		}
		if max != MaxFileSize {
			t.Errorf("max %d", max)
		}
		got = append(got, path)
		a, ok := s[path]
		switch {
		case !ok:
			return &egress.Answer{Status: 404, Header: http.Header{}}, nil
		case a == nil:
			return nil, errors.New("the target did not answer")
		case a.Status == -1:
			return &egress.Answer{Status: 200, Header: http.Header{}}, egress.ErrTooLarge
		case a.Status == -2: // the watch saw the host stop serving the app
			return &egress.Answer{Status: 403, Header: http.Header{}}, &egress.BlockedError{Block: &egress.Block{Reason: "test block"}}
		}
		return a, nil
	}
	hooks.Sleep = func(context.Context, time.Duration) error { return nil }
	t.Cleanup(func() { hooks = egress.Hooks{} })
	return &got
}

// hooks are the fake transport and clock of the sessions sessFor makes.
var hooks egress.Hooks

// sessFor is a session for the fake target raw.
func sessFor(t *testing.T, raw string) *egress.Session {
	last = egress.NewSession(cfgFor(t, raw), hooks)
	return last
}

// last is the session sess made last, and answered its requests the
// target answered: what the check's row counts (plan 03b).
var last *egress.Session

func answered() int { return last.Tally().Answered() }

func cfgFor(t *testing.T, raw string) egress.Config {
	t.Helper()
	u, err := target.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return egress.Config{Target: u, Version: "test", ReadOnly: true}
}

func TestCollect(t *testing.T) {
	js := page("var k = 1;\n//# sourceMappingURL=app.js.map")
	css := page("a{}")
	css.Header.Set("SourceMap", "/maps/s.css.map")
	got := useSite(t, site{
		"/app/": page(`<script src="app.js"></script><script src="https://cdn.example.com/x.js"></script>
<script src="//other.example/y.js"></script><link rel=stylesheet href="/s.css"><script src="/app/app.js#frag"></script>
<script src="/gone.js"></script><script src="/big.js"></script><script src="/down.js"></script>
<script src="data:text/javascript,alert(1)"></script><script src="http://app.test:8080//x.js"></script><link rel=manifest href="/r"><script src="/off"></script>
<script src="/hidden.js"></script><script src="/spa.js"></script><script src="/q.js?v=2"></script>`),
		"/app/app.js":     js,
		"/app/app.js.map": page(`{"version":3,"sources":[],"mappings":""}`),
		"/hidden.js":      page("var h;"),
		"/hidden.js.map":  page(")]}'\n{\"version\":3,\"sections\":[]}"),
		"/spa.js":         page("var s;"),
		"/spa.js.map":     page("<!doctype html><html></html>"),
		"/q.js?v=2":       page("var q;"),
		"/s.css":          css,
		"/maps/s.css.map": page("{}"),
		"/big.js":         {Status: -1},
		"/down.js":        nil,
		"/r":              {Status: 302, Header: http.Header{"Location": {"/manifest.json"}}},
		"/manifest.json":  page(`{"name":"x"}`),
		"/off":            {Status: 302, Header: http.Header{"Location": {"https://evil.example/z.js"}}},
	})
	dir := t.TempDir()
	r, err := Collect(context.Background(), sessFor(t, "http://app.test:8080/app/"), 100, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantPaths := []string{"/app/", "/app/app.js", "/s.css", "/gone.js", "/big.js", "/down.js", "/r", "/manifest.json", "/off", "/hidden.js", "/spa.js", "/q.js?v=2",
		"/app/app.js.map", "/maps/s.css.map", "/hidden.js.map", "/spa.js.map"}
	if !slices.Equal(*got, wantPaths) {
		t.Errorf("requests\n%v\nwant\n%v", *got, wantPaths)
	}
	var names, urls, maps []string
	for _, f := range r.Files {
		names, urls = append(names, f.Name), append(urls, f.URL)
		if f.Map {
			maps = append(maps, f.URL)
		}
		if _, err := os.Stat(filepath.Join(dir, f.Name)); err != nil {
			t.Error(err)
		}
	}
	if want := []string{"http://app.test:8080/app/app.js.map", "http://app.test:8080/hidden.js.map"}; !slices.Equal(maps, want) {
		t.Errorf("source maps %v, want %v", maps, want)
	}
	if want := []string{"001-page.html", "002-script.js", "003-style.css", "004-JSON.json", "005-script.js", "006-script.js", "007-script.js", "008-source-map.map", "009-source-map.map", "010-source-map.map"}; !slices.Equal(names, want) {
		t.Errorf("files %v, want %v", names, want)
	}
	if urls[3] != "http://app.test:8080/manifest.json" || urls[0] != "http://app.test:8080/app/" {
		t.Errorf("urls %v", urls)
	}
	if answered() != 15 || r.OtherOrigin != 2 || r.BadPath != 1 || r.Failed != 3 || r.TooLarge != 1 || r.OverLimit != 0 || r.Probed != 2 || r.NotMap != 1 {
		t.Errorf("result %+v", r)
	}
	want := "scanned 10 file(s): 1 page, 4 scripts, 1 style, 1 JSON, 3 source maps; not scanned: 2 on another origin, 1 with a path that does not start with a single /, 3 not answered with 200, 1 larger than 10 MiB; tried <file>.map for 2 file(s) naming no source map, 1 not one"
	if s := r.Summary(); s != want {
		t.Errorf("Summary =\n%s\nwant\n%s", s, want)
	}
	if g := r.Gaps; !slices.Equal(g, []report.Gap{{Cause: report.GapTooLarge, Path: "/big.js", Detail: "an answer over 10 MiB, not scanned"}}) {
		t.Errorf("gaps %+v", g)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "002-script.js"))
	if !strings.Contains(string(b), "var k = 1") {
		t.Errorf("script content %q", b)
	}
}

func TestCollectLimit(t *testing.T) {
	var links strings.Builder
	s := site{}
	for i := range MaxRequests + 20 {
		p := "/" + strings.Repeat("a", 1+i%5) + string(rune('a'+i%26)) + "-" + strings.Repeat("x", i/26) + ".js"
		links.WriteString(`<script src="` + p + `"></script>`)
		s[p] = page("x")
	}
	s["/"] = page(links.String())
	got := useSite(t, s)
	r, err := Collect(context.Background(), sessFor(t, "http://app.test/"), 0, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(*got) != MaxRequests || answered() != MaxRequests || len(r.Files) != MaxRequests {
		t.Errorf("sent %d, result %+v files %d", len(*got), answered(), len(r.Files))
	}
	if r.OverLimit == 0 {
		t.Errorf("OverLimit = 0")
	}
	// Each file left out is named, by its path with no query (ADR 0087).
	g := r.Gaps
	if len(g) != r.OverLimit {
		t.Fatalf("%d gaps for %d over the limit", len(g), r.OverLimit)
	}
	for _, x := range g {
		file := strings.HasSuffix(x.Path, ".js") && x.Detail == "not fetched: over the 200-request limit"
		guess := strings.HasSuffix(x.Path, ".js.map") && x.Detail == "a guessed source map, not tried: over the 200-request limit"
		if x.Cause != report.GapOverLimit || strings.ContainsAny(x.Path, "?#") || !file && !guess {
			t.Errorf("gap %+v", x)
		}
	}
}

// TestCollectLongRefs: every reference too long to follow that would have
// been followed is counted and named at the file that holds it (ADR 0087):
// a script's and a style's link in the page, a sourceMappingURL comment
// and a SourceMap header. A long data: map, or a long link to another
// origin, is left out by design, as a short one is: no gap.
func TestCollectLongRefs(t *testing.T) {
	long := "/" + strings.Repeat("x", maxRef)
	other := "https://cdn.test/" + strings.Repeat("y", maxRef)
	inline := "data:application/json;base64," + strings.Repeat("e30", maxRef)
	css := page("a{}")
	css.Header.Set("SourceMap", long)
	useSite(t, site{
		"/":              page(`<script src="` + long + `"></script><link rel=stylesheet href="` + long + `"><script src="/a.js?t=secret"></script><link rel=stylesheet href=/s.css><script src="` + other + `"></script><script src="/b.js"></script><a href="` + long + `">l</a><a href="` + other + `">o</a>`),
		"/a.js?t=secret": page("x();\n//# sourceMappingURL=" + long),
		"/b.js":          page("y();\n//# sourceMappingURL=" + inline),
		"/s.css":         css,
	})
	r, err := Collect(context.Background(), sessFor(t, "http://app.test/"), 0, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	// The long link to another site's page is no file left out (ADR 0088).
	if r.TooLong != 5 || r.OtherOrigin != 1 {
		t.Errorf("TooLong = %d, OtherOrigin = %d", r.TooLong, r.OtherOrigin)
	}
	var paths []string
	for _, g := range r.Gaps {
		if g.Cause != report.GapTooLarge || !strings.Contains(g.Detail, "over 2048 characters") {
			t.Errorf("gap %+v", g)
		}
		paths = append(paths, g.Path)
	}
	if want := []string{"/", "/", "/", "/a.js", "/s.css"}; !slices.Equal(paths, want) || !strings.Contains(r.Gaps[2].Detail, "links a page") {
		t.Errorf("gap paths %v, want %v", paths, want)
	}
	if !strings.Contains(r.Summary(), "5 linked with a reference over 2048 characters") {
		t.Errorf("summary %s", r.Summary())
	}
}

func TestCollectStartPage(t *testing.T) {
	for name, s := range map[string]site{
		"404":     {},
		"down":    {"/": nil},
		"too big": {"/": {Status: -1}},
		"loop":    {"/": {Status: 302, Header: http.Header{"Location": {"/"}}}},
	} {
		t.Run(name, func(t *testing.T) {
			useSite(t, s)
			if _, err := Collect(context.Background(), sessFor(t, "http://app.test/"), 0, t.TempDir(), nil); err == nil {
				t.Error("no error")
			}
		})
	}
	// A redirect on the same origin is followed for the start page too.
	useSite(t, site{"/": {Status: 301, Header: http.Header{"Location": {"/home"}}}, "/home": page(`<script src="a.js"></script>`), "/a.js": page("x")})
	r, err := Collect(context.Background(), sessFor(t, "http://app.test/"), 0, t.TempDir(), nil)
	if err != nil || len(r.Files) != 2 || r.Files[0].URL != "http://app.test/home" || r.Files[1].URL != "http://app.test/a.js" {
		t.Errorf("redirect: %v %+v", err, r)
	}
}

func TestCollectRate(t *testing.T) {
	useSite(t, site{"/": page(`<script src="/a.js"></script><script src="/b.js"></script>`), "/a.js": page("a"), "/b.js": page("b")})
	var waits []time.Duration
	hooks.Sleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	// A fixed clock: the wait is the whole interval however long the
	// fake requests take (they took 13 ms on a macOS runner).
	start := time.Now()
	hooks.Now = func() time.Time { return start }
	if _, err := Collect(context.Background(), sessFor(t, "http://app.test/"), 10, t.TempDir(), nil); err != nil {
		t.Fatal(err)
	}
	// Two scripts, then a "<file>.map" for each (ADR 0046).
	if len(waits) != 4 {
		t.Fatalf("waits %v", waits)
	}
	for _, w := range waits {
		if w != 100*time.Millisecond {
			t.Errorf("wait %s, want 100ms at 10 per second", w)
		}
	}
}

func TestCollectCanceled(t *testing.T) {
	useSite(t, site{"/": page(`<script src="/a.js"></script>`), "/a.js": page("a")})
	ctx, cancel := context.WithCancel(context.Background())
	hooks.Sleep = func(ctx context.Context, _ time.Duration) error {
		cancel()
		return ctx.Err()
	}
	if _, err := Collect(ctx, sessFor(t, "http://app.test/"), 1, t.TempDir(), nil); !errors.Is(err, context.Canceled) {
		t.Errorf("err %v", err)
	}
}

func TestFindings(t *testing.T) {
	r := Result{Files: []File{{"001-page.html", "http://app.test/", Page, false, 900}, {"002-script.js", "http://app.test/app.js", Script, false, 25003}}}
	in := []findings.Finding{
		{RuleID: "github-pat", Message: "GitHub token", Severity: findings.High, Family: "secrets", Location: findings.Location{URI: "002-script.js", StartLine: 3}, Sources: []findings.Source{{Plugin: "gitleaks", RuleID: "github-pat"}}},
		{RuleID: "x", Location: findings.Location{URI: "elsewhere.js"}},
	}
	in[0].ComputeFingerprint()
	before := in[0].Fingerprint
	out := Findings(in, r)
	if len(out) != 1 {
		t.Fatalf("got %d findings", len(out))
	}
	f := out[0]
	if f.Location.URI != "http://app.test/app.js" || f.Location.StartLine != 3 || f.Sources[0].Plugin != ID || f.Fingerprint == before {
		t.Errorf("finding %+v", f)
	}
	if !strings.Contains(f.Message, "script served at http://app.test/app.js") {
		t.Errorf("message %q", f.Message)
	}
	// The file's answer, for F2 (ADR 0071).
	if len(f.Answers) != 1 || f.Answers[0] != (findings.Answer{Status: 200, Length: 25003}) {
		t.Errorf("answers %+v", f.Answers)
	}
	if in[0].Sources[0].Plugin != "gitleaks" {
		t.Error("input changed")
	}
}

func TestIsSourceMap(t *testing.T) {
	for in, want := range map[string]bool{
		`{"version":3,"sources":["a.ts"],"mappings":"AAAA"}`: true,
		`{"version":3,"mappings":""}`:                        true,
		")]}'\n{\"version\":3,\"mappings\":\"\"}":            true,
		`{"version":3,"sections":[]}`:                        true,
		"\xef\xbb\xbf{\"version\":3,\"mappings\":\"\"}":      true,
		`{"version":2,"mappings":""}`:                        false,
		`{"version":"3","mappings":""}`:                      false,
		`{"version":3}`:                                      false,
		`{"version":3,"mappings":null}`:                      false,
		`{"sources":[]}`:                                     false,
		"<!doctype html><html></html>":                       false,
		"":                                                   false,
		`[{"version":3,"mappings":""}]`:                      false,
	} {
		if got := IsSourceMap([]byte(in)); got != want {
			t.Errorf("IsSourceMap(%q) = %v", in, got)
		}
	}
}

// A block stops the collect at once (ADR 0071): later files are neither
// fetched nor waited for, and the files fetched before it are kept.
func TestCollectStopsWhenBlocked(t *testing.T) {
	got := useSite(t, site{
		"/":     page(`<script src="/a.js"></script><script src="/b.js"></script><script src="/c.js"></script><script src="/d.js"></script>`),
		"/a.js": page("var a = 1;"),
		"/b.js": {Status: -2},
		"/c.js": page("var c = 1;"),
		"/d.js": page("var d = 1;"),
	})
	waits := 0
	hooks.Sleep = func(context.Context, time.Duration) error { waits++; return nil }
	res, err := Collect(context.Background(), sessFor(t, "http://app.test/"), 10, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(*got, []string{"/", "/a.js", "/b.js"}) || waits != 2 || answered() != 3 {
		t.Errorf("fetched %v, %d waits, %d requests", *got, waits, answered())
	}
	for _, f := range res.Files {
		if f.URL != "http://app.test/" && f.URL != "http://app.test/a.js" {
			t.Errorf("kept %s", f.URL)
		}
	}
}

func html(body string) *egress.Answer {
	a := page(body)
	a.Header.Set("Content-Type", "text/html; charset=utf-8")
	return a
}

// TestCollectPages: linked pages are read breadth first, at most MaxPages
// of them, once each whatever their query, never when they name an action,
// and only when HTML; their files are read; the named pages are read
// first, outside the cap and the action words; pages over the cap are
// named gaps (ADR 0088).
func TestCollectPages(t *testing.T) {
	s := site{
		"/": html(`<script src="/start.js"></script><a href="/a">a</a><a href="/b?tab=1#x">b</a><a href="/logout">out</a>` +
			`<a href="https://other.test/x">o</a><a href="/doc.pdf">pdf</a><a href="/">home</a><a href="/b?tab=2">b2</a><a href="/private">p</a>`),
		"/start.js":   page("s"),
		"/a":          html(`<script src="/a.js"></script><a href="/deep">d</a><a href="/b">b</a>`),
		"/a.js":       page("a"),
		"/b?tab=1":    html(`<script src="/start.js"></script><script src="/b.js"></script>`),
		"/b.js":       page("b"),
		"/doc.pdf":    {Status: 200, Header: http.Header{"Content-Type": {"application/pdf"}}, Body: []byte("%PDF")},
		"/private":    {Status: 307, Header: http.Header{"Location": {"/signin?next=%2Fprivate"}}},
		"/signin?x=1": html(`<script src="/signin.js"></script>`),
		// A page redirected to one already read is not read again.
		"/signin?next=%2Fprivate": html(`<script src="/other.js"></script>`),
		"/signin.js":              page("i"),
		"/deep":                   html(`<script src="/deep.js"></script>`),
		"/deep.js":                page("d"),
		"/signup":                 html(`<script src="/signup.js"></script>`),
		"/signup.js":              page("u"),
	}
	got := useSite(t, s)
	r, err := Collect(context.Background(), sessFor(t, "http://app.test/"), 0, t.TempDir(), []string{"http://app.test/signup", "http://app.test/signin?x=1", "https://other.test/y"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/", "/signup", "/signin?x=1", "/start.js", "/a", "/b?tab=1", "/doc.pdf", "/private", "/signin?next=%2Fprivate",
		"/signup.js", "/signin.js", "/start.js.map", "/a.js", "/deep", "/b.js", "/signup.js.map", "/signin.js.map", "/a.js.map", "/deep.js", "/b.js.map", "/deep.js.map"}
	if !slices.Equal(*got, want) {
		t.Errorf("requests\n%v\nwant\n%v", *got, want)
	}
	var urls []string
	for _, f := range r.Files {
		urls = append(urls, string(f.Kind)+" "+strings.TrimPrefix(f.URL, "http://app.test"))
	}
	wantFiles := []string{"page /", "page /signup", "page /signin", "script /start.js", "page /a", "page /b", "script /signup.js", "script /signin.js", "script /a.js", "page /deep", "script /b.js", "script /deep.js"}
	if !slices.Equal(urls, wantFiles) {
		t.Errorf("files\n%v\nwant\n%v", urls, wantFiles)
	}
	// A link to another site is no file left out: not counted.
	if r.Action != 1 || r.NotHTML != 1 || r.OverPages != 0 || r.OtherOrigin != 0 || r.Failed != 0 || len(r.Gaps) != 0 {
		t.Errorf("result %+v", r)
	}
	if !strings.Contains(r.Summary(), "1 linked page(s) whose path or query names an action (ADR 0048), 1 linked page(s) not answered with HTML") {
		t.Errorf("summary %s", r.Summary())
	}
}

// TestCollectPageActions: an action link does not keep its page from
// being read through a link without the action, is counted once, and a
// linked page redirected to an action is not followed there (ADR 0048).
func TestCollectPageActions(t *testing.T) {
	s := site{
		"/":         html(`<a href="/items?action=delete">x</a><a href="/items?action=delete">x</a><a href="/items">i</a><a href="/bye">b</a><a href="/go">g</a>`),
		"/items":    html(`<script src="/items.js"></script>`),
		"/bye":      {Status: 302, Header: http.Header{"Location": {"/logout"}}},
		"/go":       {Status: 303, Header: http.Header{"Location": {"/next?action=delete-me"}}},
		"/items.js": page("i"),
	}
	got := useSite(t, s)
	r, err := Collect(context.Background(), sessFor(t, "http://app.test/"), 0, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/", "/items", "/bye", "/go", "/items.js", "/items.js.map"}
	if !slices.Equal(*got, want) {
		t.Errorf("requests\n%v\nwant\n%v", *got, want)
	}
	if r.Action != 3 || r.Failed != 0 || len(r.Files) != 3 {
		t.Errorf("result %+v", r)
	}
}

// TestCollectPageCap: a page linked when MaxPages are queued is not read
// and is named as a gap, by its path with no query (ADR 0087, ADR 0088).
func TestCollectPageCap(t *testing.T) {
	var links strings.Builder
	s := site{}
	for i := range MaxPages + 3 {
		p := fmt.Sprintf("/p%d", i)
		links.WriteString(`<a href="` + p + `?token=t">x</a>`)
		s[p+"?token=t"] = html(`<a href="/deeper">d</a>`)
	}
	s["/"] = html(links.String())
	s["/deeper"] = html("")
	got := useSite(t, s)
	r, err := Collect(context.Background(), sessFor(t, "http://app.test/"), 0, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(*got) != MaxPages+1 || len(r.Files) != MaxPages+1 {
		t.Errorf("sent %d, files %d", len(*got), len(r.Files))
	}
	// 3 linked by the start page, /deeper by every page it read: once.
	if r.OverPages != 4 || len(r.Gaps) != 4 {
		t.Fatalf("result %+v", r)
	}
	for i, g := range r.Gaps {
		wantPath := fmt.Sprintf("/p%d", MaxPages+i)
		if i == 3 {
			wantPath = "/deeper"
		}
		if g.Cause != report.GapOverLimit || g.Path != wantPath || g.Detail != "a linked page, not read: over the 20-page limit" {
			t.Errorf("gap %+v", g)
		}
	}
	if !strings.Contains(r.Summary(), "4 linked page(s) over the 20-page limit") {
		t.Errorf("summary %s", r.Summary())
	}
}

func TestGapPath(t *testing.T) {
	r := Result{Files: []File{
		{Name: "001-page.html", URL: "http://localhost:3000/", Kind: Page},
		{Name: "002-script.js", URL: "http://localhost:3000/assets/app.js?v=1", Kind: Script},
	}}
	for _, tc := range []struct {
		in     string
		want   string
		wantOK bool
	}{
		{"002-script.js", "/assets/app.js", true},
		{"002-script.js!inner/a.bin", "/assets/app.js", true},
		{"002-script.js/inner/a.bin", "/assets/app.js", true},
		{".", "/app", true},
		{"missing.js", "", false},
	} {
		got, ok := GapPath(tc.in, "http://localhost:3000/app?x=1", r)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("GapPath(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.wantOK)
		}
	}
	fs := Findings([]findings.Finding{
		{RuleID: "k", Location: findings.Location{URI: "002-script.js!inner.txt"}},
		{RuleID: "k", Location: findings.Location{URI: "002-script.js/inner.txt"}},
	}, r)
	if len(fs) != 2 || fs[0].Location.URI != "http://localhost:3000/assets/app.js?v=1" || fs[1].Location.URI != "http://localhost:3000/assets/app.js?v=1" {
		t.Fatalf("archive Findings = %+v, want 2 mapped to 002-script.js URL", fs)
	}
}
