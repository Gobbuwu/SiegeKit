package authz

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
)

// The cases of PR #105's first fresh review round, each through Findings
// and the summary.

func reviewReplay(path string, a, b, again, control Answer) Replay {
	r := Replay{Request: Request{Method: "GET", Path: path, Header: http.Header{}}, BTested: true,
		A: a, B: b, None: Answer{Status: 401, Body: []byte("log in")}, Again: again, Control: control}
	r.noise, r.noiseOK = contentNoise(r.A, r.Again)
	return r
}

func ok(body string) Answer { return Answer{Status: 200, Body: []byte(body)} }

func rules(res Result) []string {
	var out []string
	for _, f := range Findings("", res, "alice@x.test") {
		out = append(out, f.RuleID+" "+f.Location.URI+" "+f.Severity.String())
	}
	return out
}

// M1 and M2: a control that shows A's own answer (a cache-buster the app
// ignores) or gets no clear answer cannot tell A's data apart. The read is
// not dropped silently: the summary names it.
func TestNoUsableControlNamed(t *testing.T) {
	list := `{"data":[{"id":1,"message":"late order","UserId":2}]}`
	order := `{"id":7,"owner":"alice","total":12}`
	cases := map[string]Replay{
		"echo":  reviewReplay("/api/Complaints?_=1701234567890", ok(list), ok(list), ok(list), ok(list)),
		"500":   reviewReplay("/api/orders/7", ok(order), ok(order), ok(order), Answer{Status: 500, Body: []byte("boom")}),
		"429":   reviewReplay("/api/orders/7", ok(order), ok(order), ok(order), Answer{Status: 429}),
		"error": reviewReplay("/api/orders/7", ok(order), ok(order), ok(order), Answer{Err: "connection reset"}),
	}
	for name, r := range cases {
		if r.controlUsable() {
			t.Errorf("%s: control usable", name)
		}
		res := Result{Replays: []Replay{r}, ATried: 1, BTested: true}
		if got := rules(res); len(got) != 0 {
			t.Errorf("%s: findings %v", name, got)
		}
		p := lineOf(res, "alice@x.test")
		if got := p.Inconclusive(); p.InconclusiveCount() != 1 || len(got) != 1 || got[0].Cause != string(findings.NoControl) || got[0].Path != pathOf(r.Path) || p.RefutedCount() != 0 {
			t.Errorf("%s: inconclusive %+v, refuted %+v", name, got, p.Refuted())
		}
	}
	// With a control that does not show A's values, the same read is A's.
	r := reviewReplay("/api/orders/7", ok(order), ok(order), ok(order), Answer{Status: 404, Body: []byte(`{"error":"not found"}`)})
	if got := rules(Result{Replays: []Replay{r}, ATried: 1, BTested: true}); len(got) != 1 || got[0] != "cross-account-read /api/orders/7 high" {
		t.Errorf("usable control: %v", got)
	}
}

// M3: C's comparison that proves nothing (a value none of A's reads
// showed) does not lower B's finding to b-only-read.
func TestCUndeterminedKeepsB(t *testing.T) {
	page := func(n string) Answer { return ok("<h1>Order 7 for alice</h1><p>lucky number " + n + "</p>") }
	r := reviewReplay("/orders/7", page("7"), page("7"), page("5"), Answer{Status: 404, Body: []byte("not found")})
	r.CTested, r.C = true, page("3")
	if why, b := r.noneWhy(r.C); !r.aLike(r.C) || r.vs(r.C) != eNone || why != "a value none of A's reads showed" || b != findings.OutcomeUnseen {
		t.Fatalf("C: %v %q %q", r.vs(r.C), why, b)
	}
	// C's session works elsewhere.
	works := Replay{Request: Request{Method: "GET", Path: "/me", Header: http.Header{}}, CTested: true, A: ok(`{"n":"alice"}`), C: ok(`{"n":"carol"}`), None: Answer{Status: 401}}
	res := Result{Replays: []Replay{r, works}, ATried: 2, BTested: true, CTested: true}
	fs := Findings("", res, "alice@x.test")
	if len(fs) != 1 || fs[0].RuleID != "cross-account-read" || fs[0].Severity.String() != "high" || !strings.Contains(fs[0].Message, "Account C's answer proved nothing either way") {
		t.Fatalf("findings %+v", fs)
	}
	// C clearly refused: B's finding is lowered as before.
	r.C = Answer{Status: 403, Body: []byte("forbidden")}
	res.Replays[0] = r
	if got := rules(res); len(got) != 1 || got[0] != "b-only-read /orders/7 low" {
		t.Errorf("C refused: %v", got)
	}
}

// M4: a clock that moves between A's first read and the control is noise
// (A is read again after the control), not a value only A showed.
func TestClockBeforeControl(t *testing.T) {
	page := func(at string) Answer {
		return ok("<h1>Team handbook</h1><p>Rules for everyone.</p><footer>Generated at " + at + "</footer>")
	}
	r := reviewReplay("/docs/5", page("12:00"), page("12:00"), page("12:01"), page("12:01"))
	if got := rules(Result{Replays: []Replay{r}, ATried: 1, BTested: true}); len(got) != 0 {
		t.Errorf("clock rollover: %v", got)
	}
	// A value only A's page shows, stable over both of A's reads, is data.
	own := func(at string) Answer {
		return ok("<h1>Team handbook</h1><p>Notes of alice: 42 tasks.</p><footer>Generated at " + at + "</footer>")
	}
	r = reviewReplay("/docs/5", own("12:00"), own("12:00"), own("12:01"), page("12:01"))
	if got := rules(Result{Replays: []Replay{r}, ATried: 1, BTested: true}); len(got) != 1 || got[0] != "cross-account-read /docs/5 high" {
		t.Errorf("own data: %v", got)
	}
}

// m1: a query pair that does not decode does not hide an ID.
func TestHasIDBadPair(t *testing.T) {
	for p, want := range map[string]string{
		"/api/items?id=5&q=%zz": "/api/items?id=987654321&q=%zz",
		"/api/items?id=5;x=a":   "/api/items?id=987654321;x=a",
		"/api/items?q=%zz;id=5": "/api/items?q=%zz;id=987654321",
	} {
		if !hasID(p) || controlPath(p) != want {
			t.Errorf("%s: hasID %v, control %q, want %q", p, hasID(p), controlPath(p), want)
		}
	}
}

// m2: a no-login read decided by the older rule is named in the summary.
func TestOlderRuleNamesNoLogin(t *testing.T) {
	page := ok("<p>alice@x.test</p>")
	r := Replay{Request: Request{Method: "GET", Path: "/profile", Header: http.Header{}}, A: page, None: page}
	res := Result{Replays: []Replay{r}, ATried: 1}
	if got := rules(res); len(got) != 1 || got[0] != "no-login-read /profile medium" {
		t.Fatalf("findings %v", got)
	}
	if s := res.Summary(nil, "alice@x.test", Count(res, "alice@x.test")); !strings.Contains(s, "rest on the older data rule") || !strings.Contains(s, "GET /profile") {
		t.Errorf("summary %q", s)
	}
}

// Round 3 (fresh review round 2 of PR #105).

// R2-1: an ID the page echoes is mapped back in the control's answer, so a
// page that is the same for every ID but its echo holds no data of A's.
func TestControlEchoMappedBack(t *testing.T) {
	for _, c := range []struct{ path, a, k string }{
		{"/orders/7", "<h1>Order 7</h1><p>Welcome</p>", "<h1>Order 987654321</h1><p>Welcome</p>"},
		{"/api/orders/7", `{"id":"7","title":"Order"}`, `{"id":"987654321","title":"Order"}`},
		{"/y/3f2b8c1e-5d4a-4c3b-9a2e-1b0c9d8e7f6a", `{"tree":["y","3f2b8c1e-5d4a-4c3b-9a2e-1b0c9d8e7f6a"]}`, `{"tree":["y","00000000-0000-4000-8000-0000000d0e5d"]}`},
	} {
		o := observation{path: c.path, first: ok(c.a), control: ok(c.k), second: ok(c.a)}
		o.noise, o.noiseOK = contentNoise(o.first, o.second)
		if o.controlUsable() {
			t.Errorf("%s: an echoed ID taken for data", c.path)
		}
	}
}

// R2-2 on the write side: the reads before a write share observe, so a
// clock that moves before the control is noise there too.
func TestWriteClockBeforeControl(t *testing.T) {
	page := func(body, at string) Answer {
		return ok("<h1>Team handbook</h1><p>" + body + "</p><footer>Generated at " + at + "</footer>")
	}
	for _, c := range []struct {
		body string
		data bool
	}{{"Rules for everyone.", false}, {"Notes of alice: 42 tasks.", true}} {
		r := WriteReplay{ReadPath: "/docs/5", Before: page(c.body, "12:00"), Control: page("Rules for everyone.", "12:01"), Again: page(c.body, "12:01")}
		var ok bool
		r.noise, ok = contentNoise(r.Before, r.Again)
		r.Noisy = !ok
		if got := r.basis().holdsData(r.Before); got != c.data {
			t.Errorf("%q: holds data %v", c.body, got)
		}
	}
}

// R2-4: a write's ID is put in by the same reading of the URL, so a query
// pair that does not decode hides no other.
func TestPathWithIDBadPair(t *testing.T) {
	all := func(string) bool { return true }
	for p, want := range map[string]string{
		"/api/items/5?q=%zz":    "/api/items/6?q=%zz",
		"/api/items?q=%zz&id=5": "/api/items?q=%zz&id=6",
		"/api/items?id=5;x=%zz": "/api/items?id=6;x=%zz",
	} {
		if got := pathWithID(p, "5", "6", all); got != want {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
}

// ADR 0074 item 15: on a deployed target no ID is guessed, and a read the
// control would have decided is named instead of reported.
func TestDeployedNoControl(t *testing.T) {
	for _, local := range []bool{false, true} {
		srv, seen := app(t)
		noSleep(t)
		tu := mustTarget(t, srv.URL+"/")
		cfg := egress.Config{Local: local, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test", ReadOnly: true}
		h, err := ParseHAR(har(t, []entry{{"GET", srv.URL + "/rest/basket/1"}}, map[string]string{"Authorization": "Bearer A"}), tu)
		if err != nil {
			t.Fatal(err)
		}
		res, err := Check(context.Background(), sess(cfg), h.Requests, Accounts{B: http.Header{"Authorization": {"Bearer B"}}}, 10)
		if err != nil {
			t.Fatal(err)
		}
		guessed := strings.Contains(strings.Join(*seen, "\n"), "987654321")
		fs := Findings(srv.URL, res, "alice@x.test")
		if local {
			if !guessed || len(fs) != 1 || fs[0].RuleID != "cross-account-read" {
				t.Errorf("local: guessed %v, findings %+v", guessed, fs)
			}
			continue
		}
		want := []report.Candidate{{Cause: "no-control", Path: "/rest/basket/1", Detail: "GET as account B: no control read on a deployed target"}}
		if p := lineOf(res, "alice@x.test"); guessed || len(fs) != 0 || p.InconclusiveCount() != 1 || !reflect.DeepEqual(bare(t, p.Inconclusive()), want) {
			t.Errorf("deployed: guessed %v, findings %+v, inconclusive %+v", guessed, fs, p.Inconclusive())
		}
	}
}

// R2-8: each of B's three states reaches the read check's outcome: the
// same data is a finding, other values are refuted, and no evidence
// either way is inconclusive (ADR 0090).
func TestReadThreeStates(t *testing.T) {
	// The lucky number differs between A's two reads: it is noise.
	order := func(owner, n string) Answer {
		return ok("<h1>Order 7 for " + owner + "</h1><p>lucky number " + n + "</p>")
	}
	notFound := Answer{Status: 404, Body: []byte("not found")}
	for _, c := range []struct {
		name string
		b    Answer
		want evidence
		find bool
		end  end
	}{
		{"same", order("alice", "7"), eSame, true, end{kind: endReported, detail: "GET as account B"}},
		{"changed", order("bob", "7"), eChanged, false, end{kind: endKinds}}, // another form: no candidate
		{"none", order("alice", "3"), eNone, false, end{kind: endInconclusive, cause: "outcome-unseen", detail: "GET as account B: a value none of A's reads showed"}},
	} {
		r := reviewReplay("/orders/7", order("alice", "7"), c.b, order("alice", "5"), notFound)
		res := Result{Replays: []Replay{r}, ATried: 1, BTested: true}
		if got := r.vs(r.B); got != c.want {
			t.Errorf("%s: vs %v", c.name, got)
		}
		if got := len(rules(res)) == 1; got != c.find {
			t.Errorf("%s: finding %v", c.name, got)
		}
		got, ok := r.candidate("alice@x.test")
		if !ok {
			got.kind = endKinds
		}
		if got != c.end {
			t.Errorf("%s: end %+v %v", c.name, got, ok)
		}
	}
}

// 3(i): a method check whose page shows nothing the control lacks proves
// nothing: the PUT is undetermined, not ignored (ADR 0074 item 15).
func TestMethodCheckNoDataUndetermined(t *testing.T) {
	page := ok("<h1>Item 1</h1><p>Edit your item</p>")
	o := observation{path: "/items/1", first: page, control: ok("<h1>Item 987654321</h1><p>Edit your item</p>"), second: page}
	o.noise, o.noiseOK = contentNoise(o.first, o.second)
	if e := compare(page, page, o.basis()); e != eNone {
		t.Fatalf("compare %v", e)
	}
	r := WriteReplay{Write: Write{Method: "PUT", Path: "/items/1"}, Answer: page, Page: page, PageReads: 2, MethodCheck: methodUnclear, pageBasis: o.basis(), pageCompared: true}
	if p := r.undeterminedProof(); !strings.Contains(p, "nothing proved either way") {
		t.Errorf("proof %q", p)
	}
}

// Round 3 review: each distinct ID gets its own swapped value, never one
// of the URL's IDs, so an echo of each ID maps back to its own place.
func TestControlTwoIDsEcho(t *testing.T) {
	for p, want := range map[string]string{
		"/users/5/orders/7?o=7": "/users/987654321/orders/987654322?o=987654322",
		"/a/987654321/b/5":      "/a/987654322/b/987654323",
		"/u/00000000-0000-4000-8000-0000000d0e5d/v/00000000-0000-4000-8000-0000000D0E5E": "/u/00000000-0000-4000-8000-0000000d0e5f/v/00000000-0000-4000-8000-0000000d0e60",
	} {
		if got := controlPath(p); got != want {
			t.Errorf("%s: %s, want %s", p, got, want)
		}
	}
	a := ok("<h1>User 5, order 7</h1><p>Welcome</p>")
	o := observation{path: "/users/5/orders/7", first: a, control: ok("<h1>User 987654321, order 987654322</h1><p>Welcome</p>"), second: a}
	o.noise, o.noiseOK = contentNoise(o.first, o.second)
	if o.controlUsable() {
		t.Error("the second ID's echo taken for data")
	}
}

// Round 3 review: an ID echoed in another case than its URL names it is
// mapped back too, so it is not taken for A's data.
func TestControlEchoOtherCase(t *testing.T) {
	const u = "3F2B8C1E-5D4A-4C3B-9A2E-1B0C9D8E7F6A"
	for _, c := range []struct{ path, a, k string }{
		// The URL in upper case, the page in lower case.
		{"/y/" + u, `{"id":"` + strings.ToLower(u) + `","title":"Doc"}`, `{"id":"00000000-0000-4000-8000-0000000d0e5d","title":"Doc"}`},
		// The page echoes the swapped ID in upper case.
		{"/y/" + strings.ToLower(u), `{"id":"` + u + `","title":"Doc"}`, `{"id":"00000000-0000-4000-8000-0000000D0E5D","title":"Doc"}`},
		{"/h/abcdef0123456789abcd", `<p>Hash ABCDEF0123456789ABCD</p>`, `<p>Hash FFFFFFFFFFFFFFFFFFFE</p>`},
	} {
		o := observation{path: c.path, first: ok(c.a), control: ok(c.k), second: ok(c.a)}
		o.noise, o.noiseOK = contentNoise(o.first, o.second)
		if o.controlUsable() {
			t.Errorf("%s: an echo in another case taken for data", c.path)
		}
	}
	// Real data in a hex shape still differs from the control's.
	o := observation{path: "/h/abcdef0123456789abcd", first: ok(`<p>Key 0123456789ABCDEF</p>`), control: ok(`<p>not found</p>`), second: ok(`<p>Key 0123456789ABCDEF</p>`)}
	o.noise, o.noiseOK = contentNoise(o.first, o.second)
	if !o.controlUsable() {
		t.Error("data in hex shape lost")
	}
}

// Round 3 review: reads to check by hand that differ only in their query
// are listed once, with no query value, and counted each (ADR 0090, as
// ADR 0087 names gaps).
func TestCandidatePathsHaveNoQuery(t *testing.T) {
	list := `{"data":[{"id":1,"message":"late order"}]}`
	var rs []Replay
	for _, q := range []string{"1&token=s3cr3t", "2;sid=abc"} {
		rs = append(rs, reviewReplay("/api/orders?id="+q, ok(list), ok(list), ok(list), ok(list)))
	}
	res := Result{Replays: rs, ATried: 2, BTested: true}
	p := lineOf(res, "alice@x.test")
	want := []report.Candidate{{Cause: string(findings.NoControl), Path: "/api/orders", Detail: "GET as account B: control shows A's answer"}}
	if got := bare(t, p.Inconclusive()); p.InconclusiveCount() != 2 || !reflect.DeepEqual(got, want) {
		t.Errorf("inconclusive %d %+v", p.InconclusiveCount(), got)
	}
	// A swept request is listed by its spec template: its filled value
	// came from A's recording and may be a token (ADR 0087).
	r := reviewReplay("/api/orders/Ab12Cd34Ef56Gh78", ok(list), ok(`{"data":[{"id":2,"message":"other order"}]}`), ok(list), Answer{Status: 404, Body: []byte("not found")})
	r.Route = "/api/orders/{token}"
	p = lineOf(Result{Replays: []Replay{r}, ATried: 1, BTested: true}, "alice@x.test")
	all := append(p.Refuted(), p.Inconclusive()...)
	if len(all) != 1 || all[0].Path != "/api/orders/{token}" {
		t.Errorf("swept candidate listed as %+v", all)
	}
}

// Round 3 final review: a flight text row is its whole text, read by its
// length, with or without a line break after it, so two long texts that
// differ never compare the same, and the row after it is read too.
func TestFlightTextRow(t *testing.T) {
	text := func(c string) string { return strings.Repeat(c, 1024) }
	for _, sep := range []string{"", "\n"} {
		rsc := func(c, title string) Answer {
			return ok(`0:{"title":"Groceries","body":"$1"}` + "\n1:T400," + text(c) + sep + `2:{"owner":"` + title + `"}` + "\n")
		}
		rows := flightRows(string(rsc("A", "alice").Body))
		if len(rows) != 3 || rows[1] != "1:T400,"+text("A") || rows[2] != `2:{"owner":"alice"}` {
			t.Fatalf("sep %q: rows %q", sep, rows)
		}
		a := rsc("A", "alice")
		r := reviewReplay("/notes/5", a, rsc("B", "alice"), a, Answer{Status: 404, Body: []byte("not found")})
		if r.vs(r.B) != eChanged || r.CrossAccount() {
			t.Errorf("sep %q: another text read as A's (%v)", sep, r.vs(r.B))
		}
		if r.vs(rsc("A", "bob")) != eChanged {
			t.Errorf("sep %q: the row after the text not compared", sep)
		}
	}
	// A text row with a line break in it.
	if rows := flightRows("1:T6,ab\ncde\n2:[1]"); len(rows) != 2 || rows[0] != "1:T6,ab\ncde" {
		t.Errorf("rows %q", rows)
	}
}

// Round 3 final review, the whole class: every length-framed flight row
// (React's processBinaryChunk tags) is read by its length, above the
// 1,024-byte text threshold too, so binary data holding a line break and
// what looks like a row is one row, and its bytes are compared.
func TestFlightFramedRows(t *testing.T) {
	payload := func(c string) string {
		return strings.Repeat(c, 600) + "\n2:{\"owner\":\"mallory\"}\n" + strings.Repeat(c, 600)
	}
	for _, tag := range strings.Split(flightFramed, "") {
		body := func(c string) Answer {
			p := payload(c)
			return ok(fmt.Sprintf("0:{\"title\":\"Report\",\"data\":\"$%s1\"}\n1:%s%x,%s3:{\"owner\":\"alice\"}\n", tag, tag, len(p), p))
		}
		rows := flightRows(string(body("a").Body))
		if len(rows) != 3 || !strings.HasPrefix(rows[2], "3:") {
			t.Errorf("%s: %d rows", tag, len(rows))
			continue
		}
		a := body("a")
		r := reviewReplay("/reports/5", a, body("b"), a, Answer{Status: 404, Body: []byte("not found")})
		if r.vs(r.B) != eChanged {
			t.Errorf("%s: other data compared %v", tag, r.vs(r.B))
		}
	}
}

// Merged-head review: an HTML tag's end is found in an ASCII-only lower
// case copy, so a page that strings.ToLower would lengthen (invalid
// bytes) or shorten ("İ") is cut in the right place and never panics.
func TestHTMLEndTagBytes(t *testing.T) {
	latin1 := ok("<p>menu</p><script>" + strings.Repeat("caf\xe9 ", 12) + "</script><p>end</p>")
	if _, okNoise := contentNoise(latin1, latin1); !okNoise {
		t.Error("latin-1 page not compared")
	}
	u := contentUnits(ok("<title>İzmir</title><p>hi</p>").Body)
	if u[unit{"title:", "İzmir"}] != 1 {
		t.Errorf("units %v", u)
	}
	for k := range u {
		if k.value == "r" {
			t.Errorf("stray unit %v", k)
		}
	}
}

// Merged-head review: a read whose control the check stopped before is
// named as stopped, not as a deployed target.
func TestStoppedControlNamed(t *testing.T) {
	order := `{"id":7,"owner":"alice","total":12}`
	r := reviewReplay("/api/orders/7", ok(order), ok(order), Answer{}, Answer{})
	r.noise, r.noiseOK, r.stopped = nil, false, true
	if got, b := r.noneWhy(r.B); got != "the check stopped before the control and A's read after it" || b != findings.OutcomeUnseen {
		t.Errorf("reason %q %q", got, b)
	}
}

// FuzzContent runs every answer the target sends through the comparison:
// units, noise, the control's basis and compare never panic, whatever the
// bytes (a crash here ends the whole scan; merged-head review of PR #105).
func FuzzContent(f *testing.F) {
	f.Add([]byte("<title>İzmir</title><script>caf\xe9</script>"), []byte(`{"id":"7"}`), "/a/7?q=%zz")
	f.Add([]byte("0:{\"a\":\"$1\"}\n1:T5,hello2:[1]\n"), []byte("1:o3,\x00\n\x01"), "/y/3F2B8C1E-5D4A-4C3B-9A2E-1B0C9D8E7F6A")
	f.Add([]byte("<script>self.__next_f.push([1,\"1:T3,abc\"])</script>"), []byte("<p>x</p>"), "/p/ffffffffffffffffe")
	f.Fuzz(func(t *testing.T, a, b []byte, path string) {
		x, y := Answer{Status: 200, Body: a}, Answer{Status: 200, Body: b}
		o := observation{path: path, first: x, control: y, second: y}
		o.noise, o.noiseOK = contentNoise(x, y)
		bs := o.basis()
		compare(x, y, bs)
		bs.holdsData(x)
		o.controlUsable()
		controlPath(path)
		sameShape(x, y)
	})
}

func TestPaginationQueryNotTreatedAsObjectID(t *testing.T) {
	p := "/api/v1/commands.list?count=50&offset=0"
	if hasID(p) {
		t.Errorf("hasID(%q) = true, want false (pagination query params are not object IDs)", p)
	}
	if cp := controlPath(p); cp != "" {
		t.Errorf("controlPath(%q) = %q, want empty", p, cp)
	}
	if hasID("/api/v1/users.info?userId=12") && controlPath("/api/v1/users.info?userId=12") == "" {
		t.Errorf("object ID param should still have controlPath")
	}
	cmds := `{"commands":[{"command":"help"}],"count":1,"offset":0,"total":1,"success":true}`
	r := reviewReplay(p, ok(cmds), ok(cmds), ok(cmds), Answer{})
	res := Result{Replays: []Replay{r}, ATried: 1, BTested: true}
	fs := Findings("", res, "alice@x.test")
	if len(fs) != 1 || fs[0].Severity != findings.Medium || fs[0].Verdict != findings.CheckByHand || fs[0].Blocker != findings.NoControl {
		t.Errorf("got %+v, want Medium CheckByHand NoControl", fs)
	}
}
