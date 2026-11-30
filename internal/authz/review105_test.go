package authz

import (
	"net/http"
	"strings"
	"testing"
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
		s := res.Summary(nil, "alice@x.test", Count(res, "alice@x.test"))
		if !strings.Contains(s, "1 read(s) proved nothing either way") || !strings.Contains(s, "GET "+pathOf(r.Path)) {
			t.Errorf("%s: summary %q", name, s)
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
	if r.vs(r.C) != eNone || r.undetermined(r.C) != "a value none of A's reads showed" {
		t.Fatalf("C: %v %q", r.vs(r.C), r.undetermined(r.C))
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
