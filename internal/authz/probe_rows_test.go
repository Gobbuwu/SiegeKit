package authz

// The fresh reviewers' probes of PR #103 (rows 53 to 63 of the class map,
// fresh-review-07cda80 and fresh-review-202736f in the project record) as
// assertions of the right outcome under ADR 0074 card 9, each on a path
// with an ID (the control decides, with the not-found answer a real app
// gives for an ID that does not exist) and on one with none (the older
// data model decides). The cases card 9 does not fix are the TestGap
// tests below, which assert today's outcome and are listed in
// docs/coverage.md.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type probeMode struct {
	name string
	id   bool
}

var probeModes = []probeMode{{"with an ID", true}, {"with no ID", false}}

// at is p on the mode's path: with an ID appended, or as it is.
func (m probeMode) at(p string) string {
	if m.id {
		return p + "/42"
	}
	return p
}

// control is k when the path has an ID, no answer otherwise.
func (m probeMode) control(k Answer) Answer {
	if m.id {
		return k
	}
	return Answer{}
}

func (m probeMode) basis(p string, k Answer, reads ...Answer) (basis, bool) {
	n, ok := contentNoise(reads[0], reads[1])
	return basisFor(m.at(p), n, controlValues(m.at(p), m.control(k))), ok
}

func outsiderFindings(rp Replay) int {
	return len(Findings("http://x", Result{Replays: []Replay{rp}, CTested: true}, "alice"))
}

// Row 53: a stable date or long ID that shares a text run with a ticking
// clock is still compared.
func TestRow53(t *testing.T) {
	p := func(appt, now string) Answer {
		return page("<h1>Bookings</h1><p>Your appointment: " + appt + " · updated " + now + "</p>")
	}
	k := Answer{Status: 404, Body: []byte("<!DOCTYPE html><h1>Bookings</h1><p>Not found</p>")}
	for _, m := range probeModes {
		b, ok := m.basis("/bookings", k, p("2026-12-01 10:30", "09:00:01"), p("2026-12-01 10:30", "09:00:02"))
		if !ok {
			t.Fatal("no noise")
		}
		if e := compare(p("2026-12-01 10:30", "09:00:01"), p("2027-03-15 14:45", "09:00:07"), b); e == eSame {
			t.Errorf("%s: moved appointment compares the same", m.name)
		}
		r := WriteReplay{Write: Write{Method: "POST", Path: m.at("/bookings"), Action: "move", RecordedStatus: 200, RecordedBody: []byte(voidAction)},
			Answer: Answer{Status: 200, Body: []byte(voidAction)}, Read: true, ReadPath: m.at("/bookings"),
			Before: p("2026-12-01 10:30", "09:00:01"), Again: p("2026-12-01 10:30", "09:00:02"), After: p("2027-03-15 14:45", "09:00:07"), Settle: p("2027-03-15 14:45", "09:00:08")}
		r.noise, r.Control = b.noise, m.control(k)
		if r.judge() == vRefused {
			t.Errorf("%s: write that moved the appointment refused", m.name)
		}
		rp := Replay{Request: Request{Method: "GET", Path: m.at("/bookings"), Header: http.Header{}}, CTested: true,
			A: p("2026-12-01 10:30", "09:00:01"), Again: p("2026-12-01 10:30", "09:00:02"), C: p("2027-03-15 14:45", "09:00:05"), None: Answer{Status: 401}}
		rp.noise, rp.noiseOK, rp.Control = b.noise, ok, m.control(k)
		if rp.Outsider() {
			t.Errorf("%s: C's own booking page read as A's", m.name)
		}
		q := func(acct, now string) Answer {
			return page("<h1>Account</h1><p>Payout account 4000123412341234 IBAN DE" + acct + " · as of " + now + "</p>")
		}
		b2, _ := m.basis("/account", k, q("89370400440532013000", "09:00:01"), q("89370400440532013000", "09:00:02"))
		if compare(q("89370400440532013000", "09:00:01"), q("12500105170648489890", "09:00:04"), b2) == eSame {
			t.Errorf("%s: another IBAN compares the same", m.name)
		}
	}
}

// Row 54: React's own values and the build ID are not A's data.
func TestRow54(t *testing.T) {
	rsc := func(id string) Answer {
		return Answer{Status: 200, Body: []byte(`0:{"b":"build1","f":"$L1"}` + "\n" + `1:["$","p",null,{"children":"` + id + `"}]` + "\n")}
	}
	js := func(id string) Answer {
		return Answer{Status: 200, Body: []byte(`{"ok":true,"entry":{"id":"` + id + `"}}`)}
	}
	ks := map[string]Answer{"rsc": rsc("Not found"), "json": {Status: 404, Body: []byte(`{"ok":false,"error":"not found"}`)}}
	for _, m := range probeModes {
		for name, mk := range map[string]func(string) Answer{"rsc": rsc, "json": js} {
			r := Replay{Request: Request{Method: "GET", Path: m.at("/feed/latest"), Header: http.Header{"Rsc": {"1"}}}, CTested: true,
				A: mk("aK1EaeF_zUf9xqhxcOOzoQ"), Again: mk("N32whUphKZqa4yNBucEykQ"), C: mk("Qz81mmWpXcV2Lr0tTbHsaQ"), None: Answer{Status: 401}}
			r.noise, r.noiseOK = contentNoise(r.A, r.Again)
			r.Control = m.control(ks[name])
			if r.Outsider() {
				t.Errorf("%s, %s: an answer of only noise and framework values read as A's", m.name, name)
			}
		}
	}
}

// itemServer answers every logged-in GET or PUT of an item with its page,
// whose footer holds a per-request UUID or clock, and the control (an ID
// that does not exist) with a not-found page.
func itemServer(foot string) *httptest.Server {
	var mu sync.Mutex
	n := 0
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "log in", http.StatusUnauthorized)
			return
		}
		if strings.Contains(r.URL.Path, "987654321") {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, "<!DOCTYPE html><h1>Not found</h1>")
			return
		}
		n++
		f := fmt.Sprintf("Request ID 3fa85f64-5717-4562-b3fc-%012x", n*7919)
		if foot == "clock" {
			f = fmt.Sprintf("rendered 10:00:%02d", n)
		}
		fmt.Fprint(w, "<!DOCTYPE html><h1>Item</h1><td>100</td><footer>"+f+"</footer>")
	}))
}

// Row 58: method-check GETs that got 429 prove nothing.
func TestRow58(t *testing.T) {
	var mu sync.Mutex
	puts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "log in", http.StatusUnauthorized)
			return
		}
		if r.Method == "PUT" {
			puts++
		}
		if r.Method == "GET" && r.Header.Get("Authorization") == "Bearer C" && puts > 0 {
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		fmt.Fprint(w, "<!DOCTYPE html><h1>Item</h1><td>100</td>")
	}))
	defer srv.Close()
	u := srv.URL
	res := runWrites(t, u, []writeEntry{
		{method: "PUT", url: u + "/items/1", headers: map[string]string{"Authorization": "Bearer A"}, mime: "application/json", body: `{"price":5}`, status: 200, answer: "<!DOCTYPE html>"},
	})
	rp := replayAs(res, AsC, false)
	if rp == nil {
		t.Fatal("no replay")
	}
	if rp.judge() == vAccepted {
		t.Errorf("accepted on two 429 GETs (method check %v)", rp.MethodCheck)
	}
}

// row59 is a Next.js 16 RSC answer whose router and host-element props
// (the framework's) carry key, and whose one text row is text.
func row59(key, text string) Answer {
	return Answer{Status: 200, Body: []byte(`0:{"b":"build1","f":["$","html",null,{"lang":"en","children":["$","body",null,{"className":"font-sans antialiased","children":["$","$L4","` + key + `",{"parallelRouterKey":"children","notFound":"$undefined"}]}]}]}` + "\n" + `1:["$","p",null,{"children":"` + text + `"}]` + "\n")}
}

// Row 59: Next.js 16's router and host-element props are not A's data.
func TestRow59(t *testing.T) {
	for _, m := range probeModes {
		r := Replay{Request: Request{Method: "GET", Path: m.at("/feed/latest"), Header: http.Header{"Rsc": {"1"}}}, CTested: true,
			A: row59("k", "aK1EaeF_zUf9xqhxcOOzoQ"), Again: row59("k", "N32whUphKZqa4yNBucEykQ"), C: row59("k", "Qz81mmWpXcV2Lr0tTbHsaQ"), None: Answer{Status: 401}}
		r.noise, r.noiseOK = contentNoise(r.A, r.Again)
		r.Control = m.control(row59("k", "Not found"))
		if r.Outsider() || outsiderFindings(r) != 0 {
			t.Errorf("%s: framework props read as A's data", m.name)
		}
	}
}

// Row 59, data model alone (59d), with an ID: the same framework props
// with a noisy key that C's answer repeats from A's own reads (so no
// unseen value ends the comparison first). The control shows the props
// too, so C's page holds none of A's data.
func TestRow59Data(t *testing.T) {
	r := Replay{Request: Request{Method: "GET", Path: "/feed/42", Header: http.Header{"Rsc": {"1"}}}, CTested: true,
		A: row59("aK1EaeF_zUf9xqhxcOOzoQ", "$undefined"), Again: row59("N32whUphKZqa4yNBucEykQ", "$undefined"), C: row59("N32whUphKZqa4yNBucEykQ", "$undefined"), None: Answer{Status: 401}}
	r.noise, r.noiseOK = contentNoise(r.A, r.Again)
	r.Control = (row59("Lm0pQr7sTu1vWx3yZa5bCQ", "$undefined"))
	if r.Outsider() || outsiderFindings(r) != 0 {
		t.Errorf("framework props (with a repeated noisy key) read as A's data")
	}
}

// row60 is an answer of only null, booleans and empty containers.
var row60 = Answer{Status: 200, Body: []byte(`{"hasMore":false,"next":null,"tags":[],"subscribed":true}`)}

// Row 60, with an ID: a byte-identical answer of only null, booleans and
// empty containers is not A's data.
func TestRow60(t *testing.T) {
	r := Replay{Request: Request{Method: "GET", Path: "/api/42/flags", Header: http.Header{}}, CTested: true, A: row60, C: row60, None: Answer{Status: 401}}
	r.Control = (Answer{Status: 404, Body: []byte(`{"error":"not found"}`)})
	if r.Outsider() || outsiderFindings(r) != 0 {
		t.Errorf("null/boolean-only answer reported as a leak")
	}
	// The control read got no clear answer: nothing proves A's data.
	r.Control = (Answer{Status: 429, Body: []byte(`{"error":"slow down"}`)})
	r.A, r.C = Answer{Status: 200, Body: []byte(`{"name":"alpha"}`)}, Answer{Status: 200, Body: []byte(`{"name":"alpha"}`)}
	if r.Outsider() {
		t.Errorf("a 429 control proved A's data")
	}
}

// Row 61: a list row that became a sibling's value is a change.
func TestRow61(t *testing.T) {
	p := func(a, b, now string) Answer {
		return page("<h1>Bookings</h1><ul><li>Room " + a + " booked · as of " + now + "</li><li>Room " + b + " booked · as of " + now + "</li></ul>")
	}
	k := Answer{Status: 404, Body: []byte("<!DOCTYPE html><h1>Bookings</h1><p>Not found</p>")}
	for _, m := range probeModes {
		b, _ := m.basis("/bookings", k, p("101", "102", "09:00:01"), p("101", "102", "09:00:02"))
		if compare(p("101", "102", "09:00:01"), p("101", "101", "09:00:05"), b) == eSame {
			t.Errorf("%s: room 102 became 101 compares the same", m.name)
		}
		w := WriteReplay{Write: Write{Method: "POST", Path: m.at("/bookings"), Action: "move", RecordedStatus: 200, RecordedBody: []byte(voidAction)},
			Answer: Answer{Status: 200, Body: []byte(voidAction)}, Read: true, ReadPath: m.at("/bookings"),
			Before: p("101", "102", "09:00:01"), Again: p("101", "102", "09:00:02"), After: p("101", "101", "09:00:05"), Settle: p("101", "101", "09:00:06")}
		w.noise, w.Control = b.noise, m.control(k)
		if w.judge() == vRefused {
			t.Errorf("%s: void action that double-booked room 101 refused", m.name)
		}
	}
}

// Row 62: the same noise gives the same result whatever its characters.
func TestRow62(t *testing.T) {
	j := func(tok string) Answer {
		return Answer{Status: 200, Body: []byte(`{"nonce":"` + tok + `","name":"alpha"}`)}
	}
	for _, m := range probeModes {
		a := j("q3ZkTYbW9Ga1LmP0eW2xRw==")
		b, _ := m.basis("/n", Answer{Status: 404, Body: []byte(`{"error":"not found"}`)}, a, j("Hq7LmX2c9Vt4Bn8Rz1Kd0w=="))
		x, y := compare(a, j("Zr8Nk1Qd4Lx7Bv0Pe3HyAA=="), b), compare(a, j("Zr8N+1Qd4Lx/Bv0Pe3HyAA=="), b)
		if x != y {
			t.Errorf("%s: same noise, results %v and %v", m.name, x, y)
		}
	}
}

// Row 63: when nothing proved either way because no data value matched,
// the note does not say a value neither read showed.
func TestRow63(t *testing.T) {
	q := Answer{Status: 200, Body: []byte(`{"ok":true,"items":[]}`)}
	for _, m := range probeModes {
		r := WriteReplay{Write: Write{Method: "POST", Path: m.at("/w"), Action: "a", RecordedStatus: 200, RecordedBody: []byte(voidAction)},
			Answer: Answer{Status: 200, Body: []byte(voidAction)}, Read: true, ReadPath: m.at("/w"), Before: q, Again: q, After: q}
		r.noise, _ = contentNoise(q, q)
		r.Control = m.control(Answer{Status: 404, Body: []byte(`{"error":"not found"}`)})
		if p := r.undeterminedProof(); strings.Contains(p, "neither of them showed") || !strings.Contains(p, "proved nothing") {
			t.Errorf("%s: note %q", m.name, p)
		}
	}
}

// TestGapRow57: a page that ignored a PUT, with a per-request token in
// its text. With a clock (digits only) the text stays in its slot (an
// HTML text's slot is its text with digits masked), the new time is not
// noise (card 9) and the replay is undetermined, never accepted. With a
// per-request UUID whose letters change too, each answer's text is in a
// slot of its own, outside A's noise, so the ignored PUT reads as another
// page and is accepted: the one probe card 9 does not fix (row 57, the
// same under every measured option; docs/coverage.md).
func TestGapRow57(t *testing.T) {
	for foot, want := range map[string]verdict{"clock": vUndetermined, "uuid": vAccepted} {
		srv := itemServer(foot)
		u := srv.URL
		res := runWrites(t, u, []writeEntry{
			{method: "PUT", url: u + "/items/1", headers: map[string]string{"Authorization": "Bearer A"}, mime: "application/json", body: `{"price":5}`, status: 200, answer: "<!DOCTYPE html>"},
		})
		srv.Close()
		rp := replayAs(res, AsC, false)
		if rp == nil {
			t.Fatalf("%s: no replay", foot)
		}
		if rp.judge() != want {
			t.Errorf("%s: %v (method check %v), want %v; if the gap is closed, update docs/coverage.md and this test", foot, rp.judge(), rp.MethodCheck, want)
		}
	}
}

// TestGapNoIDDataModel: on a path with no ID there is no control, and the
// older data model decides (card 9): framework props (row 59d) and a
// byte-identical answer of only format values (row 60) still read as A's
// data there. The summary names every such route so the person checks it
// by hand (docs/coverage.md).
func TestGapNoIDDataModel(t *testing.T) {
	r59 := Replay{Request: Request{Method: "GET", Path: "/feed/latest", Header: http.Header{"Rsc": {"1"}}}, CTested: true,
		A: row59("aK1EaeF_zUf9xqhxcOOzoQ", "$undefined"), Again: row59("N32whUphKZqa4yNBucEykQ", "$undefined"), C: row59("N32whUphKZqa4yNBucEykQ", "$undefined"), None: Answer{Status: 401}}
	r59.noise, r59.noiseOK = contentNoise(r59.A, r59.Again)
	r60 := Replay{Request: Request{Method: "GET", Path: "/api/me/flags", Header: http.Header{}}, CTested: true, A: row60, C: row60, None: Answer{Status: 401}}
	for name, r := range map[string]Replay{"59d": r59, "60": r60} {
		if !r.Outsider() || !r.olderRule("") {
			t.Errorf("%s: outsider %v, older rule %v; the gap is closed: update docs/coverage.md and this test", name, r.Outsider(), r.olderRule(""))
		}
	}
	res := Result{Replays: []Replay{r59, r60}, ATried: 2, CTested: true}
	if s := res.Summary(nil, "", Count(res, "")); !strings.Contains(s, "rest on the older data rule") || !strings.Contains(s, "GET /feed/latest, GET /api/me/flags") {
		t.Errorf("summary %q", s)
	}
}

// TestOlderRuleWriteNote: A's read of a page with no ID that showed no
// change rests on the older data rule, and the write summary names it; on
// a path with an ID the control decides and nothing is named (card 9).
func TestOlderRuleWriteNote(t *testing.T) {
	q := page("<h1>Notes</h1><p>alpha</p>")
	for _, m := range probeModes {
		r := WriteReplay{Write: Write{Method: "POST", Path: m.at("/w"), Action: "a", RecordedStatus: 200, RecordedBody: []byte(voidAction)}, Who: AsC, Sent: m.at("/w"),
			Answer: Answer{Status: 200, Body: []byte(voidAction)}, Read: true, ReadPath: m.at("/w"), Before: q, Again: q, After: q}
		r.noise, _ = contentNoise(q, q)
		r.Control = m.control(Answer{Status: 404, Body: []byte("<!DOCTYPE html><h1>Not found</h1>")})
		if r.read() != readUnchanged {
			t.Fatalf("%s: %v", m.name, r.read())
		}
		s := WriteResult{Replays: []WriteReplay{r}, CTested: true}.WriteSummary(&Writes{})
		if named := strings.Contains(s, "the reads that showed no change after a write on 1 route(s) with no ID in the URL rest on the older data rule") && strings.Contains(s, ": GET /w"); named == m.id {
			t.Errorf("%s: summary %q", m.name, s)
		}
	}
}
