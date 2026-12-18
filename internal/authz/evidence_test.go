package authz

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

// The evidence rule at every decision point (ADR 0074 card 8): the named
// cases of fresh review round 4 of PR #99 (round4-probes in the project
// record), each reproduced on 8a20dda before the fix.

const voidAction = "0:{\"a\":\"$@1\",\"f\":\"\",\"b\":\"b1\"}\n1:\"$undefined\"\n"

// runWrites records es as account A and replays them as C.
func runWrites(t *testing.T, u string, es []writeEntry) WriteResult {
	t.Helper()
	noSleep(t)
	tu := mustTarget(t, u+"/")
	ws, err := ParseWrites(writeHAR(t, es), tu)
	if err != nil {
		t.Fatal(err)
	}
	cfg := egress.Config{Local: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	res, err := WriteCheck(context.Background(), sess(cfg), ws.Writes, Accounts{C: http.Header{"Authorization": {"Bearer C"}}}, "alice", 10, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func replayAs(res WriteResult, who string, action bool) *WriteReplay {
	for i, rp := range res.Replays {
		if rp.Who == who && (rp.Action != "") == action {
			return &res.Replays[i]
		}
	}
	return nil
}

// TestCopyReadsCopyPage (round 4 #1): a Server Action on a fresh copy of
// A's note is judged by A's read of the copy's page, not the recorded
// note's, so the flaw (anyone may add a tag) is a high with the create
// recorded as without it.
func TestCopyReadsCopyPage(t *testing.T) {
	for _, withCreate := range []bool{false, true} {
		var mu sync.Mutex
		next, tags := 7, map[int]int{7: 0}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			if r.Header.Get("Authorization") == "" {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
			var id int
			_, err := fmt.Sscanf(r.URL.Path, "/notes/%d", &id)
			switch {
			case r.Method == "POST" && r.URL.Path == "/api/notes":
				next++
				tags[next] = 0
				w.WriteHeader(201)
				fmt.Fprintf(w, `{"id":%d}`, next)
			case err == nil && r.Method == "GET":
				n, ok := tags[id]
				if !ok {
					http.NotFound(w, r)
					return
				}
				fmt.Fprintf(w, "<!DOCTYPE html><h1>Note</h1><p>tags: %s</p>", strings.Repeat("x", n))
			case err == nil && r.Method == "POST" && r.Header.Get("Next-Action") == "addTag":
				if _, ok := tags[id]; ok {
					tags[id]++
				}
				fmt.Fprint(w, voidAction)
			case err == nil && r.Method == "DELETE":
				delete(tags, id)
			default:
				http.NotFound(w, r)
			}
		}))
		u := srv.URL
		a := map[string]string{"Authorization": "Bearer A"}
		var es []writeEntry
		if withCreate {
			es = append(es, writeEntry{method: "POST", url: u + "/api/notes", headers: a, mime: "application/json", body: `{"t":"x"}`, status: 201, answer: `{"id":7}`})
		}
		es = append(es,
			writeEntry{method: "GET", url: u + "/notes/7", headers: a, status: 200, answer: "<!DOCTYPE html><h1>Note</h1><p>tags: </p>"},
			writeEntry{method: "POST", url: u + "/notes/7", headers: map[string]string{"Authorization": "Bearer A", "Next-Action": "addTag"}, mime: "text/plain", body: `["t"]`, status: 200, answer: voidAction},
		)
		res := runWrites(t, u, es)
		srv.Close()
		rp := replayAs(res, AsC, true)
		if rp == nil {
			t.Fatalf("create=%v: no C replay of the action", withCreate)
		}
		if sev, ok := rp.Severity(); !ok || sev != findings.High || rp.Recreated != withCreate || rp.ReadPath != rp.Sent {
			t.Errorf("create=%v: sent %s, read %s, recreated %v: %v %v, want a high from the copy's page", withCreate, rp.Sent, rp.ReadPath, rp.Recreated, sev, ok)
		}
	}
	// A read path that does not name the copy shows nothing about it: no
	// change there is inconclusive, never a refusal.
	r := WriteReplay{Write: Write{Method: "POST", Path: "/ws", Action: "a", RecordedStatus: 200, RecordedBody: []byte(voidAction)}, Answer: Answer{Status: 200, Body: []byte(voidAction)},
		Recreated: true, Read: true, Before: page("<p>3 notes</p>"), Again: page("<p>3 notes</p>"), After: page("<p>3 notes</p>")}
	r.noise, _ = contentNoise(r.Before, r.Again)
	if r.read() != readInconclusive || r.judge() != vUndetermined {
		t.Errorf("unchanged page that does not name the copy: read %v, verdict %v", r.read(), r.judge())
	}
	r.ReadNamesCopy = true
	if r.read() != readUnchanged || r.judge() != vRefused {
		t.Errorf("unchanged copy page: read %v, verdict %v", r.read(), r.judge())
	}
}

func page(s string) Answer { return Answer{Status: 200, Body: []byte("<!DOCTYPE html>" + s)} }

// TestNoisyValueInconclusive (round 4 #2): a value that differs between
// A's two reads with no stable part (a count and a render time in one text
// run) can hide a change: a new value there is inconclusive, so a void
// Server Action whose note shows only there is undetermined, never
// refused. In its own element it is a high.
func TestNoisyValueInconclusive(t *testing.T) {
	for _, split := range []bool{true, false} {
		var mu sync.Mutex
		notes, renders := 0, 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			if r.Header.Get("Authorization") == "" {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
			switch {
			case r.Method == "GET" && r.URL.Path == "/w/1":
				renders++
				if split {
					fmt.Fprintf(w, "<!DOCTYPE html><h1>Space</h1><p>%d notes</p><p>rendered 10:00:%02d</p>", notes, renders)
				} else {
					fmt.Fprintf(w, "<!DOCTYPE html><h1>Space</h1><p>%d notes · rendered 10:00:%02d</p>", notes, renders)
				}
			case r.Method == "POST" && r.URL.Path == "/w/1" && r.Header.Get("Next-Action") == "note":
				notes++
				fmt.Fprint(w, voidAction)
			default:
				http.NotFound(w, r)
			}
		}))
		u := srv.URL
		res := runWrites(t, u, []writeEntry{
			{method: "GET", url: u + "/w/1", headers: map[string]string{"Authorization": "Bearer A"}, status: 200, answer: "<!DOCTYPE html>"},
			{method: "POST", url: u + "/w/1", headers: map[string]string{"Authorization": "Bearer A", "Next-Action": "note"}, mime: "text/plain", body: `["n"]`, status: 200, answer: voidAction},
		})
		srv.Close()
		rp := replayAs(res, AsC, true)
		want, wantV := findings.High, vAccepted
		if !split {
			want, wantV = findings.Medium, vUndetermined
		}
		if sev, ok := rp.Severity(); !ok || sev != want || rp.judge() != wantV {
			t.Errorf("split=%v: verdict %v %v %v, want %v %v", split, rp.judge(), sev, ok, wantV, want)
		}
	}
	// Only a value both reads showed, or none new, is unchanged.
	q := func(n, v string) Answer { return page("<p>Quantity</p><b>" + n + "</b><p>Views</p><b>" + v + "</b>") }
	n, _ := contentNoise(q("3", "100"), q("3", "101"))
	for _, c := range []struct {
		y    Answer
		want evidence
	}{{q("3", "101"), eSame}, {q("3", "102"), eNone}, {q("5", "101"), eChanged}, {q("5", "102"), eChanged}} {
		if got := compare(q("3", "100"), c.y, headBasis(n)); got != c.want {
			t.Errorf("compare with %s: %v, want %v", c.y.Body, got, c.want)
		}
	}
}

// TestRedirectGoesToRead (round 4 #3): only another status or the
// replay's own error refuses. A differing redirect, such as a create that
// redirects to its new object's key (PROJ-124, note-13), goes to A's read.
func TestRedirectGoesToRead(t *testing.T) {
	for _, c := range []struct {
		rec, got string
		after    string
		want     verdict
	}{
		{"/p/PROJ-123;push", "/p/PROJ-124;push", "2 issues", vAccepted},
		{"/notes/note-12;push", "/notes/note-13;push", "2 issues", vAccepted},
		{"/p/PROJ-123;push", "/denied;push", "1 issues", vRefused},
		{"/p/123;push", "/p/124;push", "2 issues", vAccepted},
	} {
		r := WriteReplay{Write: Write{Method: "POST", Path: "/p/new", Action: "create", RecordedStatus: 200, RecordedRedirect: c.rec, RecordedBody: []byte(voidAction)},
			Answer: Answer{Status: 200, Body: []byte(voidAction)}, Redirect: c.got,
			Read: true, Before: page("<p>1 issues</p>"), Again: page("<p>1 issues</p>"), After: page("<p>" + c.after + "</p>"), Settle: page("<p>" + c.after + "</p>")}
		r.noise, _ = contentNoise(r.Before, r.Again)
		if r.judge() != c.want {
			t.Errorf("%s then %s, A's page %q: %v, want %v", c.rec, c.got, c.after, r.judge(), c.want)
		}
	}
	// Another status, and the replay's own error, refuse.
	r := WriteReplay{Write: Write{Method: "POST", Path: "/p/new", Action: "create", RecordedStatus: 200, RecordedRedirect: "/p/1;push", RecordedBody: []byte(voidAction)},
		Answer: Answer{Status: 303, Body: []byte(voidAction)}, Redirect: "/p/2;push"}
	if r.outcomeMatch() != mOther {
		t.Errorf("another status: %v", r.outcomeMatch())
	}
	r.Answer = Answer{Status: 200, Body: []byte("0:{\"a\":\"$@1\",\"f\":\"\",\"b\":\"b1\"}\n1:E{\"digest\":\"1\"}\n")}
	if r.outcomeMatch() != mOther {
		t.Errorf("the replay's error: %v", r.outcomeMatch())
	}
}

// TestReadLeakNeedsData (round 4 #4): a read finding needs a data value
// that matched outside the noise. When every data value of A's answer
// differs between A's two reads, a constant status flag (ok: true) is all
// that matches: no finding.
func TestReadLeakNeedsData(t *testing.T) {
	r := Replay{Request: Request{Method: "GET", Path: "/api/feed/latest", Header: http.Header{}}, CTested: true,
		A:     Answer{Status: 200, Body: []byte(`{"ok":true,"entry":{"id":"a1b2c3d4e5f6","title":"alice: rent due"}}`)},
		Again: Answer{Status: 200, Body: []byte(`{"ok":true,"entry":{"id":"a9b8c7d6e5f4","title":"alice: dentist"}}`)},
		C:     Answer{Status: 200, Body: []byte(`{"ok":true,"entry":{"id":"c1c2c3c4c5c6","title":"carol: gym"}}`)},
		None:  Answer{Status: 401, Body: []byte(`{"error":"login"}`)}}
	r.noise, r.noiseOK = contentNoise(r.A, r.Again)
	if r.Outsider() || len(Findings("http://x", Result{Replays: []Replay{r}, CTested: true}, "alice@shop.test")) != 0 {
		t.Error("a status flag alone read as A's data")
	}
	// C gets A's second answer: every data value is noise, nothing outside
	// it matched, so still no finding (the rule's cost, ADR 0074 card 8).
	r.C = r.Again
	if r.Outsider() {
		t.Error("nothing outside the noise matched, but a finding")
	}
	for k, want := range map[string]bool{".ok": true, ".entry.status": true, ":.a[].message": true, "rsc:ok": true, ".entry.title": false, "text:ok": false, "input:status": false} {
		if statusSlot(k) != want {
			t.Errorf("statusSlot(%q) = %v", k, !want)
		}
	}
}

// TestMethodCheckBothWays (round 4 #5): the method check compares the
// write's own answer with the page a GET gets, in noisy slots too: an
// answer that lacks a value both GETs showed is not the page (the write
// took), and one that differs only where the page differs on every read
// proves neither (undetermined).
func TestMethodCheckBothWays(t *testing.T) {
	for _, c := range []struct {
		name   string
		answer func(n int) string
		want   verdict
	}{
		{"same page", func(int) string { return "<h1>Item</h1><td>100</td><td>4</td>" }, vRefused},
		{"other values", func(int) string { return "<h1>Item</h1><td>999</td><td>7</td><span>3</span>" }, vAccepted},
		{"ticking part only", func(n int) string { return fmt.Sprintf("<h1>Item</h1><td>100</td><td>4</td><span>%d</span>", n) }, vUndetermined},
		// The control (an ID that does not exist, ADR 0074 card 9) gets the
		// same page: no value shows whose item it is, so the same page
		// proves nothing.
		{"same page for every ID", func(int) string { return "<h1>Item</h1><td>100</td><td>4</td>" }, vUndetermined},
	} {
		var mu sync.Mutex
		n := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			if r.Header.Get("Authorization") == "" {
				http.Error(w, "log in", http.StatusUnauthorized)
				return
			}
			n++
			if strings.Contains(r.URL.Path, "/987654321") && c.name != "same page for every ID" {
				http.Error(w, "<!DOCTYPE html><h1>Not found</h1>", http.StatusNotFound)
				return
			}
			body := "<h1>Item</h1><td>100</td><td>4</td>"
			if !strings.HasPrefix(c.name, "same page") {
				body += fmt.Sprintf("<span>%d</span>", n)
			}
			if r.Method == "PUT" && r.Header.Get("Authorization") == "Bearer C" {
				body = c.answer(n)
			}
			fmt.Fprint(w, "<!DOCTYPE html>"+body)
		}))
		u := srv.URL
		res := runWrites(t, u, []writeEntry{
			{method: "PUT", url: u + "/items/1", headers: map[string]string{"Authorization": "Bearer A"}, mime: "application/json", body: `{"price":5}`, status: 200, answer: "<!DOCTYPE html>"},
		})
		srv.Close()
		rp := replayAs(res, AsC, false)
		if rp == nil || rp.judge() != c.want {
			t.Errorf("%s: %+v, want %v", c.name, rp, c.want)
		}
	}
}

// TestNoNoiseByShape: a value neither of A's reads showed is never
// noise, whatever its shape (ADR 0074 card 9; card 8's option H read
// times and tokens as noise by shape, and each round of review found
// another value that shape let through). A render time or a per-render
// key A's reads never showed leaves the answer inconclusive: no quiet
// refusal and no read leak rests on it. That is coverage given up on
// pages that render a clock or a key (docs/coverage.md).
func TestNoNoiseByShape(t *testing.T) {
	ft := func(s string) Answer { return page("<p>3 notes</p><footer>Rendered at " + s + "</footer>") }
	n, _ := contentNoise(ft("2026-11-29T23:09:40.123Z"), ft("2026-11-29T23:09:40.456Z"))
	for _, c := range []struct {
		y    Answer
		want evidence
	}{
		{ft("2026-11-29T23:09:40.456Z"), eSame},
		{ft("2026-11-29T23:09:42.789Z"), eNone},
		{ft("2026-11-29T23:10:02.001Z"), eNone},
		{page("<p>4 notes</p><footer>Rendered at 2026-11-29T23:09:42.789Z</footer>"), eChanged},
	} {
		if got := compare(ft("2026-11-29T23:09:40.123Z"), c.y, headBasis(n)); got != c.want {
			t.Errorf("%s: %v, want %v", c.y.Body, got, c.want)
		}
	}
	key := func(k string) Answer {
		return Answer{Status: 200, Body: []byte(`0:{"b":"build","t":{"h":["$","$Ld","` + k + `v",{"children":"$Le"}]}}` + "\n" + `8:["$","main",null,{"children":"Newest workspace Alpha"}]` + "\n")}
	}
	n, ok := contentNoise(key("aK1EaeF_zUf9xqhxcOOzo"), key("N32whUphKZqa4yNBucEyk"))
	if got := compare(key("aK1EaeF_zUf9xqhxcOOzo"), key("Qz81mmWpXcV2Lr0tTbHsa"), headBasis(n)); !ok || got != eNone {
		t.Errorf("a per-render key A's reads never showed: %v (noise %v), want none", got, ok)
	}
}

// TestNoiseShapedChangeSeen: card 8 missed a change whose only trace was
// a value of the same shape as a slot's per-read noise, here an ETag-like
// token A's own two reads never repeated, and read the answer as the
// same. With no noise by shape (card 9) it proves nothing either way.
func TestNoiseShapedChangeSeen(t *testing.T) {
	j := func(tag, name string) Answer {
		return Answer{Status: 200, Body: []byte(`{"etag":"` + tag + `","name":"` + name + `"}`)}
	}
	before := j("q7Lm2Xc9Vt4Bn8Rz1Kd0", "alpha")
	n, ok := contentNoise(before, j("Wf3Hs6Jp0Ya5Ge9Tu2Mc", "alpha"))
	if !ok {
		t.Fatal("no noise")
	}
	if got := compare(before, j("Zr8Nk1Qd4Lx7Bv0Pe3Hy", "alpha"), headBasis(n)); got != eNone {
		t.Errorf("a change only in a noise-shaped value: %v, want none", got)
	}
	if got := compare(before, j("Zr8Nk1Qd4Lx7Bv0Pe3Hy", "bravo"), headBasis(n)); got != eChanged {
		t.Errorf("a change outside the noise: %v, want changed", got)
	}
}

// TestCoverageTickingCounter: a bare counter that ticks between A's two
// reads leaves the slot inconclusive on a value neither read showed: no
// quiet refusal and no read leak can rest on that answer.
func TestCoverageTickingCounter(t *testing.T) {
	p := func(views string) Answer { return page("<h1>Notes</h1><p>3 notes</p><p>Views</p><b>" + views + "</b>") }
	n, _ := contentNoise(p("100"), p("101"))
	if got := compare(p("100"), p("102"), headBasis(n)); got != eNone {
		t.Errorf("a new counter value: %v, want none (inconclusive)", got)
	}
	if got := compare(p("100"), p("101"), headBasis(n)); got != eSame {
		t.Errorf("a counter value A's reads showed: %v, want same", got)
	}
}

// TestCompareOnly: every decision on page content goes through compare
// (ADR 0074 card 8). No file of the package but content.go calls the slot
// helpers, so a new decision point cannot compare part of the evidence.
func TestCompareOnly(t *testing.T) {
	callsOnlyIn(t, map[string]bool{"content.go": true, "control.go": true},
		map[string]bool{"slots": true, "differingSlots": true, "unseenValue": true, "appValues": true}, map[string]bool{"diff": true},
		"compare through compare (content.go)")
}

// TestControlOnly: the control protocol is one unit (control.go): no other
// file reads a URL's IDs, swaps them, reads a control or learns noise
// itself, so a fix to the protocol reaches every decision point (fresh
// review round 2 of PR #105, class X).
func TestControlOnly(t *testing.T) {
	callsOnlyIn(t, map[string]bool{"content.go": true, "control.go": true},
		map[string]bool{"controlSwap": true, "controlPath": true, "controlValues": true, "controlRequestSwap": true, "controlGuessSwap": true, "requestControlValues": true, "contentNoise": true, "basisFor": true}, nil,
		"go through observe and mapIDs (control.go)")
}

// callsOnlyIn fails when a non-test file outside allowed calls one of
// helpers or methods.
func callsOnlyIn(t *testing.T, allowed, helpers, methods map[string]bool, how string) {
	t.Helper()
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, name := range files {
		if allowed[name] || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		ast.Inspect(f, func(x ast.Node) bool {
			c, ok := x.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch fn := c.Fun.(type) {
			case *ast.Ident:
				if helpers[fn.Name] {
					t.Errorf("%s calls %s: %s", fset.Position(c.Pos()), fn.Name, how)
				}
			case *ast.SelectorExpr:
				if methods[fn.Sel.Name] {
					t.Errorf("%s calls .%s: %s", fset.Position(c.Pos()), fn.Sel.Name, how)
				}
			}
			return true
		})
	}
	if checked < 3 {
		t.Fatalf("checked %d files", checked)
	}
}

// Fresh review round 1 of PR #103: the named cases of its four findings,
// each reproduced on 07cda80 before the fix (fresh-review-07cda80 in the
// project record).

// TestNoiseBySpan (#1): a value is noise only in the marks that differed
// between A's two reads at the same place. A date, a time or an ID beside
// a ticking clock in the same text is compared: when it moves, the answer
// is not the same (a quiet refusal and a read leak cannot rest on it).
func TestNoiseBySpan(t *testing.T) {
	appt := func(when, now string) Answer {
		return page("<h1>Bookings</h1><p>Your appointment: " + when + " · updated " + now + "</p>")
	}
	n, _ := contentNoise(appt("2026-12-01 10:30", "09:00:01"), appt("2026-12-01 10:30", "09:00:02"))
	for _, c := range []struct {
		name string
		y    Answer
		want evidence
	}{
		{"the clock A's reads showed", appt("2026-12-01 10:30", "09:00:02"), eSame},
		{"a clock A's reads never showed", appt("2026-12-01 10:30", "09:00:07"), eNone},
		{"the appointment moved", appt("2027-03-15 14:45", "09:00:07"), eNone},
	} {
		if got := compare(appt("2026-12-01 10:30", "09:00:01"), c.y, headBasis(n)); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	iban := func(acct, now string) Answer {
		return page("<h1>Account</h1><p>Payout IBAN DE" + acct + " · as of " + now + "</p>")
	}
	n, _ = contentNoise(iban("89370400440532013000", "09:00:01"), iban("89370400440532013000", "09:00:02"))
	if got := compare(iban("89370400440532013000", "09:00:01"), iban("12500105170648489890", "09:00:04"), headBasis(n)); got == eSame {
		t.Error("another account's IBAN beside the clock read as the same")
	}
	// The write: a void Server Action that moves A's appointment is not
	// refused; the read: C's own booking page is not A's.
	w := WriteReplay{Write: Write{Method: "POST", Path: "/bookings", Action: "move", RecordedStatus: 200, RecordedBody: []byte(voidAction)},
		Answer: Answer{Status: 200, Body: []byte(voidAction)}, Read: true,
		Before: appt("2026-12-01 10:30", "09:00:01"), Again: appt("2026-12-01 10:30", "09:00:02"), After: appt("2027-03-15 14:45", "09:00:07")}
	w.noise, _ = contentNoise(w.Before, w.Again)
	if w.judge() == vRefused {
		t.Error("a moved appointment beside the clock: refused")
	}
	r := Replay{Request: Request{Method: "GET", Path: "/bookings", Header: http.Header{}}, CTested: true,
		A: appt("2026-12-01 10:30", "09:00:01"), Again: appt("2026-12-01 10:30", "09:00:02"),
		C: appt("2027-03-15 14:45", "09:00:05"), None: Answer{Status: 401}}
	r.noise, r.noiseOK = contentNoise(r.A, r.Again)
	if r.Outsider() || len(Findings("http://x", Result{Replays: []Replay{r}, CTested: true}, "alice")) != 0 {
		t.Error("C's own booking page read as A's")
	}
}

// TestFrameworkValuesNotData (#2): only values the app chose count as a
// matched data value. In a raw RSC answer React's own values (the "$"
// marker, element types and keys, "$" references, a row of the build ID)
// do not, as JSON's null, booleans and empty containers do not: an answer
// whose app data all differs between A's reads proves no read leak.
func TestFrameworkValuesNotData(t *testing.T) {
	rsc := func(id string) Answer {
		return Answer{Status: 200, Body: []byte(`0:{"b":"build1","f":"$L1"}` + "\n" + `1:["$","p",null,{"children":"` + id + `"}]` + "\n")}
	}
	js := func(id string) Answer {
		return Answer{Status: 200, Body: []byte(`{"hasMore":false,"next":null,"tags":[],"entry":{"id":"` + id + `"}}`)}
	}
	for name, mk := range map[string]func(string) Answer{"rsc": rsc, "json": js} {
		r := Replay{Request: Request{Method: "GET", Path: "/feed/latest", Header: http.Header{"Rsc": {"1"}}}, CTested: true,
			A: mk("aK1EaeF_zUf9xqhxcOOzoQ"), Again: mk("N32whUphKZqa4yNBucEykQ"), C: mk("Qz81mmWpXcV2Lr0tTbHsaQ"), None: Answer{Status: 401}}
		r.noise, r.noiseOK = contentNoise(r.A, r.Again)
		if got := compare(r.A, r.C, r.basis()); got == eSame || r.Outsider() {
			t.Errorf("%s: framework values read as A's data (%v)", name, got)
		}
	}
	// A prop the app chose is data on a path with no ID (the older data
	// rule, card 9). The gate's /latest?_rsc leak is lost: its answer
	// carries a per-render key A's reads never showed, which is no longer
	// noise by shape (one of the 2 Next.js known answers card 9 drops).
	latest := func(k string) Answer {
		return Answer{Status: 200, Body: []byte(`0:{"b":"build1","t":["$","$Ld","` + k + `",{"children":"$Le"}]}` + "\n" + `8:["$","main",null,{"children":"Newest workspace Alpha"}]` + "\n")}
	}
	n, _ := contentNoise(latest("aK1EaeF_zUf9xqhxcOOzov"), latest("N32whUphKZqa4yNBucEykv"))
	if got := compare(latest("aK1EaeF_zUf9xqhxcOOzov"), latest("N32whUphKZqa4yNBucEykv"), headBasis(n)); got != eSame {
		t.Errorf("a prop's text with a key A's reads showed: %v, want same", got)
	}
	if got := compare(latest("aK1EaeF_zUf9xqhxcOOzov"), latest("Qz81mmWpXcV2Lr0tTbHsav"), headBasis(n)); got != eNone {
		t.Errorf("a prop's text with a new key: %v, want none", got)
	}
}

// TestMethodCheckStopped (#3): a stop on the method check's GETs leaves the
// replay undetermined, not accepted, and its text says why.
func TestMethodCheckStopped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "log in", http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, "<!DOCTYPE html><h1>Item</h1><td>100</td>")
	}))
	defer srv.Close()
	noSleep(t)
	u := srv.URL
	tu := mustTarget(t, u+"/")
	ws, err := ParseWrites(writeHAR(t, []writeEntry{
		{method: "PUT", url: u + "/items/1", headers: map[string]string{"Authorization": "Bearer A"}, mime: "application/json", body: `{"price":5}`, status: 200, answer: "<!DOCTYPE html>"},
	}), tu)
	if err != nil {
		t.Fatal(err)
	}
	old := send
	send = func(ctx context.Context, cfg egress.Config, method, path string, h http.Header, body []byte, max int64) (*egress.Answer, error) {
		if method == http.MethodGet && h.Get("Authorization") == "Bearer C" {
			return nil, &egress.BlockedError{Block: &egress.Block{Reason: "test block"}}
		}
		return old(ctx, cfg, method, path, h, body, max)
	}
	t.Cleanup(func() { send = old })
	cfg := egress.Config{Local: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	res, _ := WriteCheck(context.Background(), sess(cfg), ws.Writes, Accounts{C: http.Header{"Authorization": {"Bearer C"}}}, "alice", 10, target.Local)
	rp := replayAs(res, AsC, false)
	if rp == nil || rp.MethodCheck != methodUnclear || rp.judge() != vUndetermined || !strings.Contains(rp.undeterminedProof(), "were stopped") {
		t.Fatalf("a stopped method check: %+v", rp)
	}
}

// TestReadNoteCause (#4): the undetermined text names the real cause of
// the two inconclusive reads card 8 added.
func TestReadNoteCause(t *testing.T) {
	q := func(n, v string) Answer { return page("<p>" + n + " notes · rendered 10:00:" + v + "</p>") }
	r := WriteReplay{Write: Write{Method: "POST", Path: "/w", Action: "a", RecordedStatus: 200, RecordedBody: []byte(voidAction)},
		Answer: Answer{Status: 200, Body: []byte(voidAction)}, Read: true, Before: q("0", "01"), Again: q("0", "02"), After: q("1", "03")}
	r.noise, _ = contentNoise(r.Before, r.Again)
	c := WriteReplay{Write: Write{Method: "POST", Path: "/ws", Action: "a", RecordedStatus: 200, RecordedBody: []byte(voidAction)}, Answer: Answer{Status: 200, Body: []byte(voidAction)},
		Recreated: true, Read: true, Before: page("<p>3 notes</p>"), Again: page("<p>3 notes</p>"), After: page("<p>3 notes</p>")}
	c.noise, _ = contentNoise(c.Before, c.Again)
	for name, x := range map[string]struct {
		r    WriteReplay
		want string
	}{"a new noisy value": {r, "a value neither of them showed"}, "the copy not named": {c, "does not name the copy"}} {
		if x.r.judge() != vUndetermined || !strings.Contains(x.r.undeterminedProof(), x.want) {
			t.Errorf("%s: %v %q", name, x.r.judge(), x.r.undeterminedProof())
		}
	}
}
