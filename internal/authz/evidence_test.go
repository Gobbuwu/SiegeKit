package authz

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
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

// withProtoE switches the prototype on for one test (TEMPORARY, PR #99).
func withProtoE(t *testing.T) {
	old := protoE
	protoE = true
	t.Cleanup(func() { protoE = old })
}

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
	cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	res, err := WriteCheck(context.Background(), cfg, ws.Writes, Accounts{C: http.Header{"Authorization": {"Bearer C"}}}, "alice", 10, target.Local)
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
	withProtoE(t)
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
	withProtoE(t)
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
		if got := compare(q("3", "100"), c.y, n); got != c.want {
			t.Errorf("compare with %s: %v, want %v", c.y.Body, got, c.want)
		}
	}
}

// TestRedirectGoesToRead (round 4 #3): only another status or the
// replay's own error refuses. A differing redirect, such as a create that
// redirects to its new object's key (PROJ-124, note-13), goes to A's read.
func TestRedirectGoesToRead(t *testing.T) {
	withProtoE(t)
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
	withProtoE(t)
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
	withProtoE(t)
	for _, c := range []struct {
		name   string
		answer func(n int) string
		want   verdict
	}{
		{"same page", func(int) string { return "<h1>Item</h1><td>100</td><td>4</td>" }, vRefused},
		{"other values", func(int) string { return "<h1>Item</h1><td>999</td><td>7</td><span>3</span>" }, vAccepted},
		{"ticking part only", func(n int) string { return fmt.Sprintf("<h1>Item</h1><td>100</td><td>4</td><span>%d</span>", n) }, vUndetermined},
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
			body := "<h1>Item</h1><td>100</td><td>4</td>"
			if c.name != "same page" {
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

// TestOptionH: a value is noise in a slot when A's two reads showed only
// unstable values of its shape there (card 8 option H). A render time
// that reaches a new minute by the replay is noise (option F missed it,
// gate run 46328756511); a count beside the clock in the same text is
// compared; a per-render key (Next.js 16 RSC answers) is noise.
func TestOptionH(t *testing.T) {
	withProtoE(t)
	old := protoH
	protoH = true
	t.Cleanup(func() { protoH = old })
	ft := func(s string) Answer { return page("<p>3 notes</p><footer>Rendered at " + s + "</footer>") }
	n, _ := contentNoise(ft("2026-11-29T23:09:40.123Z"), ft("2026-11-29T23:09:40.456Z"))
	for _, c := range []struct {
		y    Answer
		want evidence
	}{
		{ft("2026-11-29T23:09:42.789Z"), eSame},
		{ft("2026-11-29T23:10:02.001Z"), eSame},
		{page("<p>4 notes</p><footer>Rendered at 2026-11-29T23:09:42.789Z</footer>"), eChanged},
	} {
		if got := compare(ft("2026-11-29T23:09:40.123Z"), c.y, n); got != c.want {
			t.Errorf("%s: %v, want %v", c.y.Body, got, c.want)
		}
	}
	one := func(s string) Answer { return page("<h1>Notes</h1><p>" + s + "</p>") }
	n, _ = contentNoise(one("0 notes · rendered 10:00:01"), one("0 notes · rendered 10:00:02"))
	if got := compare(one("0 notes · rendered 10:00:01"), one("1 notes · rendered 10:00:03"), n); got != eNone {
		t.Errorf("a count beside the clock: %v, want none", got)
	}
	if got := compare(one("0 notes · rendered 10:00:01"), one("0 notes · rendered 10:01:03"), n); got != eSame {
		t.Errorf("only the clock: %v, want same", got)
	}
	key := func(k string) Answer {
		return Answer{Status: 200, Body: []byte(`0:{"b":"build","t":{"h":["$","$Ld","` + k + `v",{"children":"$Le"}]}}` + "\n" + `8:["$","main",null,{"children":"Newest workspace Alpha"}]` + "\n")}
	}
	n, ok := contentNoise(key("aK1EaeF_zUf9xqhxcOOzo"), key("N32whUphKZqa4yNBucEyk"))
	if got := compare(key("aK1EaeF_zUf9xqhxcOOzo"), key("Qz81mmWpXcV2Lr0tTbHsa"), n); !ok || got != eSame {
		t.Errorf("a per-render key: %v (noise %v), want same", got, ok)
	}
}
