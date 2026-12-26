package authz

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

// writeEntry is one HAR entry with a body and an answer.
type writeEntry struct {
	method, url, mime, body string
	status                  int
	answer                  string
	headers                 map[string]string
	answerHeaders           map[string]string
}

func writeHAR(t *testing.T, es []writeEntry) []byte {
	t.Helper()
	type hdr struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	var f struct {
		Log struct {
			Entries []map[string]any `json:"entries"`
		} `json:"log"`
	}
	for _, e := range es {
		var hs []hdr
		for k, v := range e.headers {
			hs = append(hs, hdr{k, v})
		}
		req := map[string]any{"method": e.method, "url": e.url, "headers": hs}
		var ahs []hdr
		for k, v := range e.answerHeaders {
			ahs = append(ahs, hdr{k, v})
		}
		if e.body != "" || e.mime != "" {
			req["postData"] = map[string]any{"mimeType": e.mime, "text": e.body}
		}
		f.Log.Entries = append(f.Log.Entries, map[string]any{
			"request":  req,
			"response": map[string]any{"status": e.status, "headers": ahs, "content": map[string]any{"mimeType": "application/json", "text": e.answer}},
		})
	}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// writeApp is a small app shaped like what was measured on Juice Shop
// (ADR 0049): basket items any logged-in account can change or delete,
// one item per product per owner (a second create is refused), cards that
// check their owner and share ID numbers with the items, notes each
// account makes for itself, and a form that needs the session's CSRF
// token. Requests with no login are refused.
func writeApp(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	type item struct {
		owner   string
		product int
		qty     int
	}
	items, cards := map[int]*item{}, map[int]string{}
	nextItem, nextCard := 7, 7
	who := func(r *http.Request) string {
		return map[string]string{"Bearer A": "alice", "Bearer B": "bob"}[r.Header.Get("Authorization")]
	}
	mux := http.NewServeMux()
	logged := func(h func(w http.ResponseWriter, r *http.Request, u string)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			u := who(r)
			seen = append(seen, r.Method+" "+r.URL.RequestURI()+" "+u)
			if u == "" {
				http.Error(w, `{"error":"log in"}`, http.StatusUnauthorized)
				return
			}
			h(w, r, u)
		}
	}
	mux.HandleFunc("POST /api/items/", logged(func(w http.ResponseWriter, r *http.Request, u string) {
		var in struct{ Product, Qty int }
		json.NewDecoder(r.Body).Decode(&in)
		for _, it := range items {
			if it.owner == u && it.product == in.Product {
				http.Error(w, `{"error":"already in basket"}`, http.StatusBadRequest)
				return
			}
		}
		id := nextItem
		nextItem++
		items[id] = &item{u, in.Product, in.Qty}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"status":"success","data":{"id":%d,"ProductId":%d,"quantity":%d}}`, id, in.Product, in.Qty)
	}))
	mux.HandleFunc("GET /api/items/{id}", logged(func(w http.ResponseWriter, r *http.Request, u string) {
		id, _ := strconv.Atoi(r.PathValue("id"))
		it, ok := items[id]
		if !ok || it.owner != u {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `{"data":{"id":%d,"quantity":%d}}`, id, it.qty)
	}))
	mux.HandleFunc("PUT /api/items/{id}", logged(func(w http.ResponseWriter, r *http.Request, u string) {
		id, _ := strconv.Atoi(r.PathValue("id"))
		it, ok := items[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		var in struct{ Quantity int }
		json.NewDecoder(r.Body).Decode(&in)
		it.qty = in.Quantity // no owner check
		fmt.Fprint(w, `{"status":"success"}`)
	}))
	mux.HandleFunc("DELETE /api/items/{id}", logged(func(w http.ResponseWriter, r *http.Request, u string) {
		id, _ := strconv.Atoi(r.PathValue("id"))
		if _, ok := items[id]; !ok {
			http.NotFound(w, r)
			return
		}
		delete(items, id) // no owner check
		fmt.Fprint(w, `{"status":"success"}`)
	}))
	mux.HandleFunc("POST /api/cards/", logged(func(w http.ResponseWriter, r *http.Request, u string) {
		id := nextCard
		nextCard++
		cards[id] = u
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"status":"success","data":{"id":%d}}`, id)
	}))
	mux.HandleFunc("GET /api/cards/{id}", logged(func(w http.ResponseWriter, r *http.Request, u string) {
		id, _ := strconv.Atoi(r.PathValue("id"))
		if cards[id] != u {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `{"data":{"id":%d}}`, id)
	}))
	mux.HandleFunc("DELETE /api/cards/{id}", logged(func(w http.ResponseWriter, r *http.Request, u string) {
		id, _ := strconv.Atoi(r.PathValue("id"))
		if cards[id] != u {
			http.Error(w, `{"error":"not yours"}`, http.StatusForbidden)
			return
		}
		delete(cards, id)
		fmt.Fprint(w, `{"status":"success"}`)
	}))
	mux.HandleFunc("POST /api/notes", logged(func(w http.ResponseWriter, r *http.Request, u string) {
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"status":"success"}`)
	}))
	// A page gives its viewer a CSRF token: logged-in accounts in a script
	// value (as Gitea's start page does), anyone else in a meta tag with a
	// cookie that holds it.
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, "GET / "+who(r))
		if u := who(r); u != "" {
			fmt.Fprintf(w, "<script>window.config = {csrfToken: 'tok-%s-0123456789'};</script>", u)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "_csrf", Value: "anon1"})
		fmt.Fprint(w, `<meta name="_csrf" content="tok-anon1">`)
	})
	// An organisation's settings form: any logged-in account with its own
	// CSRF token may change it (the planted flaw); a success redirects back
	// with 303, as server-rendered forms do; no login redirects to /login.
	settings := map[string]string{}
	mux.HandleFunc("POST /orgs/{id}/settings", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		u := who(r)
		seen = append(seen, r.Method+" "+r.URL.RequestURI()+" "+u)
		r.ParseForm()
		c, _ := r.Cookie("_csrf")
		switch {
		case u == "" && (c == nil || r.PostForm.Get("_csrf") != "tok-"+c.Value):
			http.Error(w, "bad csrf", http.StatusBadRequest)
		case u == "":
			http.Redirect(w, r, "/login?next=/orgs", http.StatusSeeOther)
		case r.PostForm.Get("_csrf") != "tok-"+u+"-0123456789":
			http.Error(w, "bad csrf", http.StatusBadRequest)
		default:
			settings[r.PathValue("id")] = r.PostForm.Get("name")
			http.Redirect(w, r, "/orgs/"+r.PathValue("id")+"/settings", http.StatusSeeOther)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	// A's recorded state, as in the Juice Shop recording: A deleted item 7
	// (product 1) at the end, and card 7 is still there.
	cards[7] = "alice"
	nextItem, nextCard = 8, 8
	return srv, &seen
}

func TestParseWrites(t *testing.T) {
	tu := mustTarget(t, "http://localhost:3000/")
	a := map[string]string{"Authorization": "Bearer A", "Content-Type": "application/json"}
	data := writeHAR(t, []writeEntry{
		{method: "POST", url: "http://localhost:3000/rest/user/login", mime: "application/json", body: `{"email":"a"}`, status: 200, answer: `{"authentication":{"token":"x","id":1}}`},
		{method: "GET", url: "http://localhost:3000/api/items/1", status: 200, answer: `{"id":7}`, headers: a},
		{method: "POST", url: "http://localhost:3000/api/items/", mime: "application/json", body: `{"Product":1,"Qty":1}`, status: 201, answer: `{"status":"success","data":{"id":7,"ProductId":1}}`, headers: a},
		{method: "PUT", url: "http://localhost:3000/api/items/7", mime: "application/json", body: `{"Quantity":2}`, status: 200, headers: a},
		{method: "POST", url: "http://localhost:3000/api/cards/", mime: "application/json", body: `{}`, status: 201, answer: `{"data":{"id":7}}`, headers: a},
		// After the card got ID 7 too, the item's create is still taken.
		{method: "DELETE", url: "http://localhost:3000/api/items/7", status: 200, headers: a},
		{method: "DELETE", url: "http://localhost:3000/api/cards/7", status: 200, headers: a},
		{method: "PUT", url: "http://localhost:3000/api/items/7", mime: "application/json", body: `{"Quantity":2}`, status: 200, headers: a}, // duplicate
		{method: "POST", url: "http://localhost:3000/settings", mime: "application/x-www-form-urlencoded", body: "_csrf=tok-alice&name=A", status: 200, headers: map[string]string{"Authorization": "Bearer A"}},
		{method: "POST", url: "http://localhost:3000/upload", mime: "multipart/form-data", status: 200},                                 // params only
		{method: "POST", url: "http://localhost:3001/api/items/", mime: "application/json", body: "{}", status: 201},                    // other origin
		{method: "PATCH", url: "http://localhost:3000/api/users/me/password", mime: "application/json", body: "{}", status: 200},        // lockout
		{method: "DELETE", url: "http://localhost:3000/api/Users/26", status: 200},                                                      // deletes an account
		{method: "POST", url: "http://localhost:3000/api/2fa/setup", mime: "application/json", body: "{}", status: 200},                 // lockout
		{method: "POST", url: "http://localhost:3000/api/items/", mime: "application/json", body: `{"Product":2,"Qty":1}`, status: 400}, // refused for A: no IDs
	})
	// The multipart entry has params but no text.
	var f map[string]any
	json.Unmarshal(data, &f)
	entries := f["log"].(map[string]any)["entries"].([]any)
	entries[9].(map[string]any)["request"].(map[string]any)["postData"] = map[string]any{"mimeType": "multipart/form-data", "params": []any{map[string]any{"name": "f"}}}
	data, _ = json.Marshal(f)

	w, err := ParseWrites(data, tu)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range w.Writes {
		s := x.Method + " " + x.Path
		if x.Create != nil {
			s += fmt.Sprintf(" <- %s %v=%s", x.Create.Path, x.Create.Field, x.Create.OldID)
		}
		if x.CSRF {
			s += " csrf"
		}
		if x.Tried {
			s += " tried " + string(x.Body)
		}
		got = append(got, s)
	}
	// The recording never used PATCH on items, nor PUT or PATCH on cards:
	// SiegeKit tries them on copies, with A's create body.
	want := []string{
		"POST /api/items/",
		"PUT /api/items/7 <- /api/items/ [data id]=7",
		"POST /api/cards/",
		"DELETE /api/items/7 <- /api/items/ [data id]=7",
		"DELETE /api/cards/7 <- /api/cards/ [data id]=7",
		"POST /settings csrf",
		"POST /api/items/",
		`PATCH /api/items/7 <- /api/items/ [data id]=7 tried {"Product":1,"Qty":1}`,
		`PUT /api/cards/7 <- /api/cards/ [data id]=7 tried {}`,
		`PATCH /api/cards/7 <- /api/cards/ [data id]=7 tried {}`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("writes\n%q\nwant\n%q", got, want)
	}
	if w.Lockout != 4 || !slices.Equal(w.LockoutPaths, []string{"POST /rest/user/login", "PATCH /api/users/me/password", "DELETE /api/Users/26", "POST /api/2fa/setup"}) || w.NoBody != 1 || w.Duplicate != 1 || w.OverLimit != 0 {
		t.Errorf("%+v", w)
	}
	if w.Writes[1].Header.Get("Content-Type") != "application/json" || string(w.Writes[1].Body) != `{"Quantity":2}` || w.Writes[3].Header.Get("Content-Type") != "" {
		t.Errorf("%+v", w.Writes[1])
	}
	if _, err := ParseWrites([]byte("{"), tu); err == nil {
		t.Error("bad HAR accepted")
	}
}

func TestParseWritesLimit(t *testing.T) {
	tu := mustTarget(t, "http://localhost:3000/")
	var es []writeEntry
	for i := 0; i < MaxWrites+3; i++ {
		es = append(es, writeEntry{method: "DELETE", url: fmt.Sprintf("http://localhost:3000/api/items/%d", i), status: 200})
	}
	w, err := ParseWrites(writeHAR(t, es), tu)
	if err != nil || len(w.Writes) != MaxWrites || w.OverLimit != 3 {
		t.Fatalf("%d writes, %d over, %v", len(w.Writes), w.OverLimit, err)
	}
	// Each write left out is a gap, by its path (ADR 0087).
	if len(w.Gaps) != 3 || w.Gaps[0] != (report.Gap{Cause: report.GapOverLimit, Path: "/api/items/50", Detail: "DELETE not replayed: over the 50-write limit"}) {
		t.Errorf("gaps %+v", w.Gaps)
	}
}

func TestLockoutReason(t *testing.T) {
	for p, want := range map[string]string{
		"POST /rest/user/login":                "its path names login",
		"POST /user/logout":                    "its path names logout",
		"POST /api/signOut":                    "its path names signout",
		"POST /accounts/sign-up":               "its path names signup",
		"PUT /rest/user/change-password":       "its path names password",
		"POST /rest/2fa/setup":                 "its path names 2fa",
		"POST /api/TwoFactor/enable":           "its path names twofactor",
		"POST /api/v1/users/alice/tokens":      "its path names tokens",
		"DELETE /api/sessions/3":               "its path names sessions",
		"POST /api/keys?action=resetPassword":  "its query names password",
		"DELETE /api/Users/26":                 "it deletes an account",
		"DELETE /api/me":                       "it deletes an account",
		"DELETE /user/starred/alice/pub":       "",
		"PUT /api/BasketItems/9":               "",
		"PATCH /repos/alice/pub/issues/1":      "",
		"POST /rest/products/1/reviews":        "",
		"DELETE /api/Addresss/7":               "",
		"POST /api/feedback?token_type=bearer": "its query names token",
	} {
		m, path, _ := strings.Cut(p, " ")
		if got := lockoutReason(m, path); got != want {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
}

func TestToLogin(t *testing.T) {
	for loc, want := range map[string]bool{
		"": true, "/user/login?redirect_to=%2F": true, "https://app.test/signIn": true, "/auth/realms/x": true, "/users/sign_in": true,
		"/orgs/3/settings": false, "/alice/pub": false, "/": false, "/blog/authors": false,
	} {
		if got := toLogin(loc); got != want {
			t.Errorf("%q: %v", loc, got)
		}
	}
}

func TestEchoed(t *testing.T) {
	for _, c := range []struct {
		loc, sent, body string
		want            bool
	}{
		{"/alice/pub/issues/1", "/-/fetch-redirect", "redirect=%2Falice%2Fpub%2Fissues%2F1", true},
		{"http://app.test/next", "/go?to=http%3A%2F%2Fapp.test%2Fnext", "", true},
		{"/orgs/3/settings", "/orgs/3/settings", "_csrf=x&name=A", false},
		{"/alice/pub", "/repo/create", "uid=1&repo_name=pub", false},
		{"", "/x", "a=b", false},
	} {
		if got := echoed(c.loc, c.sent, []byte(c.body)); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

func TestWithID(t *testing.T) {
	w := Write{Method: "PATCH", Path: "/api/items/7/notes?item=7&q=7x", Header: http.Header{"Content-Type": {"application/json"}},
		Body: []byte(`{"id":7,"BasketId":"7","quantity":7,"note":"7","nested":{"item_id":7}}`)}
	got := w.withID("7", "12", "")
	if got.Path != "/api/items/12/notes?item=12&q=7x" {
		t.Errorf("path %q", got.Path)
	}
	var b map[string]any
	json.Unmarshal(got.Body, &b)
	if b["id"] != float64(12) || b["BasketId"] != "12" || b["quantity"] != float64(7) || b["note"] != "7" || b["nested"].(map[string]any)["item_id"] != float64(12) {
		t.Errorf("body %s", got.Body)
	}
	if string(w.Body) == string(got.Body) || w.Path == got.Path {
		t.Error("the recorded write changed")
	}
	f := Write{Method: "POST", Path: "/x", Header: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, Body: []byte("item_id=7&count=7")}
	if got := string(f.withID("7", "9", "").Body); got != "count=7&item_id=9" {
		t.Errorf("form %q", got)
	}
}

func TestPlainCreate(t *testing.T) {
	for _, c := range []struct {
		w    Write
		want bool
	}{
		{Write{Method: "POST", Path: "/api/Addresss/", Body: []byte(`{"city":"x","mobileNum":1234567}`)}, true},
		{Write{Method: "POST", Path: "/api/BasketItems/", Body: []byte(`{"ProductId":1,"BasketId":"6"}`)}, false},
		{Write{Method: "POST", Path: "/rest/basket/6/checkout", Body: []byte(`{}`)}, false},
		{Write{Method: "POST", Path: "/repos/alice/priv/issues", Body: []byte(`{"title":"x"}`)}, false},
		{Write{Method: "POST", Path: "/repos/carol/priv/issues", Body: []byte(`{"title":"x"}`)}, true},
		{Write{Method: "POST", Path: "/f", Header: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, Body: []byte("repo_id=3")}, false},
		{Write{Method: "PUT", Path: "/api/x", Body: []byte(`{}`)}, false},
	} {
		if got := plainCreate(c.w, "Alice"); got != c.want {
			t.Errorf("%s %s: %v", c.w.Method, c.w.Path, got)
		}
	}
}

func appWrites(t *testing.T, srv *httptest.Server) *Writes {
	t.Helper()
	a := map[string]string{"Authorization": "Bearer A", "Content-Type": "application/json"}
	w, err := ParseWrites(writeHAR(t, []writeEntry{
		{method: "POST", url: srv.URL + "/api/items/", mime: "application/json", body: `{"Product":1,"Qty":1}`, status: 201, answer: `{"status":"success","data":{"id":7}}`, headers: a},
		{method: "PUT", url: srv.URL + "/api/items/7", mime: "application/json", body: `{"Quantity":5}`, status: 200, headers: a},
		{method: "POST", url: srv.URL + "/api/cards/", mime: "application/json", body: `{}`, status: 201, answer: `{"data":{"id":7}}`, headers: a},
		{method: "DELETE", url: srv.URL + "/api/items/7", status: 200, headers: a},
		{method: "DELETE", url: srv.URL + "/api/cards/7", status: 200, headers: a},
		{method: "POST", url: srv.URL + "/api/notes", mime: "application/json", body: `{"text":"x"}`, status: 201, headers: a},
		{method: "POST", url: srv.URL + "/orgs/3/settings", mime: "application/x-www-form-urlencoded", body: "_csrf=tok-alice-0123456789&name=A", status: 303, headers: map[string]string{"Authorization": "Bearer A"}},
		{method: "POST", url: srv.URL + "/logout", status: 200, headers: a},
	}), mustTarget(t, srv.URL+"/"))
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestWriteCheck(t *testing.T) {
	srv, seen := writeApp(t)
	waits := noSleep(t)
	tu := mustTarget(t, srv.URL+"/")
	cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	w := appWrites(t, srv)
	res, err := WriteCheck(context.Background(), sess(cfg), w.Writes, Accounts{B: http.Header{"Authorization": {"Bearer B"}}}, "alice", 10, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range WriteFindings(srv.URL, res) {
		got = append(got, f.RuleID+" "+strings.TrimPrefix(f.Location.URI, srv.URL)+" "+f.CWEs[0]+" "+f.Severity.String())
		if f.Fingerprint == "" || f.Sources[0].Plugin != WriteID || f.Family != Family {
			t.Errorf("%+v", f)
		}
	}
	// B changes and deletes A's item (high: A's read changed). The card
	// checks its owner; A's own creates are B's own when B sends them
	// (plain creates, not sent as B); logout is never sent.
	// B also changes organisation 3's settings with its own CSRF token,
	// answered with a redirect like A's recorded write (medium: a POST).
	want := []string{"cross-account-write /api/items/7 CWE-639 high", "cross-account-write /api/items/7 CWE-639 high", "cross-account-write /orgs/3/settings CWE-639 medium"}
	if !slices.Equal(got, want) {
		t.Errorf("findings %v, want %v", got, want)
	}
	for _, s := range *seen {
		if strings.Contains(s, "/logout") || strings.HasPrefix(s, "POST /api/notes") && strings.HasSuffix(s, "bob") {
			t.Errorf("sent %q", s)
		}
	}
	// Every replay on an item or card worked on a copy A made first, and
	// A deleted the copies that were left; A's recorded item and card are
	// untouched.
	for _, r := range res.Replays {
		if strings.Contains(r.Path, "/7") && (!r.Recreated || r.Sent == r.Path) {
			t.Errorf("not on a copy: %+v", r)
		}
	}
	// B fetched its own CSRF token for the form and changed A's
	// organisation (a redirect, as A's recorded write got); the request
	// with no login went first and was sent to the login page.
	for _, r := range res.Replays {
		if pathOf(r.Path) == "/orgs/3/settings" && (r.Who == AsB && (!r.CSRFSwapped || r.Answer.Status != http.StatusSeeOther || r.judge() != vAccepted) || r.Who == AsNoLogin && (r.NotSent != "" || r.judge() == vAccepted)) {
			t.Errorf("form replay %+v", r)
		}
	}
	// Items 8 to 11 and cards 8 and 9 for the recorded writes, and 6 more
	// for the tries (PATCH on items, PUT and PATCH on cards, which the app
	// refuses); all but the one B deleted are deleted again by A.
	if res.Recreated != 12 || res.CleanedUp != 11 {
		t.Errorf("recreated %d, cleaned up %d", res.Recreated, res.CleanedUp)
	}
	a := http.Header{"Authorization": {"Bearer A"}}
	for p, want := range map[string]errkind.Status{"/api/cards/7": 200, "/api/cards/8": 404, "/api/cards/9": 404, "/api/items/8": 404, "/api/items/9": 404, "/api/items/10": 404, "/api/items/11": 404} {
		if ans, err := egress.SendHeader(context.Background(), cfg, "GET", p, a, nil, 1<<10); err != nil || ans.Status != want {
			t.Errorf("A's %s: %v %v, want %d", p, ans, err, want)
		}
	}
	if len(*waits) != rowRequests()-1 {
		t.Errorf("%d waits for %d requests", len(*waits), rowRequests())
	}
	// The fixed clock never moves, so each wait is the whole interval at
	// 10 a second (ADR 0082: the session's one pacing rule).
	for i, d := range *waits {
		if d != 100*time.Millisecond {
			t.Errorf("wait %d is %v", i, d)
		}
	}
	s := res.WriteSummary(w)
	for _, part := range []string{
		"replayed 7 write(s) from the HAR file and 3 not in it (PUT, PATCH or DELETE on objects account A read or made) as account B and with no login",
		"2 high, 1 medium",
		"3 accepted and may have changed data: PUT /api/items/9 as account B, DELETE /api/items/11 as account B, POST /orgs/3/settings as account B",
		"12 object(s) made for account A with POST /api/items/, POST /api/cards/, 11 of them deleted again by A",
		"1 not replayed because they could log in, log out or lock an account out: POST /logout",
		"1 write(s) were sent with the sender's own CSRF token, taken from a page",
		"not sent as account B because they make a new object that names no ID or login: POST /api/items/, POST /api/cards/, POST /api/notes",
	} {
		if !strings.Contains(s, part) {
			t.Errorf("summary %q\nlacks %q", s, part)
		}
	}
}

func TestWriteCheckWithoutCopies(t *testing.T) {
	srv, _ := writeApp(t)
	noSleep(t)
	tu := mustTarget(t, srv.URL+"/")
	cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	// No recorded create: the request with no login goes first and is
	// refused, then B's accepted DELETE hits A's recorded item (8, made
	// here).
	if a, err := egress.SendHeader(context.Background(), cfg, "POST", "/api/items/", http.Header{"Authorization": {"Bearer A"}}, []byte(`{"Product":3}`), 1<<10); err != nil || a.Status != 201 {
		t.Fatal(a, err)
	}
	ws := []Write{{Method: "DELETE", Path: "/api/items/8", Header: http.Header{"Authorization": {"Bearer A"}}}}
	res, err := WriteCheck(context.Background(), sess(cfg), ws, Accounts{B: http.Header{"Authorization": {"Bearer B"}}}, "", 10, target.Local)
	if err != nil || len(res.Replays) != 2 || res.Replays[0].Who != AsNoLogin || res.Replays[0].NotSent != "" || res.Replays[0].judge() == vAccepted || res.Replays[1].Who != AsB || res.Replays[1].Recreated {
		t.Fatalf("%+v %v", res, err)
	}
	if fs := WriteFindings(srv.URL, res); len(fs) != 1 || fs[0].Severity != findings.High || !strings.Contains(fs[0].Message, "recorded object") {
		t.Errorf("%+v", fs)
	}
	if s := res.WriteSummary(nil); strings.Contains(s, "not sent") || strings.HasSuffix(s, "; ") {
		t.Errorf("%q", s)
	}
	// With no login, the form gets the anonymous page's token and cookie;
	// the app redirects to its login page, which is a refusal.
	form := Write{Method: "POST", Path: "/orgs/3/settings", RecordedStatus: 303, CSRF: true,
		Header: http.Header{"Authorization": {"Bearer A"}, "Content-Type": {"application/x-www-form-urlencoded"}}, Body: []byte("_csrf=tok-alice-0123456789&name=A")}
	res, err = WriteCheck(context.Background(), sess(cfg), []Write{form}, Accounts{}, "", 10, target.Local)
	if r := res.Replays[0]; err != nil || !r.CSRFSwapped || r.Answer.Status != http.StatusSeeOther || !strings.HasPrefix(r.Location, "/login") || r.judge() == vAccepted {
		t.Errorf("no-login form %+v %v", r, err)
	}
	// Without B, only the request with no login is sent.
	res, err = WriteCheck(context.Background(), sess(cfg), []Write{{Method: "PUT", Path: "/api/cards/7", Header: http.Header{"Authorization": {"Bearer A"}}}}, Accounts{}, "", 10, target.Local)
	if err != nil || len(res.Replays) != 1 || res.Replays[0].Who != AsNoLogin || res.BTested {
		t.Fatalf("%+v %v", res, err)
	}
	if s := res.WriteSummary(nil); !strings.Contains(s, "accounts B and C are not tested") || !strings.Contains(s, "none was accepted") {
		t.Errorf("%q", s)
	}
}

func TestWriteCheckMedium(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Path)
		if r.Method == "GET" {
			fmt.Fprint(w, `{"same":true}`)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	noSleep(t)
	tu := mustTarget(t, srv.URL+"/")
	cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	ws := []Write{
		{Method: "POST", Path: "/repos/alice/pub/issues", Header: http.Header{"Authorization": {"Bearer A"}}, Body: []byte(`{"title":"x"}`)},
		{Method: "PUT", Path: "/user/starred/alice/pub", Header: http.Header{"Authorization": {"Bearer A"}}},
	}
	res, err := WriteCheck(context.Background(), sess(cfg), ws, Accounts{B: http.Header{"Authorization": {"Bearer B"}}}, "alice", 10, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	fs := WriteFindings(srv.URL, res)
	// Accepted, but A's read did not change (PUT) or was not checked
	// (POST): medium, for a person to check. The request with no login
	// goes first, and its acceptance does not keep B from being sent.
	if len(fs) != 4 || fs[0].RuleID != "no-login-write" || fs[0].CWEs[0] != "CWE-306" || fs[1].RuleID != "cross-account-write" || fs[1].Severity != findings.Medium || fs[3].RuleID != "cross-account-write" || !strings.Contains(fs[1].Message, "check it by hand") {
		t.Errorf("%+v", fs)
	}
	if !slices.Equal(got[:3], []string{"POST /repos/alice/pub/issues", "POST /repos/alice/pub/issues", "GET /user/starred/alice/pub"}) {
		t.Errorf("sent %v", got)
	}
}

// TestWriteCheckNoActionGET: a write whose URL names an action is not read
// back with a GET (ADR 0048: such a GET may run the action), so it can reach
// medium only; the CSRF token comes from the start page, not a form page
// whose URL names an action.
func TestWriteCheckNoActionGET(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Path)
		if r.Method == "GET" {
			fmt.Fprint(w, `<meta name="_csrf" content="tok-`+r.Header.Get("Authorization")+`">`)
			return
		}
		fmt.Fprint(w, `{}`)
	}))
	defer srv.Close()
	noSleep(t)
	cfg := egress.Config{Target: mustTarget(t, srv.URL+"/"), Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	ws := []Write{
		{Method: "PUT", Path: "/api/orders/7/approve", Header: http.Header{"Authorization": {"Bearer A"}}},
		{Method: "POST", Path: "/orders/7/edit", CSRF: true, Header: http.Header{"Authorization": {"Bearer A"}, "Referer": {srv.URL + "/orders/7/cancel"}, "Content-Type": {"application/x-www-form-urlencoded"}}, Body: []byte("_csrf=old&x=1")},
	}
	res, err := WriteCheck(context.Background(), sess(cfg), ws, Accounts{B: http.Header{"Authorization": {"Bearer B"}}}, "alice", 10, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range got {
		if strings.HasPrefix(g, "GET ") && g != "GET /" {
			t.Errorf("sent %s", g)
		}
	}
	for _, f := range WriteFindings(srv.URL, res) {
		if f.Severity != findings.Medium {
			t.Errorf("%+v", f)
		}
	}
	if !slices.Contains(got, "GET /") {
		t.Errorf("no token page: %v", got)
	}
}

func TestWriteCheckRefuses(t *testing.T) {
	tu := mustTarget(t, "http://127.0.0.1:1/")
	ws := []Write{{Method: "DELETE", Path: "/x"}}
	if _, err := WriteCheck(context.Background(), sess(egress.Config{Target: tu}), ws, Accounts{}, "", 1, target.Deployed); err == nil || !strings.Contains(err.Error(), "local targets") {
		t.Errorf("deployed: %v", err)
	}
	if _, err := WriteCheck(context.Background(), sess(egress.Config{Target: tu, ReadOnly: true}), ws, Accounts{}, "", 1, target.Local); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Errorf("read-only: %v", err)
	}
}

func FuzzParseWrites(f *testing.F) {
	f.Add([]byte(`{"log":{"entries":[{"request":{"method":"POST","url":"http://localhost:3000/a/","postData":{"mimeType":"application/json","text":"{}"}},"response":{"status":201,"content":{"text":"{\"data\":{\"id\":7}}"}}},{"request":{"method":"PUT","url":"http://localhost:3000/a/7"}}]}}`))
	f.Add([]byte(`{"log":{"entries":[{"request":{"method":"DELETE","url":"http://localhost:3000/user/1"}}]}}`))
	tu, err := target.Parse("http://localhost:3000/")
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		w, err := ParseWrites(data, tu)
		if err != nil {
			return
		}
		if len(w.Writes) > MaxWrites {
			t.Fatalf("%d writes", len(w.Writes))
		}
		for _, x := range w.Writes {
			if !writeMethods[x.Method] || !target.SendablePath(x.Path) || lockoutReason(x.Method, x.Path) != "" || x.Header.Get("Host") != "" {
				t.Fatalf("%+v", x)
			}
			if x.Create != nil {
				_ = x.withID(x.Create.OldID, "1", createNoun(*x.Create))
			}
		}
	})
}

func TestGraphQLOp(t *testing.T) {
	for _, c := range []struct {
		body, kind, name string
		ok               bool
	}{
		{`{"query":"mutation EditPaste($id: Int!) { editPaste(id: $id) { paste { id } } }","variables":{"id":1}}`, "mutation", "EditPaste", true},
		// An unnamed mutation is named by its field; a namespace field
		// with no arguments adds the field inside it (Wiki.js 2).
		{`{"query":"mutation { deletePaste(id: 1) { result } }"}`, "mutation", "deletePaste", true},
		{`[{"operationName":null,"query":"mutation ($id: Int!) {\n  pages {\n    update(id: $id) {\n      responseResult { succeeded }\n    }\n  }\n}"}]`, "mutation", "pages.update", true},
		{`{"query":"mutation { x: deletePaste(id: 1) { result } }"}`, "mutation", "deletePaste", true},
		{`{"query":"mutation { }"}`, "mutation", "mutation", true},
		{`{"query":"query getPastes { pastes { id } }"}`, "query", "", true},
		{`{"query":"{ pastes { id } }"}`, "query", "", true},
		{`{"query":"subscription s { paste { id } }"}`, "subscription", "", true},
		// operationName picks the operation that runs.
		{`{"query":"query A { a } mutation B { b }","operationName":"B"}`, "mutation", "B", true},
		{`{"query":"query A { a } mutation B { b }","operationName":"A"}`, "query", "", true},
		// A comment naming a mutation is not one.
		{`{"query":"# mutation X\nquery Y { y }"}`, "query", "", true},
		// Fragment named query must not be classified as a query operation.
		{`{"query":"fragment query on User { id } mutation { deleteUser(id: 1) { ok } }"}`, "mutation", "deleteUser", true},
		{`{"query":"fragment query on User { id }"}`, "", "", false},
		// String literals containing mutation must not classify as mutation.
		{`{"query":"{ search(q: \"mutation { deleteUser }\") { id } }"}`, "query", "", true},
		{`{"query":"query Search { search(q: \"mutation { deleteUser }\") { id } }"}`, "query", "", true},
		{`{"query":"{ search(q: \"\"\"mutation { deleteUser }\"\"\") { id } }"}`, "query", "", true},
		{`{"query":"{ search(q: \"escaped \\\"mutation { deleteUser }\\\" \\\\\") { id } }"}`, "query", "", true},
		// Comma behaves as whitespace before operations.
		{`{"query":"query A { a },mutation m { m }","operationName":"m"}`, "mutation", "m", true},
		{`{"query":",mutation m { m }"}`, "mutation", "m", true},
		// Escaped triple quote inside block string must not end block string early.
		{`{"query":"query A { f(x: \"\"\"\\\"\"\"\" \"\"\") } mutation B { deleteUser }","operationName":"B"}`, "mutation", "B", true},
		{`[{"query":"query a { a }"},{"query":"mutation m { m }"}]`, "mutation", "m", true},
		{`[{"query":"query a { a }"},{"query":"{ b }"}]`, "query", "", true},
		// A persisted query sent by its hash, plain JSON, a form: not recognised.
		{`{"extensions":{"persistedQuery":{"sha256Hash":"abc"}}}`, "", "", false},
		{`{"title":"x"}`, "", "", false},
		{`query=x`, "", "", false},
		{`[]`, "", "", false},
	} {
		kind, name, _, ok := graphQLOp([]byte(c.body))
		if kind != c.kind || name != c.name || ok != c.ok {
			t.Errorf("%s: %q %q %v", c.body, kind, name, ok)
		}
	}
	if _, _, f, _ := graphQLOp([]byte(`{"query":"mutation ($u: String!) { authentication { login(username: $u) { jwt } } }"}`)); strings.Join(f, ".") != "authentication.login" {
		t.Errorf("fields %q", f)
	}
}

func TestGraphQLRefused(t *testing.T) {
	for body, want := range map[string]bool{
		`{"errors":[{"message":"not allowed"}],"data":{"editPaste":null}}`: true,
		`{"errors":[{"message":"not allowed"}],"data":null}`:               true,
		`{"errors":[{"message":"not allowed"}]}`:                           true,
		`{"errors":[{"message":"partly"}],"data":{"editPaste":{"id":1}}}`:  false,
		`{"data":{"editPaste":{"id":1}}}`:                                  false,
		`[{"errors":[{"message":"x"}]},{"errors":[{"message":"y"}]}]`:      true,
		`[{"errors":[{"message":"x"}]},{"data":{"m":1}}]`:                  false,
		`not json`: false,
		// Refused in the payload (Wiki.js 2), and a batch whose data
		// holds only nulls and __typename.
		`[{"data":{"pages":{"update":{"responseResult":{"succeeded":false,"message":"Forbidden"},"__typename":"PageResponse"}}}}]`: true,
		`[{"data":{"pages":{"update":{"responseResult":{"succeeded":true}}}}}]`:                                                    false,
		`[{"errors":[{"message":"Forbidden"}],"data":{"pages":{"create":null,"__typename":"PageMutation"}}}]`:                      true,
		`{"data":{"productUpdate":{"userErrors":[{"message":"no"}],"product":null}}}`:                                              true,
		`{"data":{"productUpdate":{"userErrors":[],"product":{"id":1}}}}`:                                                          false,
	} {
		if got := graphQLRefused([]byte(body)); got != want {
			t.Errorf("%s: %v", body, got)
		}
	}
}

// TestWriteCheckGraphQL: queries are reads and are not replayed; a
// mutation refused with 200 and an "errors" list is not accepted; one the
// app lets B run on A's copy is.
func TestWriteCheckGraphQL(t *testing.T) {
	for _, ownerCheck := range []bool{true, false} {
		var mu sync.Mutex
		notes, next := map[int]string{}, 7
		var sent []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			u := map[string]string{"Bearer A": "alice", "Bearer B": "bob"}[r.Header.Get("Authorization")]
			var q struct {
				Query     string         `json:"query"`
				Variables map[string]any `json:"variables"`
			}
			json.NewDecoder(r.Body).Decode(&q)
			sent = append(sent, u+" "+strings.Fields(q.Query)[0]+" "+strings.Fields(q.Query)[1])
			refuse := func() { fmt.Fprint(w, `{"errors":[{"message":"not allowed"}],"data":{"x":null}}`) }
			switch {
			case u == "":
				refuse()
			case strings.HasPrefix(q.Query, "mutation createNote"):
				next++
				notes[next] = u
				fmt.Fprintf(w, `{"data":{"createNote":{"note":{"id":%d}}}}`, next)
			case strings.HasPrefix(q.Query, "mutation editNote"):
				id := int(q.Variables["id"].(float64))
				if notes[id] == "" || ownerCheck && notes[id] != u {
					refuse()
					return
				}
				fmt.Fprint(w, `{"data":{"editNote":{"ok":true}}}`)
			default:
				fmt.Fprint(w, `{"data":{"notes":[]}}`)
			}
		}))
		noSleep(t)
		a := map[string]string{"Authorization": "Bearer A"}
		u := srv.URL + "/graphql"
		har := writeHAR(t, []writeEntry{
			{method: "POST", url: u, headers: a, mime: "application/json", body: `{"query":"query notes { notes { id } }"}`, status: 200, answer: `{"data":{"notes":[]}}`},
			{method: "POST", url: u, headers: a, mime: "application/json", body: `{"query":"mutation createNote { createNote(text: \"x\") { note { id } } }"}`, status: 200, answer: `{"data":{"createNote":{"note":{"id":7}}}}`},
			{method: "POST", url: u, headers: a, mime: "application/json", body: `{"query":"mutation editNote($id: Int!) { editNote(id: $id) { ok } }","variables":{"id":7}}`, status: 200, answer: `{"data":{"editNote":{"ok":true}}}`},
		})
		tu := mustTarget(t, srv.URL+"/")
		ws, err := ParseWrites(har, tu)
		if err != nil || len(ws.Writes) != 2 || ws.GraphQLReads != 1 || ws.Writes[1].GraphQL != "editNote" || ws.Writes[1].Create == nil ||
			ws.Writes[1].Label() != "POST /graphql (GraphQL editNote)" {
			t.Fatalf("%v %+v", err, ws)
		}
		cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
		res, err := WriteCheck(context.Background(), sess(cfg), ws.Writes, Accounts{B: http.Header{"Authorization": {"Bearer B"}}}, "alice", 10, target.Local)
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		fs := WriteFindings(srv.URL, res)
		for _, s := range sent {
			if strings.HasPrefix(s, " query") || strings.HasPrefix(s, "bob query") {
				t.Errorf("a query was replayed: %v", sent)
			}
		}
		if ownerCheck && len(fs) != 0 {
			t.Errorf("owner-checked: %+v", fs)
		}
		if !ownerCheck && (len(fs) != 1 || fs[0].RuleID != "cross-account-write" || fs[0].Severity != findings.Medium ||
			!strings.Contains(fs[0].Message, "POST /graphql (GraphQL editNote)")) {
			t.Errorf("not owner-checked: %+v", fs)
		}
		if sum := res.WriteSummary(ws); !strings.Contains(sum, "1 GraphQL queries or subscriptions (reads) not replayed") {
			t.Errorf("summary %s", sum)
		}
	}
}

// TestWriteCheckTriesAndSteps: a DELETE the recording never made is tried
// on a copy of A's note and found; A's basket items are sent again before
// B's checkout, and A's read of the basket shows the change (high), unless
// that read differs on its own (medium).
func TestWriteCheckTriesAndSteps(t *testing.T) {
	// noise: none; a counter that changes on every read (lined up word by
	// word and left out, so the checkout's change still shows, issue #95);
	// or a layout that changes on every read (nothing can be told apart).
	for _, noise := range []string{"none", "counter", "layout"} {
		var mu sync.Mutex
		notes, basket, next, reads := map[int]string{}, []int{}, 7, 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			u := map[string]string{"Bearer A": "alice", "Bearer B": "bob"}[r.Header.Get("Authorization")]
			if u == "" {
				http.Error(w, "log in", http.StatusUnauthorized)
				return
			}
			var id int
			switch {
			case r.Method == "POST" && r.URL.Path == "/api/notes/":
				next++
				notes[next] = u
				fmt.Fprintf(w, `{"data":{"id":%d}}`, next)
			case r.Method == "GET" && sscan(r.URL.Path, "/api/notes/%d", &id):
				if notes[id] != u {
					http.NotFound(w, r)
					return
				}
				fmt.Fprintf(w, `{"data":{"id":%d,"text":"x"}}`, id)
			case r.Method == "DELETE" && sscan(r.URL.Path, "/api/notes/%d", &id): // no owner check
				if notes[id] == "" {
					http.NotFound(w, r)
					return
				}
				delete(notes, id)
			case r.Method == "PUT" || r.Method == "PATCH":
				http.Error(w, "no", http.StatusMethodNotAllowed)
			case r.Method == "POST" && r.URL.Path == "/api/basketitems/":
				if u != "alice" { // basket 5 is alice's
					http.Error(w, "not your basket", http.StatusForbidden)
					return
				}
				basket = append(basket, 1)
				fmt.Fprint(w, `{"ok":true}`)
			case r.Method == "GET" && r.URL.Path == "/rest/basket/5":
				reads++
				switch noise {
				case "counter":
					fmt.Fprintf(w, `{"items":%d,"at":%d}`, len(basket), reads)
					return
				case "layout":
					fmt.Fprintf(w, `{"items":%d,"at":[%s]}`, len(basket), strings.TrimSuffix(strings.Repeat("1,", reads), ","))
					return
				}
				fmt.Fprintf(w, `{"items":%d}`, len(basket))
			case r.Method == "POST" && r.URL.Path == "/rest/basket/5/checkout": // no owner check
				basket = nil
				fmt.Fprint(w, `{"ok":true}`)
			default:
				http.NotFound(w, r)
			}
		}))
		noSleep(t)
		a := map[string]string{"Authorization": "Bearer A"}
		u := srv.URL
		har := writeHAR(t, []writeEntry{
			{method: "POST", url: u + "/api/notes/", headers: a, mime: "application/json", body: `{"text":"x"}`, status: 201, answer: `{"data":{"id":7}}`},
			{method: "GET", url: u + "/api/notes/7", headers: a, status: 200, answer: `{"data":{"id":7,"text":"x"}}`},
			{method: "POST", url: u + "/api/basketitems/", headers: a, mime: "application/json", body: `{"ProductId":1,"BasketId":"5"}`, status: 200, answer: `{"ok":true}`},
			{method: "GET", url: u + "/rest/basket/5", headers: a, status: 200, answer: `{"items":1}`},
			{method: "POST", url: u + "/rest/basket/5/checkout", headers: a, mime: "application/json", body: `{"pay":"card"}`, status: 200, answer: `{"ok":true}`},
		})
		tu := mustTarget(t, u+"/")
		ws, err := ParseWrites(har, tu)
		if err != nil {
			t.Fatal(err)
		}
		var labels []string
		for _, x := range ws.Writes {
			labels = append(labels, fmt.Sprintf("%s %v %d %s", x.Label(), x.Tried, len(x.Steps), x.Parent))
		}
		want := []string{"POST /api/notes/ false 0 ", "POST /api/basketitems/ false 0 ", "POST /rest/basket/5/checkout false 1 /rest/basket/5", "PUT /api/notes/7 true 0 ", "PATCH /api/notes/7 true 0 ", "PUT /rest/basket/5 true 0 ", "PATCH /rest/basket/5 true 0 ", "DELETE /api/notes/7 true 0 ", "DELETE /rest/basket/5 true 0 "}
		if !slices.Equal(labels, want) {
			t.Fatalf("writes %q\nwant %q", labels, want)
		}
		cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
		res, err := WriteCheck(context.Background(), sess(cfg), ws.Writes, Accounts{B: http.Header{"Authorization": {"Bearer B"}}}, "alice", 10, target.Local)
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range WriteFindings(u, res) {
			got = append(got, fmt.Sprintf("%s %s %v", f.RuleID, strings.TrimPrefix(f.Location.URI, u), f.Severity))
		}
		wantF := []string{"cross-account-write /rest/basket/5/checkout high", "cross-account-write /api/notes/7 high"}
		if !slices.Equal(got, wantF) {
			t.Errorf("noise %s: findings %q, want %q", noise, got, wantF)
		}
		// Sent before each sender's checkout: with no login first (refused),
		// then B (accepted).
		if res.StepsSent != 2 || !strings.Contains(res.WriteSummary(ws), "2 of account A's earlier recorded writes sent again first") {
			t.Errorf("steps %d: %s", res.StepsSent, res.WriteSummary(ws))
		}
	}
}

func sscan(s, format string, id *int) bool {
	n, err := fmt.Sscanf(s, format, id)
	return err == nil && n == 1
}

// TestParseWritesGraphQLBatch: Wiki.js 2 sends each operation as a batch
// of one with no operation name (recorded 2026-11-21). The login mutation
// is never replayed, and a page update finds the create that made its
// page through the ID five levels down in the batch's one answer.
func TestParseWritesGraphQLBatch(t *testing.T) {
	a := map[string]string{"Authorization": "Bearer A"}
	u := "http://127.0.0.1:3002/graphql"
	har := writeHAR(t, []writeEntry{
		{method: "POST", url: u, headers: a, mime: "application/json", status: 200,
			body:   `[{"operationName":null,"variables":{"username":"a","password":"p"},"query":"mutation ($username: String!, $password: String!) {\n  authentication {\n    login(username: $username, password: $password) {\n      jwt\n    }\n  }\n}"}]`,
			answer: `[{"data":{"authentication":{"login":{"responseResult":{"succeeded":true},"jwt":"x"}}}}]`},
		{method: "POST", url: u, headers: a, mime: "application/json", status: 200,
			body:   `[{"operationName":null,"variables":{"path":"alice/notes","content":"x"},"query":"mutation ($path: String!, $content: String!) {\n  pages {\n    create(path: $path, content: $content) {\n      page { id }\n    }\n  }\n}"}]`,
			answer: `[{"data":{"pages":{"create":{"responseResult":{"succeeded":true},"page":{"id":1,"__typename":"Page"}}}}}]`},
		{method: "POST", url: u, headers: a, mime: "application/json", status: 200,
			body:   `[{"operationName":null,"variables":{"id":1,"content":"y"},"query":"mutation ($id: Int!, $content: String!) {\n  pages {\n    update(id: $id, content: $content) {\n      responseResult { succeeded }\n    }\n  }\n}"}]`,
			answer: `[{"data":{"pages":{"update":{"responseResult":{"succeeded":true}}}}}]`},
	})
	ws, err := ParseWrites(har, mustTarget(t, "http://127.0.0.1:3002/"))
	if err != nil || ws.Lockout != 1 || len(ws.LockoutPaths) != 1 || ws.LockoutPaths[0] != "POST /graphql (GraphQL authentication.login)" {
		t.Fatalf("%v %+v", err, ws)
	}
	var upd *Write
	for i := range ws.Writes {
		if ws.Writes[i].GraphQL == "pages.update" {
			upd = &ws.Writes[i]
		}
	}
	if upd == nil || upd.Create == nil || strings.Join(upd.Create.Field, ".") != "data.pages.create.page.id" || upd.Create.OldID != "1" {
		t.Fatalf("%+v", ws.Writes)
	}
	if id, ok := newID(Answer{Status: 200, Body: []byte(`[{"data":{"pages":{"create":{"page":{"id":9}}}}}]`)}, upd.Create.Field, false); !ok || id != "9" {
		t.Errorf("newID %q %v", id, ok)
	}
}

// TestNounOf: the kind of object a key or path segment names (ADR 0054).
func TestNounOf(t *testing.T) {
	for in, want := range map[string]string{
		"BasketId": "basket", "Baskets": "baskets", "addressId": "address", "Addresss": "addresss",
		"BasketItems": "items", "task_id": "task", "createTask": "task", "chat.sendMessage": "message",
		"category_id": "category", "id": "", "_id": "", "number": "", "item_ids": "item",
	} {
		if got := nounOf(in); got != want {
			t.Errorf("nounOf(%q) = %q, want %q", in, got, want)
		}
	}
	for _, p := range [][2]string{{"basket", "baskets"}, {"address", "addresss"}, {"address", "addresses"}, {"addresses", "addresss"},
		{"category", "categories"}, {"type", "types"}, {"box", "boxes"}, {"status", "statuses"}, {"item", "items"}} {
		if !nounsMatch(p[0], p[1]) || !nounsMatch(p[1], p[0]) {
			t.Errorf("nounsMatch(%q, %q) false", p[0], p[1])
		}
	}
	for _, p := range [][2]string{{"basket", "address"}, {"payment", "card"}, {"product", "basket"}, {"", ""}, {"msg", "message"}} {
		if nounsMatch(p[0], p[1]) {
			t.Errorf("nounsMatch(%q, %q) true", p[0], p[1])
		}
	}
	if got := createNoun(Create{Path: "/api/Addresss/"}); got != "addresss" {
		t.Errorf("createNoun path %q", got)
	}
	if got := createNoun(Create{Path: "/api/v1/repos/alice/r/issues/7/comments"}); got != "comments" {
		t.Errorf("createNoun nested %q", got)
	}
	if got := createNoun(Create{Path: "/jsonrpc.php", RPCMethod: "createTask"}); got != "task" {
		t.Errorf("createNoun rpc %q", got)
	}
}

// TestWithIDByPlace: a copy's ID replaces only the places that name the
// create's kind of object when one does; otherwise every place, as before
// (ADR 0054).
func TestWithIDByPlace(t *testing.T) {
	json := http.Header{"Content-Type": {"application/json"}}
	checkout := Write{Method: "POST", Path: "/rest/basket/8/checkout", Header: json,
		Body: []byte(`{"orderDetails":{"addressId":"8","paymentId":"8"}}`)}
	got := checkout.withID("8", "15", "addresss")
	if got.Path != "/rest/basket/8/checkout" || string(got.Body) != `{"orderDetails":{"addressId":"15","paymentId":"8"}}` {
		t.Errorf("collision: %s %s", got.Path, got.Body)
	}
	if got := checkout.withID("8", "15", ""); got.Path != "/rest/basket/15/checkout" || string(got.Body) != `{"orderDetails":{"addressId":"15","paymentId":"15"}}` {
		t.Errorf("no noun: %s %s", got.Path, got.Body)
	}
	// The path names the object and the body's "id" has no noun: both.
	put := Write{Method: "PUT", Path: "/api/Addresss/7?id=7", Header: json, Body: []byte(`{"id":7,"UserId":7}`)}
	if got := put.withID("7", "12", "addresss"); got.Path != "/api/Addresss/12?id=12" || string(got.Body) != `{"UserId":7,"id":12}` {
		t.Errorf("put: %s %s", got.Path, got.Body)
	}
	// No place has the create's noun ("msgId" for chat.sendMessage's
	// "message"): every place, as before.
	upd := Write{Method: "POST", Path: "/api/v1/chat.update", Header: json, Body: []byte(`{"msgId":"x1","roomId":"GENERAL"}`)}
	if got := upd.withID("x1", "x2", "message"); string(got.Body) != `{"msgId":"x2","roomId":"GENERAL"}` {
		t.Errorf("abbreviated: %s", got.Body)
	}
	form := Write{Method: "POST", Path: "/basket/3/pay", Header: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, Body: []byte("address_id=3&basket_id=3")}
	if got := form.withID("3", "4", "addresses"); got.Path != "/basket/3/pay" || string(got.Body) != "address_id=4&basket_id=3" {
		t.Errorf("form: %s %s", got.Path, got.Body)
	}
}

// TestWriteCheckIDCollision: A's basket and A's new address are both 5,
// as in a Chromium recording on Juice Shop (basket 8, address 8, measured
// 2026-11-22). The checkout is linked to the address create; its copy
// replaces the address only, the basket's earlier step is found (not the
// wish naming product 5), and B's checkout of A's basket is found high
// (ADR 0054). Before, B was sent to /rest/basket/<copy>/checkout.
func TestWriteCheckIDCollision(t *testing.T) {
	var mu sync.Mutex
	// Copies get 6 and up, so a copy never takes the recorded 5.
	addrs, basket, next := map[int]string{}, []int{}, 5
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		u := map[string]string{"Bearer A": "alice", "Bearer B": "bob"}[r.Header.Get("Authorization")]
		if u == "" {
			http.Error(w, "log in", http.StatusUnauthorized)
			return
		}
		var id int
		switch {
		case r.Method == "POST" && r.URL.Path == "/api/addresses/":
			next++
			addrs[next] = u
			fmt.Fprintf(w, `{"data":{"id":%d}}`, next)
		case r.Method == "POST" && r.URL.Path == "/api/cards/":
			next++
			fmt.Fprintf(w, `{"data":{"id":%d}}`, next)
		case r.Method == "DELETE" && sscan(r.URL.Path, "/api/addresses/%d", &id):
			if addrs[id] != u {
				http.NotFound(w, r)
				return
			}
			delete(addrs, id)
		case r.Method == "POST" && (r.URL.Path == "/api/basketitems/" || r.URL.Path == "/api/wishes/"):
			if u != "alice" {
				http.Error(w, "not yours", http.StatusForbidden)
				return
			}
			if r.URL.Path == "/api/basketitems/" {
				basket = append(basket, 1)
			}
			fmt.Fprint(w, `{"ok":true}`)
		case r.Method == "GET" && r.URL.Path == "/rest/basket/5":
			fmt.Fprintf(w, `{"items":%d}`, len(basket))
		case r.Method == "POST" && sscan(r.URL.Path, "/rest/basket/%d/checkout", &id): // no owner check
			if id != 5 {
				http.Error(w, "no such basket", http.StatusNotFound)
				return
			}
			basket = nil
			fmt.Fprint(w, `{"ok":true}`)
		default:
			http.Error(w, "no", http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()
	noSleep(t)
	a := map[string]string{"Authorization": "Bearer A"}
	u := srv.URL
	har := writeHAR(t, []writeEntry{
		{method: "POST", url: u + "/api/basketitems/", headers: a, mime: "application/json", body: `{"ProductId":2,"BasketId":"5"}`, status: 200, answer: `{"ok":true}`},
		{method: "POST", url: u + "/api/wishes/", headers: a, mime: "application/json", body: `{"ProductId":"5"}`, status: 200, answer: `{"ok":true}`},
		{method: "POST", url: u + "/api/addresses/", headers: a, mime: "application/json", body: `{"city":"x"}`, status: 201, answer: `{"data":{"id":5}}`},
		// A later create that only shares the number: the address wins
		// because "addressId" names its kind.
		{method: "POST", url: u + "/api/cards/", headers: a, mime: "application/json", body: `{"num":"4111"}`, status: 201, answer: `{"data":{"id":5}}`},
		{method: "GET", url: u + "/rest/basket/5", headers: a, status: 200, answer: `{"items":1}`},
		{method: "POST", url: u + "/rest/basket/5/checkout", headers: a, mime: "application/json", body: `{"addressId":"5"}`, status: 200, answer: `{"ok":true}`},
	})
	tu := mustTarget(t, u+"/")
	ws, err := ParseWrites(har, tu)
	if err != nil {
		t.Fatal(err)
	}
	var co *Write
	for i := range ws.Writes {
		if ws.Writes[i].Path == "/rest/basket/5/checkout" {
			co = &ws.Writes[i]
		}
	}
	if co == nil || co.Create == nil || co.Create.Path != "/api/addresses/" || len(co.Steps) != 1 || co.Steps[0].Path != "/api/basketitems/" || co.Parent != "/rest/basket/5" {
		t.Fatalf("checkout %+v", co)
	}
	cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	res, err := WriteCheck(context.Background(), sess(cfg), ws.Writes, Accounts{B: http.Header{"Authorization": {"Bearer B"}}}, "alice", 10, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range res.Replays {
		if r.Path == "/rest/basket/5/checkout" && r.Who == AsB {
			sev, ok := r.Severity()
			found = r.Sent == "/rest/basket/5/checkout" && r.Recreated && ok && sev == findings.High
			if !found {
				t.Errorf("B's checkout sent %s, recreated %v, %v %v", r.Sent, r.Recreated, sev, ok)
			}
		}
	}
	if !found {
		t.Error("no high for B's checkout")
	}
}

// A request with two matching names gets the same answer on every run: Go
// ranges over a map in a different order each time.
func TestSameAnswerEachRun(t *testing.T) {
	w := Write{Header: http.Header{"X-Xsrf-Token": {"b"}, "X-Csrf-Token": {"a"}}}
	j := Write{Body: []byte(`{"csrf":"a","_csrf":"b"}`)}
	for _, c := range []struct {
		name, want string
		got        func() string
	}{
		{"ActionReason", `it sends the parameter "newPwd"`, func() string { return ActionReason("/s?password=a&newPwd=b") }},
		{"lockoutReason", "its query names password", func() string { return lockoutReason(http.MethodPost, "/api/keys?token=1&password=2") }},
		{"csrfValue of headers", "a", func() string { return csrfValue(w) }},
		{"csrfValue of JSON", "b", func() string { return csrfValue(j) }},
	} {
		for range 200 {
			if got := c.got(); got != c.want {
				t.Errorf("%s: %q, want %q every time", c.name, got, c.want)
				break
			}
		}
	}
}

// TestWriteCheckSettle: a page value that differs on only some answers (a
// render time, as Gitea's footer shows) matches on A's two reads before
// B's DELETE and differs after it, though the DELETE changed nothing. The
// settle read shows the change did not stay, so the replay is medium, not
// high, and the state rule does not accept it (issue #95, measured on
// Gitea). It is not refused either: the settle read is not the page
// before, compared exactly (ADR 0074 card 8).
func TestWriteCheckSettle(t *testing.T) {
	var mu sync.Mutex
	// tick is the footer's render time: the same on every read until B's
	// DELETE, then new on each read.
	tick, ticking, deleted := 1, false, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		u := map[string]string{"Bearer A": "alice", "Bearer B": "bob"}[r.Header.Get("Authorization")]
		if u == "" {
			http.Error(w, "log in", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/items/7":
			if ticking {
				tick++
			}
			fmt.Fprintf(w, "<p>item 7 deleted=%v</p><footer>%dms</footer>", deleted, tick)
		case r.Method == "DELETE" && r.URL.Path == "/items/7":
			if u == "alice" {
				deleted = true
			}
			ticking = ticking || u == "bob"
			fmt.Fprint(w, "<p>ok</p>") // B is refused with 200 and nothing changes
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	noSleep(t)
	a := map[string]string{"Authorization": "Bearer A"}
	u := srv.URL
	har := writeHAR(t, []writeEntry{
		{method: "GET", url: u + "/items/7", headers: a, status: 200, answer: "<p>item 7 deleted=false</p><footer>1ms</footer>"},
		{method: "DELETE", url: u + "/items/7", headers: a, status: 200, answer: "<p>ok</p>"},
	})
	tu := mustTarget(t, u+"/")
	ws, err := ParseWrites(har, tu)
	if err != nil {
		t.Fatal(err)
	}
	cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	res, err := WriteCheck(context.Background(), sess(cfg), ws.Writes, Accounts{B: http.Header{"Authorization": {"Bearer B"}}}, "alice", 10, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	var b *WriteReplay
	for i := range res.Replays {
		if res.Replays[i].Who == AsB {
			b = &res.Replays[i]
		}
	}
	if b == nil {
		t.Fatalf("B not sent: %+v", res.Replays)
	}
	if b.afterRead() != readChanged || b.Settle.Status != 200 || b.read() != readInconclusive {
		t.Errorf("after %v settle %d read %v", b.afterRead(), b.Settle.Status, b.read())
	}
	var got []string
	for _, f := range WriteFindings(u, res) {
		got = append(got, fmt.Sprintf("%s %s %v", f.RuleID, strings.TrimPrefix(f.Location.URI, u), f.Severity))
	}
	if want := []string{"cross-account-write /items/7 medium"}; !slices.Equal(got, want) {
		t.Errorf("findings %q, want %q", got, want)
	}
}

// TestWriteCheckMethodIgnored: a Next.js page answers any method with the
// page, with a fresh nonce, and streams it in one of two layouts. A PUT,
// PATCH or DELETE that gets the page a GET gets is not accepted, though the
// first GET after it may come in the other layout (issue #95, measured on
// Porchlet's workspace page).
func TestWriteCheckMethodIgnored(t *testing.T) {
	// B's first k GETs after its DELETE come in the other layout. k = 7:
	// Porchlet's workspace page comes in two layouts about half the time
	// each (16 reads as B: 7 and 9), so 4 reads missed the DELETE's layout
	// one time in 16 and a DELETE the page ignored was reported (measured
	// on Porchlet, PR #99).
	for _, k := range []int{1, 7} {
		var mu sync.Mutex
		n, bGets := 0, 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			if r.Header.Get("Authorization") == "" {
				http.Error(w, "log in", http.StatusUnauthorized)
				return
			}
			if r.URL.Path != "/items/7" {
				http.NotFound(w, r)
				return
			}
			n++
			nonce := fmt.Sprintf("Kq%020dZw==", n) // base64-like, as a real nonce
			// B's DELETE gets the one-script layout; B's first k GETs after it
			// the two-script one, the next the one-script one again.
			if r.Header.Get("Authorization") == "Bearer B" && r.Method == "GET" {
				bGets++
			}
			if r.Header.Get("Authorization") != "Bearer B" || r.Method != "GET" || bGets > k {
				fmt.Fprintf(w, `<!DOCTYPE html><script nonce="%s">push("a")</script><p>item 7</p>`, nonce)
				return
			}
			fmt.Fprintf(w, `<!DOCTYPE html><script nonce="%s">push("a");</script><script nonce="%s">push("b")</script><p>item 7</p>`, nonce, nonce)
		}))
		defer srv.Close()
		noSleep(t)
		a := map[string]string{"Authorization": "Bearer A"}
		u := srv.URL
		har := writeHAR(t, []writeEntry{
			{method: "GET", url: u + "/items/7", headers: a, status: 200, answer: `<!DOCTYPE html><p>item 7</p>`},
		})
		tu := mustTarget(t, u+"/")
		ws, err := ParseWrites(har, tu)
		if err != nil {
			t.Fatal(err)
		}
		cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
		res, err := WriteCheck(context.Background(), sess(cfg), ws.Writes, Accounts{B: http.Header{"Authorization": {"Bearer B"}}}, "alice", 10, target.Local)
		if err != nil {
			t.Fatal(err)
		}
		tried := 0
		for _, r := range res.Replays {
			if r.Who != AsB {
				continue
			}
			tried++
			if r.MethodCheck != methodIgnored || r.judge() == vAccepted || r.PageReads != 2 {
				t.Errorf("k %d, %s: ignored %v accepted %v page reads %d", k, r.Label(), r.MethodCheck == methodIgnored, r.judge() == vAccepted, r.PageReads)
			}
		}
		if tried != 1 { // a DELETE: a PUT or PATCH is tried only on a JSON read
			var l []string
			for _, w := range ws.Writes {
				l = append(l, w.Label())
			}
			t.Errorf("%d tried writes sent as B, want the DELETE: %v", tried, l)
		}
		if fs := WriteFindings(u, res); len(fs) != 0 {
			t.Errorf("findings %v", fs)
		}
	}
}

// TestWriteCheckLayouts: a streamed page comes in one of two layouts. After
// B's DELETE, A's first two reads come in the other layout. When the
// DELETE changed nothing, a later read in the first layout shows no change
// (medium); when it deleted the item, that read shows the change (high).
// Measured on Porchlet's workspace page, issue #95.
func TestWriteCheckLayouts(t *testing.T) {
	// The reads after B's DELETE that come in the other layout: the first
	// two (After), or only the second (the settle read, the owner's review
	// of PR #99), or the second and third (the settle read twice).
	for _, tc := range []struct {
		real  bool
		other map[int]bool
	}{
		{false, map[int]bool{1: true, 2: true}}, {true, map[int]bool{1: true, 2: true}},
		{false, map[int]bool{2: true}}, {true, map[int]bool{2: true}},
		{true, map[int]bool{2: true, 3: true}},
	} {
		real := tc.real
		var mu sync.Mutex
		deleted, afterB := false, -1
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			u := map[string]string{"Bearer A": "alice", "Bearer B": "bob"}[r.Header.Get("Authorization")]
			if u == "" {
				http.Error(w, "log in", http.StatusUnauthorized)
				return
			}
			switch {
			case r.Method == "GET" && r.URL.Path == "/items/7":
				if afterB >= 0 {
					afterB++
				}
				if tc.other[afterB] {
					fmt.Fprintf(w, `<!DOCTYPE html><script>push("a");</script><script>push("deleted=%v")</script><p>deleted=%v</p>`, deleted, deleted)
					return
				}
				fmt.Fprintf(w, `<!DOCTYPE html><script>push("a deleted=%v")</script><p>deleted=%v</p>`, deleted, deleted)
			case r.Method == "DELETE" && r.URL.Path == "/items/7":
				if u == "bob" {
					afterB = 0
					deleted = deleted || real
				}
				fmt.Fprint(w, `{"ok":true}`)
			default:
				http.NotFound(w, r)
			}
		}))
		noSleep(t)
		a := map[string]string{"Authorization": "Bearer A"}
		u := srv.URL
		har := writeHAR(t, []writeEntry{
			{method: "GET", url: u + "/items/7", headers: a, status: 200, answer: `<!DOCTYPE html><script>push("a deleted=false")</script><p>deleted=false</p>`},
			{method: "DELETE", url: u + "/items/7", headers: a, status: 200, answer: `{"ok":true}`},
		})
		tu := mustTarget(t, u+"/")
		ws, err := ParseWrites(har, tu)
		if err != nil {
			t.Fatal(err)
		}
		cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
		res, err := WriteCheck(context.Background(), sess(cfg), ws.Writes, Accounts{B: http.Header{"Authorization": {"Bearer B"}}}, "alice", 10, target.Local)
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range WriteFindings(u, res) {
			got = append(got, fmt.Sprintf("%s %s %v", f.RuleID, strings.TrimPrefix(f.Location.URI, u), f.Severity))
		}
		want := []string{"cross-account-write /items/7 medium"}
		if real {
			want = []string{"cross-account-write /items/7 high"}
		}
		if !slices.Equal(got, want) {
			t.Errorf("deleted %v, other layout on reads %v: findings %q, want %q", real, tc.other, got, want)
		}
	}
}

// TestWriteCheckServerAction: Next.js answers a refused Server Action with
// 200 and the form's state (issue #95). A replay is accepted when its
// outcome is the one A's recorded answer had, or, when A's outcome says
// nothing, when A's read of the page changed and stayed (S2, ADR 0074).
// Other writes keep the 2xx rule.
func TestWriteCheckServerAction(t *testing.T) {
	var mu sync.Mutex
	title, notes := "t", 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		who := map[string]string{"Bearer A": "alice", "Bearer B": "bob", "Bearer C": "carol"}[r.Header.Get("Authorization")]
		if who == "" {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/w/1":
			fmt.Fprintf(w, "<!DOCTYPE html><h1>%s</h1><p>%d notes</p>", title, notes)
		case r.Method == "POST" && r.URL.Path == "/w/1":
			member := who != "carol"
			switch r.Header.Get("Next-Action") {
			case "rename":
				if !member {
					fmt.Fprint(w, `0:{"error":"not allowed"}`)
					return
				}
				title = "renamed"
				w.Header().Set("X-Action-Redirect", "/w/1?notice=renamed;push")
				fmt.Fprint(w, `0:{}`)
			case "note": // the flaw: anyone may add a note
				notes++
				fmt.Fprint(w, `0:{}`)
			case "topic":
				if member {
					title += "!"
				}
				fmt.Fprint(w, `0:{}`)
			}
		case r.Method == "POST" && r.URL.Path == "/w/1/feedback": // not a Server Action
			w.WriteHeader(http.StatusCreated)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	noSleep(t)
	a := map[string]string{"Authorization": "Bearer A"}
	act := func(id string) map[string]string {
		return map[string]string{"Authorization": "Bearer A", "Next-Action": id}
	}
	u := srv.URL
	har := writeHAR(t, []writeEntry{
		{method: "GET", url: u + "/w/1", headers: a, status: 200, answer: "<!DOCTYPE html><h1>t</h1><p>0 notes</p>"},
		{method: "POST", url: u + "/w/1", headers: act("rename"), mime: "text/plain", body: `["x"]`, status: 200, answer: "0:{}", answerHeaders: map[string]string{"X-Action-Redirect": "/w/1?notice=renamed;push"}},
		{method: "POST", url: u + "/w/1", headers: act("note"), mime: "text/plain", body: `["n"]`, status: 200, answer: "0:{}"},
		{method: "POST", url: u + "/w/1", headers: act("topic"), mime: "text/plain", body: `["p"]`, status: 200, answer: "0:{}"},
		{method: "POST", url: u + "/w/1/feedback", headers: a, mime: "application/json", body: `{"f":1}`, status: 201},
	})
	tu := mustTarget(t, u+"/")
	ws, err := ParseWrites(har, tu)
	if err != nil {
		t.Fatal(err)
	}
	cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	res, err := WriteCheck(context.Background(), sess(cfg), ws.Writes, Accounts{C: http.Header{"Authorization": {"Bearer C"}}}, "alice", 10, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, rp := range res.Replays {
		if rp.judge() == vAccepted {
			got = append(got, rp.Method+" "+rp.Path+" "+rp.Action+" "+whoName(rp.Who))
		}
	}
	// carol's rename (200 without A's x-action-redirect) and topic (A's
	// page unchanged) are refusals; her note changed A's page.
	want := []string{"POST /w/1 note account C", "POST /w/1/feedback  account C"}
	if !slices.Equal(got, want) {
		t.Errorf("accepted %q, want %q", got, want)
	}
}

// TestWriteCheckSessionRefresh: Next.js 16.4.6 sends x-action-revalidated: 1
// whenever a request changed a cookie, such as a session refresh of an
// expired login, also on a refused action (measured on the gate's app and
// Porchlet with account C's session expired; the owner's sixth review of
// PR #99). With a cookie set, that header proves nothing and A's read of
// the page decides.
func TestWriteCheckSessionRefresh(t *testing.T) {
	var mu sync.Mutex
	archived, pins, stars, title := false, 0, 0, "t"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		who := map[string]string{"Bearer A": "alice", "Bearer B": "bob", "Bearer C": "carol"}[r.Header.Get("Authorization")]
		if who == "" {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		// carol's access token has expired: every answer refreshes it.
		if who == "carol" {
			w.Header().Add("Set-Cookie", "sb-auth-token=base64-new; Path=/")
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/w/1":
			fmt.Fprintf(w, "<!DOCTYPE html><h1>%s</h1><p>archived %v</p><p>%d pins</p><p>%d stars</p>", title, archived, pins, stars)
		case r.Method == "POST" && r.URL.Path == "/w/1":
			owner := who == "alice"
			act := r.Header.Get("Next-Action")
			switch {
			case act == "archive" && owner:
				archived = !archived
			case act == "pin": // the flaw: anyone may pin
				pins++
			case act == "star" && owner:
				stars++
			case act == "rename" && who != "carol": // bob is a member
				title += "!"
			default:
				// The refresh's cookie makes Next.js say 1 on a refusal too.
				if who == "carol" {
					w.Header().Set("X-Action-Revalidated", "1")
				}
				fmt.Fprint(w, `0:{"error":"not allowed"}`)
				return
			}
			w.Header().Set("X-Action-Revalidated", "1")
			fmt.Fprint(w, `0:{}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	noSleep(t)
	a := map[string]string{"Authorization": "Bearer A"}
	act := func(id string) map[string]string {
		return map[string]string{"Authorization": "Bearer A", "Next-Action": id}
	}
	u := srv.URL
	rv := map[string]string{"X-Action-Revalidated": "1"}
	har := writeHAR(t, []writeEntry{
		{method: "GET", url: u + "/w/1", headers: a, status: 200, answer: "<!DOCTYPE html><h1>t</h1><p>archived false</p><p>0 pins</p><p>0 stars</p>"},
		{method: "POST", url: u + "/w/1", headers: act("archive"), mime: "text/plain", body: `["a"]`, status: 200, answer: "0:{}", answerHeaders: rv},
		{method: "POST", url: u + "/w/1", headers: act("pin"), mime: "text/plain", body: `["p"]`, status: 200, answer: "0:{}", answerHeaders: rv},
		// A's own login was refreshed when A starred the page.
		{method: "POST", url: u + "/w/1", headers: act("star"), mime: "text/plain", body: `["s"]`, status: 200, answer: "0:{}",
			answerHeaders: map[string]string{"X-Action-Revalidated": "1", "Set-Cookie": "sb-auth-token=base64-a; Path=/"}},
		{method: "POST", url: u + "/w/1", headers: act("rename"), mime: "text/plain", body: `["r"]`, status: 200, answer: "0:{}", answerHeaders: rv},
	})
	tu := mustTarget(t, u+"/")
	ws, err := ParseWrites(har, tu)
	if err != nil {
		t.Fatal(err)
	}
	cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	res, err := WriteCheck(context.Background(), sess(cfg), ws.Writes, Accounts{B: http.Header{"Authorization": {"Bearer B"}}, C: http.Header{"Authorization": {"Bearer C"}}}, "alice", 10, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, rp := range res.Replays {
		if rp.judge() == vAccepted {
			got = append(got, rp.Action+" "+whoName(rp.Who))
		}
	}
	// carol's archive, star and rename were refused, with the refresh's
	// header; her pin changed A's page. bob was not sent the pin (carol's
	// was accepted); his rename was accepted.
	want := []string{"pin account C", "rename account B"}
	if !slices.Equal(got, want) {
		t.Errorf("accepted %q, want %q", got, want)
	}
	// carol's refusal of the rename came with her session changing, so it
	// does not lower bob's rename to b-only-write.
	fs := WriteFindings("", res)
	var rules []string
	for _, f := range fs {
		rules = append(rules, f.Severity.String()+" "+f.RuleID)
		if f.RuleID == "cross-account-write" && strings.Contains(f.Message, "as account B") && !strings.Contains(f.Message, "its session may have changed during the request") {
			t.Errorf("bob's finding does not say why carol was not compared: %s", f.Message)
		}
	}
	if !slices.Equal(rules, []string{"high cross-account-write", "high cross-account-write"}) {
		t.Errorf("findings %q, want carol's pin and bob's rename, both high cross-account-write", rules)
	}

	// With no recorded GET of the page, A cannot read it, and the action's
	// answer says nothing: carol's archive is undetermined (medium), and its
	// finding says SiegeKit could not tell it from a refusal (ADR 0074).
	archived = false
	har2 := writeHAR(t, []writeEntry{
		{method: "POST", url: u + "/w/1", headers: act("archive"), mime: "text/plain", body: `["a"]`, status: 200, answer: "0:{}", answerHeaders: rv},
	})
	ws2, err := ParseWrites(har2, tu)
	if err != nil {
		t.Fatal(err)
	}
	res2, err := WriteCheck(context.Background(), sess(cfg), ws2.Writes, Accounts{C: http.Header{"Authorization": {"Bearer C"}}}, "alice", 10, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	fs2 := WriteFindings("", res2)
	if len(fs2) != 1 || fs2[0].Severity != findings.Medium || !strings.Contains(fs2[0].Message, "could not tell from a refusal") || !strings.Contains(fs2[0].Message, "has no read of the page") {
		for _, f := range fs2 {
			t.Logf("%s %s %s", f.Severity, f.RuleID, f.Message)
		}
		t.Errorf("%d findings, want carol's archive as medium, undetermined", len(fs2))
	}
}

// TestWriteCheckJSONEcho: a JSON API with no owner check answers a PUT with
// the stored object, as its GET does. B's replay of A's own value changes
// nothing A can read, but the app took it: medium, not a method the page
// ignored (owner's review of PR #99).
func TestWriteCheckJSONEcho(t *testing.T) {
	var mu sync.Mutex
	item := `{"id":7,"name":"x"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "log in", http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/api/items/7" {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodPut {
			b, _ := io.ReadAll(r.Body)
			item = `{"id":7,"name":` + strconv.Quote(string(bytes.TrimSuffix(bytes.TrimPrefix(b, []byte(`{"name":"`)), []byte(`"}`)))) + `}`
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, item)
	}))
	defer srv.Close()
	noSleep(t)
	tu := mustTarget(t, srv.URL+"/")
	cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	ws := []Write{{Method: "PUT", Path: "/api/items/7", Header: http.Header{"Authorization": {"Bearer A"}, "Content-Type": {"application/json"}}, Body: []byte(`{"name":"x"}`), RecordedStatus: 200}}
	res, err := WriteCheck(context.Background(), sess(cfg), ws, Accounts{B: http.Header{"Authorization": {"Bearer B"}}}, "", 10, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range WriteFindings(srv.URL, res) {
		got = append(got, f.RuleID+" "+f.Severity.String())
	}
	if want := []string{"cross-account-write medium"}; !slices.Equal(got, want) {
		t.Errorf("findings %q, want %q", got, want)
	}
	for _, rp := range res.Replays {
		if rp.MethodCheck != methodNotChecked || rp.PageReads != 0 {
			t.Errorf("%s: method ignored %v after %d reads", whoName(rp.Who), rp.MethodCheck, rp.PageReads)
		}
	}
}

// TestActionVerdict: a Server Action's outcome decides when A's recorded
// answer says something: the same redirect or return value, compared
// exactly, is accepted; the same only after placeholders goes to A's read
// and is undetermined unless it changed; another redirect, status or an
// error row is refused, and another value goes to A's read. When A's recorded
// outcome says nothing, A's read of the page decides, and a read that
// proves nothing leaves the replay undetermined: medium, with a note, and
// no refusal of C's (ADR 0074, approved 2026-11-29).
func TestActionVerdict(t *testing.T) {
	ret := func(v string) []byte { return []byte("0:{\"a\":\"$@1\",\"f\":\"\",\"b\":\"b1\"}\n1:" + v + "\n") }
	page := func(s string) Answer {
		return Answer{Status: 200, Body: []byte("<!doctype html><html><body><p>" + s + "</p></body></html>")}
	}
	// read gives the replay A's reads: two before, one after and, when
	// that one changed, the settle read.
	read := func(r WriteReplay, before, after, settle Answer) WriteReplay {
		r.Read, r.Before, r.Again, r.After = true, before, before, after
		var ok bool
		r.noise, ok = contentNoise(r.Before, r.Again)
		r.Noisy = !ok
		if r.afterRead() == readChanged {
			r.Settle = settle
		}
		return r
	}
	act := func(recRedirect string, recBody []byte, redirect string, body []byte) WriteReplay {
		return WriteReplay{Write: Write{Method: "POST", Path: "/ws/1", Action: "a1", RecordedStatus: 200, RecordedRedirect: recRedirect, RecordedBody: recBody},
			Who: AsB, Redirect: redirect, Answer: Answer{Status: 200, Body: body}}
	}
	empty := ret(`"$undefined"`)
	for _, c := range []struct {
		name         string
		r            WriteReplay
		accepted     bool
		undetermined bool
		sev          findings.Severity // 0: no finding
	}{
		{"same value", act("", ret(`{"ok":true}`), "", ret(`{"ok":true}`)), true, false, findings.Medium},
		{"same value, A's page changed", read(act("", ret(`{"ok":true}`), "", ret(`{"ok":true}`)), page("2 notes"), page("3 notes"), page("3 notes")), true, false, findings.High},
		// Another value goes to A's read: it may be the replay's own
		// counter, time or ID in a shape no placeholder knows (card 6).
		{"another value, no read", act("", ret(`{"ok":true}`), "", ret(`{"error":"Only the owner can do this."}`)), false, true, findings.Medium},
		{"another value, A's page the same", read(act("", ret(`{"ok":true}`), "", ret(`{"error":"no"}`)), page("2 notes"), page("2 notes"), Answer{}), false, false, 0},
		{"another value, A's page changed", read(act("", ret(`{"ok":true}`), "", ret(`{"error":"no"}`)), page("2 notes"), page("3 notes"), page("3 notes")), true, false, findings.High},
		// Coverage lost to card 7: the same only after placeholders is not
		// proof on its own, so with no change on A's page it is an
		// undetermined medium, not an accepted one.
		{"placeholder-only match: a new counter and time each call", act("", ret(`{"notice":"z9","id":40,"at":"2026-11-29T18:37:50.123Z"}`), "", ret(`{"notice":"z9","id":41,"at":"2026-11-29T18:38:02.456Z"}`)), false, true, findings.Medium},
		{"placeholder-only match, A's page the same", read(act("", ret(`{"notice":"z9","id":40}`), "", ret(`{"notice":"z9","id":41}`)), page("2 notes"), page("2 notes"), Answer{}), false, true, findings.Medium},
		{"placeholder-only match, A's page changed", read(act("", ret(`{"notice":"z9","id":40}`), "", ret(`{"notice":"z9","id":41}`)), page("2 notes"), page("3 notes"), page("3 notes")), true, false, findings.High},
		{"the same value, the same ID", act("", ret(`{"notice":"z9","id":40}`), "", ret(`{"notice":"z9","id":40}`)), true, false, findings.Medium},
		{"a zero count where A's call changed one, no read", act("", ret(`{"notice":"z10","updated":1}`), "", ret(`{"notice":"z10","updated":0}`)), false, true, findings.Medium},
		{"a zero count where A's call changed one, A's page the same", read(act("", ret(`{"notice":"z10","updated":1}`), "", ret(`{"notice":"z10","updated":0}`)), page("2 notes"), page("2 notes"), Answer{}), false, false, 0},
		{"a zero count written as text, no read", act("", ret(`{"updated":"1"}`), "", ret(`{"updated":"0"}`)), false, true, findings.Medium},
		{"placeholder-only match: a count written as text", act("", ret(`{"updated":"1"}`), "", ret(`{"updated":"2"}`)), false, true, findings.Medium},
		{"a zero count both times", act("", ret(`{"updated":0}`), "", ret(`{"updated":0}`)), true, false, findings.Medium},
		{"another flag, no read", act("", ret(`{"ok":true,"n":3}`), "", ret(`{"ok":false,"n":3}`)), false, true, findings.Medium},
		{"an error row", act("", ret(`{"ok":true}`), "", []byte("0:{\"a\":\"$@1\",\"f\":\"\",\"b\":\"b1\"}\n1:E{\"digest\":\"1\"}\n")), false, false, 0},
		{"placeholder-only match: the same redirect, another ID", act("/ws/7f3a9c2e-1b4d-4c8e-9a6f-2d5e8b1c4a7f;push", empty, "/ws/0b9c5c1e-6d2a-4f7b-8e3c-9a1d5f2b6c8e;push", empty), false, true, findings.Medium},
		{"the same redirect, the same ID", act("/ws/7f3a9c2e-1b4d-4c8e-9a6f-2d5e8b1c4a7f;push", empty, "/ws/7f3a9c2e-1b4d-4c8e-9a6f-2d5e8b1c4a7f;push", empty), true, false, findings.Medium},
		// React moves a string of 1,024 or more characters to its own row
		// and the value holds "$2": a reference, never compared (fresh
		// review round 3 of PR #99).
		{"placeholder-only match: a long text in its own row", act("", []byte("0:{\"a\":\"$@1\",\"f\":\"\",\"b\":\"b1\"}\n1:{\"message\":\"$2\"}\n2:T400,"+strings.Repeat("saved ", 200)+"\n"), "", []byte("0:{\"a\":\"$@1\",\"f\":\"\",\"b\":\"b1\"}\n1:{\"message\":\"$2\"}\n2:T400,"+strings.Repeat("owner only ", 110)+"\n")), false, true, findings.Medium},
		// Only another status or the replay's own error refuses; another
		// redirect, even to the login page, goes to A's read (ADR 0074
		// card 8), and with no read it is undetermined.
		{"another redirect", act("/ws/1?done=1;push", empty, "/login;replace", empty), false, true, findings.Medium},
		{"no outcome, A's page changed and stayed", read(act("", empty, "", empty), page("2 notes"), page("3 notes"), page("3 notes")), true, false, findings.High},
		{"no outcome, A's page the same", read(act("", empty, "", empty), page("2 notes"), page("2 notes"), Answer{}), false, false, 0},
		{"no outcome, A's change did not stay", read(act("", empty, "", empty), page("2 notes"), page("3 notes"), page("2 notes")), false, false, 0},
		{"no outcome, no read", act("", empty, "", empty), false, true, findings.Medium},
		{"no outcome, the read after failed", read(act("", empty, "", empty), page("2 notes"), Answer{Err: "connection reset"}, Answer{}), false, true, findings.Medium},
		{"no outcome, the settle read got 429", read(act("", empty, "", empty), page("2 notes"), page("3 notes"), Answer{Status: 429}), false, true, findings.Medium},
		{"no outcome, the reads after got 429 twice", read(act("", empty, "", empty), page("2 notes"), Answer{Status: 429}, Answer{Status: 429}), false, true, findings.Medium},
		{"no outcome, the reads after got 503 twice", read(act("", empty, "", empty), page("2 notes"), Answer{Status: 503}, Answer{Status: 503}), false, true, findings.Medium},
		// Juice Shop 266448a: a PUT of A's address as C gives it C's user ID
		// (server.ts:482, lib/insecurity.ts:178), and A's read of it then
		// answers 400 (routes/address.ts:18-22; gate run 46294818214).
		{"no outcome, A's object taken: A's reads after got 400 twice", read(act("", empty, "", empty), page("2 notes"), Answer{Status: 400}, Answer{Status: 400}), true, false, findings.High},
		{"no outcome, a 400 on the read after, then a 200", read(act("", empty, "", empty), page("2 notes"), Answer{Status: 400}, page("2 notes")), false, true, findings.Medium},
		{"no outcome, A's object gone: A's reads after got 404 twice", read(act("", empty, "", empty), page("2 notes"), Answer{Status: 404}, Answer{Status: 404}), true, false, findings.High},
		{"no outcome, A's object gone: A's reads after got 410 twice", read(act("", empty, "", empty), page("2 notes"), Answer{Status: 410}, Answer{Status: 410}), true, false, findings.High},
		{"no outcome, A's reads after got 401 twice (A's login)", read(act("", empty, "", empty), page("2 notes"), Answer{Status: 401}, Answer{Status: 401}), false, true, findings.Medium},
		{"no outcome, A's reads after got 403 twice (a block)", read(act("", empty, "", empty), page("2 notes"), Answer{Status: 403}, Answer{Status: 403}), false, true, findings.Medium},
		{"no outcome, A's reads after got 407 twice", read(act("", empty, "", empty), page("2 notes"), Answer{Status: 407}, Answer{Status: 407}), false, true, findings.Medium},
		{"no outcome, A's reads after got 422 twice", read(act("", empty, "", empty), page("2 notes"), Answer{Status: 422}, Answer{Status: 422}), false, true, findings.Medium},
		{"no outcome, A's reads after were redirected to the login page", read(act("", empty, "", empty), page("2 notes"), Answer{Status: 303}, Answer{Status: 303}), false, true, findings.Medium},
		{"no outcome, the refusal is a 403", act("", empty, "", nil), false, false, 0},
	} {
		if c.name == "no outcome, the refusal is a 403" {
			c.r.Answer = Answer{Status: 403}
		}
		if got := c.r.judge() == vAccepted; got != c.accepted {
			t.Errorf("%s: accepted %v, want %v", c.name, got, c.accepted)
		}
		if got := c.r.judge() == vUndetermined; got != c.undetermined {
			t.Errorf("%s: undetermined %v, want %v", c.name, got, c.undetermined)
		}
		sev, ok := c.r.Severity()
		if !ok {
			sev = 0
		}
		if sev != c.sev {
			t.Errorf("%s: severity %v, want %v", c.name, sev, c.sev)
		}
		if c.undetermined {
			cr := c.r
			cr.Who = AsC
			if cr.cRefused() {
				t.Errorf("%s: an undetermined replay of C's counted as a refusal", c.name)
			}
			fs := WriteFindings("http://h", WriteResult{Replays: []WriteReplay{c.r}})
			if len(fs) != 1 || !strings.Contains(fs[0].Message, "got a success answer that SiegeKit could not tell from a refusal") || !strings.Contains(fs[0].Message, "Check it by hand") {
				t.Errorf("%s: findings %+v, want one medium saying it could not tell", c.name, fs)
			}
		}
	}
	// A refusal whose answer set a cookie is not C's clear refusal: its
	// session may have changed during the request (the owner's sixth
	// review of PR #99).
	r := read(act("", ret(`{"ok":true}`), "", ret(`{"error":"no"}`)), page("2 notes"), page("2 notes"), Answer{})
	r.Who = AsC
	if !r.cRefused() {
		t.Error("C's refusal not counted")
	}
	r.SetCookie = true
	if r.cRefused() {
		t.Error("C's refusal that set a cookie counted")
	}
}

// TestWriteFindingsOneURL: a PUT and a DELETE on one URL are one finding,
// as before ADR 0074 (Juice Shop's basket item, known answers); only
// Server Actions posted to one URL are told apart, by the form fields they
// send (ADR 0074 item 7, the owner's reviews of PR #99). Next.js gives an
// action a new ID on every clean build, so the ID is not part of the key:
// the same action with another ID keeps its fingerprint.
func TestWriteFindingsOneURL(t *testing.T) {
	ok := Answer{Status: 200, Body: []byte(`{"ok":true}`)}
	form := func(id string, fields ...string) (http.Header, []byte) {
		var b bytes.Buffer
		mw := multipart.NewWriter(&b)
		_ = mw.WriteField("1_$ACTION_ID_"+id, "")
		_ = mw.WriteField("1_$ACTION_KEY", "k"+id)
		for _, f := range fields {
			_ = mw.WriteField(f, "v")
		}
		_ = mw.Close()
		return http.Header{"Content-Type": {mw.FormDataContentType()}}, b.Bytes()
	}
	rp := func(method, path, action string, fields ...string) WriteReplay {
		w := Write{Method: method, Path: path, Action: action, RecordedStatus: 200}
		if action != "" {
			w.Header, w.Body = form(action, fields...)
		}
		return WriteReplay{Write: w, Who: AsB, Answer: ok}
	}
	keys := func(rps ...WriteReplay) []string {
		var out []string
		for _, f := range findings.Dedupe(WriteFindings("http://x", WriteResult{BTested: true, Replays: rps})) {
			out = append(out, f.Location.URI+" "+f.Fingerprint)
		}
		slices.Sort(out)
		return out
	}
	build1 := keys(rp("PUT", "/api/BasketItems/9", ""), rp("DELETE", "/api/BasketItems/9", ""),
		rp("POST", "/w/1", "6011", "1_workspace_id", "1_note"), rp("POST", "/w/1", "6022", "1_workspace_id", "1_url"))
	if len(build1) != 3 || !strings.HasPrefix(build1[0], "http://x/api/BasketItems/9 ") || !strings.HasPrefix(build1[2], "http://x/w/1 ") {
		t.Fatalf("findings %q, want 1 at the basket item and 2 at /w/1", build1)
	}
	// The next clean build: new IDs, the same forms.
	build2 := keys(rp("PUT", "/api/BasketItems/9", ""), rp("DELETE", "/api/BasketItems/9", ""),
		rp("POST", "/w/1", "60aa", "1_workspace_id", "1_note"), rp("POST", "/w/1", "60bb", "1_url", "1_workspace_id"))
	if !slices.Equal(build1, build2) {
		t.Errorf("fingerprints changed with the action IDs:\n%q\n%q", build1, build2)
	}
}

// TestWriteCheckInconclusiveRead: C's Server Action changes A's page, but
// A's read after it proves nothing: the settle read gets a 429, or the read
// after fails. That is no proof of a refusal: the replay is undetermined
// (medium, ADR 0074), as when A's reads before prove nothing, and B's
// accepted replay is not lowered to b-only-write by a C "refused" that
// was never shown (the owner's third review of PR #99).
func TestWriteCheckInconclusiveRead(t *testing.T) {
	// "after and settle 429": two 429s are not a change that stayed (the
	// independent review of PR #99 had them as a high).
	for _, mode := range []string{"settle 429", "after fails", "after and settle 429"} {
		var mu sync.Mutex
		notes, trip := 0, 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			who := map[string]string{"Bearer A": "alice", "Bearer B": "bob", "Bearer C": "carol"}[r.Header.Get("Authorization")]
			if who == "" {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
			switch {
			case r.Method == "GET" && r.URL.Path == "/w/1":
				if trip > 0 {
					trip++
					if mode == "after and settle 429" && trip == 2 {
						http.Error(w, "slow down", http.StatusTooManyRequests)
						return
					}
					if mode == "after fails" && trip == 2 || mode != "after fails" && trip == 3 {
						trip = 0
						if mode != "after fails" {
							http.Error(w, "slow down", http.StatusTooManyRequests)
							return
						}
						c, _, _ := w.(http.Hijacker).Hijack()
						c.Close()
						return
					}
				}
				fmt.Fprintf(w, "<!DOCTYPE html><h1>w</h1><p>%d notes</p>", notes)
			case r.Method == "POST" && r.URL.Path == "/w/1" && r.Header.Get("Next-Action") == "note": // anyone may add a note
				notes++
				if who == "carol" {
					trip = 1
				}
				fmt.Fprint(w, `0:{}`)
			default:
				http.NotFound(w, r)
			}
		}))
		noSleep(t)
		u := srv.URL
		har := writeHAR(t, []writeEntry{
			{method: "GET", url: u + "/w/1", headers: map[string]string{"Authorization": "Bearer A"}, status: 200, answer: "<!DOCTYPE html><h1>w</h1><p>0 notes</p>"},
			{method: "POST", url: u + "/w/1", headers: map[string]string{"Authorization": "Bearer A", "Next-Action": "note"}, mime: "text/plain", body: `["n"]`, status: 200, answer: "0:{}"},
		})
		tu := mustTarget(t, u+"/")
		ws, err := ParseWrites(har, tu)
		if err != nil {
			t.Fatal(err)
		}
		cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
		res, err := WriteCheck(context.Background(), sess(cfg), ws.Writes, Accounts{B: sessB, C: http.Header{"Authorization": {"Bearer C"}}}, "alice", 10, target.Local)
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		var c *WriteReplay
		for i := range res.Replays {
			if res.Replays[i].Who == AsC && res.Replays[i].Action == "note" {
				c = &res.Replays[i]
			}
		}
		if c == nil {
			t.Fatalf("%s: no replay of C's note", mode)
		}
		if c.judge() != vUndetermined || c.cRefused() {
			t.Errorf("%s: C's replay not undetermined (after %d %q, read %v)", mode, c.After.Status, c.After.Err, c.read())
		}
		if got := ruleList(WriteFindings(u, res), u); !slices.Equal(got, []string{"cross-account-write /w/1 medium"}) {
			t.Errorf("%s: findings %q", mode, got)
		}
		// The person resets what an undetermined replay may have changed.
		if sum := res.WriteSummary(ws); !strings.Contains(sum, "1 got a success answer that SiegeKit could not tell from a refusal and may have changed data: POST /w/1") {
			t.Errorf("%s: summary %q", mode, sum)
		}
	}
}

// TestParseWritesActions: two Server Actions of one page called with the
// same arguments (an empty list) send the same method, URL and body; only
// their Next-Action header tells them apart, so neither is a duplicate of
// the other (the owner's fifth review of PR #99).
func TestParseWritesActions(t *testing.T) {
	u := "http://127.0.0.1:3000"
	act := func(id string) map[string]string {
		return map[string]string{"Authorization": "Bearer A", "Next-Action": id}
	}
	har := writeHAR(t, []writeEntry{
		{method: "POST", url: u + "/w/1", headers: act("60aa"), mime: "text/plain", body: `[]`, status: 200, answer: "0:{}"},
		{method: "POST", url: u + "/w/1", headers: act("60bb"), mime: "text/plain", body: `[]`, status: 200, answer: "0:{}"},
		{method: "POST", url: u + "/w/1", headers: act("60bb"), mime: "text/plain", body: `[]`, status: 200, answer: "0:{}"},
	})
	ws, err := ParseWrites(har, mustTarget(t, u+"/"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, w := range ws.Writes {
		got = append(got, w.Action)
	}
	if !slices.Equal(got, []string{"60aa", "60bb"}) || ws.Duplicate != 1 {
		t.Errorf("kept %q, %d duplicate(s); want both actions kept and the repeat a duplicate", got, ws.Duplicate)
	}
}

// TestWriteCheckShuffledPage: the independent review of PR #99. The page
// streams its two rows in either order at random, so A's two reads before
// can differ by a swap. Those rows are data: marking them noise hid the
// vote C's Server Action added, and C's "refusal" then lowered B's real
// write. Reads that moved prove nothing either way: C's and B's replays
// fall back to the 2xx rule (medium), and B is not lowered.
func TestWriteCheckShuffledPage(t *testing.T) {
	var mu sync.Mutex
	alpha, reads := 3, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") == "" {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/w/1":
			reads++
			rows := []string{fmt.Sprintf("<li>alpha %d</li>", alpha), "<li>beta 5</li>"}
			if reads%2 == 0 {
				rows[0], rows[1] = rows[1], rows[0]
			}
			fmt.Fprint(w, "<!DOCTYPE html><ul>"+rows[0]+rows[1]+"</ul>")
		case r.Method == "POST" && r.URL.Path == "/w/1" && r.Header.Get("Next-Action") == "vote": // anyone signed in may vote
			alpha++
			fmt.Fprint(w, `0:{}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	noSleep(t)
	u := srv.URL
	har := writeHAR(t, []writeEntry{
		{method: "GET", url: u + "/w/1", headers: map[string]string{"Authorization": "Bearer A"}, status: 200, answer: "<!DOCTYPE html><ul><li>alpha 3</li><li>beta 5</li></ul>"},
		{method: "POST", url: u + "/w/1", headers: map[string]string{"Authorization": "Bearer A", "Next-Action": "vote"}, mime: "text/plain", body: `["a"]`, status: 200, answer: "0:{}"},
	})
	tu := mustTarget(t, u+"/")
	ws, err := ParseWrites(har, tu)
	if err != nil {
		t.Fatal(err)
	}
	cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	res, err := WriteCheck(context.Background(), sess(cfg), ws.Writes, Accounts{B: sessB, C: http.Header{"Authorization": {"Bearer C"}}}, "alice", 10, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	want := "cross-account-write /w/1 high"
	if got := ruleList(WriteFindings(u, res), u); !slices.Equal(got, []string{want}) {
		t.Errorf("findings %q, want C's vote high", got)
	}
}

// TestWriteCheckPageQuery: Next.js posts a Server Action to the page's own
// URL, query included; A reads that URL, not the path alone, which here
// shows another tab (the independent review of PR #99).
func TestWriteCheckPageQuery(t *testing.T) {
	var mu sync.Mutex
	notes := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") == "" {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/w/1":
			if r.URL.Query().Get("tab") == "notes" {
				fmt.Fprintf(w, "<!DOCTYPE html><p>%d notes</p>", notes)
				return
			}
			fmt.Fprint(w, "<!DOCTYPE html><p>overview</p>")
		case r.Method == "POST" && r.URL.Path == "/w/1" && r.Header.Get("Next-Action") == "note": // anyone may add a note
			notes++
			fmt.Fprint(w, `0:{}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	noSleep(t)
	u := srv.URL
	har := writeHAR(t, []writeEntry{
		{method: "GET", url: u + "/w/1?tab=notes", headers: map[string]string{"Authorization": "Bearer A"}, status: 200, answer: "<!DOCTYPE html><p>0 notes</p>"},
		{method: "POST", url: u + "/w/1?tab=notes", headers: map[string]string{"Authorization": "Bearer A", "Next-Action": "note"}, mime: "text/plain", body: `["n"]`, status: 200, answer: "0:{}"},
	})
	tu := mustTarget(t, u+"/")
	ws, err := ParseWrites(har, tu)
	if err != nil {
		t.Fatal(err)
	}
	cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	res, err := WriteCheck(context.Background(), sess(cfg), ws.Writes, Accounts{C: http.Header{"Authorization": {"Bearer C"}}}, "alice", 10, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	if got := ruleList(WriteFindings(u, res), u); !slices.Equal(got, []string{"cross-account-write /w/1 high"}) {
		t.Errorf("findings %q, want C's note high", got)
	}
}

// TestCNoteNoLoginChanged: when every write sent both as C and with no
// login was changed by no login first, the note says so, not that no
// write was sent both ways (the independent review of PR #99).
func TestCNoteNoLoginChanged(t *testing.T) {
	w := Write{Method: "PUT", Path: "/api/items/9", RecordedStatus: 200}
	res := WriteResult{CTested: true, Replays: []WriteReplay{
		{Write: w, Who: AsNoLogin, Answer: Answer{Status: 200, Body: []byte(`{"ok":true}`)}}, {Write: w, Who: AsC, Answer: Answer{Status: 404}},
	}}
	if n := res.cNote(); !strings.Contains(n, "no login, sent first, was accepted on account A's recorded object") {
		t.Errorf("%q", n)
	}
}

// TestPageReadQuery: A reads a Server Action's page with its query, but
// not a query that names an action or sends a secret: then the path alone
// (the second review of PR #99).
func TestPageReadQuery(t *testing.T) {
	reads := []recordedRead{{path: "/w/1", header: http.Header{"Cookie": {"a"}}}}
	for _, c := range []struct{ post, want string }{
		{"/w/1?tab=notes", "/w/1?tab=notes"},
		{"/w/1?action=delete", "/w/1"},
		{"/w/2?tab=notes", ""},
	} {
		if got, _ := pageRead(Write{Method: "POST", Path: c.post, Action: "60aa"}, reads); got != c.want {
			t.Errorf("%s: read %q, want %q", c.post, got, c.want)
		}
	}
}

// TestVerdictConsumers: every verdict and every read result reaches each
// use of them, with a table entry for each pair, so a new state cannot be
// dropped as refused or lifted as accepted by a path that forgets it (the
// independent review of PR #99 found four paths that dropped or lifted an
// undetermined replay).
func TestVerdictConsumers(t *testing.T) {
	type want struct {
		sev     findings.Severity // 0: not reported
		changed bool
		took    string
	}
	const und = "got a success answer that SiegeKit could not tell from a refusal"
	table := map[verdict]map[readResult]want{
		vRefused: {
			readInconclusive: {0, false, "was refused"}, readUnchanged: {0, false, "was refused"}, readChanged: {0, false, "was refused"},
		},
		vAccepted: {
			readInconclusive: {findings.Medium, true, "was accepted"}, readUnchanged: {findings.Medium, true, "was accepted"}, readChanged: {findings.High, true, "was accepted"},
		},
		vUndetermined: {
			readInconclusive: {findings.Medium, true, und}, readUnchanged: {findings.Medium, true, und}, readChanged: {findings.Medium, true, und},
		},
	}
	for v := verdict(0); v < verdicts; v++ {
		for rd := readResult(0); rd < readResults; rd++ {
			w, ok := table[v][rd]
			if !ok {
				t.Fatalf("verdict %d, read %v: no table entry", v, rd)
			}
			sev, rep := severityOf(v, rd)
			if !rep {
				sev = 0
			}
			if sev != w.sev || v.changedData() != w.changed || v.tookText() != w.took {
				t.Errorf("verdict %d, read %v: severity %v, changed data %v, %q; want %v, %v, %q", v, rd, sev, v.changedData(), v.tookText(), w.sev, w.changed, w.took)
			}
		}
	}
}

// TestActionValueShapes: a value in a shape no placeholder knows (a React
// Date "$D...", a BigInt "$n...") goes to A's read, which decides (fresh
// review round 2 of PR #99; ADR 0074 card 6). With no read it is
// undetermined, not refused.
func TestActionValueShapes(t *testing.T) {
	ret := func(v string) []byte { return []byte("0:{\"a\":\"$@1\",\"f\":\"\",\"b\":\"b1\"}\n1:" + v + "\n") }
	page := func(s string) Answer {
		return Answer{Status: 200, Body: []byte("<!doctype html><html><body><p>" + s + "</p></body></html>")}
	}
	for _, c := range []struct{ name, rec, got string }{
		{"Date", `{"notice":"saved","at":"$D2026-11-29T10:00:00.000Z"}`, `{"notice":"saved","at":"$D2026-11-29T10:05:01.123Z"}`},
		{"BigInt", `{"notice":"saved","id":"$n41"}`, `{"notice":"saved","id":"$n42"}`},
	} {
		r := WriteReplay{Write: Write{Method: "POST", Path: "/ws/1", Action: "a1", RecordedStatus: 200, RecordedBody: ret(c.rec)},
			Who: AsC, Answer: Answer{Status: 200, Body: ret(c.got)}}
		if r.judge() != vUndetermined {
			t.Errorf("%s, no read: %v, want undetermined", c.name, r.judge())
		}
		r.Read, r.Before, r.Again, r.After, r.Settle = true, page("2 notes"), page("2 notes"), page("3 notes"), page("3 notes")
		r.noise, _ = contentNoise(r.Before, r.Again)
		if sev, ok := r.Severity(); r.judge() != vAccepted || !ok || sev != findings.High {
			t.Errorf("%s, A's page changed: %v %v, want accepted high", c.name, r.judge(), sev)
		}
	}
	// An error row outside the value slot is a streamed part of the page.
	r := WriteReplay{Write: Write{Method: "POST", Path: "/ws/1", Action: "a1", RecordedStatus: 200, RecordedBody: ret(`{"ok":true}`)},
		Who: AsC, Answer: Answer{Status: 200, Body: []byte("0:{\"a\":\"$@1\",\"f\":\"\",\"b\":\"b1\"}\n1:{\"ok\":true}\n2:E{\"digest\":\"9\"}\n")}}
	if r.judge() != vAccepted {
		t.Errorf("an error row outside the value slot: %v, want accepted", r.judge())
	}
	// A write whose own answer was the block page that ended the check was
	// sent: whether it took is not known.
	r.Blocked = true
	if sev, ok := r.Severity(); r.judge() != vUndetermined || !ok || sev != findings.Medium || !strings.Contains(r.readNote(), "block page") {
		t.Errorf("blocked: %v %v %q", r.judge(), sev, r.readNote())
	}
}

// TestContentUnitsNDJSON: every JSON value of the body is compared, so
// account C's own NDJSON lines are not account A's (fresh review round 2).
func TestContentUnitsNDJSON(t *testing.T) {
	a := Answer{Status: 200, Body: []byte("{\"type\":\"meta\",\"v\":1}\n{\"owner\":\"alice\",\"note\":\"alice's private note\"}\n")}
	c := Answer{Status: 200, Body: []byte("{\"type\":\"meta\",\"v\":1}\n{\"owner\":\"carol\",\"note\":\"carol's note\"}\n")}
	r := Replay{Request: Request{Method: "GET", Path: "/api/export"}, A: a, Again: a, C: c, None: Answer{Status: 401}, CTested: true}
	r.noise, r.noiseOK = contentNoise(r.A, r.Again)
	if r.Outsider() {
		t.Error("C's own NDJSON lines counted as A's data")
	}
	if r.C = a; !r.Outsider() {
		t.Error("A's NDJSON lines answered to C not counted")
	}
	if _, ok := jsonValues([]byte(`{"a":1} not json`)); ok {
		t.Error("a body that is JSON only at its start decoded as JSON")
	}
}

// TestNoisePerValue: one value that changes between A's two reads, such as
// a view counter, does not hide the other values of its slot (every bare
// number shares the slot "text:#", every row of a JSON array its key
// path): those are compared exactly (fresh review round 3 of PR #99; ADR
// 0074 card 7). A counter value neither of A's reads showed leaves the
// answer inconclusive (card 8): it could hide a change.
func TestNoisePerValue(t *testing.T) {
	page := func(s string) Answer {
		return Answer{Status: 200, Body: []byte("<!doctype html><html><body>" + s + "</body></html>")}
	}
	// Read check: C's own balance is not A's.
	for name, ans := range map[string][3]Answer{
		"html": {page("<h1>Balance</h1><b>4532</b><p>Online now</p><b>17</b>"), page("<h1>Balance</h1><b>4532</b><p>Online now</p><b>18</b>"), page("<h1>Balance</h1><b>9981</b><p>Online now</p><b>19</b>")},
		"json": {{Status: 200, Body: []byte(`[{"k":"balance","v":4532},{"k":"online","v":17}]`)}, {Status: 200, Body: []byte(`[{"k":"balance","v":4532},{"k":"online","v":18}]`)}, {Status: 200, Body: []byte(`[{"k":"balance","v":9981},{"k":"online","v":19}]`)}},
	} {
		r := Replay{Request: Request{Method: "GET", Path: "/accounts/42/summary"}, A: ans[0], Again: ans[1], C: ans[2], None: Answer{Status: 401}, CTested: true}
		r.noise, r.noiseOK = contentNoise(r.A, r.Again)
		r.Control = (Answer{Status: 404, Body: []byte(`{"error":"no such account"}`)}) // ADR 0074 card 9
		if r.Outsider() {
			t.Errorf("%s: C's own balance counted as A's", name)
		}
		r.C = page("<h1>Balance</h1><b>4532</b><p>Online now</p><b>18</b>")
		if name == "json" {
			r.C = Answer{Status: 200, Body: []byte(`[{"k":"balance","v":4532},{"k":"online","v":18}]`)}
		}
		if !r.Outsider() {
			t.Errorf("%s: A's balance answered to C not counted", name)
		}
		r.C = page("<h1>Balance</h1><b>4532</b><p>Online now</p><b>19</b>")
		if name == "json" {
			r.C = Answer{Status: 200, Body: []byte(`[{"k":"balance","v":4532},{"k":"online","v":19}]`)}
		}
		if r.Outsider() {
			t.Errorf("%s: an answer with a counter value A's reads never showed counted as A's", name)
		}
	}
	// Write check: a cart change next to a view counter is seen and stays.
	qc := func(n, v string) Answer { return page("<p>Quantity</p><b>" + n + "</b><p>Views</p><b>" + v + "</b>") }
	r := WriteReplay{Write: Write{Method: "POST", Path: "/cart/1", Action: "a1", RecordedStatus: 200, RecordedBody: []byte("0:{\"a\":\"$@1\",\"f\":\"\",\"b\":\"b1\"}\n1:\"$undefined\"\n")},
		Who: AsC, Answer: Answer{Status: 200, Body: []byte("0:{\"a\":\"$@1\",\"f\":\"\",\"b\":\"b1\"}\n1:\"$undefined\"\n")}}
	r.Read, r.Before, r.Again, r.After, r.Settle = true, qc("3", "100"), qc("3", "101"), qc("5", "102"), qc("5", "103")
	r.noise, _ = contentNoise(r.Before, r.Again)
	if sev, ok := r.Severity(); r.judge() != vAccepted || !ok || sev != findings.High {
		t.Errorf("cart change next to a counter: %v %v, want accepted high", r.judge(), sev)
	}
	r.After, r.Settle = qc("3", "102"), qc("3", "103")
	if r.judge() != vUndetermined {
		t.Errorf("only the counter moved: %v, want undetermined", r.judge())
	}
	r.After, r.Settle = qc("5", "102"), qc("3", "103")
	if r.read() != readInconclusive {
		t.Errorf("a change that did not stay: %v", r.read())
	}
}

// TestUndeterminedText: an undetermined finding names its real cause
// (fresh review round 3 of PR #99).
func TestUndeterminedText(t *testing.T) {
	ret := func(v string) []byte { return []byte("0:{\"a\":\"$@1\",\"f\":\"\",\"b\":\"b1\"}\n1:" + v + "\n") }
	act := func(rec, got []byte) WriteReplay {
		return WriteReplay{Write: Write{Method: "POST", Path: "/ws/1", Action: "a1", RecordedStatus: 200, RecordedBody: rec}, Who: AsC, Answer: Answer{Status: 200, Body: got}}
	}
	for _, c := range []struct {
		name string
		r    WriteReplay
		want string
	}{
		{"value differs", act(ret(`{"ok":true}`), ret(`{"error":"Only the owner"}`)), "this one's redirect or return value differs from account A's recorded one"},
		{"placeholder only", act(ret(`{"id":40}`), ret(`{"id":41}`)), "only where SiegeKit could not compare it exactly"},
		{"says nothing", act(ret(`"$undefined"`), ret(`"$undefined"`)), "says nothing about what it did"},
		{"blocked", WriteReplay{Write: Write{Method: "PUT", Path: "/api/Products/1", RecordedStatus: 200}, Who: AsC, Blocked: true}, "replaced by the block page"},
		{"read skipped", func() WriteReplay { r := act(ret(`"$undefined"`), ret(`"$undefined"`)); r.ReadSkipped = true; return r }(), "the page's URL names an action"},
	} {
		if c.r.judge() != vUndetermined {
			t.Fatalf("%s: %v", c.name, c.r.judge())
		}
		fs := WriteFindings("http://h", WriteResult{Replays: []WriteReplay{c.r}})
		if len(fs) != 1 || !strings.Contains(fs[0].Message, c.want) {
			t.Errorf("%s: %+v, want %q", c.name, fs, c.want)
		}
		if c.name == "blocked" && strings.Contains(fs[0].Message, "Server Action") {
			t.Errorf("blocked PUT named a Server Action: %s", fs[0].Message)
		}
	}
}

// TestTriesOverLimitAreGaps: each try past MaxTries is a gap, by method
// and path (ADR 0087).
func TestTriesOverLimitAreGaps(t *testing.T) {
	var reads []recordedRead
	for i := range MaxTries + 2 {
		reads = append(reads, recordedRead{index: i, path: fmt.Sprintf("/api/kind%c%c/1", 'a'+i/26, 'a'+i%26), header: http.Header{"Authorization": {"Bearer A"}}})
	}
	tries, left := triesFor(nil, reads, nil)
	if len(tries) != MaxTries || len(left) != 2 || left[0].Method != http.MethodDelete || left[0].Path != "/api/kindby/1" {
		t.Fatalf("%d tries, left %+v", len(tries), left)
	}
	// Through ParseWrites: the reads come from the recording.
	tu := mustTarget(t, "http://localhost:3000/")
	es := []writeEntry{{method: "POST", url: "http://localhost:3000/api/notes", status: 201, mime: "application/json", body: `{"a":1}`}}
	for i := range MaxTries + 2 {
		es = append(es, writeEntry{method: "GET", url: fmt.Sprintf("http://localhost:3000/api/kind%c%c/1?token=secret", 'a'+i/26, 'a'+i%26), status: 200, answer: `{"id":1}`})
	}
	w, err := ParseWrites(writeHAR(t, es), tu)
	if err != nil || w.TriesOverLimit == 0 || len(w.Gaps) != w.TriesOverLimit {
		t.Fatalf("over %d, gaps %+v, %v", w.TriesOverLimit, w.Gaps, err)
	}
	for _, g := range w.Gaps {
		if g.Cause != report.GapOverLimit || strings.ContainsAny(g.Path, "?#") || !strings.HasSuffix(g.Detail, "on account A's object, not tried: over the 50-try limit") {
			t.Errorf("gap %+v", g)
		}
	}
}

// TestWriteCheckOutsiderDelete: account C's page of A's object is a
// not-found page with none of A's data, for a GET and for any other method,
// so the method check, comparing C's own pages, proves nothing. A's own
// read of the DELETE's URL decides (issue #119, Porchlet's workspace page):
// unchanged with A's data is refused (refused-by-read), and a DELETE that
// took shows on A's read (high). PUT stays undetermined: it replays A's own
// values, so A's unchanged read says nothing about it.
func TestWriteCheckOutsiderDelete(t *testing.T) {
	for _, tc := range []struct {
		method string
		takes  bool
		want   verdict
		sev    findings.Severity
	}{
		{"DELETE", false, vRefused, 0},
		{"DELETE", true, vAccepted, findings.High},
		{"PUT", false, vUndetermined, findings.Medium},
	} {
		var mu sync.Mutex
		gone := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			notFound := `<!DOCTYPE html><title>Not found</title><p>This page could not be found.</p>`
			switch r.Header.Get("Authorization") {
			case "Bearer A":
				if r.URL.Path != "/items/7" || gone {
					w.WriteHeader(http.StatusNotFound)
					fmt.Fprint(w, notFound)
					return
				}
				fmt.Fprint(w, `<!DOCTYPE html><title>Item</title><h1>Quarterly plan of alice</h1><p>owner alice</p>`)
			case "Bearer C":
				if r.Method == tc.method && tc.takes {
					gone = true
				}
				fmt.Fprint(w, notFound) // 200: a page renders for any method
			default:
				http.Error(w, "log in", http.StatusUnauthorized)
			}
		}))
		noSleep(t)
		u := srv.URL
		har := writeHAR(t, []writeEntry{
			{method: tc.method, url: u + "/items/7", headers: map[string]string{"Authorization": "Bearer A"}, status: 200, answer: `<!DOCTYPE html><p>done</p>`},
		})
		tu := mustTarget(t, u+"/")
		ws, err := ParseWrites(har, tu)
		if err != nil {
			t.Fatal(err)
		}
		cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
		res, err := WriteCheck(context.Background(), sess(cfg), ws.Writes, Accounts{C: http.Header{"Authorization": {"Bearer C"}}}, "alice", 10, target.Local)
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		r := res.replayOf(AsC, 0)
		if r == nil {
			t.Fatalf("%s: C's replay not sent", tc.method)
		}
		if r.judge() != tc.want {
			t.Errorf("%s takes %v: verdict %v, want %v (method check %v, read %v)", tc.method, tc.takes, r.judge(), tc.want, r.MethodCheck, r.read())
		}
		if sev, ok := r.Severity(); sev != tc.sev || ok != (tc.sev != 0) {
			t.Errorf("%s takes %v: severity %v %v, want %v", tc.method, tc.takes, sev, ok, tc.sev)
		}
		if want := map[bool]report.RefuteCause{true: report.RefutedByRead}[tc.want == vRefused]; r.refutedBy() != want {
			t.Errorf("%s takes %v: refuted by %q, want %q", tc.method, tc.takes, r.refutedBy(), want)
		}
		// What a finding says follows its verdict (issue #119): an
		// undetermined replay "may be able to", an accepted one "can".
		fs := WriteFindings(u, res)
		if want := map[verdict]string{vAccepted: "Another account can change this data", vUndetermined: "Another account may be able to change this data"}[tc.want]; want == "" && len(fs) != 0 ||
			want != "" && (len(fs) != 1 || fs[0].Title != want || strings.Contains(fs[0].Message, "can likely") == (tc.want == vUndetermined)) {
			t.Errorf("%s takes %v: findings %+v", tc.method, tc.takes, fs)
		}
		if tc.want != vUndetermined {
			continue
		}
		// B's accepted replay folded into C's undetermined one: another
		// account can, so the title says so; whether any logged-in account
		// can still rests on C's.
		rb := *r
		rb.Who, rb.MethodCheck = AsB, methodOther
		if sev, _ := rb.Severity(); rb.judge() != vAccepted || sev != findings.Medium {
			t.Fatalf("setup: B's replay %v", rb.judge())
		}
		res.Replays = append(res.Replays, rb)
		if fs := WriteFindings(u, res); len(fs) != 1 || fs[0].Title != "Another account can change this data" || !strings.Contains(fs[0].Message, "may be able to") || !strings.Contains(fs[0].Message, "Account B's replay") {
			t.Errorf("B folded in: findings %+v", fs)
		}
	}
}

// TestWriteCheckNavigationRead: A reached the page by a client-side link,
// so the recording's only GET of it is a Next.js navigation (RSC: 1, an
// _rsc query). A reads the page as a page, without the router's headers,
// and its read decides C's actions: the refused rename (another return
// value) is refused, the flawed note accepted (issue #119). A prefetch
// alone is not a read of the page: then nothing decides the rename.
func TestWriteCheckNavigationRead(t *testing.T) {
	for _, prefetch := range []bool{false, true} {
		var mu sync.Mutex
		notes := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			who := map[string]string{"Bearer A": "alice", "Bearer C": "carol"}[r.Header.Get("Authorization")]
			switch {
			case who == "":
				http.Redirect(w, r, "/login", http.StatusSeeOther)
			case r.Method == "GET" && r.URL.Path == "/w/1" && who == "alice":
				if r.Header.Get("Rsc") != "" {
					fmt.Fprintf(w, `0:["%d notes"]`, notes)
					return
				}
				fmt.Fprintf(w, "<!DOCTYPE html><h1>Plans of alice</h1><p>%d notes</p>", notes)
			case r.Method == "POST" && r.URL.Path == "/w/1":
				switch r.Header.Get("Next-Action") {
				case "rename":
					if who != "alice" {
						fmt.Fprint(w, `0:{"error":"You can't do that"}`)
						return
					}
					w.Header().Set("X-Action-Redirect", "/w/1?notice=renamed;push")
					fmt.Fprint(w, `0:{}`)
				case "note": // the flaw: anyone may add a note
					notes++
					fmt.Fprint(w, `0:{}`)
				}
			default:
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, "<!DOCTYPE html><p>not found</p>")
			}
		}))
		noSleep(t)
		u := srv.URL
		nav := map[string]string{"Authorization": "Bearer A", "Rsc": "1", "Next-Url": "/w", "Accept": "*/*"}
		if prefetch {
			nav["Next-Router-Prefetch"] = "1"
		}
		act := func(id string) map[string]string {
			return map[string]string{"Authorization": "Bearer A", "Next-Action": id}
		}
		har := writeHAR(t, []writeEntry{
			{method: "GET", url: u + "/w/1?_rsc=x1", headers: nav, status: 200, answer: `0:["0 notes"]`},
			{method: "POST", url: u + "/w/1", headers: act("rename"), mime: "text/plain", body: `["x"]`, status: 200, answer: "0:{}", answerHeaders: map[string]string{"X-Action-Redirect": "/w/1?notice=renamed;push"}},
			{method: "POST", url: u + "/w/1", headers: act("note"), mime: "text/plain", body: `["n"]`, status: 200, answer: "0:{}"},
		})
		tu := mustTarget(t, u+"/")
		ws, err := ParseWrites(har, tu)
		if err != nil {
			t.Fatal(err)
		}
		cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
		res, err := WriteCheck(context.Background(), sess(cfg), ws.Writes, Accounts{C: http.Header{"Authorization": {"Bearer C"}}}, "alice", 10, target.Local)
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]verdict{}
		for _, rp := range res.Replays {
			if rp.Who == AsC && rp.Action != "" { // not the DELETE tried on the page
				got[rp.Action] = rp.judge()
				if rp.Read == prefetch {
					t.Errorf("prefetch %v: %s read %v", prefetch, rp.Action, rp.Read)
				}
			}
		}
		want := map[string]verdict{"rename": vRefused, "note": vAccepted}
		if prefetch {
			want = map[string]verdict{"rename": vUndetermined, "note": vUndetermined}
		}
		if !maps.Equal(got, want) {
			t.Errorf("prefetch %v: verdicts %v, want %v", prefetch, got, want)
		}
		for _, w := range ws.Writes {
			if w.Action != "" && (w.PageReadHeader.Get("Rsc") != "" || w.PageReadHeader.Get("Next-Url") != "" || strings.Contains(w.PageRead, "_rsc")) {
				t.Errorf("prefetch %v: %s reads %s with the router's headers %v", prefetch, w.Action, w.PageRead, w.PageReadHeader)
			}
		}
	}
}

// TestWriteCheckObjectGone: A's recording deleted a file with a Server
// Action, and nothing can make it again (the upload's multipart body is
// not in a HAR file). A's page showed the file before the delete and no
// longer does, so no replay of the delete could show access: it is not
// sent, as any sender, and each is a gap with its finding's fingerprint
// (issue #119, Porchlet's file delete). While the file is still on the
// page, the replay is sent and A's unchanged read refuses C's.
func TestWriteCheckObjectGone(t *testing.T) {
	const fileID = "7f3e9a51-1b2c-4d5e-8f90-a1b2c3d4e5f6"
	for _, there := range []bool{false, true} {
		var mu sync.Mutex
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			who := map[string]string{"Bearer A": "alice", "Bearer C": "carol"}[r.Header.Get("Authorization")]
			switch {
			case who == "":
				http.Redirect(w, r, "/login", http.StatusSeeOther)
			case r.Method == "GET" && r.URL.Path == "/w/1" && who == "alice":
				files := `<li>design.pdf <input type="hidden" name="_1_file_id" value="0c1d2e3f-4a5b-4c6d-8e7f-001122334455"></li>`
				if there {
					files += `<li>scratch.txt <input type="hidden" name="_1_file_id" value="` + fileID + `"></li>`
				}
				fmt.Fprintf(w, "<!DOCTYPE html><h1>Files of alice</h1><ul>%s</ul>", files)
			case r.Method == "POST" && r.URL.Path == "/w/1" && r.Header.Get("Next-Action") == "del":
				fmt.Fprint(w, `0:{"error":"You can't do that"}`) // refused for everyone but A, who already deleted it
			default:
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, "<!DOCTYPE html><p>not found</p>")
			}
		}))
		noSleep(t)
		u := srv.URL
		a := map[string]string{"Authorization": "Bearer A"}
		body := "--XB\r\nContent-Disposition: form-data; name=\"_1_file_id\"\r\n\r\n" + fileID + "\r\n--XB--\r\n"
		har := writeHAR(t, []writeEntry{
			{method: "GET", url: u + "/w/1", headers: a, status: 200, answer: `<!DOCTYPE html><ul><li>scratch.txt <input type="hidden" name="_1_file_id" value="` + fileID + `"></li></ul>`},
			{method: "POST", url: u + "/w/1", headers: map[string]string{"Authorization": "Bearer A", "Next-Action": "del"}, mime: "multipart/form-data; boundary=XB", body: body,
				status: 200, answer: "0:{}", answerHeaders: map[string]string{"X-Action-Redirect": "/w/1?notice=file-deleted;push"}},
		})
		tu := mustTarget(t, u+"/")
		ws, err := ParseWrites(har, tu)
		if err != nil {
			t.Fatal(err)
		}
		cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
		res, err := WriteCheck(context.Background(), sess(cfg), ws.Writes, Accounts{C: http.Header{"Authorization": {"Bearer C"}}}, "alice", 10, target.Local)
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(ws.Writes[0].Shown, []string{fileID}) {
			t.Fatalf("there %v: shown %v", there, ws.Writes[0].Shown)
		}
		gone := 0
		var dels []WriteReplay // not the DELETE tried on the page
		for _, rp := range res.Replays {
			if rp.Action != "" {
				dels = append(dels, rp)
			}
		}
		for _, rp := range dels {
			if rp.Gone != (rp.NotSent != "") || rp.Gone == there {
				t.Errorf("there %v: %s gone %v, not sent %q", there, whoName(rp.Who), rp.Gone, rp.NotSent)
			}
			if rp.Gone {
				gone++
			}
			if there && rp.Who == AsC && rp.refutedBy() != report.RefutedByRead {
				t.Errorf("there: C's replay refuted by %q, verdict %v", rp.refutedBy(), rp.judge())
			}
		}
		var gaps []report.Gap
		for _, g := range res.Gaps(u) {
			if g.Cause == report.GapObjectGone {
				gaps = append(gaps, g)
			}
		}
		if len(gaps) != gone || !there && (gone != 2 || gaps[0].Path != "/w/1" || gaps[0].Fingerprint == "") {
			t.Errorf("there %v: %d gone, gaps %+v", there, gone, gaps)
		}
		for i, g := range gaps {
			if rp := dels[i]; g.Fingerprint != rp.fingerprint(u) {
				t.Errorf("gap %d fingerprint %s, want %s", i, g.Fingerprint, rp.fingerprint(u))
			}
		}
		if sum := res.WriteSummary(ws); there == strings.Contains(sum, "2 replay(s) not tested, because account A's page no longer shows the object they name") {
			t.Errorf("there %v: summary %s", there, sum)
		}
		for _, f := range WriteFindings(u, res) {
			if f.Variant != "" {
				t.Errorf("there %v: finding %+v", there, f)
			}
		}
	}
}

// TestShownOnlyFromPageReads: an ID counts as shown by A's page when an
// answer of the target at the page's path held it before the write: a page
// load, a navigation, a prefetch or a Server Action's answer, which renders
// the page (Porchlet's file list was only in its upload action's answer);
// not another origin's answer at that path, nor one after the write.
func TestShownOnlyFromPageReads(t *testing.T) {
	const id = "7f3e9a51-1b2c-4d5e-8f90-a1b2c3d4e5f6"
	u := "http://app.test"
	a := map[string]string{"Authorization": "Bearer A"}
	body := "--XB\r\nContent-Disposition: form-data; name=\"_1_file_id\"\r\n\r\n" + id + "\r\n--XB--\r\n"
	del := writeEntry{method: "POST", url: u + "/w/1", headers: map[string]string{"Authorization": "Bearer A", "Next-Action": "del"}, mime: "multipart/form-data; boundary=XB", body: body, status: 200, answer: "0:{}"}
	page := writeEntry{method: "GET", url: u + "/w/1", headers: a, status: 200, answer: `<!DOCTYPE html><ul><li>design.pdf</li></ul>`}
	for name, c := range map[string]struct {
		before []writeEntry
		shown  bool
	}{
		"page load":     {[]writeEntry{{method: "GET", url: u + "/w/1", headers: a, status: 200, answer: `<li>` + id + `</li>`}}, true},
		"navigation":    {[]writeEntry{page, {method: "GET", url: u + "/w/1?_rsc=x", headers: map[string]string{"Authorization": "Bearer A", "Rsc": "1"}, status: 200, answer: `1:["` + id + `"]`}}, true},
		"prefetch":      {[]writeEntry{page, {method: "GET", url: u + "/w/1?_rsc=x", headers: map[string]string{"Authorization": "Bearer A", "Rsc": "1", "Next-Router-Prefetch": "1"}, status: 200, answer: `1:["` + id + `"]`}}, true},
		"action answer": {[]writeEntry{page, {method: "POST", url: u + "/w/1", headers: map[string]string{"Authorization": "Bearer A", "Next-Action": "add"}, mime: "text/plain", body: "[]", status: 200, answer: `0:{"fileId":"` + id + `"}`}}, true},
		"other origin":  {[]writeEntry{page, {method: "GET", url: "http://cdn.test/w/1", status: 200, answer: `<li>` + id + `</li>`}}, false},
		"after":         {[]writeEntry{page}, false},
	} {
		entries := append(slices.Clone(c.before), del)
		if name == "after" {
			entries = append(entries, writeEntry{method: "GET", url: u + "/w/1", headers: a, status: 200, answer: `<li>` + id + `</li>`})
		}
		ws, err := ParseWrites(writeHAR(t, entries), mustTarget(t, u+"/"))
		if err != nil {
			t.Fatal(err)
		}
		var shown []string
		for _, w := range ws.Writes {
			if w.Action == "del" {
				shown = w.Shown
			}
		}
		if (len(shown) == 1) != c.shown {
			t.Errorf("%s: shown %v, want shown %v", name, shown, c.shown)
		}
	}
}

func TestTriedDeleteOnExtensionlessAvatarAndUnchangedRead(t *testing.T) {
	u := "http://app.test"
	rawHAR := []byte(`{"log":{"entries":[` +
		`{"request":{"method":"GET","url":"http://app.test/avatar/room/123456","headers":[{"name":"Authorization","value":"Bearer A"}]},"response":{"status":200,"headers":[{"name":"Content-Type","value":"image/svg+xml"}],"content":{"mimeType":"image/svg+xml","text":"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"}}},` +
		`{"request":{"method":"GET","url":"http://app.test/avatar/user/789012","headers":[{"name":"Authorization","value":"Bearer A"}]},"response":{"status":200,"content":{"text":"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"}}}` +
		`]}}`)
	ws, err := ParseWrites(rawHAR, mustTarget(t, u+"/"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ws.Writes) != 0 {
		t.Errorf("synthesized writes %+v for extensionless SVG/avatar routes, want 0", ws.Writes)
	}

	// Unrecorded Tried DELETE on a JSON object whose server ignores DELETE
	// with 200 while A's read shows the object unchanged must be refuted by read.
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		who := r.Header.Get("Authorization")
		if who == "" {
			http.Error(w, "log in", http.StatusUnauthorized)
			return
		}
		if who == "Bearer C" {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /api/items/42":
			fmt.Fprint(w, `{"id":42,"name":"alice-secret"}`)
		case "DELETE /api/items/42":
			fmt.Fprint(w, `{"ok":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	noSleep(t)
	cfg := egress.Config{Local: true, Target: mustTarget(t, srv.URL+"/"), Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	harJSON := []byte(`{"log":{"entries":[{"request":{"method":"GET","url":"` + srv.URL + `/api/items/42","headers":[{"name":"Authorization","value":"Bearer A"}]},"response":{"status":200,"content":{"mimeType":"application/json","text":"{\"id\":42,\"name\":\"alice-secret\"}"}}}]}}`)
	parsed, err := ParseWrites(harJSON, mustTarget(t, srv.URL+"/"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := WriteCheck(context.Background(), sess(cfg), parsed.Writes, Accounts{
		B: http.Header{"Authorization": {"Bearer B"}},
		C: http.Header{"Authorization": {"Bearer C"}},
	}, "alice", 10, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	if fs := WriteFindings(srv.URL, res); len(fs) != 0 {
		t.Errorf("got write findings %+v on unchanged Tried DELETE, want 0", fs)
	}
	for _, rp := range res.Replays {
		if rp.Method == http.MethodDelete && rp.Tried {
			switch rp.Who {
			case AsB:
				if rp.judge() != vRefused || rp.refutedBy() != report.RefutedByRead {
					t.Errorf("tried DELETE AsB: judge=%v refutedBy=%q, want vRefused / RefutedByRead", rp.judge(), rp.refutedBy())
				}
			case AsC, AsNoLogin:
				if rp.judge() != vRefused || rp.refutedBy() != "" {
					t.Errorf("tried DELETE %s: judge=%v refutedBy=%q, want vRefused / \"\" (normal HTTP negative)", rp.Who, rp.judge(), rp.refutedBy())
				}
			}
		}
	}
	fin := report.NewFinish(WriteID, Family, "siegekit", "test")
	RecordWriteCandidates(fin, srv.URL, res)
	fin.Ran(0)
	if got := fin.Done().RefutedCount(); got != 1 {
		t.Errorf("RefutedCount = %d, want 1 (only AsB 200 unchanged read, not 401/405)", got)
	}
}

func TestLockoutReasonAndHelpersFailClosed(t *testing.T) {
	// Invalid percent-escape in path and ';' query separator must still trigger lockout.
	for p, want := range map[string]string{
		"POST /api/password%ZZ":            "its path names password",
		"POST /api/keys?x=1;action=logout": "its query names logout",
		"POST /api/keys?bad=%ZZ&token=1":   "its query names token",
	} {
		m, path, _ := strings.Cut(p, " ")
		if got := lockoutReason(m, path); got != want {
			t.Errorf("lockoutReason(%q): got %q, want %q", p, got, want)
		}
	}

	// writeIDs keeps raw invalid escapes and parses ';' query pairs.
	ids := writeIDs(Write{Path: "/api/items/42%ZZ?other=99;itemId=77&bad=%ZZ"})
	for _, want := range []string{"42%ZZ", "99", "77"} {
		if !ids[want] {
			t.Errorf("writeIDs missing %q in %v", want, ids)
		}
	}

	// shownIDs ignores body IDs already present in query even with invalid escapes or ';'.
	har := make([]harWriteEntry, 1)
	har[0].Request.URL = "http://127.0.0.1:3000/page"
	har[0].Response.Status = 200
	har[0].Response.Content.Text = `{"itemId":"77","extraId":"88"}`
	shown := shownIDs(Write{
		Path:     "/page?id=77;bad=%ZZ",
		PageRead: "/page",
		Header:   http.Header{"Content-Type": {"application/json"}},
		Body:     []byte(`{"itemId":"77","extraId":"88"}`),
	}, mustTarget(t, "http://127.0.0.1:3000/"), har)
	if !slices.Equal(shown, []string{"88"}) {
		t.Errorf("shownIDs = %v, want [88]", shown)
	}

	// echoed handles invalid escapes and ';' in query/form.
	if !echoed("/alice/pub/issues/1", "/-/fetch-redirect?x=%ZZ;redirect=%2Falice%2Fpub%2Fissues%2F1", nil) {
		t.Error("echoed missed redirect after ';' and invalid escape")
	}

	// csrfValue handles invalid escapes in form-urlencoded body.
	if got := csrfValue(Write{Body: []byte("bad=%ZZ&csrf_token=tok123456")}); got != "tok123456" {
		t.Errorf("csrfValue = %q, want tok123456", got)
	}

	// plainCreate recognizes IDs in form-urlencoded body even when another pair has invalid escapes.
	if plainCreate(Write{
		Method: http.MethodPost,
		Path:   "/api/notes",
		Header: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
		Body:   []byte("bad=%ZZ&user_id=5"),
	}, "") {
		t.Error("plainCreate returned true despite user_id=5 alongside invalid escape")
	}
}
