package urlcheck

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/mailcatcher"
	"github.com/Gobbuwu/SiegeKit/internal/ratelimit"
	"github.com/Gobbuwu/SiegeKit/internal/report"
)

// mailbox is a Mailpit stand-in with v1.27.11's answers (see
// internal/mailcatcher's testdata): its version, and messages newest first.
type mailbox struct {
	mu   sync.Mutex
	to   []string // newest first
	gets []string
}

func (m *mailbox) add(to string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.to = append([]string{to}, m.to...)
}

func (m *mailbox) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gets = append(m.gets, r.Method+" "+r.URL.Path)
	switch r.URL.Path {
	case "/api/v1/info":
		fmt.Fprintf(w, `{"Version":"v1.27.11","Messages":%d}`, len(m.to))
	case "/api/v1/messages":
		var start, limit int
		fmt.Sscan(r.URL.Query().Get("start"), &start)
		fmt.Sscan(r.URL.Query().Get("limit"), &limit)
		msgs := []map[string]any{}
		for i := start; i < min(start+limit, len(m.to)); i++ {
			msgs = append(msgs, map[string]any{"ID": fmt.Sprintf("m%d", len(m.to)-i), "To": []map[string]string{{"Address": m.to[i]}}})
		}
		json.NewEncoder(w).Encode(map[string]any{"total": len(m.to), "messages": msgs})
	default:
		http.NotFound(w, r)
	}
}

// TestMailCatcher: the reset and sign-up checks count the emails at the
// mail catcher (ADR 0056).
func TestMailCatcher(t *testing.T) {
	oq, om, op := mailcatcher.Quiet, mailcatcher.Max, mailcatcher.Poll
	mailcatcher.Quiet, mailcatcher.Max, mailcatcher.Poll = 300*time.Millisecond, 2*time.Second, 50*time.Millisecond
	t.Cleanup(func() { mailcatcher.Quiet, mailcatcher.Max, mailcatcher.Poll = oq, om, op })

	// Gitea's case (1 email for 20 resets) and Mattermost's sign-up (an
	// email to each new address); the code page is not counted.
	box := &mailbox{}
	box.add("earlier@shop.test")
	srv := httptest.NewServer(box)
	defer srv.Close()
	var pages []ratelimit.Page
	check := func(_ context.Context, _ *egress.Session, e *ratelimit.Endpoint, n int) (ratelimit.Result, error) {
		pages = append(pages, e.Page)
		r := ratelimit.Result{Requests: n, Baseline: 200, Accepted: n}
		switch e.Page {
		case ratelimit.Reset:
			r.To = []string{"tester@shop.test"}
			go func() { time.Sleep(100 * time.Millisecond); box.add("tester@shop.test") }()
		case ratelimit.SignUp:
			for i := range n {
				a := fmt.Sprintf("siegekit-new-%d@example.com", i)
				r.To = append(r.To, a)
				box.add(a)
			}
			box.add("someone-else@shop.test") // not counted
		case ratelimit.Code:
			r.Baseline, r.Accepted = 401, 0
		}
		return r, nil
	}
	withCatcher := func(in Inputs, u string) Inputs {
		in.CatcherURL = mustURL(t, u)
		return in
	}
	o := run(t, newScan(t, withCatcher(pageInputs(t), srv.URL+"/"), Deps{RateLimitCheck: check, OpenCatcher: mailcatcher.Open}, pageIDs...))
	if o.err != nil || !slices.Equal(pages, ratelimit.Pages) {
		t.Fatalf("%v, %v\n%s", o.err, pages, o.out)
	}
	catcher := srv.URL + "/ (Mailpit v1.27.11)"
	if strings.Count(o.out, "then counts the emails that arrive at "+catcher+", waiting up to 2s") != 2 {
		t.Errorf("plan:\n%s", o.out)
	}
	reset, signup, codep := o.get(t, "reset-limit"), o.get(t, "signup-limit"), o.get(t, "code-limit")
	if reset.Input() != "POST http://localhost:3000/rest/user/reset-password (from --reset-url); emails counted at "+catcher || reset.Findings() != 0 ||
		reset.Result() != "no 429, 503 or rate-limit header in 20 requests, all answered 200, but only 1 email arrived at the mail catcher "+srv.URL+"/ to the addresses sent for the 20 requests answered below 400: the app limits these emails" {
		t.Errorf("reset %+v", reset)
	}
	if signup.Findings() != 1 || !strings.Contains(signup.Result(), "; 20 emails arrived at the mail catcher "+srv.URL+"/ to the addresses sent for 20 requests answered below 400; 20 answered below 400, so up to 20 accounts may have been made") {
		t.Errorf("sign-up %+v", signup)
	}
	if strings.Contains(codep.Input(), "emails counted") || strings.Contains(codep.Result(), "mail catcher") {
		t.Errorf("code %+v", codep)
	}
	for _, g := range box.gets {
		if !strings.HasPrefix(g, "GET /api/v1/") {
			t.Errorf("sent %s to the mail catcher", g)
		}
	}

	// Something else at that address: the reset and sign-up checks fail
	// before sending anything, with code-limit selected or not (PR #114's
	// bug); the code page still runs.
	other := httptest.NewServer(http.NotFoundHandler())
	defer other.Close()
	for _, ids := range [][]string{pageIDs, {"reset-limit", "signup-limit"}} {
		pages = nil
		o = run(t, newScan(t, withCatcher(pageInputs(t), other.URL+"/"), Deps{RateLimitCheck: check, OpenCatcher: mailcatcher.Open}, ids...))
		want := []ratelimit.Page(nil)
		if len(ids) == 3 {
			want = []ratelimit.Page{ratelimit.Code}
		}
		if !slices.Equal(pages, want) {
			t.Errorf("not Mailpit %v: sent %v\n%s", ids, pages, o.out)
		}
		for _, id := range []string{"reset-limit", "signup-limit"} {
			if p := o.get(t, id); p.Status() != report.Failed || !strings.Contains(p.Reason(), "the mail catcher answered 404 to GET /api/v1/info") || !strings.Contains(p.Reason(), "no request was sent to the") {
				t.Errorf("%v %s %+v", ids, id, p)
			}
		}
	}

	// No reset or sign-up check runs: the catcher is not asked anything.
	box.gets = nil
	in := withCatcher(pageInputs(t), srv.URL+"/")
	delete(in.Pages, ratelimit.Reset)
	o = run(t, newScan(t, in, Deps{RateLimitCheck: check, OpenCatcher: mailcatcher.Open}, "code-limit", "reset-limit"))
	if len(box.gets) != 0 {
		t.Errorf("unused: %v\n%s", box.gets, o.out)
	}
}
