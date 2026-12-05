package ratelimit

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
)

func TestParsePage(t *testing.T) {
	tu := mustTarget(t, "http://localhost:3000/")
	e, err := ParsePage(Code, "http://localhost:3000/rest/2fa/verify", `{"tmpToken":"t","totpToken":"{wrong}"}`, tu)
	if err != nil || e.Method != http.MethodPost || e.Page != Code || e.From != "--code-url" || e.ContentType() != "application/json" {
		t.Fatalf("%+v %v", e, err)
	}
	a, b := string(e.next()), string(e.next())
	if a == b || !strings.Contains(a, `"totpToken":"siegekit-wrong-`) || !strings.Contains(a, `"tmpToken":"t"`) || !json.Valid([]byte(a)) {
		t.Errorf("bodies %s %s", a, b)
	}
	s, err := ParsePage(SignUp, "http://localhost:3000/user/sign_up", "user_name={new}&email={new}%40example.com&password=p", tu)
	if err != nil || s.ContentType() != "application/x-www-form-urlencoded" {
		t.Fatalf("%+v %v", s, err)
	}
	v, err := url.ParseQuery(string(s.next()))
	if err != nil || !strings.HasPrefix(v.Get("user_name"), "siegekit-new-") || v.Get("email") != v.Get("user_name")+"@example.com" || v.Get("password") != "p" {
		t.Errorf("sign-up body %v %v", v, err)
	}
	// A reset may hold no placeholder: Gitea's sends only an address.
	if r, err := ParsePage(Reset, "http://localhost:3000/user/forgot_password", "email=a%40b.test", tu); err != nil || string(r.next()) != "email=a%40b.test" {
		t.Errorf("reset %v %v", r, err)
	}
	for _, c := range []struct {
		p         Page
		url, body string
		want      string
	}{
		{Reset, "http://localhost:3000/r", "", "--reset-url needs --reset-body"},
		{Code, "http://localhost:3000/c", `{"code":"123456"}`, "must contain {wrong}"},
		{SignUp, "http://localhost:3000/s", `{"email":"me@x.test"}`, "must contain {new}"},
		{Reset, "http://localhost:3000/r", `{"email":"{new}"}`, "not {new}"},
		{SignUp, "http://localhost:3000/s", `{"email":"{new}","x":"{wrong}"}`, "not {wrong}"},
		{Code, "http://localhost:3000/c", `{"code":{wrong}}`, "inside quotes"},
		{Code, "http://localhost:3000/c", "code={wrong}&x=%zz", "not valid JSON or a valid form body"},
		{Code, "http://evil.test/c", "code={wrong}", "not on the target's origin"},
		{Code, "http://localhost:3000//evil.test/", "code={wrong}", "single /"},
		{Reset, "http://localhost:3000/r", "a=" + strings.Repeat("x", maxBody), "longer than"},
	} {
		if _, err := ParsePage(c.p, c.url, c.body, tu); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("ParsePage(%s, %q, %.40q): %v, want %q", c.p, c.url, c.body, err, c.want)
		}
	}
}

// har builds a HAR file of POST requests: method, URL, MIME type, body.
func har(entries ...[4]string) []byte {
	type pd struct {
		MimeType string `json:"mimeType"`
		Text     string `json:"text"`
	}
	type req struct {
		Method   string `json:"method"`
		URL      string `json:"url"`
		PostData *pd    `json:"postData,omitempty"`
	}
	var es []map[string]any
	for _, e := range entries {
		r := req{Method: e[0], URL: e[1]}
		if e[3] != "" {
			r.PostData = &pd{e[2], e[3]}
		}
		es = append(es, map[string]any{"request": r})
	}
	b, _ := json.Marshal(map[string]any{"log": map[string]any{"entries": es}})
	return b
}

const jsonMIME, formMIME = "application/json", "application/x-www-form-urlencoded"

// TestPagesFromHAR uses the bodies of the Chromium recordings of
// 2026-11-22 (ADR 0055): Juice Shop v20.4.0 and Gitea 1.24.6.
func TestPagesFromHAR(t *testing.T) {
	js := mustTarget(t, "http://127.0.0.1:3000/")
	h, err := PagesFromHAR(har(
		[4]string{"POST", "http://127.0.0.1:3000/socket.io/?EIO=4&transport=polling&t=x&sid=y", "text/plain;charset=UTF-8", "40"},
		[4]string{"POST", "http://127.0.0.1:3000/api/Users/", jsonMIME, `{"email":"rec-a@siegekit.test","password":"Passw0rd!x1","passwordRepeat":"Passw0rd!x1","securityQuestion":{"id":1,"question":"Your eldest siblings middle name?"},"securityAnswer":"blue"}`},
		[4]string{"POST", "http://127.0.0.1:3000/api/SecurityAnswers/", jsonMIME, `{"UserId":26,"answer":"blue","SecurityQuestionId":1}`},
		[4]string{"POST", "http://127.0.0.1:3000/rest/user/reset-password", jsonMIME, `{"email":"rec-a@siegekit.test","answer":"blue","new":"Passw0rd!x2","repeat":"Passw0rd!x2"}`},
		[4]string{"POST", "http://127.0.0.1:3000/rest/user/login", jsonMIME, `{"email":"wurstbrot@juice-sh.op","password":"x"}`},
		[4]string{"POST", "http://127.0.0.1:3000/rest/2fa/verify", jsonMIME, `{"tmpToken":"eyJ.x.y","totpToken":"192503"}`},
		[4]string{"POST", "http://127.0.0.1:3000/rest/2fa/verify", jsonMIME, `{"tmpToken":"eyJ.x.y","totpToken":"192504"}`},
		[4]string{"POST", "http://other.test/rest/user/reset-password", jsonMIME, `{"email":"a@b.test"}`},
	), js, "a.har")
	if err != nil || len(h.Pages) != 3 || h.More[Code] != 1 || len(h.Unusable) != 0 {
		t.Fatalf("%+v %v", h, err)
	}
	reset := h.Pages[Reset]
	var m map[string]any
	if reset.URL != "http://127.0.0.1:3000/rest/user/reset-password" || reset.From != "a.har" || json.Unmarshal(reset.next(), &m) != nil {
		t.Fatalf("reset %+v", reset)
	}
	// The address stays; every other value is a new wrong guess, so the
	// recorded (right) answer and new password are never sent.
	if m["email"] != "rec-a@siegekit.test" || m["answer"] == "blue" || !strings.HasPrefix(m["answer"].(string), "siegekit-wrong-") || m["new"] == "Passw0rd!x2" || m["new"] != m["repeat"] {
		t.Errorf("reset body %v", m)
	}
	m = nil
	if json.Unmarshal(h.Pages[SignUp].next(), &m) != nil || !strings.HasPrefix(m["email"].(string), "siegekit-new-") || !strings.HasSuffix(m["email"].(string), "@example.com") ||
		m["password"] != "Passw0rd!x1" || m["securityAnswer"] != "blue" || m["securityQuestion"].(map[string]any)["id"] != 1.0 {
		t.Errorf("sign-up body %v", m)
	}
	m = nil
	if json.Unmarshal(h.Pages[Code].next(), &m) != nil || m["tmpToken"] != "eyJ.x.y" || !strings.HasPrefix(m["totpToken"].(string), "siegekit-wrong-") {
		t.Errorf("code body %v", m)
	}

	gt := mustTarget(t, "http://127.0.0.1:3001/")
	h, err = PagesFromHAR(har(
		[4]string{"POST", "http://127.0.0.1:3001/user/sign_up", formMIME, "_csrf=tok1&user_name=reca&email=reca%40siegekit.test&password=Passw0rd%21x1&retype=Passw0rd%21x1"},
		[4]string{"POST", "http://127.0.0.1:3001/user/forgot_password", formMIME, "_csrf=tok2&email=alice%40siegekit.test"},
		[4]string{"POST", "http://127.0.0.1:3001/user/login", formMIME, "_csrf=tok2&user_name=alice&password=Passw0rd%21x1"},
		[4]string{"POST", "http://127.0.0.1:3001/user/two_factor", formMIME, "_csrf=tok3&passcode=400031"},
	), gt, "g.har")
	if err != nil || len(h.Pages) != 3 {
		t.Fatalf("%+v %v", h, err)
	}
	if b := string(h.Pages[Reset].next()); b != "_csrf=tok2&email=alice%40siegekit.test" {
		t.Errorf("reset %s", b)
	}
	v, _ := url.ParseQuery(string(h.Pages[SignUp].next()))
	if v.Get("_csrf") != "tok1" || !strings.HasPrefix(v.Get("user_name"), "siegekit-new-") || v.Get("email") == "reca@siegekit.test" || v.Get("password") != "Passw0rd!x1" || v.Get("retype") != "Passw0rd!x1" {
		t.Errorf("sign-up %v", v)
	}
	v, _ = url.ParseQuery(string(h.Pages[Code].next()))
	if v.Get("_csrf") != "tok3" || !strings.HasPrefix(v.Get("passcode"), "siegekit-wrong-") {
		t.Errorf("code %v", v)
	}
}

func TestClassify(t *testing.T) {
	for _, c := range []struct {
		path, mime, body string
		want             Page
	}{
		// Writes of the gate's recordings (2026-11-22): none is a page.
		{"/rest/user/login", jsonMIME, `{"email":"a","password":"b"}`, ""},
		{"/api/BasketItems/", jsonMIME, `{"ProductId":1,"BasketId":"6","quantity":1}`, ""},
		{"/api/Addresss/", jsonMIME, `{"country":"X","zipCode":"1"}`, ""},
		{"/api/Cards/", jsonMIME, `{"fullName":"A","cardNum":1}`, ""},
		{"/rest/basket/7/checkout", jsonMIME, `{}`, ""},
		{"/alice/priv/issues/new", formMIME, "_csrf=t&title=x", ""},
		{"/-/fetch-redirect", formMIME, "_csrf=t", ""},
		// Pages that change the second factor or a password are not
		// these pages.
		{"/rest/2fa/setup", jsonMIME, `{"password":"p","setupToken":"s","initialToken":"1"}`, ""},
		{"/user/settings/security/two_factor/enroll", formMIME, "passcode=1", ""},
		{"/rest/2fa/disable", jsonMIME, `{"password":"p"}`, ""},
		{"/api/cart/reset", jsonMIME, `{"x":1}`, ""},
		{"/api/presets", jsonMIME, `{"x":1}`, ""},
		{"/user/settings/account", formMIME, "old_password=a&password=b&retype=b", ""},
		{"/api/users/me/password", jsonMIME, `{"password":"a","passwordRepeat":"a"}`, ""},
		// Pages.
		{"/rest/user/reset-password", jsonMIME, `{}`, Reset},
		{"/user/forgot_password", formMIME, "email=a", Reset},
		{"/wp-login.php?action=lostpassword", formMIME, "user_login=a", Reset},
		{"/api/auth/resetPassword", jsonMIME, `{}`, Reset},
		{"/user/recover_account", formMIME, "token=t&password=p", Reset},
		{"/user/sign_up", formMIME, "user_name=a", SignUp},
		{"/api/auth/signUp", jsonMIME, `{}`, SignUp},
		{"/register", formMIME, "u=a", SignUp},
		{"/api/Users/", jsonMIME, `{"email":"a","password":"b","passwordRepeat":"b"}`, SignUp},
		// Mattermost 12.0.2 (recorded 2026-11-22): a sign-up with no
		// repeat, and its login and lookalikes.
		{"/api/v4/users", jsonMIME, `{"email":"a@b.c","username":"a","password":"p"}`, SignUp},
		{"/api/v4/users/login", jsonMIME, `{"login_id":"a","password":"p"}`, ""},
		{"/api/v4/users/password/reset/send", jsonMIME, `{"email":"a@b.c"}`, Reset},
		{"/api/v4/users", jsonMIME, `{"username":"a"}`, ""},
		{"/api/v4/users/me/password", jsonMIME, `{"current_password":"a","new_password":"b"}`, ""},
		{"/api/v4/users?x=1", jsonMIME, `{"email":"a","password":"p","current_password":"c"}`, ""},
		{"/rest/2fa/verify", jsonMIME, `{"tmpToken":"t","totpToken":"1"}`, Code},
		{"/user/two_factor", formMIME, "passcode=1", Code},
		{"/api/mfa", jsonMIME, `{"otp":"1"}`, Code},
		{"/api/auth/verify", jsonMIME, `{"code":"123456"}`, Code},
		{"/api/auth/verify", jsonMIME, `{"email":"a"}`, ""},
	} {
		if got := classify(c.path, c.mime, c.body); got != c.want {
			t.Errorf("classify(%s, %s) = %q, want %q", c.path, c.body, got, c.want)
		}
	}
}

func TestPagesFromHARUnusable(t *testing.T) {
	tu := mustTarget(t, "http://localhost:3000/")
	h, err := PagesFromHAR(har(
		[4]string{"POST", "http://localhost:3000/api/mfa", jsonMIME, `{"factor":"x"}`},
		[4]string{"POST", "http://localhost:3000/register", jsonMIME, `{"password":"p"}`},
		[4]string{"POST", "http://localhost:3000/forgot", "multipart/form-data; boundary=x", "--x--"},
		[4]string{"POST", "http://localhost:3000/forgot", jsonMIME, `{"email":"{wrong}"}`},
		[4]string{"POST", "http://localhost:3000/2fa", jsonMIME, `[1]`},
	), tu, "a.har")
	if err != nil || len(h.Pages) != 0 {
		t.Fatalf("%+v %v", h, err)
	}
	for p, want := range map[Page]string{Code: "named like a code", SignUp: "user name or an email address", Reset: "not JSON or a form"} {
		if !strings.Contains(h.Unusable[p], want) {
			t.Errorf("%s: %q, want %q", p, h.Unusable[p], want)
		}
	}
	// A later usable page of the same kind is taken.
	h, _ = PagesFromHAR(har(
		[4]string{"POST", "http://localhost:3000/api/mfa", jsonMIME, `{"factor":"x"}`},
		[4]string{"POST", "http://localhost:3000/api/mfa/verify", jsonMIME, `{"code":123456}`},
	), tu, "a.har")
	if e := h.Pages[Code]; e == nil || h.Unusable[Code] != "" || !strings.Contains(string(e.next()), `"code":"siegekit-wrong-`) {
		t.Errorf("%+v", h)
	}
	if _, err := PagesFromHAR([]byte("{"), tu, "a.har"); err == nil {
		t.Error("broken HAR accepted")
	}
}

func TestLimitNumber(t *testing.T) {
	for _, c := range []struct {
		h    http.Header
		want int
	}{
		{http.Header{}, 0},
		{http.Header{"X-Ratelimit-Limit": {"100"}}, 100},
		{http.Header{"Ratelimit-Limit": {"5, 5;w=60"}}, 5},
		{http.Header{"Ratelimit-Limit": {"x"}, "X-Ratelimit-Limit": {"7"}}, 7},
		{http.Header{"X-Ratelimit-Limit": {"0"}}, 0},
		{http.Header{"Ratelimit": {"limit=100"}}, 0},
	} {
		if got := LimitNumber(c.h); got != c.want {
			t.Errorf("LimitNumber(%v) = %d, want %d", c.h, got, c.want)
		}
	}
}

func pageEndpoint(t *testing.T, p Page, body string) (*Endpoint, egress.Config) {
	_, cfg := testEndpoint(t, "")
	pe, err := ParsePage(p, "http://localhost:3000/page", body, cfg.Target)
	if err != nil {
		t.Fatal(err)
	}
	return pe, cfg
}

// next is the body of a request with new values, as Check makes them.
func (e *Endpoint) next() []byte { return e.bodyFor(wrongGuess(), newName()) }

// pageGET is the page's own answer to a GET in installPage: an API URL
// that has no page, so the guard sees the requests reach the app.
var pageGET = func() *egress.Answer {
	return &egress.Answer{Status: http.StatusMethodNotAllowed, Header: http.Header{}}
}

// installPage replaces send for a page: bodies differ on each request.
func installPage(t *testing.T, e *Endpoint, answer func(i int) *egress.Answer) *[]string {
	var f fake
	f.install(t, e, nil)
	var bodies []string
	send = func(ctx context.Context, cfg egress.Config, method, path string, h http.Header, body []byte, max int64) (*egress.Answer, error) {
		if method == http.MethodGet && path == e.Path && body == nil && (e.Page == Reset || e.Page == SignUp) {
			return pageGET(), nil // the guard's GET of the page (ADR 0069)
		}
		if ct := h.Get("Content-Type"); method != http.MethodPost || path != e.Path || ct != e.ContentType() {
			t.Errorf("sent %s %s %s", method, path, ct)
		}
		bodies = append(bodies, string(body))
		a := answer(len(bodies) - 1)
		if a.Header == nil {
			a.Header = http.Header{}
		}
		return a, nil
	}
	return &bodies
}

func TestCheckPage(t *testing.T) {
	// A reset or code page answers a wrong guess with 401: a valid
	// baseline there, not "behind a login".
	for _, p := range []Page{Reset, Code} {
		e, cfg := pageEndpoint(t, p, `{"email":"me@x.test","answer":"{wrong}"}`)
		bodies := installPage(t, e, func(int) *egress.Answer { return answer(401, nil) })
		r, err := Check(context.Background(), sess(t, cfg), e, 5)
		if err != nil || r.Limited || r.Requests != 5 || r.Baseline != 401 || r.Accepted != 0 || r.Changed != 0 {
			t.Fatalf("%s: %+v %v", p, r, err)
		}
		seen := map[string]bool{}
		for _, b := range *bodies {
			if seen[b] || !strings.Contains(b, `"answer":"siegekit-wrong-`) {
				t.Errorf("%s: body %s", p, b)
			}
			seen[b] = true
		}
	}
	// A refused reset (403 from a CSRF check, as Django 5.2.8's reset
	// gives a post without its token, measured) differs from the page's
	// GET but shows nothing reached the app: no finding (ADR 0069).
	e, cfg := pageEndpoint(t, Reset, `{"email":"me@x.test"}`)
	installPage(t, e, func(int) *egress.Answer { return answer(403, nil) })
	r, err := Check(context.Background(), sess(t, cfg), e, 20)
	if err != nil || r.Reached != "" || r.Requests != 20 || len(Findings(e, r, 20)) != 0 || !strings.Contains(r.Summary(20), "cannot tell that its requests reached the app's password-reset code") {
		t.Errorf("refused reset: %+v %v %q", r, err, r.Summary(20))
	}
	// A sign-up that is refused made no account: the check fails.
	e, cfg = pageEndpoint(t, SignUp, `{"email":"{new}@x.test"}`)
	installPage(t, e, func(int) *egress.Answer { return answer(400, nil) })
	if _, err := Check(context.Background(), sess(t, cfg), e, 5); err == nil || !strings.Contains(err.Error(), "the sign-up answered 400, so it made no account") {
		t.Errorf("sign-up 400: %v", err)
	}
	installPage(t, e, func(int) *egress.Answer { return answer(401, nil) })
	if _, err := Check(context.Background(), sess(t, cfg), e, 5); err == nil || !strings.Contains(err.Error(), "needs a login") {
		t.Errorf("sign-up 401: %v", err)
	}
	// Accepted sign-ups are counted; a later change of status is not
	// reported as "not limited".
	installPage(t, e, func(i int) *egress.Answer {
		if i >= 3 {
			return answer(400, nil)
		}
		return answer(201, nil)
	})
	r, err = Check(context.Background(), sess(t, cfg), e, 5)
	if err != nil || r.Limited || r.Accepted != 3 || r.Changed != 2 || len(Findings(e, r, 5)) != 0 || !strings.Contains(r.Summary(5), "2 answered a status other than the first answer's 201") {
		t.Errorf("changed: %+v %v %q", r, err, r.Summary(5))
	}
	// The same holds for --rate-limit-url.
	g, gcfg := testEndpoint(t, "")
	var f fake
	f.install(t, g, func(i int) (*egress.Answer, error) {
		if i == 2 {
			return answer(400, nil), nil
		}
		return answer(200, nil), nil
	})
	if r, err := Check(context.Background(), sess(t, gcfg), g, 3); err != nil || r.Changed != 1 || len(Findings(g, r, 3)) != 0 {
		t.Errorf("rate-limit changed: %+v %v", r, err)
	}
	// A limit said in words with the same status (Ory Kratos 1.3.1's
	// SMS code page, measured 2026-11-23) is a limit; words the first
	// answer already had are not.
	c, ccfg := pageEndpoint(t, Code, `{"code":"{wrong}"}`)
	installPage(t, c, func(i int) *egress.Answer {
		a := answer(400, nil)
		a.Body = []byte(`{"text":"The login code is invalid. Too many people use this app."}`)
		if i >= 5 {
			a.Body = []byte(`{"text":"The request was submitted too often. Please request another code."}`)
		}
		return a
	})
	r, err = Check(context.Background(), sess(t, ccfg), c, 20)
	if err != nil || !r.Limited || r.Requests != 6 || r.Signal != `the answer has the limit word "too often"` || len(Findings(c, r, 20)) != 0 {
		t.Errorf("words: %+v %v", r, err)
	}
	// A header's limit number is kept.
	installPage(t, c, func(int) *egress.Answer { return answer(401, http.Header{"X-Ratelimit-Limit": {"100"}}) })
	r, err = Check(context.Background(), sess(t, ccfg), c, 5)
	if err != nil || !r.Limited || r.Limit != 100 || r.Requests != 1 || !strings.HasSuffix(r.Summary(5), "(limit 100)") {
		t.Errorf("limit number: %+v %v", r, err)
	}
}

func TestPageFindings(t *testing.T) {
	tu := mustTarget(t, "http://localhost:3000/")
	mk := func(p Page) *Endpoint {
		body := map[Page]string{Reset: "email=a%40b.test", SignUp: "u={new}", Code: "c={wrong}"}[p]
		e, err := ParsePage(p, "http://localhost:3000/p?x=1", body, tu)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	reached := "an answer (answered 200) differed from the page's own answer to a GET (answered 405)"
	notLimited := Result{Requests: 20, Baseline: 200, Accepted: 20, Reached: reached}
	for _, c := range []struct {
		p    Page
		r    Result
		rule string
		sev  findings.Severity
		cwe  string
		text string
	}{
		{Reset, notLimited, "reset-not-limited", findings.Low, "CWE-799", "The answers do not show whether the app sent an email"},
		{SignUp, notLimited, "signup-not-limited", findings.Low, "CWE-799", "SiegeKit knows they reached the app: " + reached + ". Up to 20 accounts may have been made, named siegekit-new-"},
		{Code, Result{Requests: 20, Baseline: 401}, "code-not-limited", findings.Medium, "CWE-307", "20 wrong codes"},
		// Juice Shop (measured 2026-11-23): 100 per 300 s is 28,800 a day.
		{Code, Result{Requests: 1, Limited: true, Signal: "answered with a X-Ratelimit-Limit header, already at the first request", Limit: 100, Window: 300 * time.Second}, "code-limit-high", findings.Low, "CWE-307", "allows 100 requests per 5m0s, so an attacker who has the password can make about 28800 wrong guesses a day"},
		{Code, Result{Requests: 1, Limited: true, Signal: "x, already at the first request", Limit: 100, Window: 300 * time.Second}, "code-limit-high", findings.Low, "CWE-307", "about a 2.8% chance a day and 58% in 30 days"},
		// 50 per window, the gap of a per-window threshold of 100.
		{Code, Result{Requests: 1, Limited: true, Signal: "x", Limit: 50, Window: 300 * time.Second}, "code-limit-high", findings.Low, "CWE-307", "about 14400 wrong guesses a day"},
		// No window: only more than 100 in one window.
		{Code, Result{Requests: 1, Limited: true, Signal: "x", Limit: 101}, "code-limit-high", findings.Low, "CWE-307", "more than the 100 that NIST SP 800-63B-4"},
		// 5 wrong codes, then a 60 s wait: 7,200 a day.
		{Code, Result{Requests: 6, Limited: true, Signal: "answered 429", Window: time.Minute}, "code-limit-high", findings.Low, "CWE-307", "it answered 5 wrong codes before it answered 429 per 1m0s"},
	} {
		fs := Findings(mk(c.p), c.r, 20)
		if len(fs) != 1 || fs[0].RuleID != c.rule || fs[0].Severity != c.sev || fs[0].CWEs[0] != c.cwe || fs[0].Location.URI != "http://localhost:3000/p" ||
			fs[0].Sources[0].Plugin != c.p.ID() || fs[0].Fingerprint == "" || !strings.Contains(fs[0].Message, c.text) {
			t.Errorf("%s %+v: %+v", c.p, c.r, fs)
		}
	}
	// The "not limited" findings say only what 20 requests show, and fewer
	// give none (ADR 0062 item 7, issue #79).
	for _, c := range []struct {
		p            Page
		r            Result
		title, claim string
	}{
		{Reset, notLimited, "No limit seen in 20 password-reset requests", "at least 20 reset messages"},
		{SignUp, notLimited, "No limit seen in 20 sign-ups", "at least 20 accounts in a row"},
		{Code, Result{Requests: 20, Baseline: 401}, "No limit seen in 20 wrong verification codes", "at least 20 guesses at the second factor"},
	} {
		fs := Findings(mk(c.p), c.r, 20)
		if len(fs) != 1 || fs[0].Title != c.title || !strings.Contains(fs[0].Message, c.claim) || strings.Contains(fs[0].Message, "keep guessing") || strings.Contains(fs[0].Message, "in bulk") {
			t.Errorf("%s: %+v", c.p, fs)
		}
		few := c.r
		few.Requests, few.Accepted = 5, min(few.Accepted, 5)
		if fs := Findings(mk(c.p), few, 5); fs != nil {
			t.Errorf("%s, 5 requests: %+v", c.p, fs)
		}
	}
	for _, c := range []struct {
		p Page
		r Result
	}{
		{Code, Result{Requests: 3, Limited: true, Signal: "answered 429"}},
		{Code, Result{Requests: 16, Limited: true, Signal: "answered 429"}},
		{Code, Result{Requests: 1, Limited: true, Signal: "x", Limit: 100}},
		// 5 wrong codes per code, no window (Ory Kratos): no finding.
		{Code, Result{Requests: 6, Limited: true, Signal: `the answer says "too often"`}},
		// 100 a day is NIST's bound, not above it.
		{Code, Result{Requests: 1, Limited: true, Signal: "x", Limit: 100, Window: 24 * time.Hour}},
		{Code, Result{Requests: 1, Limited: true, Signal: "answered 429, already at the first request"}},
		{Reset, Result{Requests: 1, Limited: true, Limit: 100}},
		{Reset, Result{Requests: 19, Baseline: 200}},
		{SignUp, Result{Requests: 20, Baseline: 201, Changed: 1}},
	} {
		if fs := Findings(mk(c.p), c.r, 20); len(fs) != 0 {
			t.Errorf("%s %+v: %+v", c.p, c.r, fs)
		}
	}
}

// FuzzPagesFromHAR: any recorded body gives a page whose filled-in bodies
// are valid JSON or forms, that never carry the recorded value of a field
// SiegeKit fills in, and with no placeholder left.
func FuzzPagesFromHAR(f *testing.F) {
	for _, s := range [][2]string{
		{"/rest/user/reset-password", `{"email":"a@b.test","answer":"blue","new":"x"}`},
		{"/user/forgot_password", "_csrf=t&email=a%40b.test"},
		{"/user/sign_up", "user_name=a&email=a%40b.test&password=p"},
		{"/api/Users/", `{"email":"a@b.test","password":"p","passwordRepeat":"p"}`},
		{"/rest/2fa/verify", `{"tmpToken":"t","totpToken":123456}`},
		{"/user/two_factor", "passcode=1&x=%7Bwrong%7D"},
	} {
		f.Add(s[0], s[1])
	}
	tu := mustTarget(f, "http://localhost:3000/")
	f.Fuzz(func(t *testing.T, path, body string) {
		mime := formMIME
		if startsJSON(body) {
			mime = jsonMIME
		}
		h, err := PagesFromHAR(har([4]string{"POST", "http://localhost:3000" + path, mime, body}), tu, "a.har")
		if err != nil {
			return
		}
		for p, e := range h.Pages {
			b := string(e.next())
			if strings.Contains(b, wrongPH) || strings.Contains(b, newPH) {
				t.Fatalf("%s: placeholder left in %q", p, b)
			}
			if e.json && !json.Valid([]byte(b)) {
				t.Fatalf("%s: invalid JSON %q from %q", p, b, body)
			}
			if !e.json {
				if _, err := url.ParseQuery(b); err != nil {
					t.Fatalf("%s: invalid form %q from %q: %v", p, b, body, err)
				}
			}
			// A code page never sends the recorded body: its code is
			// always replaced.
			if p == Code && b == body {
				t.Fatalf("code sent as recorded: %q", b)
			}
		}
	})
}

func TestWindow(t *testing.T) {
	now := time.Date(2026, 11, 23, 2, 10, 13, 0, time.UTC)
	for _, c := range []struct {
		h    http.Header
		want time.Duration
	}{
		// Juice Shop v20.4.0's 2FA page, measured 2026-11-23.
		{http.Header{"X-Ratelimit-Limit": {"100"}, "X-Ratelimit-Reset": {"1795400114"}, "Date": {"Mon, 23 Nov 2026 02:10:13 GMT"}}, 301 * time.Second},
		{http.Header{"X-Ratelimit-Reset": {"1795400114"}}, 301 * time.Second}, // from now
		{http.Header{"X-Ratelimit-Reset": {"60"}}, time.Minute},
		{http.Header{"Ratelimit-Policy": {"100;w=300"}, "Ratelimit-Reset": {"12"}}, 5 * time.Minute},
		{http.Header{"Ratelimit-Reset": {"12"}}, 12 * time.Second},
		{http.Header{"Ratelimit": {"limit=100, remaining=0, reset=50"}}, 50 * time.Second},
		{http.Header{"Retry-After": {"120"}}, 2 * time.Minute},
		{http.Header{"Retry-After": {"Mon, 23 Nov 2026 02:11:13 GMT"}}, time.Minute},
		{http.Header{"X-Ratelimit-Limit": {"100"}}, 0},
		{http.Header{"Retry-After": {"soon"}}, 0},
		{http.Header{"X-Ratelimit-Reset": {"1000000001"}}, 0}, // in the past
		{http.Header{"Ratelimit-Reset": {"-5"}}, 0},
	} {
		if got := Window(c.h, now); got != c.want {
			t.Errorf("Window(%v) = %s, want %s", c.h, got, c.want)
		}
	}
}

// TestMailCount covers the mail-catcher count (ADR 0056): the addresses
// a check sent, and what a count makes of a reset that answers the same
// each time (design Q2 B).
func TestMailCount(t *testing.T) {
	// The addresses sent: the reset's one address once, each sign-up's
	// new one; none from a code page or --rate-limit-url.
	e, cfg := pageEndpoint(t, Reset, "email=Tester%40shop.test&answer={wrong}")
	installPage(t, e, func(int) *egress.Answer { return answer(200, nil) })
	r, err := Check(context.Background(), sess(t, cfg), e, 5)
	if err != nil || !slices.Equal(r.To, []string{"tester@shop.test"}) {
		t.Errorf("reset: %q %v", r.To, err)
	}
	e, cfg = pageEndpoint(t, SignUp, `{"email":"{new}@example.com"}`)
	installPage(t, e, func(int) *egress.Answer { return answer(201, nil) })
	r, err = Check(context.Background(), sess(t, cfg), e, 5)
	if err != nil || len(r.To) != 5 || !strings.HasPrefix(r.To[0], "siegekit-new-") || r.To[0] == r.To[1] {
		t.Errorf("sign-up: %q %v", r.To, err)
	}
	e, cfg = pageEndpoint(t, Code, `{"email":"me@x.test","code":"{wrong}"}`)
	installPage(t, e, func(int) *egress.Answer { return answer(401, nil) })
	if r, err = Check(context.Background(), sess(t, cfg), e, 5); err != nil || r.To != nil {
		t.Errorf("code: %q %v", r.To, err)
	}

	tu := mustTarget(t, "http://localhost:3000/")
	reset, err := ParsePage(Reset, "http://localhost:3000/forgot", "email=tester%40shop.test", tu)
	if err != nil {
		t.Fatal(err)
	}
	const catcher = "http://127.0.0.1:8025/"
	same := Result{Requests: 20, Baseline: 200, Accepted: 20, To: []string{"tester@shop.test"}, page: Reset, Reached: "an answer (answered 200) differed from the page's own answer to a GET (answered 405)"}
	with := func(m Mail) Result { r := same; m.Catcher = catcher; r.Mail = &m; return r }
	unreached := func(r Result) Result { r.Reached = ""; return r }
	for _, c := range []struct {
		name    string
		r       Result
		limited bool
		finding string // a text of the finding's message, "" for none
		summary string
	}{
		// Gitea 1.24.6: 1 email for 20 resets (measured).
		{"one email", with(Mail{Emails: 1, Settled: true}), true, "",
			"no 429, 503 or rate-limit header in 20 requests, all answered 200, but only 1 email arrived at the mail catcher http://127.0.0.1:8025/ to the addresses sent for the 20 requests answered below 400: the app limits these emails"},
		{"19 emails", with(Mail{Emails: 19, Settled: true}), true, "", "but only 19 emails arrived"},
		// Mattermost 12.0.2: 20 emails for 20 resets (measured).
		{"every email", with(Mail{Emails: 20, Settled: true}), false, "The app sent an email for each: 20 emails arrived at the mail catcher",
			"no limit seen in 20 requests, all answered 200 with no rate-limit header; 20 emails arrived at the mail catcher http://127.0.0.1:8025/ to the addresses sent for 20 requests answered below 400"},
		{"more emails", with(Mail{Emails: 23, Settled: true}), false, "The app sent an email for each", "23 emails arrived"},
		// No email: the app may not send there, so the answers decide.
		{"none", with(Mail{Settled: true}), false, "the mail catcher did not settle it: no email arrived", "no email arrived at the mail catcher"},
		// Still arriving at the end of the wait: not limited by a count
		// that may be short.
		{"arriving", with(Mail{Emails: 7}), false, "7 emails had arrived at the mail catcher", "when SiegeKit stopped waiting after 30s, and more were still arriving"},
		{"any address", with(Mail{Emails: 1, Settled: true, Any: true}), true, "", "to any address (the requests held none)"},
		// No catcher: as PR 1, pointing at the flag.
		{"no catcher", same, false, "Give --mail-catcher with a local Mailpit", "no limit seen in 20 requests, all answered 200"},
		// Guard G1 (ADR 0069): answers like the page's own GET and no
		// email give no finding; an email that arrived shows the
		// requests reached the app, even while more arrive.
		{"none, answers like the page", unreached(with(Mail{Settled: true})), false, "",
			"no email arrived at the mail catcher http://127.0.0.1:8025/ to the addresses sent: the app sent none for these requests, or does not send its mail there; no answer below 400 differed from the page's own answer to a GET in status, redirect or a new cookie, so SiegeKit cannot tell that its requests reached the app's password-reset code: not reported. A form that only a browser can send (a Next.js Server Action, a CSRF token) needs --reset-page"},
		{"no catcher, answers like the page", unreached(same), false, "", "not reported. Give --mail-catcher to count the emails. A form that only a browser can send"},
		{"arriving, answers like the page", unreached(with(Mail{Emails: 7})), false, "SiegeKit knows they reached the app: emails arrived for them at the mail catcher.", "more were still arriving"},
	} {
		fs := Findings(reset, c.r, 20)
		if c.r.MailLimited() != c.limited || (c.finding == "") != (len(fs) == 0) ||
			len(fs) == 1 && (fs[0].RuleID != "reset-not-limited" || !strings.Contains(fs[0].Message, c.finding)) ||
			!strings.Contains(c.r.Summary(20), c.summary) {
			t.Errorf("%s: limited %v, %+v, %q", c.name, c.r.MailLimited(), fs, c.r.Summary(20))
		}
	}
	// A limit in the answers stays the limit; the count is added.
	lim := with(Mail{Settled: true})
	lim.Requests, lim.Limited, lim.Signal, lim.Accepted = 1, true, "answered 429", 0
	if lim.MailLimited() || len(Findings(reset, lim, 20)) != 0 || !strings.HasPrefix(lim.Summary(20), "limit seen after 1 of 20 requests: answered 429; no email arrived") {
		t.Errorf("answers limited: %q", lim.Summary(20))
	}
	// A sign-up's count is reported and changes nothing else.
	su, _ := ParsePage(SignUp, "http://localhost:3000/join", "u={new}", tu)
	sr := with(Mail{Emails: 20, Settled: true})
	if fs := Findings(su, sr, 20); len(fs) != 1 || fs[0].RuleID != "signup-not-limited" || !strings.Contains(sr.Summary(20), "; 20 emails arrived") {
		t.Errorf("sign-up: %+v %q", fs, sr.Summary(20))
	}
	sr.Mail.Emails = 1
	if fs := Findings(su, sr, 20); len(fs) != 1 {
		t.Errorf("sign-up with 1 email: %+v", fs)
	}
}
