package ratelimit

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/target"
	"github.com/Gobbuwu/SiegeKit/internal/webform"
)

// A reset or sign-up page whose form only a browser can send (a Next.js
// Server Action, a CSRF token) is given as the page itself (ADR 0069):
// before each request SiegeKit reads the page and sends its form, as the
// login checks do with --login-page (ADR 0062).

// PageFlag is the page's page flag, such as --signup-page or --code-page
// (ADR 0069, ADR 0105).
func (p Page) PageFlag() string { return "--" + string(p) + "-page" }

// ParsePageForm checks a page's --<page>-page and --<page>-body values
// (ADR 0069, ADR 0105). The page must be on the target's origin and may have a
// query. The body names the form's fields as a form body, such as
// "email={new}@example.com&password=...", with the placeholders of
// ParsePage in values only: SiegeKit fills them in and sends the page's
// form with its other fields as the page has them.
func ParsePageForm(p Page, rawPage, body string, t *target.URL) (*Endpoint, error) {
	flag, bodyFlag := p.PageFlag(), "--"+string(p)+"-body"
	u, query, err := target.OnOrigin(t, rawPage, flag, true)
	if err != nil {
		return nil, err
	}
	if err := checkTemplate(p, flag, body); err != nil {
		return nil, err
	}
	if startsJSON(body) {
		ex := "email=you%40example.com"
		switch p {
		case SignUp:
			ex = "email={new}%40example.com&password=..."
		case Code:
			ex = "code={wrong}"
		}
		return nil, fmt.Errorf("with %s, %s names the form's fields as a form body, such as '%s'", flag, bodyFlag, ex)
	}
	e := &Endpoint{URL: u.String(), Path: u.Path, Method: http.MethodPost, Page: p, From: flag, Form: true, body: []byte(body), target: t}
	if query != "" {
		e.URL += "?" + query
		e.Path += "?" + query
	}
	if e.pageURL, err = url.Parse(e.URL); err != nil {
		return nil, fmt.Errorf("%s: %v", flag, err)
	}
	if e.fields, err = webform.ParseFields(body, bodyFlag, wrongPH, newPH); err != nil {
		return nil, err
	}
	return e, nil
}

// shot is what one request of a reset, sign-up or code check got.
type shot struct {
	page    *egress.Answer // a form's page, read first; nil for a body sent as is
	words   []string       // the page's limit words
	formErr error          // why the page's form could not be sent
	form    *webform.Submission
	a       *egress.Answer // the answer; nil when the form was not sent
	// next is the page a reset's or sign-up's 301, 302 or 303 named, read
	// as a browser does, and nextWords its limit words (ADR 0069); nil
	// when the answer was not such a redirect.
	next      *egress.Answer
	nextWords []string
	// tooLarge holds the paths whose answer was over MaxAnswer: usable
	// for its status, its text not read (ADR 0087).
	tooLarge []string
}

// withSession clones base, adds non-Cookie headers from session, and merges
// session's Cookie header with extraCookie (with extraCookie taking precedence
// on duplicate names).
func withSession(base, session http.Header, extraCookie string) (http.Header, string) {
	h := base.Clone()
	if h == nil {
		h = http.Header{}
	}
	var sessCookie string
	for k, vs := range session {
		if http.CanonicalHeaderKey(k) == "Cookie" {
			sessCookie = strings.Join(vs, "; ")
			continue
		}
		h[k] = slices.Clone(vs)
	}
	sent := webform.MergeCookies(sessCookie, extraCookie)
	if sent != "" {
		h.Set("Cookie", sent)
	}
	return h, sent
}

// try sends one request with wrong and name as the values of {wrong} and
// {new}. With a page flag it first reads the page (with e.Session if set),
// then sends its form with the merged cookies and the target's Origin, as a
// browser with no JavaScript does. A page check's 301/302/303 redirect is
// followed once (except a code-page login wall). An answer longer than
// MaxAnswer is still a usable try (usable).
func (e *Endpoint) try(ctx context.Context, sess *egress.Session, wrong, name string) (*shot, error) {
	s := &shot{}
	method, path, h, body, from, sent := e.Method, e.Path, http.Header{}, e.bodyFor(wrong, name), e.URL, ""
	if ct := e.ContentType(); ct != "" {
		h.Set("Content-Type", ct)
	}
	h, sent = withSession(h, e.Session, "")
	if e.Form {
		gh, _ := withSession(http.Header{"Accept": {webform.HTMLAccept}}, e.Session, "")
		pa, _, err := sess.Send(ctx, http.MethodGet, e.Path, gh, nil, MaxAnswer)
		if err != nil {
			return nil, err
		}
		s.page, s.words = pa, LimitWords(pa.Body)
		if pa.Status != http.StatusOK {
			return s, nil
		}
		if s.form, s.formErr = webform.Read(pa.Body).Build(e.pageURL, e.target, e.fields, strings.NewReplacer(wrongPH, wrong, newPH, name)); s.formErr != nil {
			return s, nil
		}
		method, path, body, from = http.MethodPost, s.form.Path, s.form.Body, s.form.URL
		pageCookie := webform.Cookies(pa.Header, e.target.Host, e.pageURL.Path, path, sess.Now())
		h, sent = withSession(http.Header{"Content-Type": {s.form.ContentType}, "Origin": {e.target.Origin()}, "Accept": {webform.HTMLAccept}}, e.Session, pageCookie)
	}
	a, o, err := sess.Send(ctx, method, path, h, body, MaxAnswer)
	if !usable(a, o, err) {
		return nil, err
	}
	if o == errkind.TooLarge {
		s.tooLarge = append(s.tooLarge, path)
	}
	s.a = a
	if e.Page == "" || (e.Page == Code && e.wall(a)) {
		return s, nil
	}
	next, cookie, ok := webform.Next(e.target, a, from, path, sent, sess.Now())
	if !ok {
		return s, nil
	}
	nh, _ := withSession(http.Header{"Accept": {webform.HTMLAccept}}, e.Session, "")
	if cookie != "" {
		nh.Set("Cookie", cookie)
	}
	if s.next, o, err = sess.Send(ctx, http.MethodGet, next, nh, nil, MaxAnswer); !usable(s.next, o, err) {
		return nil, err
	}
	if o == errkind.TooLarge {
		s.tooLarge = append(s.tooLarge, next)
	}
	s.nextWords = LimitWords(s.next.Body)
	return s, nil
}

// own puts {new} and {wrong} back for the values a request held, so a
// redirect that names the account it made (/users/siegekit-new-…) reads
// the same each time.
func own(wrong, name string) *strings.Replacer {
	return strings.NewReplacer(name, newPH, wrong, wrongPH)
}

// location is a reset's or sign-up's redirect with the request's own
// values and random values left out (ADR 0062 item 4), "" for an answer
// that is not a redirect: a 201's Location names the account it made
// (Juice Shop's /api/Users/27), not where a browser goes (measured, ADR
// 0069).
func location(a *egress.Answer, values *strings.Replacer) string {
	if a.Status < 300 || a.Status > 399 {
		return ""
	}
	return webform.Strip(values.Replace(a.Header.Get("Location")))
}

func orNone(s string) string {
	if s == "" {
		return "no redirect"
	}
	return s
}

// formBody is a form page's filled-in fields as a form body, for finding
// the email addresses a request held.
func (e *Endpoint) formBody(wrong, name string) []byte {
	fill := strings.NewReplacer(wrongPH, wrong, newPH, name)
	v := make([]string, len(e.fields))
	for i, f := range e.fields {
		v[i] = url.QueryEscape(f.Name) + "=" + url.QueryEscape(fill.Replace(f.Value))
	}
	return []byte(strings.Join(v, "&"))
}

// differs reports whether an answer's shape differs from the page's own
// answer to a GET (guard G1, ADR 0069): its status, its redirect, or a
// cookie it sets that the page did not. A cookie the page set that the
// answer does not set again is no difference: the form was sent with it,
// so the app need not set it again (Gitea 1.24.6's sign-up page sets
// _csrf and i_like_gitea; its answer to the form, which carries them,
// sets neither, measured).
func differs(a, page webform.Shape) bool {
	if a.Status != page.Status || a.Location != page.Location {
		return true
	}
	had := strings.Split(page.Cookies, ",")
	for c := range strings.SplitSeq(a.Cookies, ",") {
		if c != "" && !slices.Contains(had, c) {
			return true
		}
	}
	return false
}

// usable reports whether a request got an answer this check reads: one
// with no error, or one longer than MaxAnswer, which still counts.
func usable(a *egress.Answer, o errkind.Outcome, err error) bool {
	return a != nil && (err == nil || o == errkind.TooLarge)
}
