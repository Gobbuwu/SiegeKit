package runner

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
	"github.com/Gobbuwu/SiegeKit/internal/webform"
)

// The Origin test of ADR 0088 (issue #84): ZAP's rule 10202, "Absence of
// Anti-CSRF Tokens", knows only token field names, so it flags forms that
// an app protects by checking the Origin header instead, as Next.js Server
// Actions and SvelteKit form actions do. SiegeKit posts each flagged form
// with another site's Origin and with the app's own, and lowers the alert
// to info only when the app refused the other site's and accepted its own.
const (
	// CSRFRule is ZAP's "Absence of Anti-CSRF Tokens" rule.
	CSRFRule = "10202"
	// ForeignOrigin is the other site's Origin: a name that cannot be
	// registered (RFC 2606), so no real site is named.
	ForeignOrigin = "http://siegekit-origin-test.invalid"
	// MaxOriginForms caps the forms posted in one run; the others are
	// named gaps (ADR 0087).
	MaxOriginForms = 20
	// maxOriginAnswer caps each answer read, as the form checks do.
	maxOriginAnswer = 2 << 20
)

// OriginTest says whether the forms ZAP flags may be posted
// (ADR 0088): the posts run the form's action, so only on local targets
// whose run a person confirmed for data changes. Why says why not.
type OriginTest struct {
	Allowed bool
	Why     string
}

// originVerdict is what the posts of one flagged form showed.
type originVerdict int

const (
	originUnknown   originVerdict = iota // could not tell
	originProtected                      // another site's Origin refused, the app's own accepted
	originAccepted                       // another site's Origin accepted
)

// TestsOrigin reports whether m runs ZAP's passive rules, whose rule 10202
// flags forms with no anti-CSRF token that the Origin test posts (ADR
// 0088): zap, not zap-active, which turns them off (passiveScan-config
// disableAllRules).
func TestsOrigin(m *manifest.Manifest) bool {
	if m.Output.Parser != "sarif-zap" {
		return false
	}
	jobs, _ := m.Run.Config["jobs"].([]any)
	for _, j := range jobs {
		job, _ := j.(map[string]any)
		p, _ := job["parameters"].(map[string]any)
		if job["type"] == "passiveScan-config" && p["disableAllRules"] == true {
			return false
		}
	}
	return true
}

// notTestedText starts every message of a form the test did not post.
const notTestedText = "SiegeKit did not test whether the app checks the Origin header of this form instead"

// originRun is one run's Origin test, shared by every plugin that reads
// ZAP's alerts (zap and zap-active): each form is posted once a run,
// whichever plugin and however many pages' alerts name it, the cap counts
// the run's forms, and later alerts take the first posts' result.
type originRun struct {
	test   OriginTest
	tested int                     // forms posted, at most MaxOriginForms
	pages  map[string]originResult // by page URL and start tag
	forms  map[string]originResult // by Submission.Key
}

type originResult struct {
	v       originVerdict
	why     string
	overCap bool // not posted: over MaxOriginForms
}

func newOriginRun(test OriginTest, deployed bool) *originRun {
	if deployed { // a backstop: the caller never allows it there
		test = OriginTest{Why: "the target is deployed, so SiegeKit sends it only GET and HEAD requests (ADR 0023)"}
	}
	return &originRun{test: test, pages: map[string]originResult{}, forms: map[string]originResult{}}
}

func isCSRF(f findings.Finding) bool { return f.RuleID == CSRFRule }

// hasCSRF reports whether fs holds a 10202 finding.
func hasCSRF(fs []findings.Finding) bool {
	for _, f := range fs {
		if isCSRF(f) {
			return true
		}
	}
	return false
}

// notTested says on each ZAP 10202 finding in fs that its form was not
// posted, and why.
func notTested(fs []findings.Finding, why string) {
	if why == "" {
		why = "the run was not confirmed for data changes"
	}
	for i := range fs {
		if isCSRF(fs[i]) {
			fs[i].Message = strings.TrimSpace(fs[i].Message) + " " + notTestedText + " (ADR 0088): " + why + "."
		}
	}
}

// run tests the forms of fs's 10202 findings after a ZAP plugin ran, in
// that plugin's row f, and returns the findings to keep.
func (o *originRun) run(ctx context.Context, opt URLOptions, cfg egress.Config, f *report.Finish, fs []findings.Finding) []findings.Finding {
	if !hasCSRF(fs) {
		return fs
	}
	if !o.test.Allowed {
		notTested(fs, o.test.Why)
		return fs
	}
	// A watch unit of its own, as the plugin's has ended: its start-page
	// read sees a host that stopped serving the app since.
	w := opt.Watch.Begin(ctx)
	if b := w.Block(); b != nil {
		notTested(fs, "the host stopped serving the app before SiegeKit could post the forms")
		return HostBlocked(f, b, fs)
	}
	cfg.Watch, cfg.ReadOnly = w, false
	sess := egress.NewSession(cfg, egress.Hooks{Send: opt.originSend})
	f.AddGaps(o.apply(ctx, sess, opt.Limits.Rate, fs)...)
	f.AddTally(sess.Tally())
	if b := w.End(ctx); b != nil {
		return HostBlocked(f, b, fs)
	}
	return fs
}

// apply posts the form of each ZAP 10202 finding in fs, sets its severity
// and message from what the app did, and returns the forms left out for
// the cap. Findings of other rules are unchanged.
func (o *originRun) apply(ctx context.Context, sess *egress.Session, rate float64, fs []findings.Finding) []report.Gap {
	if !o.test.Allowed {
		notTested(fs, o.test.Why)
		return nil
	}
	var interval time.Duration
	if rate > 0 {
		interval = time.Duration(float64(time.Second) / rate)
	}
	var gaps []report.Gap
	for i := range fs {
		f := &fs[i]
		if !isCSRF(*f) {
			continue
		}
		key := f.Location.URI + "\x00" + f.Snippet
		r, ok := o.pages[key]
		if !ok {
			r = o.post(ctx, sess, interval, f.Location.URI, f.Snippet)
			if ctx.Err() != nil {
				return gaps
			}
			o.pages[key] = r
		}
		if u, err := url.Parse(f.Location.URI); r.overCap && err == nil {
			gaps = append(gaps, report.Gap{Cause: report.GapOverLimit, Path: report.URLPath(u), Detail: fmt.Sprintf("a form ZAP flagged for no anti-CSRF token, not posted: over the %d-form limit", MaxOriginForms)})
		}
		f.Message = strings.TrimSpace(f.Message) + " " + r.why
		if r.v == originProtected {
			f.Severity = findings.Info
		}
	}
	return gaps
}

// couldNotTell is the result of a form the posts showed nothing about.
func couldNotTell(format string, a ...any) originResult {
	return originResult{v: originUnknown, why: "SiegeKit could not tell whether the app checks the Origin header of this form instead (ADR 0088): " + fmt.Sprintf(format, a...) + "."}
}

// post reads the page at pageURL, finds the forms whose start tag is tag
// and posts each, as a browser with no JavaScript sends it with the
// cookies the page set (postForm). Every form with that tag is posted;
// all must be protected. A form whose request was already posted in this
// run, such as one on every page, is not posted again.
func (o *originRun) post(ctx context.Context, sess *egress.Session, interval time.Duration, pageURL, tag string) originResult {
	t := sess.Config().Target
	pu, err := url.Parse(pageURL)
	if err != nil {
		return couldNotTell("ZAP named a page SiegeKit cannot read (%v)", err)
	}
	if po, err := target.Parse(pu.Scheme + "://" + pu.Host + "/"); err != nil || po.Origin() != t.Origin() {
		return couldNotTell("the page %s is not on the target's origin", pageURL)
	}
	if tag == "" {
		return couldNotTell("ZAP named no form")
	}
	send := func(method, path string, h http.Header, body []byte) (*egress.Answer, errkind.Outcome, error) {
		if err := sess.Pace(ctx, interval); err != nil {
			return nil, errkind.NotSent, err
		}
		return sess.Send(ctx, method, path, h, body, maxOriginAnswer)
	}
	path := pu.RequestURI()
	page, oc, err := send(http.MethodGet, path, http.Header{"Accept": {webform.HTMLAccept}}, nil)
	if oc != errkind.Answered || egress.IsBlocked(err) {
		return couldNotTell("the page %s %s", path, outcomeText(page, oc, err))
	}
	if page.Status != http.StatusOK {
		return couldNotTell("the page %s answered %d", path, page.Status)
	}
	subs, err := webform.Read(page.Body).BuildTag(pu, t, tag)
	if err != nil {
		return couldNotTell("%v", err)
	}
	res := originResult{v: originProtected}
	for _, s := range subs {
		key := s.Key()
		r, ok := o.forms[key]
		if !ok {
			if o.tested == MaxOriginForms {
				return originResult{v: originUnknown, overCap: true, why: fmt.Sprintf(notTestedText+": over the %d-form limit (ADR 0088).", MaxOriginForms)}
			}
			o.tested++
			h := http.Header{"Content-Type": {s.ContentType}, "Accept": {webform.HTMLAccept}}
			if c := webform.Cookies(page.Header, t.Host, pu.Path, s.Path, sess.Now()); c != "" {
				h.Set("Cookie", c)
			}
			r = postForm(ctx, send, s, h, t.Origin())
			if ctx.Err() != nil {
				return r
			}
			o.forms[key] = r
		}
		switch {
		case r.v == originAccepted:
			return r
		case r.v == originUnknown, res.v == originProtected:
			res = r
		}
	}
	return res
}

// sent is one post's answer.
type sent struct {
	a   *egress.Answer
	o   errkind.Outcome
	err error
}

// accepted and refused: an answer the watch took for the host's block page
// is neither (blocked).
func (p sent) accepted() bool { return p.o == errkind.Answered && !p.blocked() && p.a.Status < 400 }

func (p sent) refused() bool {
	return !p.blocked() && (p.o == errkind.ServerError || p.o == errkind.Answered && p.a.Status >= 400)
}

func (p sent) blocked() bool { return egress.IsBlocked(p.err) }

func (p sent) text() string { return outcomeText(p.a, p.o, p.err) }

// postForm posts the form s three times: with another site's Origin, the
// app's own, and another site's again. Only both other-site posts refused
// and the app's own accepted shows a check of the Origin header; a server
// error once on another site's post is not taken for one.
func postForm(ctx context.Context, send func(string, string, http.Header, []byte) (*egress.Answer, errkind.Outcome, error), s *webform.Submission, h http.Header, own string) originResult {
	posts := [3]sent{}
	for k, origin := range []string{ForeignOrigin, own, ForeignOrigin} {
		h.Set("Origin", origin)
		a, oc, err := send(http.MethodPost, s.Path, h, s.Body)
		posts[k] = sent{a, oc, err}
		if ctx.Err() != nil {
			return couldNotTell("interrupted")
		}
		if k == 0 && posts[0].accepted() {
			// Accepted: no second post is needed to tell.
			return originResult{v: originAccepted, why: fmt.Sprintf("SiegeKit posted this form to %s with another site's Origin (%s) and the app accepted it (%d): a page on another site can send it with the person's cookies (ADR 0088).", s.Path, ForeignOrigin, a.Status)}
		}
	}
	first, mine, second := posts[0], posts[1], posts[2]
	switch {
	case second.accepted():
		return originResult{v: originAccepted, why: fmt.Sprintf("SiegeKit posted this form to %s with another site's Origin (%s) twice: the first %s and the second was accepted (%d), so a page on another site can send it (ADR 0088).", s.Path, ForeignOrigin, first.text(), second.a.Status)}
	case !first.refused():
		return couldNotTell("the post to %s with another site's Origin %s", s.Path, first.text())
	case !second.refused():
		return couldNotTell("the post to %s with another site's Origin %s", s.Path, second.text())
	case !mine.accepted():
		return couldNotTell("the app refused the post to %s with its own Origin too (%s), so the other site's refusal shows nothing", s.Path, mine.text())
	}
	return originResult{v: originProtected, why: fmt.Sprintf("SiegeKit posted this form to %s with another site's Origin (%s) twice and with the app's own once: the app refused the other site's both times (%d, %d) and accepted its own (%d). The form is protected by a check of the Origin header rather than a token, as Next.js Server Actions and SvelteKit form actions are; browsers send Origin with every cross-site POST (ADR 0088).", s.Path, ForeignOrigin, first.a.Status, second.a.Status, mine.a.Status)}
}

// outcomeText says how a request ended, for messages.
func outcomeText(a *egress.Answer, o errkind.Outcome, err error) string {
	if a != nil && egress.IsBlocked(err) {
		return fmt.Sprintf("answered %d, which SiegeKit took for the host's block page", a.Status)
	}
	switch o {
	case errkind.Answered, errkind.ServerError, errkind.TryAgain:
		return fmt.Sprintf("answered %d", a.Status)
	case errkind.TooLarge:
		return fmt.Sprintf("answered with more than %d MiB", maxOriginAnswer>>20)
	case errkind.NotSent, errkind.ToolGaveUp:
		if err != nil {
			return "was not sent: " + err.Error()
		}
		return "was not sent"
	}
	if err != nil {
		return "got no answer: " + err.Error()
	}
	return "got no answer"
}
