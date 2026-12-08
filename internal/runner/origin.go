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
	"github.com/Gobbuwu/SiegeKit/internal/report"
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

// hasRule reports whether a finding in fs is of the rule id.
func hasRule(fs []findings.Finding, id string) bool {
	for _, f := range fs {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

// originRun is one run's Origin test, shared by every plugin that reads
// ZAP's alerts (zap and zap-active): each form is posted once a run, the
// cap counts the run's forms, and a plugin's later alerts on a form
// already posted take its result.
type originRun struct {
	test   OriginTest
	tested int
	seen   map[string]originResult // by page URL and start tag
}

type originResult struct {
	v   originVerdict
	why string
}

func newOriginRun(test OriginTest, deployed bool) *originRun {
	if deployed { // a backstop: the caller never allows it there
		test = OriginTest{Why: "the target is deployed, so SiegeKit sends it only GET and HEAD requests (ADR 0023)"}
	}
	return &originRun{test: test, seen: map[string]originResult{}}
}

// notTested says on each ZAP 10202 finding in fs that its form was not
// posted, and why.
func notTested(fs []findings.Finding, why string) {
	if why == "" {
		why = "the run was not confirmed for data changes"
	}
	for i := range fs {
		if fs[i].RuleID == CSRFRule {
			fs[i].Message = strings.TrimSpace(fs[i].Message) + " SiegeKit did not test whether the app checks the Origin header of this form instead (ADR 0088): " + why + "."
		}
	}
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
		if f.RuleID != CSRFRule {
			continue
		}
		key := f.Location.URI + "\x00" + f.Snippet
		r, ok := o.seen[key]
		switch {
		case ok:
		case o.tested == MaxOriginForms:
			u, err := url.Parse(f.Location.URI)
			if err == nil {
				gaps = append(gaps, report.Gap{Cause: report.GapOverLimit, Path: report.URLPath(u), Detail: fmt.Sprintf("a form ZAP flagged for no anti-CSRF token, not posted: over the %d-form limit", MaxOriginForms)})
			}
			f.Message = strings.TrimSpace(f.Message) + fmt.Sprintf(" SiegeKit did not test whether the app checks the Origin header of this form instead: over the %d-form limit (ADR 0088).", MaxOriginForms)
			continue
		default:
			o.tested++
			r.v, r.why = postForm(ctx, sess, interval, f.Location.URI, f.Snippet)
			if ctx.Err() != nil {
				return gaps
			}
			o.seen[key] = r
		}
		f.Message = strings.TrimSpace(f.Message) + " " + r.why
		if r.v == originProtected {
			f.Severity = findings.Info
		}
	}
	return gaps
}

// postForm reads the page at pageURL, finds the form whose start tag is
// tag and posts it three times, as a browser with no JavaScript sends it
// with the cookies the page set: with another site's Origin, the app's
// own, and another site's again. Only both other-site posts refused and
// the app's own accepted shows a check of the Origin header; a server
// error once on another site's post is not taken for one. Every form with
// that tag is posted; all must be protected.
func postForm(ctx context.Context, sess *egress.Session, interval time.Duration, pageURL, tag string) (originVerdict, string) {
	unknown := func(format string, a ...any) (originVerdict, string) {
		return originUnknown, "SiegeKit could not tell whether the app checks the Origin header of this form instead (ADR 0088): " + fmt.Sprintf(format, a...) + "."
	}
	t := sess.Config().Target
	pu, err := url.Parse(pageURL)
	if err != nil || pu.Scheme+"://"+pu.Host != t.Origin() {
		return unknown("the page %s is not on the target's origin", pageURL)
	}
	if tag == "" {
		return unknown("ZAP named no form")
	}
	send := func(method, path string, h http.Header, body []byte) (*egress.Answer, errkind.Outcome, error) {
		if err := sess.Pace(ctx, interval); err != nil {
			return nil, errkind.NotSent, err
		}
		return sess.Send(ctx, method, path, h, body, maxOriginAnswer)
	}
	path := pu.RequestURI()
	page, o, err := send(http.MethodGet, path, http.Header{"Accept": {"text/html"}}, nil)
	if o != errkind.Answered {
		return unknown("the page %s %s", path, outcomeText(page, o, err))
	}
	if page.Status != http.StatusOK {
		return unknown("the page %s answered %d", path, page.Status)
	}
	subs, err := webform.Read(page.Body).BuildTag(pu, t, tag)
	if err != nil {
		return unknown("%v", err)
	}
	verdict, why := originProtected, ""
	for _, s := range subs {
		h := http.Header{"Content-Type": {s.ContentType}, "Accept": {"text/html"}}
		if c := webform.Cookies(page.Header, t.Host, pu.Path, s.Path, sess.Now()); c != "" {
			h.Set("Cookie", c)
		}
		var answers [3]*egress.Answer
		var outcomes [3]errkind.Outcome
		var errs [3]error
		for k, origin := range []string{ForeignOrigin, t.Origin(), ForeignOrigin} {
			h.Set("Origin", origin)
			answers[k], outcomes[k], errs[k] = send(http.MethodPost, s.Path, h, s.Body)
			if ctx.Err() != nil {
				return unknown("interrupted")
			}
			if k == 0 && outcomes[0] == errkind.Answered && answers[0].Status < 400 {
				// Accepted: no second post is needed to tell.
				return originAccepted, fmt.Sprintf("SiegeKit posted this form to %s with another site's Origin (%s) and the app accepted it (%d): a page on another site can send it with the person's cookies (ADR 0088).", s.Path, ForeignOrigin, answers[0].Status)
			}
		}
		refused := func(k int) bool {
			return outcomes[k] == errkind.ServerError || outcomes[k] == errkind.Answered && answers[k].Status >= 400
		}
		switch {
		case outcomes[2] == errkind.Answered && answers[2].Status < 400:
			return originAccepted, fmt.Sprintf("SiegeKit posted this form to %s with another site's Origin (%s) twice: the first %s and the second was accepted (%d), so a page on another site can send it (ADR 0088).", s.Path, ForeignOrigin, outcomeText(answers[0], outcomes[0], errs[0]), answers[2].Status)
		case !refused(0) || !refused(2):
			k := 0
			if refused(0) {
				k = 2
			}
			verdict, why = originUnknown, fmt.Sprintf("the post to %s with another site's Origin %s", s.Path, outcomeText(answers[k], outcomes[k], errs[k]))
		case outcomes[1] != errkind.Answered || answers[1].Status >= 400:
			verdict, why = originUnknown, fmt.Sprintf("the app refused the post to %s with its own Origin too (%s), so the other site's refusal shows nothing", s.Path, outcomeText(answers[1], outcomes[1], errs[1]))
		case verdict == originProtected:
			why = fmt.Sprintf("SiegeKit posted this form to %s with another site's Origin (%s) twice and with the app's own once: the app refused the other site's both times (%d, %d) and accepted its own (%d). The form is protected by a check of the Origin header rather than a token, as Next.js Server Actions and SvelteKit form actions are; browsers send Origin with every cross-site POST (ADR 0088).", s.Path, ForeignOrigin, answers[0].Status, answers[2].Status, answers[1].Status)
		}
	}
	if verdict == originUnknown {
		return unknown("%s", why)
	}
	return verdict, why
}

// outcomeText says how a request ended, for messages.
func outcomeText(a *egress.Answer, o errkind.Outcome, err error) string {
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
