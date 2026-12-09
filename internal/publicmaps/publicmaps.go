// Package publicmaps reports the "attack maps" a web app serves to anyone
// (ADR 0046): an OpenAPI or Swagger spec, which lists the API's routes,
// and source maps, which give back the app's original source. Attack
// tools download both to choose what to test (Unit 42, "Remove public
// attack maps", 2026-11-11). Only GET requests are sent, so the check
// runs on deployed targets too.
package publicmaps

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/openapi"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/served"
	"github.com/Gobbuwu/SiegeKit/internal/webform"
)

// ID, Name and Family describe the check in plans and reports.
const (
	ID     = "public-maps"
	Name   = "Public API specs and source maps"
	Family = "dast"
)

// Paths are the places a spec is looked for, in order: the default paths
// of ADR 0028, then the setup script of swagger-ui-express.
func Paths() []string {
	return append(slices.Clone(openapi.DefaultPaths), openapi.SwaggerUIInitPath)
}

// Found is one spec served on the target.
type Found struct {
	URL string
	// Embedded is true for a spec held in a Swagger UI setup script.
	Embedded bool
	Spec     openapi.Spec
}

// Probe is what ProbeSpecs found.
type Probe struct {
	Specs []Found
	Tried int // paths tried
	// Failed are the paths whose answer does not show that no spec is
	// served there (PathUnknown, from SpecPathAnswer; error-handling audit
	// 2026-11-29, ADR 0076).
	Failed []Failed
}

// Failed is one path whose answer does not show that no spec is there.
type Failed struct {
	Path    string
	Status  errkind.Status
	Err     error
	Outcome errkind.Outcome
	Answer  PathAnswer
}

// PathAnswer is what one answer at a spec path shows.
type PathAnswer int

const (
	PathRead    PathAnswer = iota // read the body: a spec, or none here
	PathNone                      // the server's answer that no spec is here
	PathUnknown                   // proves nothing: a spec may be served here
	numPathAnswers
)

// SpecPathAnswer is the one table of what an answer at a spec path shows
// (ADR 0076 item 5). Every consumer reads its result: ProbeSpecs, Note and
// findSpec through Probe.Unknown.
func SpecPathAnswer(o errkind.Outcome, status errkind.Status) PathAnswer {
	switch {
	case o.Inconclusive():
		// No answer, a 5xx, a 408 or 429, or too large to read.
		return PathUnknown
	case status == 200:
		return PathRead
	case status == 404, status == 410:
		return PathNone
	}
	// Any other answer proves nothing: a 401, 403 or redirect may hide a
	// spec behind a login, and only 404 and 410 say "not here" (option a,
	// measured in ADR 0076 "Spec paths: a or b").
	return PathUnknown
}

// Unknown returns the paths whose answer proves nothing, so a spec may be
// served there.
func (p Probe) Unknown() []string {
	var out []string
	for _, f := range p.Failed {
		if f.Answer == PathUnknown {
			out = append(out, f.Path)
		}
	}
	return out
}

// Note lists p's failed requests as gaps in the check finish r (ADR 0076);
// the session counts them (plan 03b).
func (p Probe) Note(r *report.Finish) {
	for _, f := range p.Failed {
		g := report.Gap{Cause: report.GapNoAnswer, Path: f.Path, Detail: fmt.Sprintf("the target answered %d", f.Status)}
		if f.Err != nil {
			g.Detail = f.Err.Error()
		}
		if f.Outcome == errkind.TooLarge {
			g.Cause = report.GapTooLarge
		}
		r.AddGap(g)
	}
}

// errLoginPage is why a 200 login page at a spec path proves nothing.
var errLoginPage = errors.New("a login page answered, so a spec may be behind the login")

// notTried lists paths skipped after a probe timed out: not sent, so not
// counted, and listed as gaps that keep the spec unknown.
func notTried(paths []string) []Failed {
	var out []Failed
	for _, path := range paths {
		out = append(out, Failed{
			Path:    path,
			Err:     errors.New("not tried: an earlier spec path timed out, so SiegeKit stopped probing"),
			Outcome: errkind.NotSent,
			Answer:  PathUnknown,
		})
	}
	return out
}

// ProbeSpecs sends one GET through sess for each of Paths, no faster than
// rate per second, following no redirects and
// reading at most openapi.MaxSize bytes, and returns every spec found. It
// fails only when ctx ends, and stops early when the host stopped serving
// the app (egress.BlockedError).
func ProbeSpecs(ctx context.Context, sess *egress.Session, rate float64) (Probe, error) {
	var p Probe
	var interval time.Duration
	if rate > 0 {
		interval = time.Duration(float64(time.Second) / rate)
	}
	paths := Paths()
	for i, path := range paths {
		if err := sess.Pace(ctx, interval); err != nil {
			return p, err
		}
		if err := ctx.Err(); err != nil {
			return p, err
		}
		p.Tried++
		// Decided once, by the session: the count and the path's answer
		// read the same outcome (fresh review round 4, PR #102: an answer
		// that broke off was counted as answered and as a timeout). A
		// probe this check ended itself (an interrupt) is its own, not
		// the target's (owner review of PR #102), and a block is
		// SiegeKit's watch stopping the check, not how the request ended.
		ans, o, err := sess.Send(ctx, http.MethodGet, path, nil, nil, openapi.MaxSize)
		var status errkind.Status
		var b []byte
		if ans != nil {
			status, b = ans.Status, ans.Body
		}
		blocked := egress.IsBlocked(err)
		if o == errkind.ToolGaveUp {
			return p, ctx.Err()
		}
		if blocked {
			return p, nil // the watch reports the block (ADR 0071)
		}
		a := SpecPathAnswer(o, status)
		if a == PathUnknown {
			p.Failed = append(p.Failed, Failed{Path: path, Status: status, Err: err, Outcome: o, Answer: a})
		}
		// A target that let one probe time out is not asked again: the
		// rest are listed as not tried, so the spec stays unknown instead
		// of costing 15 s a path (owner review of PR #102: 11 paths took
		// 166 s on a stalling target), as the size lookup stops at its
		// first timeout.
		if o == errkind.Timeout {
			p.Failed = append(p.Failed, notTried(paths[i+1:])...)
			return p, nil
		}
		if a != PathRead {
			continue
		}
		embedded := path == openapi.SwaggerUIInitPath
		spec, format, err := b, "", error(nil)
		if embedded {
			spec, err = openapi.FromSwaggerUIInit(b)
		}
		if err == nil {
			format, err = openapi.Check(spec)
		}
		if err != nil {
			// A login page answered with 200 is a login wall, not the
			// app's answer that no spec is here: the spec may be behind
			// it (owner review of PR #102, R5-6), at the Swagger UI
			// script's path too (fresh review round 9). Read only when
			// the answer is not a spec, which may hold such HTML as an
			// example.
			if webform.Read(b).Password() {
				p.Failed = append(p.Failed, Failed{Path: path, Status: status, Err: errLoginPage, Outcome: o, Answer: PathUnknown})
			}
			continue
		}
		b = spec
		u := sess.Config().Target.Origin() + path
		source := u
		if embedded {
			source += " (the spec in the Swagger UI setup script)"
		}
		p.Specs = append(p.Specs, Found{URL: u, Embedded: embedded, Spec: openapi.Spec{Data: b, Format: format, Source: source}})
	}
	return p, ctx.Err()
}

// First returns the first spec found, the one other checks use, or nil.
func (p Probe) First() *openapi.Spec {
	if len(p.Specs) == 0 {
		return nil
	}
	s := p.Specs[0].Spec
	return &s
}

// Maps returns the source maps among the served files.
func Maps(r served.Result) []served.File {
	var out []served.File
	for _, f := range r.Files {
		if f.Kind == served.SourceMap && f.Map {
			out = append(out, f)
		}
	}
	return out
}

// Summary says what was checked and found, for reports.
func Summary(p Probe, r served.Result) string {
	files := 0
	for _, f := range r.Files {
		if f.Kind == served.Script || f.Kind == served.Style {
			files++
		}
	}
	return fmt.Sprintf("found %d API spec(s) at %d path(s) tried, and %d source map(s) for %d script(s) and style(s)",
		len(p.Specs), p.Tried, len(Maps(r)), files)
}

// Findings gives one low finding per spec and per source map served.
func Findings(p Probe, r served.Result) []findings.Finding {
	var out []findings.Finding
	add := func(f findings.Finding) {
		f.Severity, f.Family = findings.Low, Family
		f.Verdict = cmp.Or(f.Verdict, findings.Confirmed)
		f.Sources = []findings.Source{{Plugin: ID, RuleID: f.RuleID}}
		f.ComputeFingerprint()
		out = append(out, f)
	}
	for _, s := range p.Specs {
		where := "is served at this URL"
		if s.Embedded {
			where = "is served inside the setup script of a Swagger UI page (" + strings.TrimSuffix(s.URL, "/swagger-ui-init.js") + "/)"
		}
		add(findings.Finding{
			RuleID: "public-api-spec",
			Title:  "API spec served to anyone",
			Message: "An OpenAPI or Swagger spec " + where + ", with no login. It lists the API's routes, methods and parameters: " +
				"attack tools download such specs to choose what to test. If the API is not meant for the public, stop serving the spec in production or put it behind a login. " +
				"A spec for a public API may be served on purpose.",
			CWEs:     []string{"CWE-200"},
			Location: findings.Location{URI: s.URL},
			// A public API's spec may be served on purpose (ADR 0089).
			Verdict: findings.CheckByHand, Blocker: findings.MaybeByDesign,
			Step: "Check whether this API is meant for the public; if not, stop serving its spec in production or put it behind a login.",
		})
	}
	for _, m := range Maps(r) {
		add(findings.Finding{
			RuleID: "public-source-map",
			Title:  "Source map served to anyone",
			Message: "A source map is served at this URL, with no login. It gives back the app's original source code, comments included, " +
				"which shows attackers its routes and logic. Do not deploy source maps to production, or serve them only to your own team. " +
				"Secrets inside it are reported separately by " + served.ID + ".",
			CWEs:     []string{"CWE-540"},
			Location: findings.Location{URI: m.URL},
		})
	}
	return out
}
