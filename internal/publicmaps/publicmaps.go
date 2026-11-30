// Package publicmaps reports the "attack maps" a web app serves to anyone
// (ADR 0046): an OpenAPI or Swagger spec, which lists the API's routes,
// and source maps, which give back the app's original source. Attack
// tools download both to choose what to test (Unit 42, "Remove public
// attack maps", 2026-11-11). Only GET requests are sent, so the check
// runs on deployed targets too.
package publicmaps

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/openapi"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/served"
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
	Specs    []Found
	Tried    int // paths tried
	Requests int // GET requests the target answered
	// Failed are the paths whose answer does not show that no spec is
	// served there (PathUnknown, PathLogin), from SpecPathAnswer
	// (error-handling audit 2026-11-29, ADR 0076).
	Failed []Failed
}

// Failed is one path whose answer does not show that no spec is there.
type Failed struct {
	Path    string
	Status  int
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
	PathLogin                     // behind a login: a spec may be served to signed-in users
	numPathAnswers
)

// SpecPathAnswer is the one table of what an answer at a spec path shows
// (ADR 0076 item 5). Every consumer reads its result: ProbeSpecs, Note and
// findSpec through Probe.Unknown.
func SpecPathAnswer(o errkind.Outcome, status int) PathAnswer {
	switch {
	case o.Inconclusive():
		// No answer, a 5xx, a 408 or 429, or too large to read.
		return PathUnknown
	case status == 200:
		return PathRead
	case status == 401, status == 403, status >= 300 && status < 400:
		// A login wall: listed, but not read as a spec that may be
		// served to SiegeKit (option b, being measured).
		return PathLogin
	}
	return PathNone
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

// Note adds p's failed requests to r: each listed as a gap, and those that
// failed (errkind.Outcome.TargetFailed) counted by kind in r.Failures, so
// the row and the headline show them (ADR 0076).
func (p Probe) Note(r *report.PluginResult) {
	if len(p.Failed) == 0 {
		return
	}
	if r.Failures == nil {
		r.Failures = &report.Failures{}
	}
	for _, f := range p.Failed {
		g := report.Gap{Cause: report.GapNoAnswer, Path: f.Path, Detail: fmt.Sprintf("the target answered %d", f.Status)}
		if f.Err != nil {
			g.Detail = f.Err.Error()
		}
		switch {
		case f.Outcome == errkind.TooLarge:
			g.Cause = report.GapTooLarge
		case f.Answer == PathLogin:
			g.Cause = report.GapLogin
		}
		r.Failures.Add(f.Outcome)
		r.AddGap(g)
	}
	if r.Failures.Empty() {
		r.Failures = nil
	}
}

// Getter sends one GET and returns the status and body, as egress.Get.
type Getter func(ctx context.Context, cfg egress.Config, path string, max int64) (int, []byte, error)

// sleep and now are replaced in tests.
var (
	sleep = func(ctx context.Context, d time.Duration) error {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			return nil
		}
	}
	now = time.Now
)

// ProbeSpecs sends one GET with get (egress.Get outside tests) for each of
// Paths, no faster than rate per second, following no redirects and
// reading at most openapi.MaxSize bytes, and returns every spec found. It
// fails only when ctx ends, and stops early when the host stopped serving
// the app (egress.BlockedError).
func ProbeSpecs(ctx context.Context, get Getter, cfg egress.Config, rate float64) (Probe, error) {
	var p Probe
	var interval time.Duration
	if rate > 0 {
		interval = time.Duration(float64(time.Second) / rate)
	}
	var last time.Time
	for _, path := range Paths() {
		if !last.IsZero() {
			if err := sleep(ctx, interval-now().Sub(last)); err != nil {
				return p, err
			}
		}
		if err := ctx.Err(); err != nil {
			return p, err
		}
		last = now()
		p.Tried++
		status, b, err := get(ctx, cfg, path, openapi.MaxSize)
		if status != 0 {
			p.Requests++
		}
		if egress.IsBlocked(err) {
			return p, nil // the watch reports the block (ADR 0071)
		}
		o := errkind.OutcomeOf(errkind.Request{Status: status, Err: err})
		a := SpecPathAnswer(o, status)
		if a == PathUnknown || a == PathLogin {
			p.Failed = append(p.Failed, Failed{Path: path, Status: status, Err: err, Outcome: o, Answer: a})
		}
		if a != PathRead {
			continue
		}
		embedded := path == openapi.SwaggerUIInitPath
		if embedded {
			if b, err = openapi.FromSwaggerUIInit(b); err != nil {
				continue
			}
		}
		format, err := openapi.Check(b)
		if err != nil {
			continue
		}
		u := cfg.Target.Origin() + path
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
