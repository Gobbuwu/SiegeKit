package publicmaps

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/openapi"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/served"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

// getter is a fake target: one GET's status and body, as the spec probe reads it (status 0: no answer).
type getter func(ctx context.Context, cfg egress.Config, path string, max int64) (errkind.Status, []byte, error)

// sleep and now, when set, are the probe session's clock.
var (
	sleep func(context.Context, time.Duration) error
	now   func() time.Time
)

// probeSpecs runs ProbeSpecs on a session whose transport is get (nil:
// the real one) and whose clock is sleep and now.
func probeSpecs(ctx context.Context, get getter, cfg egress.Config, rate float64) (Probe, error) {
	h := egress.Hooks{Sleep: sleep, Now: now}
	if get != nil {
		h.Send = func(ctx context.Context, cfg egress.Config, method, path string, _ http.Header, _ []byte, max int64) (*egress.Answer, error) {
			if method != http.MethodGet {
				return nil, fmt.Errorf("method %s", method)
			}
			status, b, err := get(ctx, cfg, path, max)
			if status == 0 {
				return nil, err
			}
			return &egress.Answer{Status: status, Body: b}, err
		}
	}
	last = egress.NewSession(cfg, h)
	return ProbeSpecs(ctx, last, rate)
}

// last is the session sess made last, and answered its requests the
// target answered: what the check's row counts (plan 03b).
var last *egress.Session

func answered() int { return last.Tally().Answered() }

func cfgFor(t *testing.T) egress.Config {
	t.Helper()
	u, err := target.Parse("http://app.test:3000/")
	if err != nil {
		t.Fatal(err)
	}
	return egress.Config{Target: u, Version: "test", ReadOnly: true}
}

// useSite serves path -> body with 200, 404 for the rest, and records
// the paths asked for. A nil body is a target that does not answer.
func useSite(t *testing.T, s map[string][]byte) (getter, *[]string) {
	t.Helper()
	var got []string
	oldSleep, oldNow := sleep, now
	get := func(_ context.Context, _ egress.Config, path string, max int64) (errkind.Status, []byte, error) {
		if max != openapi.MaxSize {
			t.Errorf("max %d", max)
		}
		got = append(got, path)
		b, ok := s[path]
		switch {
		case !ok:
			return 404, []byte("not found"), nil
		case b == nil:
			return 0, nil, errors.New("no answer")
		}
		return 200, b, nil
	}
	sleep = func(context.Context, time.Duration) error { return nil }
	t.Cleanup(func() { sleep, now = oldSleep, oldNow })
	return get, &got
}

func TestProbeSpecs(t *testing.T) {
	script, err := os.ReadFile("../openapi/testdata/swagger-ui-init-juice-shop.js")
	if err != nil {
		t.Fatal(err)
	}
	html := []byte("<!doctype html><html></html>")
	get, got := useSite(t, map[string][]byte{
		"/openapi.json":           []byte(`{"openapi":"3.1.0","paths":{}}`),
		"/swagger.json":           html, // a single-page app answers every path
		"/v3/api-docs":            nil,
		"/api/swagger.json":       []byte("swagger: '2.0'\npaths: {}\n"),
		openapi.SwaggerUIInitPath: script,
	})
	p, err := probeSpecs(context.Background(), get, cfgFor(t), 100)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(*got, Paths()) || len(Paths()) != 11 {
		t.Errorf("asked for %v", *got)
	}
	if p.Tried != 11 || answered() != 10 || len(p.Specs) != 3 {
		t.Fatalf("probe %+v", p)
	}
	var urls []string
	for _, s := range p.Specs {
		urls = append(urls, s.URL)
	}
	want := []string{"http://app.test:3000/openapi.json", "http://app.test:3000/api/swagger.json", "http://app.test:3000/api-docs/swagger-ui-init.js"}
	if !slices.Equal(urls, want) {
		t.Errorf("specs %v", urls)
	}
	if e := p.Specs[2]; !e.Embedded || e.Spec.Format != "json" || !strings.HasPrefix(string(e.Spec.Data), "{") ||
		e.Spec.Source != "http://app.test:3000/api-docs/swagger-ui-init.js (the spec in the Swagger UI setup script)" {
		t.Errorf("embedded spec %+v", e)
	}
	if f := p.First(); f == nil || f.Source != "http://app.test:3000/openapi.json" || f.Format != "json" {
		t.Errorf("First = %+v", f)
	}
	if (Probe{}).First() != nil {
		t.Error("First of nothing")
	}
}

func TestProbeSpecsRate(t *testing.T) {
	get, _ := useSite(t, map[string][]byte{})
	var waits []time.Duration
	sleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	start := time.Now()
	now = func() time.Time { return start }
	if _, err := probeSpecs(context.Background(), get, cfgFor(t), 10); err != nil {
		t.Fatal(err)
	}
	if len(waits) != len(Paths())-1 {
		t.Fatalf("waits %v", waits)
	}
	for _, w := range waits {
		if w != 100*time.Millisecond {
			t.Errorf("wait %s, want 100ms at 10 per second", w)
		}
	}
}

func TestProbeSpecsCanceled(t *testing.T) {
	get, got := useSite(t, map[string][]byte{})
	ctx, cancel := context.WithCancel(context.Background())
	sleep = func(ctx context.Context, _ time.Duration) error {
		cancel()
		return ctx.Err()
	}
	if _, err := probeSpecs(ctx, get, cfgFor(t), 1); !errors.Is(err, context.Canceled) || len(*got) != 1 {
		t.Errorf("err %v, sent %v", err, *got)
	}
}

func TestFindings(t *testing.T) {
	p := Probe{Tried: 11, Specs: []Found{
		{URL: "http://app.test/openapi.json"},
		{URL: "http://app.test/api-docs/swagger-ui-init.js", Embedded: true},
	}}
	r := served.Result{Files: []served.File{
		{Name: "001-page.html", URL: "http://app.test/", Kind: served.Page},
		{Name: "002-script.js", URL: "http://app.test/app.js", Kind: served.Script},
		{Name: "003-source-map.map", URL: "http://app.test/app.js.map", Kind: served.SourceMap, Map: true},
		{Name: "004-source-map.map", URL: "http://app.test/s.css.map", Kind: served.SourceMap}, // not a source map
	}}
	fs := Findings(p, r)
	if len(fs) != 3 {
		t.Fatalf("got %d findings", len(fs))
	}
	for i, want := range []struct{ rule, uri, cwe string }{
		{"public-api-spec", "http://app.test/openapi.json", "CWE-200"},
		{"public-api-spec", "http://app.test/api-docs/swagger-ui-init.js", "CWE-200"},
		{"public-source-map", "http://app.test/app.js.map", "CWE-540"},
	} {
		f := fs[i]
		if f.RuleID != want.rule || f.Location.URI != want.uri || f.Severity != findings.Low || f.Family != Family ||
			!slices.Equal(f.CWEs, []string{want.cwe}) || len(f.Sources) != 1 || f.Sources[0].Plugin != ID || f.Fingerprint == "" {
			t.Errorf("finding %d: %+v", i, f)
		}
	}
	if !strings.Contains(fs[1].Message, "Swagger UI page (http://app.test/api-docs/)") {
		t.Errorf("embedded message %q", fs[1].Message)
	}
	if s := Summary(p, r); s != "found 2 API spec(s) at 11 path(s) tried, and 1 source map(s) for 1 script(s) and style(s)" {
		t.Errorf("Summary %q", s)
	}
}

// A block stops the spec probe at once (ADR 0071): the later paths are
// neither sent nor waited for.
func TestProbeSpecsStopsWhenBlocked(t *testing.T) {
	waits := 0
	oldSleep := sleep
	sleep = func(context.Context, time.Duration) error { waits++; return nil }
	t.Cleanup(func() { sleep = oldSleep })
	var got []string
	get := func(_ context.Context, _ egress.Config, path string, _ int64) (errkind.Status, []byte, error) {
		got = append(got, path)
		if len(got) == 3 {
			return 403, nil, &egress.BlockedError{Block: &egress.Block{Reason: "test block"}}
		}
		return 404, []byte("not found"), nil
	}
	p, err := probeSpecs(context.Background(), get, cfgFor(t), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || waits != 2 || p.Tried != 3 || answered() != 3 || len(Paths()) <= 3 {
		t.Errorf("sent %v, %d waits, %+v", got, waits, p)
	}
}

// A path with no usable answer is counted by kind and listed as a gap: the
// probe cannot tell whether a spec is served there (ADR 0076).
func TestProbeSpecsFailed(t *testing.T) {
	refused := fmt.Errorf("the target did not answer: %w", errkind.ErrRefused)
	tooLarge := fmt.Errorf("%w %d bytes", egress.ErrTooLarge, openapi.MaxSize)
	brokeOff := fmt.Errorf("read the answer: %w", errkind.ErrTimeout)
	get := func(_ context.Context, _ egress.Config, path string, _ int64) (errkind.Status, []byte, error) {
		switch path {
		case "/openapi.json":
			return 0, nil, refused
		case "/swagger.json":
			return 503, []byte("busy"), nil
		case "/v3/api-docs":
			return 200, nil, tooLarge
		case "/v2/api-docs":
			return 429, []byte("slow down"), nil
		case "/api-docs":
			return 401, nil, nil
		case "/api/openapi.json":
			return 302, nil, nil
		case "/api/swagger.json":
			return 403, nil, nil
		case openapi.SwaggerUIInitPath:
			// The answer broke off: one outcome, not answered and timed
			// out at once (fresh review round 4, PR #102).
			return 200, nil, brokeOff
		}
		return 404, nil, nil
	}
	old := sleep
	sleep = func(context.Context, time.Duration) error { return nil }
	t.Cleanup(func() { sleep = old })
	p, err := probeSpecs(context.Background(), get, cfgFor(t), 100)
	if err != nil {
		t.Fatal(err)
	}
	want := []Failed{{Path: "/openapi.json", Err: refused, Outcome: errkind.Refused, Answer: PathUnknown}, {Path: "/swagger.json", Status: 503, Outcome: errkind.ServerError, Answer: PathUnknown},
		{Path: "/v3/api-docs", Status: 200, Err: tooLarge, Outcome: errkind.TooLarge, Answer: PathUnknown}, {Path: "/v2/api-docs", Status: 429, Outcome: errkind.TryAgain, Answer: PathUnknown},
		{Path: "/api-docs", Status: 401, Answer: PathUnknown}, {Path: "/api/openapi.json", Status: 302, Answer: PathUnknown}, {Path: "/api/swagger.json", Status: 403, Answer: PathUnknown},
		{Path: openapi.SwaggerUIInitPath, Status: 200, Err: brokeOff, Outcome: errkind.Timeout, Answer: PathUnknown}}
	if !slices.Equal(p.Failed, want) || answered() != 9 {
		t.Fatalf("probe %+v", p)
	}
	// The gaps are Note's; the failures are the session's tally (plan 03b).
	rf := report.NewFinish("t", "", "", "")
	p.Note(rf)
	rf.AddTally(last.Tally())
	r := rf.Done()
	if f := r.Failures(); f == nil || f.ConnRefused != 1 || f.ServerErrors != 1 || f.Timeout != 1 || f.Requests() != 3 {
		t.Errorf("failures %+v", r.Failures())
	}
	gaps := []report.Gap{
		{Cause: report.GapNoAnswer, Path: "/openapi.json", Detail: refused.Error()},
		{Cause: report.GapNoAnswer, Path: "/swagger.json", Detail: "the target answered 503"},
		{Cause: report.GapTooLarge, Path: "/v3/api-docs", Detail: tooLarge.Error()},
		{Cause: report.GapNoAnswer, Path: "/v2/api-docs", Detail: "the target answered 429"},
		{Cause: report.GapNoAnswer, Path: "/api-docs", Detail: "the target answered 401"},
		{Cause: report.GapNoAnswer, Path: "/api/openapi.json", Detail: "the target answered 302"},
		{Cause: report.GapNoAnswer, Path: "/api/swagger.json", Detail: "the target answered 403"},
		{Cause: report.GapNoAnswer, Path: openapi.SwaggerUIInitPath, Detail: brokeOff.Error()},
	}
	if !slices.Equal(r.Gaps(), gaps) || r.GapCount() != 8 || !slices.Equal(p.Unknown(), []string{"/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs", "/api-docs", "/api/openapi.json", "/api/swagger.json", openapi.SwaggerUIInitPath}) {
		t.Errorf("gaps %+v", r.Gaps())
	}
	nonef := report.NewFinish("t", "", "", "")
	(Probe{}).Note(nonef)
	none := nonef.Done()
	if none.Failures() != nil || none.GapCount() != 0 {
		t.Errorf("nothing failed, got %+v", none)
	}
}

// Every inconclusive outcome at a spec path is listed as a gap (ADR 0076);
// Note counts no failure, since the session counts every request (plan
// 03b), so nothing is counted twice.
func TestNoteEveryOutcome(t *testing.T) {
	for o := errkind.Outcome(0); o < errkind.NumOutcomes; o++ {
		if !o.Inconclusive() {
			continue
		}
		rf := report.NewFinish("t", "", "", "")
		Probe{Failed: []Failed{{Path: "/openapi.json", Status: 503, Outcome: o, Answer: SpecPathAnswer(o, 503)}}}.Note(rf)
		r := rf.Done()
		want := report.GapNoAnswer
		if o == errkind.TooLarge {
			want = report.GapTooLarge
		}
		if r.GapCount() != 1 || r.Gaps()[0].Cause != want || r.Failures() != nil {
			t.Errorf("outcome %d: gaps %+v, failures %+v", o, r.Gaps(), r.Failures())
		}
	}
}

// The table of spec path answers covers every outcome and the statuses
// that matter, and only it decides (ADR 0076 item 5).
func TestSpecPathAnswer(t *testing.T) {
	for o := errkind.Outcome(0); o < errkind.NumOutcomes; o++ {
		if o.Inconclusive() && SpecPathAnswer(o, 200) != PathUnknown {
			t.Errorf("outcome %d: %d", o, SpecPathAnswer(o, 200))
		}
	}
	seen := map[PathAnswer]bool{}
	for status, want := range map[errkind.Status]PathAnswer{200: PathRead, 404: PathNone, 410: PathNone, 400: PathUnknown, 405: PathUnknown, 401: PathUnknown, 403: PathUnknown, 301: PathUnknown, 302: PathUnknown, 307: PathUnknown, 204: PathUnknown} {
		if got := SpecPathAnswer(errkind.Answered, status); got != want {
			t.Errorf("%d: %d, want %d", status, got, want)
		}
		seen[want] = true
	}
	seen[SpecPathAnswer(errkind.ServerError, 503)] = true
	for a := PathAnswer(0); a < numPathAnswers; a++ {
		if !seen[a] {
			t.Errorf("answer %d has no case", a)
		}
	}
}

// The real errors egress.SendHeader gives, not stand-ins: a decision on the
// dialer's own error (*net.OpError) passed every test built on errkind's
// bare kinds (fresh review round 7, PR #102). A refused spec path is
// unknown, never "none here".
func TestProbeSpecsRealRefused(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	u, err := target.Parse("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	cfg := egress.Config{Target: u, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test", ReadOnly: true}
	p, err := probeSpecs(context.Background(), nil, cfg, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Specs) != 0 || answered() != 0 || !slices.Equal(p.Unknown(), Paths()) {
		t.Fatalf("probe %+v", p)
	}
	for _, f := range p.Failed {
		if f.Outcome != errkind.Refused {
			t.Errorf("%s: %v (%v), want refused", f.Path, f.Outcome, f.Err)
		}
	}
}

// An interrupt that ends a probe is SiegeKit's own, not the target's: the
// probe stops with the interrupt and lists no failed path for it (owner
// review of PR #102: a cancel read as "no answer" was listed as a gap).
func TestProbeSpecsInterrupt(t *testing.T) {
	for name, status := range map[string]errkind.Status{"before the head": 0, "mid-body": 200} {
		ctx, cancel := context.WithCancel(context.Background())
		get := func(context.Context, egress.Config, string, int64) (errkind.Status, []byte, error) {
			cancel()
			return status, nil, fmt.Errorf("read: %w", context.Canceled)
		}
		p, err := probeSpecs(ctx, get, egress.Config{}, 0)
		if !errors.Is(err, context.Canceled) || len(p.Failed) != 0 || answered() != 0 || p.Tried != 1 {
			t.Errorf("%s: err %v, probe %+v", name, err, p)
		}
	}
}

// A probe that times out stops the rest: they are listed as not tried
// (gaps, spec unknown), not sent and not counted (owner review of PR #102:
// 11 paths took 166 s through siegekit scan on a target that stalls).
func TestProbeSpecsStopsAfterTimeout(t *testing.T) {
	timedOut := fmt.Errorf("the target did not answer: %w", errkind.ErrTimeout)
	var sent []string
	get := func(_ context.Context, _ egress.Config, path string, _ int64) (errkind.Status, []byte, error) {
		sent = append(sent, path)
		if path == Paths()[1] {
			return 0, nil, timedOut
		}
		return 404, nil, nil
	}
	old := sleep
	sleep = func(context.Context, time.Duration) error { return nil }
	t.Cleanup(func() { sleep = old })
	p, err := probeSpecs(context.Background(), get, cfgFor(t), 100)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sent, Paths()[:2]) || p.Tried != 2 || answered() != 1 {
		t.Fatalf("sent %q, probe %+v", sent, p)
	}
	if !slices.Equal(p.Unknown(), Paths()[1:]) || p.Failed[0].Outcome != errkind.Timeout {
		t.Errorf("unknown %q, failed %+v", p.Unknown(), p.Failed)
	}
	rf := report.NewFinish("t", "", "", "")
	p.Note(rf)
	rf.AddTally(last.Tally())
	r := rf.Done()
	if f := r.Failures(); f == nil || *f != (report.Failures{Timeout: 1}) || r.GapCount() != len(Paths())-1 {
		t.Errorf("failures %+v, %d gaps", r.Failures(), r.GapCount())
	}
	if g := r.Gaps()[1]; g.Path != Paths()[2] || !strings.Contains(g.Detail, "not tried") {
		t.Errorf("gap %+v", g)
	}
}

// A 200 login page at a spec path is a login wall, so the spec there is
// unknown; a 200 page with no password input (an SPA's catch-all index)
// is still "no spec here" (owner review of PR #102, R5-6).
func TestProbeSpecsLoginPage(t *testing.T) {
	login := []byte(`<html><body><form method=post action=/login><input name=user><input type="Password" name=pw><button>Log in</button></form></body></html>`)
	spa := []byte(`<html><body><app-root></app-root><script src=main.js></script></body></html>`)
	get := func(_ context.Context, _ egress.Config, path string, _ int64) (errkind.Status, []byte, error) {
		if path == Paths()[0] || path == openapi.SwaggerUIInitPath {
			return 200, login, nil
		}
		return 200, spa, nil
	}
	old := sleep
	sleep = func(context.Context, time.Duration) error { return nil }
	t.Cleanup(func() { sleep = old })
	p, err := probeSpecs(context.Background(), get, cfgFor(t), 100)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{Paths()[0], openapi.SwaggerUIInitPath}
	if !slices.Equal(p.Unknown(), want) || len(p.Specs) != 0 || answered() != len(Paths()) {
		t.Fatalf("unknown %q, probe %+v", p.Unknown(), p)
	}
	rf := report.NewFinish("t", "", "", "")
	p.Note(rf)
	r := rf.Done()
	if r.Failures() != nil || r.GapCount() != 2 || !strings.Contains(r.Gaps()[0].Detail, "login page") {
		t.Errorf("failures %+v, gaps %+v", r.Failures(), r.Gaps())
	}
}

// A spec whose text holds a login form as an example is still a spec.
func TestProbeSpecsSpecWithLoginExample(t *testing.T) {
	spec := []byte(`{"openapi":"3.0.0","info":{"title":"t","version":"1","description":"<form><input type=password></form>"},"paths":{"/a":{"get":{"responses":{"200":{"description":"ok"}}}}}}`)
	get := func(_ context.Context, _ egress.Config, path string, _ int64) (errkind.Status, []byte, error) {
		if path == Paths()[0] {
			return 200, spec, nil
		}
		return 404, nil, nil
	}
	old := sleep
	sleep = func(context.Context, time.Duration) error { return nil }
	t.Cleanup(func() { sleep = old })
	p, err := probeSpecs(context.Background(), get, cfgFor(t), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Specs) != 1 || len(p.Unknown()) != 0 {
		t.Fatalf("specs %d, unknown %q", len(p.Specs), p.Unknown())
	}
}
