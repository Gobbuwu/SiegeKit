package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/sarif"
)

func run(status Status, fs ...findings.Finding) *Run {
	return &Run{
		SiegeKitVersion: "0.0.0-test", Target: "./app", Mode: "local",
		Started:  time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC),
		Plugins:  []PluginResult{{ID: "gitleaks", Family: "secrets", Tool: "gitleaks", Version: "8", s: shown{Status: Ran}}, {ID: "semgrep", Family: "sast", Tool: "semgrep", Version: "1", s: shown{Status: status}}},
		Findings: fs,
	}
}

func TestHeadlineNeverClaimsSecure(t *testing.T) {
	h := run(Ran).Headline()
	if !strings.Contains(h, "does not mean the application is secure") {
		t.Fatalf("clean headline must carry the caveat: %q", h)
	}
	for _, r := range []*Run{run(Ran), run(Failed), {}} {
		var b bytes.Buffer
		if err := WriteHTML(&b, r); err != nil {
			t.Fatal(err)
		}
		// The required caveat contains "is secure."; remove it before checking.
		low := strings.ReplaceAll(strings.ToLower(b.String()), "does not mean the application is secure.", "")
		for _, banned := range []string{"passed", "all clear", "is secure.", "you are safe"} {
			if strings.Contains(low, banned) {
				t.Errorf("report contains banned wording %q", banned)
			}
		}
		if !strings.Contains(b.String(), "Not tested by SiegeKit") {
			t.Error("report missing 'Not tested' section")
		}
	}
	if got := (&Run{}).Headline(); !strings.Contains(got, "Nothing was tested") {
		t.Errorf("empty run headline: %q", got)
	}
}

func TestExitCodes(t *testing.T) {
	high := findings.Finding{RuleID: "x", Severity: findings.High}
	low := findings.Finding{RuleID: "y", Severity: findings.Low}
	cases := []struct {
		r    *Run
		want int
	}{
		{run(Ran), ExitClean},
		{run(Failed), ExitIncomplete},
		{run(TimedOut), ExitIncomplete},
		{run(Ran, high), ExitFindings},
		{run(Failed, high), ExitFindings},
		{run(Ran, low), ExitClean},
		{&Run{}, ExitIncomplete},
	}
	for i, c := range cases {
		if got := c.r.ExitCode(findings.Medium, false); got != c.want {
			t.Errorf("case %d: exit %d, want %d", i, got, c.want)
		}
	}
}

func TestHTMLEscapesToolOutput(t *testing.T) {
	evil := findings.Finding{RuleID: "xss", Title: `<script>alert(1)</script>`, Message: `<img src=x onerror=alert(1)>`, Snippet: `"><svg onload=1>`, Location: findings.Location{URI: `javascript:alert(1)`}}
	var b bytes.Buffer
	if err := WriteHTML(&b, run(Ran, evil)); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, raw := range []string{"<script>alert", "<img src=x", "<svg onload"} {
		if strings.Contains(out, raw) {
			t.Errorf("unescaped tool output in HTML: %q", raw)
		}
	}
	if !strings.Contains(out, "default-src 'none'") {
		t.Error("missing Content-Security-Policy")
	}
	if strings.Contains(out, "<script") || strings.Contains(out, "http://") {
		t.Error("report must not contain scripts or external resources")
	}
}

func TestSARIFRoundTrip(t *testing.T) {
	f := findings.Finding{RuleID: "sqli", Title: "SQL injection", Message: "m", Severity: findings.High, CWEs: []string{"CWE-89"}, Location: findings.Location{URI: "a.py", StartLine: 3}, Sources: []findings.Source{{Plugin: "semgrep", RuleID: "sqli"}}}
	f.ComputeFingerprint()
	var b bytes.Buffer
	if err := WriteSARIF(&b, run(Ran, f)); err != nil {
		t.Fatal(err)
	}
	l, err := sarif.Read(&b)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := sarif.ToFindings(l, sarif.Options{Plugin: "siegekit", Family: "sast"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Fingerprint != f.Fingerprint || fs[0].Severity != findings.High {
		t.Fatalf("round trip mismatch: %+v", fs)
	}
}

func TestAgentFacingFields(t *testing.T) {
	f := findings.Finding{RuleID: "B602", Title: "shell", Severity: findings.High, Location: findings.Location{URI: "a.py", StartLine: 3},
		HelpURI: "https://bandit.readthedocs.io/x?a=1&b=2", Sources: []findings.Source{{Plugin: "bandit", RuleID: "B602"}}}
	f.ComputeFingerprint()
	var j, s, h bytes.Buffer
	if err := WriteJSON(&j, run(Ran, f)); err != nil {
		t.Fatal(err)
	}
	var got struct {
		SchemaVersion int `json:"schemaVersion"`
		Target        string
		Findings      []findings.Finding
	}
	if err := json.Unmarshal(j.Bytes(), &got); err != nil || got.SchemaVersion != SchemaVersion || got.Target != "./app" || got.Findings[0].HelpURI != f.HelpURI {
		t.Fatalf("report.json: %+v %v\n%s", got, err, j.String())
	}
	if err := WriteSARIF(&s, run(Ran, f)); err != nil || !strings.Contains(s.String(), `"helpUri": "https://bandit.readthedocs.io/x?a=1\u0026b=2"`) {
		t.Errorf("SARIF rule has no helpUri: %v\n%s", err, s.String())
	}
	if err := WriteHTML(&h, run(Ran, f)); err != nil || !strings.Contains(h.String(), `<a href="https://bandit.readthedocs.io/x?a=1&amp;b=2" rel="noreferrer">`) {
		t.Errorf("HTML has no help link: %v", err)
	}
}

// TestHTMLShowsProxyCounts checks that the HTML report shows, per check,
// the requests the target answered and what the egress proxy refused
// (ADR 0023), escaped.
func TestHTMLShowsProxyCounts(t *testing.T) {
	r := run(Ran)
	r.Plugins[1].s.Requests, r.Plugins[1].s.Refused, r.Plugins[1].s.RefusedTo = 94, 2, []string{"CONNECT other.test:443", "GET <b>x"}
	r.Plugins[1].s.Input = "OpenAPI spec <x>.yaml"
	var b bytes.Buffer
	if err := WriteHTML(&b, r); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	want := "Requests answered by the target: 94. Refused by SiegeKit: 2 (<code>CONNECT other.test:443</code>, <code>GET &lt;b&gt;x</code>)."
	if !strings.Contains(out, want) {
		t.Errorf("HTML lacks %q", want)
	}
	if !strings.Contains(out, "<br>Tested from: OpenAPI spec &lt;x&gt;.yaml") {
		t.Error("HTML lacks the escaped input")
	}
	if strings.Count(out, "Requests answered by the target") != 1 {
		t.Error("counts shown for a check with no requests")
	}
}

// TestCheckCauses checks that a skip with no valid cause is never read as
// an acceptable skip (ADR 0041).
func TestCheckCauses(t *testing.T) {
	r := &Run{Plugins: []PluginResult{
		{ID: "a", s: shown{Status: Skipped, Cause: CauseNoFiles, Reason: "no files matching *.go"}},
		{ID: "b", s: shown{Status: Skipped, Reason: "no cause"}},
		{ID: "c", s: shown{Status: Skipped, Cause: "no files", Reason: "misspelled cause"}},
		{ID: "d", s: shown{Status: Ran}},
		{ID: "e", s: shown{Status: Failed, Reason: "tool error"}},
	}}
	if bad := r.CheckCauses(); !slices.Equal(bad, []string{"b", "c"}) {
		t.Fatalf("CheckCauses = %v", bad)
	}
	if r.Plugins[0].Status() != Skipped || r.Plugins[1].Status() != Failed || r.Plugins[2].Status() != Failed || r.Plugins[4].Status() != Failed {
		t.Errorf("statuses: %+v", r.Plugins)
	}
	if !strings.Contains(r.Plugins[1].Reason(), "SiegeKit bug") || r.Complete() {
		t.Errorf("a skip with no cause must make the run incomplete: %+v", r.Plugins[1])
	}
	for _, c := range Causes {
		if !c.Valid() {
			t.Errorf("%q not valid", c)
		}
	}
	if !CauseDeclined.MissingDependency() || !CauseMissingDependency.MissingDependency() || CauseNoFiles.MissingDependency() || CauseTargetMode.MissingDependency() || CauseProfile.MissingDependency() {
		t.Error("MissingDependency must be true for missing-dependency and declined only")
	}
	var j bytes.Buffer
	if err := WriteJSON(&j, r); err != nil || !strings.Contains(j.String(), `"cause": "no-files"`) {
		t.Errorf("report.json has no cause: %v\n%s", err, j.String())
	}
}

func TestGapsAndRequireComplete(t *testing.T) {
	r := run(Ran)
	a, b, c := NewFinish("a", "", "", ""), NewFinish("b", "", "", ""), NewFinish("c", "", "", "")
	a.Ran(0)
	for i := 0; i < MaxGaps+3; i++ {
		a.AddGap(Gap{Cause: GapTooLarge, Path: fmt.Sprintf("big%d.json", i)})
	}
	// A gap wins over a completeness signal (ADR 0067).
	a.MarkComplete()
	b.Ran(0)
	b.MarkComplete()
	c.Ran(0)
	c.MarkComplete()
	c.Stop(StopMemoryKill, "the kernel killed it")
	r.Plugins = []PluginResult{a.Done(), b.Done(), c.Done()}
	if p := r.Plugins[0]; p.GapCount() != MaxGaps+3 || len(p.Gaps()) != MaxGaps || p.Completeness() != WithGaps {
		t.Fatalf("gaps %d listed %d completeness %q", p.GapCount(), len(p.Gaps()), p.Completeness())
	}
	if r.Plugins[1].Completeness() != Complete || r.Plugins[2].Completeness() != "" {
		t.Fatalf("completeness %q %q", r.Plugins[1].Completeness(), r.Plugins[2].Completeness())
	}
	if !strings.Contains(r.Plugins[0].GapNote(), "203 not checked: big0.json (too-large)") {
		t.Errorf("note %q", r.Plugins[0].GapNote())
	}
	r.Plugins = r.Plugins[:2] // without the stopped check
	if got := r.ExitCode(findings.Medium, false); got != ExitClean {
		t.Errorf("gaps alone: exit %d, want %d", got, ExitClean)
	}
	if got := r.ExitCode(findings.Medium, true); got != ExitIncomplete {
		t.Errorf("gaps with --require-complete: exit %d, want %d", got, ExitIncomplete)
	}
	plain := NewFinish("plain", "", "", "")
	plain.Ran(0)
	if p := plain.Done(); p.Completeness() != NotProven {
		t.Errorf("a check with no signal must be not proven, got %q", p.Completeness())
	}
	var j bytes.Buffer
	if err := WriteJSON(&j, r); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"gapCount": 203`, `"cause": "too-large"`, `"completeness": "gaps"`} {
		if !strings.Contains(j.String(), want) {
			t.Errorf("report.json lacks %s", want)
		}
	}
}

// TestURLGapPath: a gap's path holds no query, fragment or path parameter,
// where a session ID can be (ADR 0087), and the same gap is listed once
// but counted each time.
func TestURLGapPath(t *testing.T) {
	for in, want := range map[string]string{
		"/app/orders;jsessionid=A1B2C3D4?t=1#x": "/app/orders",
		"/a;v=1/b;x/c":                          "/a/b/c",
		"/search?q=secret":                      "/search",
		"?q=1":                                  "/",
		"/plain":                                "/plain",
	} {
		if got := URLGapPath(in); got != want {
			t.Errorf("URLGapPath(%q) = %q, want %q", in, got, want)
		}
	}
	f := NewFinish("a", "", "", "")
	f.Ran(0)
	g := Gap{Cause: GapOverLimit, Path: URLGapPath("/x?id=1"), Detail: "d"}
	f.AddGaps(g, Gap{Cause: GapOverLimit, Path: URLGapPath("/x?id=2"), Detail: "d"})
	if p := f.Done(); p.GapCount() != 2 || !slices.Equal(p.Gaps(), []Gap{g}) {
		t.Errorf("count %d gaps %+v", p.GapCount(), p.Gaps())
	}
}

func TestVerdictSentence(t *testing.T) {
	tool := findings.Finding{RuleID: "t", Verdict: findings.Tool}
	own := findings.Finding{RuleID: "o", Verdict: findings.Confirmed}
	hand := findings.Finding{RuleID: "h", Verdict: findings.CheckByHand}
	if got := run(Ran, tool, own, hand, own).VerdictSentence(); got != "Of these, 2 confirmed by SiegeKit's own checks, 1 to check by hand, and 1 reported by a tool and not checked again by SiegeKit." {
		t.Errorf("counts: %q", got)
	}
	// No findings, or nothing ran: the headline already says it all.
	for _, r := range []*Run{run(Ran), {Findings: []findings.Finding{own}}} {
		if got := r.VerdictSentence(); got != "" {
			t.Errorf("want no sentence, got %q", got)
		}
	}
}

// TestFoundBy: a check's line counts the run's findings that name it after
// merging, and says how many results its tool reported before, when that
// differs (Porchlet R1 note N3, ADR 0088).
func TestFoundBy(t *testing.T) {
	zap := NewFinish("zap", "dast", "zap", "2.17.0")
	zap.Ran(135) // one alert per URL ZAP saw, merged below
	nuclei := NewFinish("nuclei", "dast", "nuclei", "3")
	nuclei.Ran(1)
	quiet := NewFinish("ffuf", "dast", "ffuf", "2")
	quiet.Ran(0)
	src := func(ids ...string) []findings.Source {
		var out []findings.Source
		for _, id := range ids {
			out = append(out, findings.Source{Plugin: id, RuleID: "r"})
		}
		return out
	}
	r := &Run{Target: "http://app.test/", Mode: "local", Started: time.Unix(0, 0).UTC(),
		Plugins: []PluginResult{zap.Done(), nuclei.Done(), quiet.Done()},
		Findings: []findings.Finding{
			{RuleID: "a", Title: "A", Severity: findings.Low, Sources: src("zap", "nuclei")},
			{RuleID: "b", Title: "B", Severity: findings.Low, Sources: src("zap")},
		}}
	for _, c := range []struct {
		id    string
		n     int
		merge string
	}{{"zap", 2, "135 result(s) from the tool before merging"}, {"nuclei", 1, ""}, {"ffuf", 0, ""}} {
		p := r.Plugins[slices.IndexFunc(r.Plugins, func(p PluginResult) bool { return p.ID == c.id })]
		if r.FoundBy(c.id) != c.n || r.MergedNote(p) != c.merge {
			t.Errorf("%s: %d %q", c.id, r.FoundBy(c.id), r.MergedNote(p))
		}
	}
	var b bytes.Buffer
	if err := WriteHTML(&b, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "<td>2 (135 result(s) from the tool before merging)</td>") || !strings.Contains(b.String(), "<td>1</td></tr>") {
		t.Errorf("HTML:\n%s", b.String())
	}
}

func TestLanguagesReporting(t *testing.T) {
	r := run(Ran)
	r.Languages = &Languages{
		Detected:   []string{"Go", "Python", "Rust"},
		Analyzed:   []string{"Go", "Python"},
		Unanalyzed: []string{"Rust"},
	}
	want := "Languages detected: Go, Python, Rust. Code analyzers ran for: Go, Python. No code analyzer ran for: Rust (dependencies, secrets and configuration files are still checked)."
	if got := r.LanguagesSummaryLine(); got != want {
		t.Fatalf("LanguagesSummaryLine = %q, want %q", got, want)
	}
	var j, h bytes.Buffer
	if err := WriteJSON(&j, r); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`"languages"`, `"detected"`, `"analyzed"`, `"unanalyzed"`, `"Rust"`} {
		if !strings.Contains(j.String(), s) {
			t.Errorf("report.json missing %s:\n%s", s, j.String())
		}
	}
	if err := WriteHTML(&h, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.String(), want) {
		t.Errorf("HTML missing languages summary:\n%s", h.String())
	}
	// Empty or nil Languages produces no summary line.
	if got := (&Run{}).LanguagesSummaryLine(); got != "" {
		t.Errorf("nil Languages: got %q", got)
	}
	if got := (&Run{Languages: &Languages{Detected: []string{}, Analyzed: []string{}, Unanalyzed: []string{}}}).LanguagesSummaryLine(); got != "" {
		t.Errorf("empty Languages: got %q", got)
	}
	// All languages analyzed omits the unanalyzed sentence.
	all := &Run{Languages: &Languages{Detected: []string{"Go"}, Analyzed: []string{"Go"}, Unanalyzed: []string{}}}
	if got := all.LanguagesSummaryLine(); got != "Languages detected: Go. Code analyzers ran for: Go." {
		t.Errorf("all analyzed: got %q", got)
	}
}

func TestCompletenessVocabulary(t *testing.T) {
	if !slices.Contains(Stops, StopToolLimit) || StopToolLimit != "tool-limit" {
		t.Fatalf("Stops missing StopToolLimit: %v", Stops)
	}
	if !slices.Contains(GapCauses, GapBinary) || GapBinary != "binary" {
		t.Fatalf("GapCauses missing GapBinary: %v", GapCauses)
	}
	if !slices.Contains(GapCauses, GapSymlink) || GapSymlink != "symlink" {
		t.Fatalf("GapCauses missing GapSymlink: %v", GapCauses)
	}
	if !slices.Contains(GapCauses, GapNotRun) || GapNotRun != "not-run" {
		t.Fatalf("GapCauses missing GapNotRun: %v", GapCauses)
	}
	if !slices.Equal(CompletenessValues, []Completeness{Complete, WithGaps, NotProven}) {
		t.Fatalf("CompletenessValues = %v", CompletenessValues)
	}
}

func TestWriteJSONIncludesNotTested(t *testing.T) {
	want := NotTested([]string{"extra url item"}, false)
	var with bytes.Buffer
	if err := WriteJSON(&with, &Run{NotTested: want}); err != nil {
		t.Fatal(err)
	}
	var got struct {
		NotTested []string `json:"notTested"`
	}
	if err := json.Unmarshal(with.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.NotTested, want) {
		t.Fatalf("notTested = %v, want %v", got.NotTested, want)
	}
	var empty bytes.Buffer
	if err := WriteJSON(&empty, &Run{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(empty.String(), `"notTested"`) {
		t.Fatalf("empty NotTested should be omitted from report.json, got %s", empty.String())
	}
}

func TestNotTestedDOMXSS(t *testing.T) {
	urlItems := []string{"extra url item"}
	notRun := NotTested(urlItems, false)
	if len(notRun) < 3 || notRun[1] != DOMXSSNotTested {
		t.Fatalf("expected DOMXSSNotTested at index 1, got %v", notRun)
	}
	for _, want := range []string{"DOM XSS", "40026", "--zap-browser"} {
		if !strings.Contains(DOMXSSNotTested, want) {
			t.Errorf("DOMXSSNotTested missing %q: %q", want, DOMXSSNotTested)
		}
	}
	tested := NotTested(urlItems, true)
	if strings.Contains(strings.Join(tested, "\n"), "40026") || strings.Contains(strings.Join(tested, "\n"), "DOM XSS") {
		t.Fatalf("NotTested(..., true) should omit DOM XSS item, got %v", tested)
	}
	if len(tested) != len(notRun)-1 || tested[0] != notRun[0] || tested[1] != "extra url item" {
		t.Fatalf("unexpected NotTested(..., true) order: %v", tested)
	}
	for _, stale := range []string{"M2.10", "until request limits are measured", "sqlmap", "Nikto"} {
		if strings.Contains(notRun[0], stale) {
			t.Errorf("notTested[0] still contains stale text %q: %q", stale, notRun[0])
		}
	}
	if !strings.Contains(notRun[0], "except login-throttle's capped POST logins when explicitly configured and confirmed") {
		t.Errorf("notTested[0] missing finalized deployed login-throttle note: %q", notRun[0])
	}
}
