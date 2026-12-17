package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
)

func f(rule, plugin string) findings.Finding {
	x := findings.Finding{RuleID: rule, Location: findings.Location{URI: "a.go", StartLine: 1}, Sources: []findings.Source{{Plugin: plugin, RuleID: rule}}}
	x.ComputeFingerprint()
	return x
}

func TestSaveLoadList(t *testing.T) {
	s := &Store{Dir: filepath.Join(t.TempDir(), "runs")}
	r := &report.Run{Target: "./My App!", Started: time.Date(2026, 11, 18, 1, 2, 3, 0, time.UTC), Findings: []findings.Finding{f("r1", "p")}}
	id, err := s.Save(r, r.Target)
	if err != nil {
		t.Fatal(err)
	}
	if id != "20261118T010203Z-my-app" {
		t.Fatalf("id = %q", id)
	}
	// The same second again: never overwritten, saved with a suffix.
	for n := 2; n <= 9; n++ {
		if id2, err := s.Save(r, r.Target); err != nil || id2 != id+"-"+strconv.Itoa(n) {
			t.Fatalf("second save: %q %v", id2, err)
		}
	}
	if _, err := s.Save(r, r.Target); err == nil {
		t.Fatal("expected an error after nine runs in one second")
	}
	got, err := s.Load(id)
	if err != nil || len(got.Findings) != 1 {
		t.Fatalf("load: %v %+v", err, got)
	}
	ids, err := s.List()
	if err != nil || len(ids) != 9 || ids[0] != id || ids[8] != id+"-9" {
		t.Fatalf("list: %v %v", ids, err)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(filepath.Join(s.Dir, id+".json"))
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("run file mode %v, want 0600", st.Mode().Perm())
		}
	}
	for _, bad := range []string{"../etc/passwd", "x", "20261118T010203Z-../../a"} {
		if _, err := s.Load(bad); err == nil {
			t.Errorf("Load(%q) should be rejected", bad)
		}
	}
}

func TestCompareDoesNotCallUncheckedFindingsFixed(t *testing.T) {
	prev := &report.Run{Findings: []findings.Finding{f("a", "semgrep"), f("b", "gitleaks"), f("c", "semgrep")}}
	cur := &report.Run{
		Plugins:  []report.PluginResult{saved("semgrep", report.Ran, "", "", 0, 0), saved("gitleaks", report.Failed, "", "", 0, 0)},
		Findings: []findings.Finding{f("c", "semgrep"), f("d", "semgrep")},
	}
	d := Compare(prev, cur)
	if len(d.Fixed) != 1 || d.Fixed[0].RuleID != "a" {
		t.Errorf("fixed = %+v", d.Fixed)
	}
	if len(d.New) != 1 || d.New[0].RuleID != "d" {
		t.Errorf("new = %+v", d.New)
	}
	if len(d.Still) != 2 {
		t.Errorf("still = %+v (b must stay because gitleaks failed)", d.Still)
	}
}

func TestListMissingDir(t *testing.T) {
	ids, err := (&Store{Dir: filepath.Join(t.TempDir(), "none")}).List()
	if err != nil || ids != nil {
		t.Fatalf("got %v %v", ids, err)
	}
}

func TestComparison(t *testing.T) {
	prev := &report.Run{SiegeKitVersion: "0.1", Started: time.Date(2026, 11, 18, 1, 2, 3, 0, time.UTC),
		Findings: []findings.Finding{f("a", "semgrep"), f("b", "gitleaks"), f("c", "semgrep")}}
	cur := &report.Run{
		SiegeKitVersion: "0.1",
		Plugins:         []report.PluginResult{saved("semgrep", report.Ran, "", "", 0, 0), saved("gitleaks", report.Failed, "", "", 0, 0)},
		Findings:        []findings.Finding{f("c", "semgrep"), f("d", "semgrep")},
	}
	c := Comparison("id1", prev, cur)
	if c.PreviousRun != "id1" || len(c.New) != 1 || c.New[0] != f("d", "semgrep").Fingerprint ||
		len(c.Fixed) != 1 || c.Fixed[0].RuleID != "a" || len(c.NotRechecked) != 1 || c.NotRechecked[0].RuleID != "b" || c.StillPresent != 1 {
		t.Fatalf("comparison %+v", c)
	}
	if s := c.Summary(); s != "Since the last scan of this target (2026-11-18 01:02 UTC): 1 new, 1 fixed, 1 still present, 1 not checked again because their check could not run, did not complete, or could not test them this time." || len(c.NotRun) != 0 {
		t.Errorf("summary %q, not run %d", s, len(c.NotRun))
	}
	if c.VersionNote("0.1") != "" || !strings.Contains(c.VersionNote("0.2"), "SiegeKit 0.1, this one 0.2") {
		t.Error("version note")
	}
	// Empty lists, never null, in report.json.
	e := Comparison("id2", &report.Run{}, &report.Run{})
	if e.New == nil || e.Fixed == nil || e.NotRechecked == nil || e.NotRun == nil {
		t.Errorf("nil list in %+v", e)
	}
}

// A finding whose checks were all left out of this run, by --only or --skip
// (not in the run at all) or by --profile (skipped with that cause), is "not
// run", not "not checked again" (SK-9, ADR 0063). One check that could not
// run or did not complete makes it "not checked again".
func TestComparisonLeftOut(t *testing.T) {
	both := f("both", "gitleaks")
	both.Sources = append(both.Sources, findings.Source{Plugin: "trivy", RuleID: "both"})
	prev := &report.Run{Started: time.Date(2026, 11, 18, 1, 2, 3, 0, time.UTC),
		Findings: []findings.Finding{f("only", "gitleaks"), f("profile", "zap-active"), f("missing", "trivy"), both}}
	for name, tc := range map[string]struct {
		plugins      []report.PluginResult
		notRun       []string
		notRechecked []string
	}{
		"left out by --only, --skip and --profile": {
			plugins: []report.PluginResult{saved("zap-active", report.Skipped, report.CauseProfile, "", 0, 0)},
			notRun:  []string{"only", "profile", "missing", "both"},
		},
		"a dependency is missing": {
			plugins:      []report.PluginResult{saved("trivy", report.Skipped, report.CauseMissingDependency, "", 0, 0)},
			notRun:       []string{"only", "profile"},
			notRechecked: []string{"missing", "both"},
		},
		"timed out": {
			plugins:      []report.PluginResult{saved("gitleaks", report.TimedOut, "", "", 0, 0), saved("zap-active", report.Skipped, report.CauseProfile, "", 0, 0)},
			notRun:       []string{"profile", "missing"},
			notRechecked: []string{"only", "both"},
		},
	} {
		c := Comparison("id", prev, &report.Run{Plugins: tc.plugins})
		var notRun, notRechecked []string
		for _, x := range c.NotRun {
			notRun = append(notRun, x.RuleID)
		}
		for _, x := range c.NotRechecked {
			notRechecked = append(notRechecked, x.RuleID)
		}
		slices.Sort(notRun)
		slices.Sort(notRechecked)
		slices.Sort(tc.notRun)
		slices.Sort(tc.notRechecked)
		if !slices.Equal(notRun, tc.notRun) || !slices.Equal(notRechecked, tc.notRechecked) || len(c.Fixed) != 0 {
			t.Errorf("%s: not run %v, not checked again %v, fixed %d", name, notRun, notRechecked, len(c.Fixed))
		}
	}
	c := Comparison("id", prev, &report.Run{})
	if s := c.Summary(); !strings.HasSuffix(s, ": 0 new, 0 fixed, 0 still present, 4 not run this time because their check was left out (--only, --skip or --profile).") {
		t.Errorf("summary %q", s)
	}
	// They stay open: the next run that checks them reports them as still
	// present or fixed, never as new.
	run2 := &report.Run{Comparison: c}
	if c2 := Comparison("id2", run2, &report.Run{Plugins: []report.PluginResult{saved("gitleaks", report.Ran, "", "", 0, 0)}, Findings: []findings.Finding{both}}); len(c2.New) != 0 || c2.StillPresent != 1 || len(c2.Fixed) != 1 || len(c2.NotRun) != 2 {
		t.Errorf("next run: %+v", c2)
	}
}

func TestLatest(t *testing.T) {
	s := &Store{Dir: filepath.Join(t.TempDir(), "runs")}
	if id, r, err := s.Latest("/a"); id != "" || r != nil || err != nil {
		t.Fatalf("empty store: %q %v %v", id, r, err)
	}
	for i, target := range []string{"/a", "/a", "/b"} {
		r := &report.Run{Target: target, SiegeKitVersion: strconv.Itoa(i), Started: time.Date(2026, 11, 18, 1, 0, i, 0, time.UTC)}
		if _, err := s.Save(r, "app"); err != nil {
			t.Fatal(err)
		}
	}
	// A run that cannot be read is passed over.
	if err := os.WriteFile(filepath.Join(s.Dir, "20261118T020000Z-app.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	id, r, err := s.Latest("/a")
	if err != nil || id != "20261118T010001Z-app" || r.SiegeKitVersion != "1" {
		t.Fatalf("latest /a: %q %+v %v", id, r, err)
	}
	if id, _, _ := s.Latest("/c"); id != "" {
		t.Errorf("latest /c: %q", id)
	}
}

// A finding that one run could not check again stays in the baseline of
// the next comparison: it is fixed or still present later, never new.
func TestComparisonCarriesNotRechecked(t *testing.T) {
	x := f("x", "gitleaks")
	run1 := &report.Run{Findings: []findings.Finding{x}}
	run2 := &report.Run{Plugins: []report.PluginResult{saved("gitleaks", report.Failed, "", "", 0, 0)}}
	run2.Comparison = Comparison("r1", run1, run2)
	if len(run2.Comparison.NotRechecked) != 1 {
		t.Fatalf("run 2: %+v", run2.Comparison)
	}
	still := &report.Run{Plugins: []report.PluginResult{saved("gitleaks", report.Ran, "", "", 0, 0)}, Findings: []findings.Finding{x}}
	if c := Comparison("r2", run2, still); len(c.New) != 0 || c.StillPresent != 1 {
		t.Errorf("still present: %+v", c)
	}
	fixed := &report.Run{Plugins: []report.PluginResult{saved("gitleaks", report.Ran, "", "", 0, 0)}}
	if c := Comparison("r2", run2, fixed); len(c.Fixed) != 1 {
		t.Errorf("fixed: %+v", c)
	}
	failedAgain := &report.Run{Plugins: []report.PluginResult{saved("gitleaks", report.Failed, "", "", 0, 0)}}
	if c := Comparison("r2", run2, failedAgain); len(c.NotRechecked) != 1 {
		t.Errorf("failed again: %+v", c)
	}
	if n := (&report.Comparison{}).VersionNote("1.0"); !strings.Contains(n, "an unknown version") {
		t.Errorf("note %q", n)
	}
}

// saved is a report line as read from a saved run's report.json.
func saved(id string, status report.Status, cause report.Cause, reason string, requests, found int) report.PluginResult {
	b, err := json.Marshal(map[string]any{"id": id, "status": status, "cause": cause, "reason": reason, "requests": requests, "findings": found})
	var p report.PluginResult
	if err == nil {
		err = json.Unmarshal(b, &p)
	}
	if err != nil {
		panic(err)
	}
	return p
}

// An advisory that got a CVE between runs (Trivy then reports the CVE with
// the old GHSA as an alias) is the same finding, not a new one and a fixed
// one (ADR 0083), also against a report saved before aliases were kept.
func TestCompareRenamedAdvisory(t *testing.T) {
	dep := func(rule string, aliases ...string) findings.Finding {
		x := findings.Finding{RuleID: rule, Aliases: aliases, Family: "sca", Location: findings.Location{URI: "uv.lock", StartLine: 1}, Sources: []findings.Source{{Plugin: "trivy", RuleID: rule}}}
		x.ComputeFingerprint()
		return x
	}
	trivy := []report.PluginResult{saved("trivy", report.Ran, "", "", 0, 1)}
	for name, c := range map[string]struct{ prev, cur findings.Finding }{
		"GHSA got a CVE":         {dep("GHSA-x"), dep("CVE-1", "GHSA-x")},
		"CVE dropped":            {dep("CVE-1", "GHSA-x"), dep("GHSA-x")},
		"both runs have aliases": {dep("CVE-1", "GHSA-x"), dep("GHSA-x", "PYSEC-1")},
	} {
		d := Compare(&report.Run{Findings: []findings.Finding{c.prev}}, &report.Run{Plugins: trivy, Findings: []findings.Finding{c.cur}})
		if len(d.New) > 0 || len(d.Fixed) > 0 || len(d.Still) != 1 {
			t.Errorf("%s: new %d, fixed %d, still %d", name, len(d.New), len(d.Fixed), len(d.Still))
		}
	}
	// An alias names the advisory, not the place, and only dependency
	// findings are compared by alias.
	moved := dep("CVE-1", "GHSA-x")
	moved.Location.StartLine = 2
	moved.ComputeFingerprint()
	notDep := dep("CVE-1", "GHSA-x")
	notDep.Family = "sast"
	notDep.ComputeFingerprint()
	for name, cur := range map[string]findings.Finding{"another place": moved, "not a dependency": notDep} {
		d := Compare(&report.Run{Findings: []findings.Finding{dep("GHSA-x")}}, &report.Run{Plugins: trivy, Findings: []findings.Finding{cur}})
		if len(d.New) != 1 || len(d.Fixed) != 1 {
			t.Errorf("%s: new %d, fixed %d", name, len(d.New), len(d.Fixed))
		}
	}
}

// A finding that is gone because SiegeKit refuted the tool's claim in
// this run is refuted, not fixed (ADR 0091).
func TestComparisonRefuted(t *testing.T) {
	a, b := f("10104", "zap-active"), f("40018", "zap-active")
	fin := report.NewFinish("zap-active", "dast", "zap", "2.17.0")
	fin.Ran(2)
	fin.RefuteFinding(report.RefutedSameAsControl, a, "same")
	prev := &report.Run{Findings: []findings.Finding{a, b}}
	cur := &report.Run{Plugins: []report.PluginResult{fin.Done()}}
	c := Comparison("id1", prev, cur)
	if len(c.Refuted) != 1 || c.Refuted[0].RuleID != "10104" || len(c.Fixed) != 1 || c.Fixed[0].RuleID != "40018" {
		t.Fatalf("refuted %+v, fixed %+v", c.Refuted, c.Fixed)
	}
	if s := c.Summary(); !strings.Contains(s, "1 fixed") || !strings.Contains(s, "1 refuted by SiegeKit (listed") {
		t.Errorf("summary %q", s)
	}
	// Another rule with the same fingerprint (ZAP's is the URL and the
	// CWE) that is gone is fixed, not refuted.
	x := f("40019", "zap-active")
	x.Fingerprint = b.Fingerprint
	fin2 := report.NewFinish("zap-active", "dast", "zap", "2.17.0")
	fin2.Ran(0)
	fin2.RefuteFinding(report.RefutedNoEffect, b, "same")
	c = Comparison("id3", &report.Run{Findings: []findings.Finding{x}}, &report.Run{Plugins: []report.PluginResult{fin2.Done()}})
	if len(c.Refuted) != 0 || len(c.Fixed) != 1 {
		t.Errorf("same fingerprint, other rule: refuted %+v, fixed %+v", c.Refuted, c.Fixed)
	}
	if e := Comparison("id2", &report.Run{}, &report.Run{}); e.Refuted == nil {
		t.Error("nil refuted list")
	}
}

// A prior DOM XSS finding (ZAP rule 40026) is not marked fixed when the next
// run did not test DOM XSS (no --zap-browser or rule 40026 skipped, ADR 0106).
func TestComparisonDOMXSS(t *testing.T) {
	dom := f("40026", "zap-active")
	sqli := f("40018", "zap-active")
	prev := &report.Run{Findings: []findings.Finding{dom, sqli}}
	fin := report.NewFinish("zap-active", "dast", "zap", "2.17.0")
	fin.Ran(0)
	zapRan := []report.PluginResult{fin.Done()}

	// Without DOMXSSTested, 40026 is NotRechecked (never Fixed) while 40018 is Fixed.
	c := Comparison("id1", prev, &report.Run{Plugins: zapRan, DOMXSSTested: false})
	if len(c.Fixed) != 1 || c.Fixed[0].RuleID != "40018" {
		t.Fatalf("DOMXSSTested=false: Fixed = %+v, want only 40018", c.Fixed)
	}
	if len(c.NotRechecked) != 1 || c.NotRechecked[0].RuleID != "40026" {
		t.Fatalf("DOMXSSTested=false: NotRechecked = %+v, want 40026", c.NotRechecked)
	}

	// With DOMXSSTested=true, both 40026 and 40018 are Fixed when absent.
	c = Comparison("id2", prev, &report.Run{Plugins: zapRan, DOMXSSTested: true})
	if len(c.Fixed) != 2 || len(c.NotRechecked) != 0 {
		t.Fatalf("DOMXSSTested=true: Fixed=%+v NotRechecked=%+v", c.Fixed, c.NotRechecked)
	}
}

// A finding of SiegeKit's own checks that is gone because the check
// refuted it, could not test it (a gap at its fingerprint) or found it
// inconclusive is refuted or not checked again, never fixed (ADR 0092).
// The key is the check and the fingerprint, whatever the rule (B's
// cross-account and b-only findings at one place share it); another
// check's candidate with that fingerprint says nothing.
func TestComparisonOwnCandidates(t *testing.T) {
	const w = "access-control-write"
	at := func(rule, plugin, uri string) findings.Finding {
		x := findings.Finding{RuleID: rule, CWEs: []string{"CWE-639"}, Location: findings.Location{URI: uri}, Sources: []findings.Source{{Plugin: plugin, RuleID: rule}}}
		x.ComputeFingerprint()
		return x
	}
	refuted, bOnly := at("cross-account-write", w, "http://o/w/1"), at("b-only-write", w, "http://o/w/2")
	gone, unsure, fixed := at("cross-account-write", w, "http://o/w/3"), at("cross-account-write", w, "http://o/w/4"), at("cross-account-write", w, "http://o/w/5")
	other := at("cross-account-read", "access-control", "http://o/w/1") // the same fingerprint as refuted
	block := at("cross-account-read", "access-control", "http://o/w/6")
	bAsCross := at("cross-account-write", w, "http://o/w/2") // the candidate's fingerprint for B's replay
	fw := report.NewFinish(w, "dast", "siegekit", "test")
	fw.Refute(report.RefutedMethodIgnored, "/w/1", "DELETE as account C", refuted.Fingerprint)
	fw.Refute(report.RefutedByRead, "/w/2", "POST as account B", bAsCross.Fingerprint)
	fw.AddGap(report.Gap{Cause: report.GapObjectGone, Path: "/w/3", Detail: "POST as account C: not tested", Fingerprint: gone.Fingerprint})
	fw.Inconclusive(findings.OutcomeUnseen, "/w/4", "POST as account C", unsure.Fingerprint)
	fw.Ran(0)
	fa := report.NewFinish("access-control", "dast", "siegekit", "test")
	fa.DropBlockPage(block)
	fa.Ran(0)
	prev := &report.Run{Findings: []findings.Finding{refuted, bOnly, gone, unsure, fixed, other, block}}
	c := Comparison("id1", prev, &report.Run{Plugins: []report.PluginResult{fw.Done(), fa.Done()}})
	names := func(fs []findings.Finding) []string {
		var out []string
		for _, x := range fs {
			out = append(out, x.RuleID+" "+x.Location.URI)
		}
		slices.Sort(out)
		return out
	}
	if got, want := names(c.Refuted), []string{"b-only-write http://o/w/2", "cross-account-read http://o/w/6", "cross-account-write http://o/w/1"}; !slices.Equal(got, want) {
		t.Errorf("refuted %q, want %q", got, want)
	}
	if got, want := names(c.NotRechecked), []string{"cross-account-write http://o/w/3", "cross-account-write http://o/w/4"}; !slices.Equal(got, want) {
		t.Errorf("not checked again %q, want %q", got, want)
	}
	if got, want := names(c.Fixed), []string{"cross-account-read http://o/w/1", "cross-account-write http://o/w/5"}; !slices.Equal(got, want) {
		t.Errorf("fixed %q, want %q", got, want)
	}
	// Past the list's cap, a candidate is still listed when it stands for
	// a finding no listed one does, and gaps with no fingerprint, or the
	// same candidate twice, take nothing from a fixed finding; a finding
	// with one candidate refuted and another open was not checked again
	// in full.
	full := report.NewFinish(w, "dast", "siegekit", "test")
	for i := 0; i <= report.MaxGaps; i++ {
		full.Refute(report.RefutedByRead, "/x/"+strconv.Itoa(i), "POST as account C", strconv.Itoa(i))
		full.AddGap(report.Gap{Cause: report.GapOverLimit, Path: "/y/" + strconv.Itoa(i)})
	}
	full.Refute(report.RefutedByRead, "/w/1", "POST as account C", refuted.Fingerprint)
	full.Refute(report.RefutedByRead, "/w/2", "POST as account C", unsure.Fingerprint)
	full.Refute(report.RefutedByRead, "/w/2", "POST as account C", unsure.Fingerprint)
	full.AddGap(report.Gap{Cause: report.GapObjectGone, Path: "/w/2", Detail: "POST as account B: not tested", Fingerprint: unsure.Fingerprint})
	full.Ran(0)
	c = Comparison("id2", &report.Run{Findings: []findings.Finding{refuted, unsure, fixed}}, &report.Run{Plugins: []report.PluginResult{full.Done()}})
	if got := [][]string{names(c.Refuted), names(c.NotRechecked), names(c.Fixed)}; !slices.Equal(got[0], []string{"cross-account-write http://o/w/1"}) ||
		!slices.Equal(got[1], []string{"cross-account-write http://o/w/4"}) || !slices.Equal(got[2], []string{"cross-account-write http://o/w/5"}) {
		t.Errorf("over the list: refuted, not checked again, fixed %q", got)
	}
}
