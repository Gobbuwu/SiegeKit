package knownanswers

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
)

func TestKey(t *testing.T) {
	for _, c := range []struct {
		rule, uri string
		line      int
		want      string
	}{
		{"G401", "main.go", 10, "G401 main.go:10"},
		{"CVE-1", "go.sum", 0, "CVE-1 go.sum"},
		{"10038", "http://127.0.0.1:3000/", 0, "10038 /"},
		{"10038", "http://127.0.0.1:3000", 0, "10038 /"},
		{"40018", "http://127.0.0.1:3000/rest/products/search?q=x", 0, "40018 /rest/products/search"},
		{"x", "https://h.test/a%20b", 0, "x /a%20b"},
	} {
		if got := Key(c.rule, c.uri, c.line); got != c.want {
			t.Errorf("Key(%q, %q, %d) = %q, want %q", c.rule, c.uri, c.line, got, c.want)
		}
	}
}

func run(engine string) *report.Run {
	return &report.Run{
		Environment: &report.Environment{OS: "linux", Arch: "amd64", Engine: &report.Engine{Name: engine, Version: "1", Rootless: engine == "podman", Cgroup: "v2"}},
		Plugins: []report.PluginResult{
			saved("gosec", report.Ran, "", "", 0, 2),
			saved("zap-active", report.Ran, "", "", 3443, 1),
			saved("bandit", report.Skipped, report.CauseNoFiles, "no files matching *.py", 0, 0),
		},
		Findings: []findings.Finding{
			{RuleID: "a", Verdict: findings.Tool, Location: findings.Location{URI: "main.go", StartLine: 3}, Sources: []findings.Source{{Plugin: "gosec", RuleID: "G401"}}},
			{RuleID: "b", Verdict: findings.Tool, Location: findings.Location{URI: "x.go", StartLine: 1}, Sources: []findings.Source{{Plugin: "gosec", RuleID: "G104"}}},
			{RuleID: "c", Verdict: findings.Tool, Location: findings.Location{URI: "http://127.0.0.1:3000/"}, Sources: []findings.Source{{Plugin: "zap-active", RuleID: "10104"}}},
		},
	}
}

func answers() *Answers {
	return &Answers{
		Fixture: "test", Measured: "test",
		Checks: map[string]Check{
			"gosec":      {Status: "ran", Match: Exact, Findings: []string{"G104 x.go:1", "G401 main.go:3"}, Count: 2},
			"zap-active": {Status: "ran", Match: Includes, Findings: []string{"10104 /"}, MinRequests: 3000},
			"bandit":     {Status: "skipped", Reason: "no files matching", Cause: "no-files"},
		},
		NotMetYet: []Gap{{Check: "zap-active", Finding: "40018 /rest/products/search", Needs: "part 5", Confirmed: "by hand"}},
	}
}

func TestCompareMet(t *testing.T) {
	res := Compare(answers(), run("podman"), "podman")
	if len(res.Failures) > 0 {
		t.Errorf("failures: %v", res.Failures)
	}
	if want := []string{"zap-active: 40018 /rest/products/search (needs part 5)"}; !slices.Equal(res.NotMetYet, want) {
		t.Errorf("not met yet = %v", res.NotMetYet)
	}
}

func TestCompareShortfalls(t *testing.T) {
	for name, c := range map[string]struct {
		change func(r *report.Run, a *Answers)
		want   string
	}{
		"cut short": {func(r *report.Run, _ *Answers) { r.Plugins[1] = saved("zap-active", report.Ran, "", "", 944, 1) }, "zap-active: sent 944 requests, a complete run sends at least 3000"},
		"dropped":   {func(r *report.Run, _ *Answers) { r.Findings = r.Findings[1:] }, "gosec: missed G401 main.go:3"},
		"new": {func(_ *report.Run, a *Answers) {
			a.Checks["gosec"] = Check{Status: "ran", Match: Exact, Findings: []string{"G401 main.go:3"}}
		}, "gosec: new finding G104 x.go:1, not in the known answer"},
		"count":  {func(r *report.Run, _ *Answers) { r.Plugins[0] = saved("gosec", report.Ran, "", "", 0, 1) }, "gosec: 1 findings, known answer is 2"},
		"failed": {func(r *report.Run, _ *Answers) { r.Plugins[0] = saved("gosec", report.Failed, "", "exit 137", 0, 2) }, "gosec: failed exit 137, known answer is ran"},
		"reason": {func(r *report.Run, _ *Answers) {
			r.Plugins[2] = saved("bandit", report.Skipped, report.CauseNoFiles, "disabled", 0, 0)
		}, `bandit: reason "disabled", known answer contains "no files matching"`},
		"cause": {func(r *report.Run, _ *Answers) {
			r.Plugins[2] = saved("bandit", report.Skipped, report.CauseDeclined, "no files matching *.py", 0, 0)
		}, `bandit: cause "declined", known answer is "no-files"`},
		"no answer": {func(_ *report.Run, a *Answers) { delete(a.Checks, "bandit") }, "bandit: no known answer for this check on test"},
		"missing":   {func(r *report.Run, _ *Answers) { r.Plugins = r.Plugins[:2] }, "bandit: not in the report"},
		"met now": {func(r *report.Run, _ *Answers) {
			r.Findings = append(r.Findings, findings.Finding{Verdict: findings.Tool, Location: findings.Location{URI: "http://127.0.0.1:3000/rest/products/search?q=1"}, Sources: []findings.Source{{Plugin: "zap-active", RuleID: "40018"}}})
		}, `zap-active: now finds "40018 /rest/products/search", listed as not met yet (part 5): move it into the check's findings`},
	} {
		t.Run(name, func(t *testing.T) {
			r, a := run("podman"), answers()
			c.change(r, a)
			res := Compare(a, r, "podman")
			if !slices.Contains(res.Failures, c.want) {
				t.Errorf("failures = %q, want %q", res.Failures, c.want)
			}
		})
	}
}

func TestCompareIncludesAllowsMore(t *testing.T) {
	r := run("podman")
	r.Findings = append(r.Findings, findings.Finding{Verdict: findings.Tool, Location: findings.Location{URI: "http://127.0.0.1:3000/a"}, Sources: []findings.Source{{Plugin: "zap-active", RuleID: "10021"}}})
	if res := Compare(answers(), r, "podman"); len(res.Failures) > 0 {
		t.Errorf("failures: %v", res.Failures)
	}
}

func TestCompareByEngine(t *testing.T) {
	a := answers()
	c := a.Checks["zap-active"]
	c.Why = "explained"
	c.ByEngine = map[string]Check{"docker": {Status: "ran", Match: Includes, Findings: []string{"10104 /"}, MinRequests: 5000}}
	a.Checks["zap-active"] = c
	if res := Compare(a, run("podman"), "podman"); len(res.Failures) > 0 {
		t.Errorf("podman: %v", res.Failures)
	}
	if res := Compare(a, run("docker"), "docker"); !slices.Contains(res.Failures, "zap-active: sent 3443 requests, a complete run sends at least 5000") {
		t.Errorf("docker: %v", res.Failures)
	}
}

func TestCompareByRuleAndUnstable(t *testing.T) {
	a := answers()
	a.Checks["zap-active"] = Check{Status: "ran", Match: Includes, ByRule: true, Findings: []string{"10104"}, Why: "crawl varies"}
	a.Checks["gosec"] = Check{Status: "ran", Match: Exact, Findings: []string{"G104 x.go:1"}, Unstable: []string{"G401 main.go:3"}, Why: "taint rules vary"}
	r := run("podman")
	r.Findings[2].Location.URI = "http://127.0.0.1:3000/other/page"
	res := Compare(a, r, "podman")
	if len(res.Failures) > 0 {
		t.Errorf("failures: %v", res.Failures)
	}
	if len(res.Unstable) != 1 || !strings.Contains(res.Unstable[0], "G401 main.go:3") {
		t.Errorf("unstable = %v", res.Unstable)
	}
	// The unstable finding may also be absent; a stable one may not.
	r.Findings = r.Findings[1:]
	if res := Compare(a, r, "podman"); len(res.Failures) > 0 {
		t.Errorf("unstable finding absent: %v", res.Failures)
	}
	r.Findings = nil
	if res := Compare(a, r, "podman"); !slices.Contains(res.Failures, "gosec: missed G104 x.go:1") || !slices.Contains(res.Failures, "zap-active: missed 10104") {
		t.Errorf("stable findings dropped: %v", res.Failures)
	}
}

func TestLoadRejects(t *testing.T) {
	for name, body := range map[string]string{
		"unknown field":   `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran"}},"extra":1}`,
		"no checks":       `{"fixture":"f","measured":"m","checks":{}}`,
		"bad status":      `{"fixture":"f","measured":"m","checks":{"a":{"status":"failed"}}}`,
		"no match":        `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran","findings":["x y"]}}}`,
		"skip no reason":  `{"fixture":"f","measured":"m","checks":{"a":{"status":"skipped"}}}`,
		"skip findings":   `{"fixture":"f","measured":"m","checks":{"a":{"status":"skipped","reason":"r","cause":"no-files","match":"exact"}}}`,
		"skip no cause":   `{"fixture":"f","measured":"m","checks":{"a":{"status":"skipped","reason":"r"}}}`,
		"skip bad cause":  `{"fixture":"f","measured":"m","checks":{"a":{"status":"skipped","reason":"r","cause":"no files"}}}`,
		"ran with cause":  `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran","cause":"no-files"}}}`,
		"engine no why":   `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran","byEngine":{"docker":{"status":"ran"}}}}}`,
		"unknown engine":  `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran","why":"w","byEngine":{"lxc":{"status":"ran"}}}}}`,
		"gap no check":    `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran"}},"notMetYet":[{"check":"b","finding":"x","needs":"n","confirmed":"c"}]}`,
		"unstable no why": `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran","unstable":["x y"]}}}`,
		"both":            `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran","match":"exact","findings":["x y"],"unstable":["x y"],"why":"w"}}}`,
		"count unstable":  `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran","match":"exact","findings":["x y"],"count":1,"unstable":["z y"],"why":"w"}}}`,
		"gap unconfirmed": `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran"}},"notMetYet":[{"check":"a","finding":"x","needs":"n"}]}`,
		"failed no why":   `{"fixture":"f","measured":"m","checks":{"a":{"status":"failed","reason":"r"}}}`,
		"negative count":  `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran","refuted":-1}}}`,
	} {
		p := filepath.Join(t.TempDir(), "a.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The same error on every run: Go ranges over a map in a different order
// each time.
func TestLoadSameErrorEachRun(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.json")
	body := `{"fixture":"f","measured":"m","checks":{"b":{"status":"failed"},"a":{"status":"ran","why":"w","byEngine":{"lxc":{"status":"ran"},"kvm":{"status":"ran"}}}}}`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 200 {
		if _, err := Load(p); err == nil || !strings.HasSuffix(err.Error(), `check a: unknown engine "kvm"`) {
			t.Fatalf("Load: %v", err)
		}
	}
}

// TestAnswerFromRoundTrip: an answer written from a run is met by that run,
// and keeps the reviewed parts of the old answer.
func TestAnswerFromRoundTrip(t *testing.T) {
	r := run("docker")
	a := AnswerFrom("test", "m", r, answers())
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "a.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	back, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if res := Compare(back, r, "docker"); len(res.Failures) > 0 {
		t.Errorf("failures: %v", res.Failures)
	}
	if c := back.Checks["zap-active"]; c.Match != Includes || c.MinRequests != 3000 {
		t.Errorf("reviewed fields lost: %+v", c)
	}
	if c := back.Checks["bandit"]; c.Reason != "no files matching" {
		t.Errorf("reason = %q", c.Reason)
	}
	if len(back.NotMetYet) != 1 || !strings.Contains(string(b), "40018") {
		t.Errorf("not-met-yet list lost: %s", b)
	}
}

// TestFixtureFiles loads every answer file in the repository, so a broken
// one fails here before CI's gate reads it.
func TestFixtureFiles(t *testing.T) {
	paths, err := filepath.Glob("../../testdata/known-answers/*.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("no known-answer files")
	}
	for _, p := range paths {
		if _, err := Load(p); err != nil {
			t.Error(err)
		}
	}
}

// TestFailedAnswer: a known incomplete run (ADR 0040) is met only by the
// same status and reason, and its findings are still compared.
func TestFailedAnswer(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.json")
	body := `{"fixture":"f","measured":"m","checks":{"gosec":{"status":"failed","reason":"could not load 2 Go packages","why":"modules not in the repository","match":"exact","findings":["G104 a.go:1"]}}}`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	ok := Observed{Status: "failed", Reason: "gosec could not load 2 Go packages, so ...", Findings: []string{"G104 a.go:1"}, Verdicts: map[string]string{"G104 a.go:1": "tool"}}
	if f := compareCheck("gosec", a.Checks["gosec"], ok); len(f) != 0 {
		t.Errorf("met answer failed: %v", f)
	}
	for name, o := range map[string]Observed{
		"ran":            {Status: "ran", Findings: []string{"G104 a.go:1"}},
		"other reason":   {Status: "failed", Reason: "could not read the tool's error list", Findings: []string{"G104 a.go:1"}},
		"missed finding": {Status: "failed", Reason: "could not load 2 Go packages"},
	} {
		if f := compareCheck("gosec", a.Checks["gosec"], o); len(f) == 0 {
			t.Errorf("%s: met", name)
		}
	}
}

// TestEngineOf: a run of SiegeKit's own checks only started no container
// and holds for every engine; any other run without an engine is refused
// (ADR 0054).
func TestEngineOf(t *testing.T) {
	own := []report.PluginResult{{ID: "access-control-write", Tool: "siegekit"}}
	if e, err := EngineOf(&report.Run{Environment: &report.Environment{Engine: &report.Engine{Name: "podman"}}}); err != nil || e != "podman" {
		t.Errorf("engine: %q %v", e, err)
	}
	if e, err := EngineOf(&report.Run{Environment: &report.Environment{OS: "linux"}, Plugins: own}); err != nil || e != "" {
		t.Errorf("own checks only: %q %v", e, err)
	}
	if _, err := EngineOf(&report.Run{Plugins: append(own, report.PluginResult{ID: "zap", Tool: "zap"})}); err == nil {
		t.Error("a tool ran with no engine named: accepted")
	}
	if _, err := EngineOf(&report.Run{}); err == nil {
		t.Error("no checks, no engine: accepted")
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

// trivyRun is the gate's flask case (job 145839229432, 2026-12-05): the
// answer recorded GHSA-6q48-6c7w-9gw2, then osv.dev gave the advisory a CVE
// and Trivy's database made the CVE its primary ID, keeping the GHSA as a
// vendor ID (ADR 0083).
func trivyRun(rule string, aliases ...string) *report.Run {
	return &report.Run{
		Environment: &report.Environment{Engine: &report.Engine{Name: "docker"}},
		Plugins:     []report.PluginResult{saved("trivy", report.Ran, "", "", 0, 1)},
		Findings: []findings.Finding{{Verdict: findings.Tool, RuleID: rule, Aliases: aliases, Family: "sca", Location: findings.Location{URI: "uv.lock", StartLine: 1},
			Sources: []findings.Source{{Plugin: "trivy", RuleID: rule}}}},
	}
}

func TestCompareAliases(t *testing.T) {
	answer := func(match string, keys ...string) *Answers {
		return &Answers{Fixture: "f", Measured: "m", Checks: map[string]Check{"trivy": {Status: "ran", Match: match, Findings: keys}}}
	}
	const ghsa, cve = "GHSA-6q48-6c7w-9gw2", "CVE-2026-144304"
	for name, c := range map[string]struct {
		a    *Answers
		r    *report.Run
		want []string
	}{
		"renamed, answer has the old ID":        {answer(Includes, ghsa+" uv.lock:1"), trivyRun(cve, ghsa, "PYSEC-2026-4320"), nil},
		"renamed, exact":                        {answer(Exact, ghsa+" uv.lock:1"), trivyRun(cve, ghsa), nil},
		"same ID":                               {answer(Exact, cve+" uv.lock:1"), trivyRun(cve, ghsa), nil},
		"CVE dropped, answer has the GHSA":      {answer(Exact, ghsa+" uv.lock:1"), trivyRun(ghsa), nil},
		"alias at another place does not count": {answer(Includes, ghsa+" uv.lock:2"), trivyRun(cve, ghsa), []string{"trivy: missed " + ghsa + " uv.lock:2"}},
		// Accepted limitation (ADR 0083): an answer recorded under a CVE
		// misses once the CVE is dropped; the line says what to record.
		"CVE dropped, answer has the CVE": {answer(Exact, cve+" uv.lock:1"), trivyRun(ghsa, "PYSEC-2026-4320"), []string{
			"trivy: missed " + cve + " uv.lock:1; at the same place the run reports " + ghsa + " or PYSEC-2026-4320",
			"trivy: new finding " + ghsa + " uv.lock:1, not in the known answer"}},
		"no shared ID, includes": {answer(Includes, "GHSA-aaaa-bbbb-cccc uv.lock:1"), trivyRun(cve, ghsa), []string{
			"trivy: missed GHSA-aaaa-bbbb-cccc uv.lock:1; at the same place the run reports " + cve + " or " + ghsa}},
	} {
		if got := Compare(c.a, c.r, "docker").Failures; !slices.Equal(got, c.want) {
			t.Errorf("%s: failures = %q, want %q", name, got, c.want)
		}
	}
}

func TestAliasesInNotMetYetAndByRule(t *testing.T) {
	r := trivyRun("CVE-2", "GHSA-x")
	a := &Answers{Fixture: "f", Measured: "m", Checks: map[string]Check{"trivy": {Status: "ran", Match: Includes, ByRule: true, Findings: []string{"GHSA-x"}, Why: "w"}}}
	if got := Compare(a, r, "docker").Failures; len(got) > 0 {
		t.Errorf("byRule under an alias: %q", got)
	}
	a.Checks["trivy"] = Check{Status: "ran"}
	a.NotMetYet = []Gap{{Check: "trivy", Finding: "GHSA-x uv.lock:1", Needs: "n", Confirmed: "c"}}
	if got := Compare(a, r, "docker").Failures; !slices.Contains(got, `trivy: now finds "GHSA-x uv.lock:1", listed as not met yet (n): move it into the check's findings`) {
		t.Errorf("not met yet under an alias: %q", got)
	}
}

func TestObserveAliasesOnlyOfOwnID(t *testing.T) {
	r := trivyRun("CVE-2", "GHSA-x")
	r.Findings[0].Sources = append(r.Findings[0].Sources, findings.Source{Plugin: "other", RuleID: "R1"})
	r.Plugins = append(r.Plugins, saved("other", report.Ran, "", "", 0, 1))
	obs := Observe(r)
	if got := obs["trivy"].Aliases["CVE-2 uv.lock:1"]; !slices.Equal(got, []string{"GHSA-x uv.lock:1"}) {
		t.Errorf("trivy aliases = %q", got)
	}
	if len(obs["other"].Aliases) > 0 {
		t.Errorf("another rule took the advisory's aliases: %q", obs["other"].Aliases)
	}
}

// A missed byRule answer has no place, so it names nothing "at the same
// place" (review of PR #118).
func TestMissedByRuleNamesNoPlace(t *testing.T) {
	a := answers()
	a.Checks["zap-active"] = Check{Status: "ran", Match: Includes, ByRule: true, Findings: []string{"10038"}, Why: "crawl varies"}
	got := Compare(a, run("podman"), "podman").Failures
	if !slices.Equal(got, []string{"zap-active: missed 10038"}) {
		t.Errorf("failures = %q", got)
	}
}

// ownRun is a run of an own check with one confirmed and one check-by-hand
// finding, and a tool's finding.
func ownRun() *report.Run {
	r := run("podman")
	f := report.NewFinish("access-control", "dast", "siegekit", "0")
	f.Ran(2)
	r.Plugins = append(r.Plugins, f.Done())
	hand := findings.Finding{Location: findings.Location{URI: "http://127.0.0.1:3000/me"}, Sources: []findings.Source{{Plugin: "access-control", RuleID: "cross-account-read"}}}
	hand.ByHand(findings.NoControl, "look")
	r.Findings = append(r.Findings, hand, findings.Finding{Verdict: findings.Confirmed, Location: findings.Location{URI: "http://127.0.0.1:3000/basket/2"}, Sources: []findings.Source{{Plugin: "access-control", RuleID: "cross-account-read"}}})
	return r
}

func ownAnswers() *Answers {
	a := answers()
	a.Checks["access-control"] = Check{Status: "ran", Match: Exact, Count: 2,
		Findings: []string{"cross-account-read /basket/2", "cross-account-read /me"},
		Verdicts: map[string]string{"cross-account-read /basket/2": "confirmed", "cross-account-read /me": "check-by-hand"}}
	return a
}

// TestCompareVerdicts: an own check's findings keep their known verdicts,
// and a tool's findings are the tool's claim (ADR 0089).
func TestCompareVerdicts(t *testing.T) {
	if res := Compare(ownAnswers(), ownRun(), "podman"); len(res.Failures) > 0 {
		t.Fatalf("met answer failed: %v", res.Failures)
	}
	for name, c := range map[string]struct {
		change func(r *report.Run, a *Answers)
		want   string
	}{
		"weaker": {func(r *report.Run, _ *Answers) {
			r.Findings[4].ByHand(findings.OutcomeUnseen, "look")
		}, `access-control: cross-account-read /basket/2 is "check-by-hand", known answer is "confirmed"`},
		"stronger": {func(r *report.Run, _ *Answers) {
			r.Findings[3].Verdict, r.Findings[3].Blocker, r.Findings[3].Step = findings.Confirmed, "", ""
		}, `access-control: cross-account-read /me is "confirmed", known answer is "check-by-hand"`},
		"not listed": {func(_ *report.Run, a *Answers) {
			c := a.Checks["access-control"]
			c.Verdicts = map[string]string{"cross-account-read /basket/2": "confirmed"}
			a.Checks["access-control"] = c
		}, `access-control: cross-account-read /me is "check-by-hand", known answer is ""`},
		"tool decided": {func(r *report.Run, _ *Answers) {
			r.Findings[0].Verdict = findings.Confirmed
		}, `gosec: G401 main.go:3 is "confirmed", known answer is "tool"`},
		"no verdict": {func(r *report.Run, _ *Answers) {
			r.Findings[1].Verdict = ""
		}, `gosec: G104 x.go:1 is "", known answer is "tool"`},
		"no step": {func(r *report.Run, _ *Answers) {
			r.Findings[3].Step = ""
		}, `finding  at http://127.0.0.1:3000/me: check-by-hand needs a blocker and a step`},
	} {
		r, a := ownRun(), ownAnswers()
		c.change(r, a)
		if res := Compare(a, r, "podman"); !slices.Contains(res.Failures, c.want) {
			t.Errorf("%s: failures %v, want %q", name, res.Failures, c.want)
		}
	}
	// An answer written from the run lists the own check's verdicts.
	got := AnswerFrom("test", "test", ownRun(), nil)
	if v := got.Checks["access-control"].Verdicts; len(v) != 2 || v["cross-account-read /me"] != "check-by-hand" || got.Checks["gosec"].Verdicts != nil {
		t.Errorf("AnswerFrom verdicts: %v, gosec %v", v, got.Checks["gosec"].Verdicts)
	}
}

func TestLoadRejectsVerdicts(t *testing.T) {
	for name, body := range map[string]string{
		"tool listed":   `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran","match":"exact","findings":["x y"],"verdicts":{"x y":"tool"}}}}`,
		"unknown":       `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran","match":"exact","findings":["x y"],"verdicts":{"x y":"maybe"}}}}`,
		"not a finding": `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran","match":"exact","findings":["x y"],"verdicts":{"x z":"confirmed"}}}}`,
		"by rule":       `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran","match":"includes","byRule":true,"why":"w","findings":["x"],"verdicts":{"x":"confirmed"}}}}`,
	} {
		p := filepath.Join(t.TempDir(), "a.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestVerdictsPerSource: a tool's finding merged with an own check's keeps
// each check's own verdict, so an answer written from a run is met by it
// (review of ADR 0089).
func TestVerdictsPerSource(t *testing.T) {
	loc := findings.Location{URI: "http://127.0.0.1:3000/api/x/1"}
	zap := findings.Finding{RuleID: "10202", CWEs: []string{"CWE-639"}, Location: loc, Severity: findings.Medium, Verdict: findings.Tool, Sources: []findings.Source{{Plugin: "zap-active", RuleID: "10202"}}}
	own := findings.Finding{RuleID: "cross-account-read", CWEs: []string{"CWE-639"}, Location: loc, Severity: findings.High, Verdict: findings.Confirmed, Sources: []findings.Source{{Plugin: "access-control", RuleID: "cross-account-read"}}}
	r := ownRun()
	r.Findings = findings.Dedupe(append(r.Findings, zap, own))
	a := AnswerFrom("test", "test", r, nil)
	if res := Compare(a, r, "podman"); len(res.Failures) > 0 {
		t.Errorf("an answer written from the run fails it: %v", res.Failures)
	}
	if v := a.Checks["access-control"].Verdicts["cross-account-read /api/x/1"]; v != "confirmed" {
		t.Errorf("own verdict %q", v)
	}
}

// TestVerdictsUnstableAndByEngine: an unstable finding's verdict is not
// compared, and an engine's override without verdicts uses the check's.
func TestVerdictsUnstableAndByEngine(t *testing.T) {
	a := ownAnswers()
	c := a.Checks["access-control"]
	c.Findings, c.Unstable, c.Count, c.Why = []string{"cross-account-read /basket/2"}, []string{"cross-account-read /me"}, 0, "comes and goes"
	c.Verdicts = map[string]string{"cross-account-read /basket/2": "confirmed"}
	c.ByEngine = map[string]Check{"podman": {Status: "ran", Match: Exact, Findings: c.Findings, Unstable: c.Unstable, Why: c.Why}}
	a.Checks["access-control"] = c
	if res := Compare(a, ownRun(), "podman"); len(res.Failures) > 0 {
		t.Errorf("failures: %v", res.Failures)
	}
}

// TestCompareCandidates: a check's refuted and inconclusive counts, when
// its answer sets them, are met exactly, an engine's override keeps them
// unless it sets its own, and AnswerFrom writes them (ADR 0090).
func TestCompareCandidates(t *testing.T) {
	two, one, zero := 2, 1, 0
	runWith := func(refuted, inconclusive int) *report.Run {
		r := ownRun()
		f := report.NewFinish("access-control", "dast", "siegekit", "0")
		for range refuted {
			f.Refute(report.RefutedOtherData, "/me", "GET as account B", "")
		}
		for range inconclusive {
			f.Inconclusive(findings.NoControl, "/x", "GET as account C: control not clear", "")
		}
		f.Ran(2)
		r.Plugins[len(r.Plugins)-1] = f.Done()
		return r
	}
	set := func(refuted, inconclusive *int) *Answers {
		a := ownAnswers()
		c := a.Checks["access-control"]
		c.Refuted, c.Inconclusive = refuted, inconclusive
		a.Checks["access-control"] = c
		return a
	}
	for name, c := range map[string]struct {
		a    *Answers
		r    *report.Run
		want string
	}{
		"met":               {set(&two, &one), runWith(2, 1), ""},
		"not set":           {set(nil, nil), runWith(2, 1), ""},
		"one dropped":       {set(&two, &one), runWith(1, 1), "access-control: 1 refuted candidate(s), known answer is 2 (ADR 0090)"},
		"one decided":       {set(&two, &one), runWith(2, 0), "access-control: 0 inconclusive candidate(s), known answer is 1 (ADR 0090)"},
		"zero pinned, more": {set(&zero, nil), runWith(1, 0), "access-control: 1 refuted candidate(s), known answer is 0 (ADR 0090)"},
	} {
		res := Compare(c.a, c.r, "podman")
		if c.want == "" && len(res.Failures) > 0 || c.want != "" && !slices.Contains(res.Failures, c.want) {
			t.Errorf("%s: failures %v, want %q", name, res.Failures, c.want)
		}
	}
	// An engine's override with no counts keeps the base's; with its own,
	// it replaces them.
	a := set(&two, &one)
	c := a.Checks["access-control"]
	c.Why, c.ByEngine = "w", map[string]Check{"docker": {Status: "ran", Match: Exact, Count: 2, Findings: c.Findings}}
	a.Checks["access-control"] = c
	if res := Compare(a, runWith(1, 1), "docker"); !slices.Contains(res.Failures, "access-control: 1 refuted candidate(s), known answer is 2 (ADR 0090)") {
		t.Errorf("override dropped the base counts: %v", res.Failures)
	}
	c.ByEngine["docker"] = Check{Status: "ran", Match: Exact, Count: 2, Findings: c.Findings, Refuted: &one}
	if res := Compare(a, runWith(1, 1), "docker"); slices.ContainsFunc(res.Failures, func(s string) bool { return strings.Contains(s, "candidate") }) {
		t.Errorf("override's own count not used: %v", res.Failures)
	}
	// AnswerFrom writes non-zero counts, and keeps a count the answer set
	// at what the run saw, zero included.
	got := AnswerFrom("test", "test", runWith(2, 0), nil).Checks["access-control"]
	if got.Refuted == nil || *got.Refuted != 2 || got.Inconclusive != nil {
		t.Errorf("AnswerFrom: refuted %v, inconclusive %v", got.Refuted, got.Inconclusive)
	}
	got = AnswerFrom("test", "test", runWith(2, 0), set(&two, &one)).Checks["access-control"]
	if got.Inconclusive == nil || *got.Inconclusive != 0 {
		t.Errorf("AnswerFrom dropped a set count: %v", got.Inconclusive)
	}
}

// TestCompareRefutedFindings: a tool's finding SiegeKit refutes is a known
// answer of its own (ADR 0091): it fails when it is a finding again or is
// not refuted, and a re-checked tool finding keeps its known verdict.
func TestCompareRefutedFindings(t *testing.T) {
	tool := func(rule, uri string, v findings.Verdict) findings.Finding {
		x := findings.Finding{RuleID: rule, Location: findings.Location{URI: uri}, Sources: []findings.Source{{Plugin: "zap-active", RuleID: rule}}, Verdict: v}
		x.ComputeFingerprint()
		return x
	}
	ua := tool("10104", "http://127.0.0.1:3000/assets", findings.Tool)
	sqli := tool("40018", "http://127.0.0.1:3000/rest/products/search?q=1", findings.Confirmed)
	runWith := func(refute bool, sqliVerdict findings.Verdict) *report.Run {
		f := report.NewFinish("zap-active", "dast", "zap", "2.17.0")
		s := sqli
		s.Verdict = sqliVerdict
		fs := []findings.Finding{s}
		if refute {
			f.RefuteFinding(report.RefutedSameAsControl, ua, "same")
		} else {
			fs = append(fs, ua)
		}
		f.Ran(len(fs))
		f.AddRequests(10)
		return &report.Run{Plugins: []report.PluginResult{f.Done()}, Findings: findings.Dedupe(fs)}
	}
	a := &Answers{Fixture: "t", Checks: map[string]Check{"zap-active": {Status: "ran", Match: Includes, Why: "w",
		Findings: []string{"40018 /rest/products/search"}, Verdicts: map[string]string{"40018 /rest/products/search": "confirmed"},
		RefutedFindings: []string{"10104 /assets"}}}}
	for name, c := range map[string]struct {
		r    *report.Run
		want string
	}{
		"met":         {runWith(true, findings.Confirmed), ""},
		"back":        {runWith(false, findings.Confirmed), "zap-active: 10104 /assets is a finding again, known answer is refuted (ADR 0091)"},
		"not decided": {runWith(true, findings.Tool), `zap-active: 40018 /rest/products/search is "tool", known answer is "confirmed"`},
	} {
		res := Compare(a, c.r, "docker")
		if c.want == "" && len(res.Failures) > 0 || c.want != "" && !slices.Contains(res.Failures, c.want) {
			t.Errorf("%s: failures %v, want %q", name, res.Failures, c.want)
		}
	}
	// Neither a finding nor refuted: the re-check did not run.
	r := runWith(true, findings.Confirmed)
	f := report.NewFinish("zap-active", "dast", "zap", "2.17.0")
	f.Ran(1)
	f.AddRequests(10)
	r.Plugins[0] = f.Done()
	if res := Compare(a, r, "docker"); !slices.Contains(res.Failures, "zap-active: 10104 /assets is not among the refuted findings, known answer is refuted (ADR 0091)") {
		t.Errorf("failures %v", res.Failures)
	}
	// AnswerFrom writes both.
	got := AnswerFrom("t", "t", runWith(true, findings.Confirmed), nil).Checks["zap-active"]
	if !slices.Equal(got.RefutedFindings, []string{"10104 /assets"}) || got.Verdicts["40018 /rest/products/search"] != "confirmed" || len(got.Verdicts) != 1 {
		t.Errorf("AnswerFrom: %+v", got)
	}
}

func TestValidateUnstableRefutedAndMinRefuted(t *testing.T) {
	for name, body := range map[string]string{
		"negative minRefuted":      `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran","minRefuted":-1}}}`,
		"minRefuted above refuted": `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran","refuted":5,"minRefuted":6}}}`,
		"unstableRefuted no why":   `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran","unstableRefuted":["10104 /login"]}}}`,
		"malformed no path":        `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran","why":"w","unstableRefuted":["10104"]}}}`,
		"malformed no rule":        `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran","why":"w","unstableRefuted":[" /login"]}}}`,
		"malformed empty":          `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran","why":"w","unstableRefuted":[""]}}}`,
		"duplicate":                `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran","why":"w","unstableRefuted":["10104 /login","10104 /login"]}}}`,
		"overlap refutedFindings":  `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran","why":"w","refutedFindings":["10104 /login"],"unstableRefuted":["10104 /login"]}}}`,
		"overlap findings":         `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran","match":"exact","why":"w","findings":["10104 /login"],"unstableRefuted":["10104 /login"]}}}`,
		"overlap unstable":         `{"fixture":"f","measured":"m","checks":{"a":{"status":"ran","why":"w","unstable":["10104 /login"],"unstableRefuted":["10104 /login"]}}}`,
		"skipped unstableRefuted":  `{"fixture":"f","measured":"m","checks":{"a":{"status":"skipped","reason":"r","cause":"no-files","why":"w","unstableRefuted":["10104 /login"]}}}`,
		"skipped minRefuted":       `{"fixture":"f","measured":"m","checks":{"a":{"status":"skipped","reason":"r","cause":"no-files","minRefuted":1}}}`,
	} {
		p := filepath.Join(t.TempDir(), "a.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// Count > 0 alongside UnstableRefuted is allowed.
	p := filepath.Join(t.TempDir(), "ok.json")
	okBody := `{"fixture":"f","measured":"m","checks":{"zap-active":{"status":"ran","match":"exact","findings":["10058 /user/login"],"count":1,"unstableRefuted":["10104 /user/login"],"minRefuted":30,"why":"timing variance"}}}`
	if err := os.WriteFile(p, []byte(okBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err != nil {
		t.Errorf("count > 0 with unstableRefuted rejected: %v", err)
	}
}

func TestCompareUnstableRefutedAndMinRefuted(t *testing.T) {
	tool := func(rule, uri string) findings.Finding {
		x := findings.Finding{RuleID: rule, Location: findings.Location{URI: uri}, Sources: []findings.Source{{Plugin: "zap-active", RuleID: rule}}, Verdict: findings.Tool}
		x.ComputeFingerprint()
		return x
	}
	runWith := func(refuted []string, extra []findings.Finding, requests int) *report.Run {
		f := report.NewFinish("zap-active", "dast", "zap", "2.17.0")
		for _, k := range refuted {
			rule, path, _ := strings.Cut(k, " ")
			f.RefuteFinding(report.RefutedSameAsControl, tool(rule, "http://127.0.0.1:3000"+path), "same")
		}
		fs := append([]findings.Finding{tool("10058", "http://127.0.0.1:3000/user/login")}, extra...)
		f.Ran(len(fs))
		f.AddRequests(requests)
		return &report.Run{
			Environment: &report.Environment{Engine: &report.Engine{Name: "podman"}},
			Plugins:     []report.PluginResult{f.Done()},
			Findings:    findings.Dedupe(fs),
		}
	}
	base := &Answers{
		Fixture:  "gitea",
		Measured: "test",
		Checks: map[string]Check{
			"zap-active": {
				Status:          "ran",
				Match:           Exact,
				Findings:        []string{"10058 /user/login"},
				Count:           1,
				UnstableRefuted: []string{"10104 /user/login", "40018 /user/login"},
				MinRefuted:      2,
				Why:             "footer.tmpl timing variance",
				ByEngine: map[string]Check{
					"docker": {Status: "ran", Match: Exact, Findings: []string{"10058 /user/login"}, Count: 1},
				},
			},
		},
	}

	// Absent from got.RefutedFindings passes and emits informational res.Unstable.
	r := runWith([]string{"10104 /explore", "10104 /"}, nil, 100)
	res := Compare(base, r, "podman")
	if len(res.Failures) > 0 {
		t.Errorf("absent unstableRefuted failed: %v", res.Failures)
	}
	if len(res.Unstable) == 0 || !strings.Contains(res.Unstable[0], "zap-active") {
		t.Errorf("expected informational res.Unstable, got %v", res.Unstable)
	}

	// ByEngine inherits UnstableRefuted (when nil) and MinRefuted.
	resDocker := Compare(base, runWith([]string{"10104 /explore", "10104 /"}, nil, 100), "docker")
	if len(resDocker.Failures) > 0 || len(resDocker.Unstable) == 0 {
		t.Errorf("ByEngine inherit: failures=%v unstable=%v", resDocker.Failures, resDocker.Unstable)
	}
	resDockerLow := Compare(base, runWith([]string{"10104 /explore"}, nil, 100), "docker")
	if !slices.Contains(resDockerLow.Failures, "zap-active: 1 refuted candidate(s), a complete run refutes at least 2") {
		t.Errorf("ByEngine inherited MinRefuted did not fail: %v", resDockerLow.Failures)
	}

	// UnstableRefuted leaking into got.Findings fails.
	rLeak := runWith([]string{"10104 /explore", "40018 /user/login"}, []findings.Finding{tool("10104", "http://127.0.0.1:3000/user/login")}, 100)
	resLeak := Compare(base, rLeak, "podman")
	if !slices.Contains(resLeak.Failures, "zap-active: 10104 /user/login is a finding again, known answer is unstable-refuted (ADR 0093)") {
		t.Errorf("leaked unstableRefuted failures = %v", resLeak.Failures)
	}

	// Below MinRefuted fails.
	rLow := runWith([]string{"10104 /user/login"}, nil, 100)
	resLow := Compare(base, rLow, "podman")
	if !slices.Contains(resLow.Failures, "zap-active: 1 refuted candidate(s), a complete run refutes at least 2") {
		t.Errorf("low refuted failures = %v", resLow.Failures)
	}
}

func TestAnswerFromUnstableRefutedAndMinRefuted(t *testing.T) {
	tool := func(rule, uri string) findings.Finding {
		x := findings.Finding{RuleID: rule, Location: findings.Location{URI: uri}, Sources: []findings.Source{{Plugin: "zap-active", RuleID: rule}}, Verdict: findings.Tool}
		x.ComputeFingerprint()
		return x
	}
	f := report.NewFinish("zap-active", "dast", "zap", "2.17.0")
	f.RefuteFinding(report.RefutedSameAsControl, tool("10104", "http://127.0.0.1:3000/assets"), "same")
	f.RefuteFinding(report.RefutedSameAsControl, tool("10104", "http://127.0.0.1:3000/user/login"), "same")
	f.Ran(1)
	f.AddRequests(100)
	skip := report.NewFinish("bandit", "sast", "bandit", "1")
	skip.Skip(report.CauseNoFiles, "no files matching *.py")
	r := &report.Run{
		Environment: &report.Environment{Engine: &report.Engine{Name: "docker"}},
		Plugins:     []report.PluginResult{f.Done(), skip.Done()},
		Findings:    findings.Dedupe([]findings.Finding{tool("10058", "http://127.0.0.1:3000/user/login")}),
	}
	old := &Answers{
		Fixture:  "gitea",
		Measured: "m",
		Checks: map[string]Check{
			"zap-active": {
				Status:          "ran",
				Match:           Exact,
				Findings:        []string{"10058 /user/login"},
				Count:           1,
				RefutedFindings: []string{"10104 /assets"},
				UnstableRefuted: []string{"10104 /user/login"},
				MinRefuted:      2,
				Why:             "footer.tmpl timing variance",
			},
			"bandit": {
				Status:          "skipped",
				Reason:          "no files matching",
				Cause:           "no-files",
				UnstableRefuted: []string{"B101 a.py:1"},
				MinRefuted:      3,
				Why:             "stale",
			},
		},
	}

	a := AnswerFrom("gitea", "m", r, old)
	z := a.Checks["zap-active"]
	if !slices.Equal(z.UnstableRefuted, []string{"10104 /user/login"}) || z.MinRefuted != 2 {
		t.Errorf("AnswerFrom did not preserve UnstableRefuted/MinRefuted: %+v", z)
	}
	if !slices.Equal(z.RefutedFindings, []string{"10104 /assets"}) {
		t.Errorf("AnswerFrom did not strip UnstableRefuted from RefutedFindings: %+v", z.RefutedFindings)
	}
	b := a.Checks["bandit"]
	if b.UnstableRefuted != nil || b.MinRefuted != 0 {
		t.Errorf("AnswerFrom did not clear UnstableRefuted/MinRefuted on skipped check: %+v", b)
	}

	// Clean round-trip through JSON, Load, and Compare.
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "rt.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	back, err := Load(p)
	if err != nil {
		t.Fatalf("Load round-trip: %v", err)
	}
	if res := Compare(back, r, "docker"); len(res.Failures) > 0 {
		t.Errorf("Compare round-trip failures: %v", res.Failures)
	}
}

func TestCompareUsageLimits(t *testing.T) {
	makeRun := func(u *report.Usage) (*Answers, *report.Run) {
		f := report.NewFinish("nuclei", "dast", "nuclei", "3.11.1")
		f.Ran(0)
		f.SetUsage(u)
		r := &report.Run{
			Environment: &report.Environment{Engine: &report.Engine{Name: "docker"}},
			Plugins:     []report.PluginResult{f.Done()},
		}
		a := &Answers{
			Fixture:  "f",
			Measured: "m",
			Checks:   map[string]Check{"nuclei": {Status: "ran"}},
		}
		return a, r
	}

	for name, tc := range map[string]struct {
		u    *report.Usage
		want string
	}{
		"at exact 80% passes": {
			&report.Usage{MemoryPeak: 800, MemoryLimit: 1000, ProcessPeak: 80, ProcessLimit: 100},
			"",
		},
		"memory over 80% fails": {
			&report.Usage{MemoryPeak: 801, MemoryLimit: 1000, ProcessPeak: 80, ProcessLimit: 100},
			"nuclei: program memory peak 801 B exceeds 80% of 1000 B limit",
		},
		"process at floor(80%) of 256 passes": {
			&report.Usage{MemoryPeak: 500, MemoryLimit: 1000, ProcessPeak: 204, ProcessLimit: 256},
			"",
		},
		"process over 80% of 256 fails": {
			&report.Usage{MemoryPeak: 500, MemoryLimit: 1000, ProcessPeak: 205, ProcessLimit: 256},
			"nuclei: process peak 205 exceeds 80% of 256 limit",
		},
		"large int64 under 80% does not overflow": {
			&report.Usage{MemoryPeak: (math.MaxInt64 / 10) * 7, MemoryLimit: math.MaxInt64 - 5},
			"",
		},
		"large int64 over 80% does not overflow": {
			&report.Usage{MemoryPeak: (math.MaxInt64 / 10) * 9, MemoryLimit: math.MaxInt64 - 5},
			"program memory peak",
		},
		"nil usage passes": {
			nil,
			"",
		},
	} {
		a, r := makeRun(tc.u)
		got := Compare(a, r, "docker").Failures
		if tc.want == "" {
			if len(got) != 0 {
				t.Errorf("%s: unexpected failures: %v", name, got)
			}
			continue
		}
		if !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, tc.want) }) {
			t.Errorf("%s: failures = %v, want substring %q", name, got, tc.want)
		}
	}
}
