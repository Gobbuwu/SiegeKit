package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/checks"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/ratelimit"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
	"github.com/Gobbuwu/SiegeKit/internal/served"
)

// TestScanURLHostBlockedMasksCredentials checks a whole scan whose ZAP run
// is stopped because the host stopped serving the app (ADR 0071): the
// credential its finding quotes is masked in every report file and the
// saved run (ADR 0075, threat model T9). The terminal prints no finding
// text, so it is not checked here.
func TestScanURLHostBlockedMasksCredentials(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = old })
	const secret = "sk_live_FAKE0123456789abcdef" // gitleaks:allow (a made-up test value)
	sarif := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"ZAP","rules":[{"id":"10027","name":"Information Disclosure - Suspicious Comments",
"relationships":[{"target":{"id":"798","toolComponent":{"name":"CWE"}}}]}]}},
"results":[{"ruleId":"10027","level":"warning","message":{"text":"The page holds the key '` + secret + `'"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"http://localhost:3000/main.js"},"region":{"startLine":1,"snippet":{"text":"const key = \"` + secret + `\""}}}}]}]}]}`

	f := useActive(t)
	data := useData(t)
	h := useHostPage(t, f)
	activeRunner = func(_ context.Context, s sandbox.Spec, _ egress.Config) (*runner.ActiveResult, error) {
		h.blocked.Store(true) // the host blocks during ZAP's run (D1)
		return &runner.ActiveResult{Result: &sandbox.Result{Status: sandbox.Completed}, Stats: egress.Stats{Requests: 3}},
			os.WriteFile(filepath.Join(s.OutDir, "zap.json"), []byte(sarif), 0o600)
	}
	var out, errb bytes.Buffer
	code := run([]string{"scan", "--only", "zap", "http://localhost:3000/"}, &out, &errb)
	r := readRun(t)
	if p := pluginByID(r, "zap"); code != report.ExitIncomplete || p.Stop() != report.StopHostBlocked || p.Findings() != 1 || len(r.Findings) != 1 {
		t.Fatalf("exit %d, zap %+v, %d finding(s)\n%s%s", code, p, len(r.Findings), out.String(), errb.String())
	}
	if !strings.Contains(r.Findings[0].Message, "'sk_l") {
		t.Errorf("message %q", r.Findings[0].Message)
	}
	leak := secret[:5]
	var checked int
	for _, root := range []string{"siegekit-report", data} {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if bytes.Contains(b, []byte(leak)) {
				t.Errorf("%s holds the credential", p)
			}
			if strings.HasPrefix(p, "siegekit-report") || strings.Contains(p, string(filepath.Separator)+"runs"+string(filepath.Separator)) {
				checked++
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// report.html, report.json, report.sarif and the saved run.
	if checked != 4 {
		t.Errorf("%d report or saved-run file(s) checked, want 4", checked)
	}
}

// TestScanURLServedSecretsCutShort checks that served-secrets keeps what
// Gitleaks found before a stop, with the stop, as every check does
// (ADR 0067, ADR 0075).
func TestScanURLServedSecretsCutShort(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = old })
	useActive(t)
	useData(t)
	const leaks = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks","rules":[{"id":"github-pat","shortDescription":{"text":"GitHub token"}}]}},"results":[
{"ruleId":"github-pat","message":{"text":"found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"001-page.html"},"region":{"startLine":1,"snippet":{"text":"ghp_0123456789abcdef"}}}}]}]}]}`
	for name, res := range map[string]*sandbox.Result{
		"ran":        {Status: sandbox.Completed},
		"time limit": {Status: sandbox.TimedOut, ExitCode: -1, Stop: sandbox.StopTimeLimit, StopReason: "stopped after 600 seconds, its time limit"},
	} {
		useEngine(t, &fakeEngine{run: fakeExec(func(s sandbox.Spec) (*sandbox.Result, error) {
			return res, os.WriteFile(filepath.Join(s.OutDir, "gitleaks.sarif"), []byte(leaks), 0o644)
		})}, nil)
		var out, errb bytes.Buffer
		run([]string{"scan", "--no-save", "--only", "served-secrets", "http://localhost:3000/"}, &out, &errb)
		r := readRun(t)
		p := pluginByID(r, "served-secrets")
		if p.Stop() != report.Stop(res.Stop) || p.Findings() != 1 || len(r.Findings) != 1 || r.Findings[0].Location.URI != "start" || strings.Contains(r.Findings[0].Snippet, "0123456789") {
			t.Errorf("%s: %+v, findings %+v\n%s%s", name, p, r.Findings, out.String(), errb.String())
		}
	}
}

// TestScanURLServedSecretsCountsWhatItReports runs a whole scan whose
// served-secrets Gitleaks run is cut short after reporting two values of
// one rule on one line: the check reports one finding, and its reason
// says one was kept (ADR 0075).
func TestScanURLServedSecretsCountsWhatItReports(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = old })
	useActive(t)
	useData(t)
	const leaks = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks","rules":[{"id":"generic-api-key","shortDescription":{"text":"key"}}]}},"results":[
{"ruleId":"generic-api-key","message":{"text":"found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"001-page.html"},"region":{"startLine":1,"snippet":{"text":"aaaaaaaaaaaaaaaa"}}}}]},
{"ruleId":"generic-api-key","message":{"text":"found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"001-page.html"},"region":{"startLine":1,"snippet":{"text":"bbbbbbbbbbbbbbbb"}}}}]}]}]}`
	useEngine(t, &fakeEngine{run: fakeExec(func(s sandbox.Spec) (*sandbox.Result, error) {
		return &sandbox.Result{Status: sandbox.TimedOut, ExitCode: -1, Stop: sandbox.StopTimeLimit, StopReason: "stopped after 600 seconds, its time limit"},
			os.WriteFile(filepath.Join(s.OutDir, "gitleaks.sarif"), []byte(leaks), 0o644)
	})}, nil)
	var out, errb bytes.Buffer
	run([]string{"scan", "--no-save", "--only", "served-secrets", "http://localhost:3000/"}, &out, &errb)
	r := readRun(t)
	p := pluginByID(r, "served-secrets")
	if p.Findings() != 1 || len(r.Findings) != 1 || !strings.Contains(p.Reason(), "the 1 finding(s) reported before the stop are kept") {
		t.Errorf("%+v, findings %+v\n%s%s", p, r.Findings, out.String(), errb.String())
	}
}

// TestScanURLServedSecretsBlockSaidOnce runs a whole scan in which the
// host blocks before served-secrets starts: its reason names the block
// once (ADR 0075).
func TestScanURLServedSecretsBlockSaidOnce(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = old })
	f := useActive(t)
	useData(t)
	h := useHostPage(t, f)
	useRateLimit(t, ratelimit.Result{}, nil)
	stub := rateLimitCheck
	rateLimitCheck = func(ctx context.Context, cfg egress.Config, e *ratelimit.Endpoint, n int) (ratelimit.Result, error) {
		h.blocked.Store(true) // the host blocks during rate-limit, before served-secrets
		return stub(ctx, cfg, e, n)
	}
	var out, errb bytes.Buffer
	run(append([]string{"scan", "--no-save", "--only", "rate-limit,served-secrets,public-maps", "--authorized-host", "localhost"}, append(rateArgs, "http://localhost:3000/")...), &out, &errb)
	r := readRun(t)
	for _, id := range []string{"served-secrets", "public-maps"} {
		p := pluginByID(r, id)
		if p.Stop() != report.StopHostBlocked || strings.Count(p.Reason(), "the host stopped serving the app") != 1 {
			t.Errorf("%s: %+v\n%s%s", id, p, out.String(), errb.String())
		}
	}
}

// TestScanStoppedRunDoesEveryStep runs a whole local scan whose Gitleaks
// run is cut short: the report keeps its finding with the git-ignored
// note, its suppressed count and the repository's ignore settings, as a
// run that ends (ADR 0075).
func TestScanStoppedRunDoesEveryStep(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	target := t.TempDir()
	for name, body := range map[string]string{".gitignore": ".env*.local\n", ".env.local": "KEY=1\n", ".gitleaksignore": "x\n", "a.py": "k = 1  # gitleaks:allow\n"} {
		if err := os.WriteFile(filepath.Join(target, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(target, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	const sarif = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks"}},"results":[
{"ruleId":"generic-api-key","message":{"text":"found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"./.env.local"},"region":{"startLine":1}}}]},
{"ruleId":"github-pat","message":{"text":"found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/target/a.py"},"region":{"startLine":1}}}],"suppressions":[{"kind":"inSource"}]}]}]}`
	for name, res := range map[string]*sandbox.Result{
		"ran":        {Status: sandbox.Completed},
		"time limit": {Status: sandbox.TimedOut, ExitCode: -1, Stop: sandbox.StopTimeLimit, StopReason: "stopped after 600 seconds, its time limit"},
	} {
		useExecutor(t, fakeExec(func(s sandbox.Spec) (*sandbox.Result, error) {
			return res, os.WriteFile(filepath.Join(s.OutDir, "gitleaks.sarif"), []byte(sarif), 0o644)
		}), nil)
		reports := filepath.Join(t.TempDir(), "rep")
		var out, errb bytes.Buffer
		run([]string{"scan", target, "--no-save", "--only", "gitleaks", "--report-dir", reports}, &out, &errb)
		b, err := os.ReadFile(filepath.Join(reports, "report.json"))
		var r report.Run
		if err != nil || json.Unmarshal(b, &r) != nil {
			t.Fatalf("%s: report: %v\n%s%s", name, err, out.String(), errb.String())
		}
		p := pluginByID(r, "gitleaks")
		if p.Stop() != report.Stop(res.Stop) || p.Findings() != 1 || p.Suppressed() != 1 || !slices.Equal(p.RepoSettings(), []string{".gitleaksignore"}) || p.IgnoreMarkers() != 1 ||
			len(r.Findings) != 1 || !strings.HasSuffix(r.Findings[0].Message, checks.GitIgnoredNote) {
			t.Errorf("%s: %+v, findings %+v", name, p, r.Findings)
		}
	}
}

// TestScanURLServedSecretsTakesTheWholeOutcome checks that served-secrets
// reports its Gitleaks run whole (ADR 0075): the ignore comments counted in
// the served files, and a Gitleaks stop that the host's block then follows
// (the block's stop, with Gitleaks' stop named).
func TestScanURLServedSecretsTakesTheWholeOutcome(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = old })
	const leaks = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks","rules":[{"id":"github-pat","shortDescription":{"text":"GitHub token"}}]}},"results":[
{"ruleId":"github-pat","message":{"text":"found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"001-page.html"},"region":{"startLine":1}}}]}]}]}`
	for name, blocked := range map[string]bool{"no block": false, "host blocked": true} {
		f := useActive(t)
		useData(t)
		h := useHostPage(t, f)
		f.content = map[string]string{"001-page.html": "const k = 1 // gitleaks:allow\n"}
		oldCollect := servedCollect
		servedCollect = func(ctx context.Context, cfg egress.Config, rate float64, dir string) (served.Result, error) {
			h.blocked.Store(blocked)
			return oldCollect(ctx, cfg, rate, dir)
		}
		t.Cleanup(func() { servedCollect = oldCollect })
		useEngine(t, &fakeEngine{run: fakeExec(func(s sandbox.Spec) (*sandbox.Result, error) {
			return &sandbox.Result{Status: sandbox.TimedOut, ExitCode: -1, Stop: sandbox.StopTimeLimit, StopReason: "stopped after 600 seconds, its time limit"},
				os.WriteFile(filepath.Join(s.OutDir, "gitleaks.sarif"), []byte(leaks), 0o644)
		})}, nil)
		var out, errb bytes.Buffer
		run([]string{"scan", "--no-save", "--only", "served-secrets", "http://localhost:3000/"}, &out, &errb)
		p := pluginByID(readRun(t), "served-secrets")
		wantStop := report.StopTimeLimit
		if blocked {
			wantStop = report.StopHostBlocked
		}
		if p.Stop() != wantStop || p.IgnoreMarkers() != 1 || (blocked && !strings.Contains(p.Reason(), "the tool was also cut short: stopped after 600 seconds, its time limit")) {
			t.Errorf("%s: %+v\n%s%s", name, p, out.String(), errb.String())
		}
	}
}
