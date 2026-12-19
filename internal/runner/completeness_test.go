package runner

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/openapi"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
)

func TestPassiveCompletenessSignals(t *testing.T) {
	t.Run("bandit complete and with parse errors", func(t *testing.T) {
		m := builtin(t, "bandit")
		for name, tc := range map[string]struct {
			doc      string
			wantComp report.Completeness
			wantGaps int
		}{
			"clean": {`{"errors":[],"metrics":{},"results":[]}`, report.Complete, 0},
			"parse error": {
				`{"errors":[{"filename":"/target/bad.py","reason":"syntax error"}],"metrics":{},"results":[]}`,
				report.WithGaps, 1,
			},
		} {
			t.Run(name, func(t *testing.T) {
				o := opts(t)
				write(t, o.TargetDir, "app.py", "x = 1\n")
				f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
					write(t, s.OutDir, "bandit.json", tc.doc)
					return &sandbox.Result{Status: sandbox.Completed}, nil
				}}
				r, err := Run(context.Background(), f, []*manifest.Manifest{m}, o)
				if err != nil {
					t.Fatal(err)
				}
				p := r.Plugins[0]
				if p.Status() != report.Ran || p.Completeness() != tc.wantComp || len(p.Gaps()) != tc.wantGaps {
					t.Fatalf("got status=%s completeness=%s gaps=%+v", p.Status(), p.Completeness(), p.Gaps())
				}
				if tc.wantGaps == 1 && (p.Gaps()[0].Cause != report.GapNotParsed || p.Gaps()[0].Path != "bad.py") {
					t.Errorf("gap = %+v", p.Gaps()[0])
				}
			})
		}
	})

	t.Run("checkov parsing errors stay not-proven when zero", func(t *testing.T) {
		m := builtin(t, "checkov")
		const sarifDoc = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"checkov"}},"results":[]}]}`
		for name, tc := range map[string]struct {
			jsonDoc    string
			writeJSON  bool
			wantStatus report.Status
			wantComp   report.Completeness
			wantGaps   int
		}{
			"no errors stays not-proven": {
				`{"passed":0,"failed":0,"skipped":0,"parsing_errors":0}`, true, report.Ran, report.NotProven, 0,
			},
			"parsing error reported as gap": {
				`{"check_type":"terraform","results":{"parsing_errors":["/target/broken.tf"]}}`, true, report.Ran, report.WithGaps, 1,
			},
			"missing results_json marks problem": {
				"", false, report.Failed, "", 0,
			},
		} {
			t.Run(name, func(t *testing.T) {
				f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
					write(t, s.OutDir, "results_sarif.sarif", sarifDoc)
					if tc.writeJSON {
						write(t, s.OutDir, "results_json.json", tc.jsonDoc)
					}
					return &sandbox.Result{Status: sandbox.Completed}, nil
				}}
				r, err := Run(context.Background(), f, []*manifest.Manifest{m}, opts(t))
				if err != nil {
					t.Fatal(err)
				}
				p := r.Plugins[0]
				if p.Status() != tc.wantStatus || p.Completeness() != tc.wantComp || len(p.Gaps()) != tc.wantGaps {
					t.Fatalf("got status=%s comp=%s gaps=%+v reason=%q", p.Status(), p.Completeness(), p.Gaps(), p.Reason())
				}
			})
		}
	})

	t.Run("trivy debug log parse errors and complete", func(t *testing.T) {
		m := builtin(t, "trivy")
		const trivyDoc = `{"SchemaVersion":2,"ArtifactName":"/target"}`
		for name, tc := range map[string]struct {
			log        string
			writeLog   bool
			wantStatus report.Status
			wantComp   report.Completeness
			wantGaps   int
		}{
			"clean":    {"", true, report.Ran, report.Complete, 0},
			"bad lock": {`2026-12-11T10:00:01Z	DEBUG	[fs] Walk error	file_path="package-lock.json" err="bad json"` + "\n", true, report.Ran, report.WithGaps, 1},
			"no log":   {"", false, report.Failed, "", 0},
		} {
			t.Run(name, func(t *testing.T) {
				o := opts(t)
				o.DataRoot = t.TempDir()
				_ = os.Mkdir(filepath.Join(o.DataRoot, "trivy"), 0o755)
				_ = writeStamp(o.DataRoot, "trivy", time.Now())
				f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
					write(t, s.OutDir, "trivy.json", trivyDoc)
					if tc.writeLog {
						write(t, s.OutDir, "trivy-log.txt", tc.log)
					}
					return &sandbox.Result{Status: sandbox.Completed}, nil
				}}
				r, err := Run(context.Background(), f, []*manifest.Manifest{m}, o)
				if err != nil {
					t.Fatal(err)
				}
				p := r.Plugins[0]
				if p.Status() != tc.wantStatus || p.Completeness() != tc.wantComp || len(p.Gaps()) != tc.wantGaps {
					t.Fatalf("got status=%s comp=%s gaps=%+v reason=%q", p.Status(), p.Completeness(), p.Gaps(), p.Reason())
				}
			})
		}
	})

	t.Run("gitleaks gaps, problems, and command aborted stop", func(t *testing.T) {
		m := builtin(t, "gitleaks")
		for name, tc := range map[string]struct {
			log        string
			wantStatus report.Status
			wantStop   report.Stop
			wantComp   report.Completeness
			wantCauses []report.GapCause
		}{
			"clean": {"10:00AM INF scan completed\n", report.Ran, "", report.Complete, nil},
			"gaps": {
				strings.Join([]string{
					`10:00AM DBG skipping binary file mime_type=image/png path=logo.png`,
					`10:00AM DBG skipping symlink path=ln`,
					`10:00AM WRN skipping archive: exceeds max archive depth path=a.zip!b.zip!c.zip`,
					`10:00AM ERR could not open archive inner file path=bad.zip`,
					`10:00AM WRN skipping file: too large path=big.sql`,
				}, "\n"),
				report.Ran, "", report.WithGaps,
				[]report.GapCause{report.GapBinary, report.GapSymlink, report.GapTooDeep, report.GapNotParsed, report.GapTooLarge},
			},
			"permission problem": {
				`10:00AM ERR skipping file: could not get info error="permission denied" path=secret.env`,
				report.Failed, "", "", nil,
			},
			"aborted": {
				`10:00AM DBG command aborted cmd="git log"`,
				report.Failed, report.StopToolLimit, "", nil,
			},
		} {
			t.Run(name, func(t *testing.T) {
				f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
					write(t, s.OutDir, "gitleaks.sarif", gitleaksSARIF)
					write(t, s.OutDir, "gitleaks-log.txt", tc.log)
					return &sandbox.Result{Status: sandbox.Completed}, nil
				}}
				r, err := Run(context.Background(), f, []*manifest.Manifest{m}, opts(t))
				if err != nil {
					t.Fatal(err)
				}
				p := r.Plugins[0]
				if p.Status() != tc.wantStatus || p.Stop() != tc.wantStop || p.Completeness() != tc.wantComp {
					t.Fatalf("got status=%s stop=%s comp=%s reason=%q", p.Status(), p.Stop(), p.Completeness(), p.Reason())
				}
				var gotCauses []report.GapCause
				for _, g := range p.Gaps() {
					gotCauses = append(gotCauses, g.Cause)
				}
				if !slices.Equal(gotCauses, tc.wantCauses) {
					t.Errorf("gap causes = %v, want %v", gotCauses, tc.wantCauses)
				}
				if len(r.Findings) != 1 {
					t.Errorf("findings should be kept on every path, got %d", len(r.Findings))
				}
			})
		}
	})

	t.Run("gitleaks-history commit count backstop", func(t *testing.T) {
		m := builtin(t, "gitleaks-history")
		for name, tc := range map[string]struct {
			log        string
			commits    string
			gitFail    bool
			wantStatus report.Status
			wantStop   report.Stop
			wantComp   report.Completeness
			wantNote   string
		}{
			"complete with delete-only commit": {
				log: "10:00AM INF 2 commits scanned.\n", commits: "3\n",
				wantStatus: report.Ran, wantComp: report.Complete,
			},
			"zero scanned stops": {
				log: "10:00AM INF no commits scanned\n", commits: "3\n",
				wantStatus: report.Failed, wantStop: report.StopToolLimit,
			},
			"below 80 percent stops": {
				log: "10:00AM INF 50 commits scanned.\n", commits: "100\n",
				wantStatus: report.Failed, wantStop: report.StopToolLimit,
			},
			"git count failure stays not-proven": {
				log: "10:00AM INF 2 commits scanned.\n", gitFail: true,
				wantStatus: report.Ran, wantComp: report.NotProven, wantNote: "commit count",
			},
			"huge scanned count does not overflow": {
				log: "10:00AM INF 9223372036854775807 commits scanned.\n", commits: "100\n",
				wantStatus: report.Ran, wantComp: report.Complete,
			},
		} {
			t.Run(name, func(t *testing.T) {
				o := opts(t)
				if err := os.Mkdir(filepath.Join(o.TargetDir, ".git"), 0o755); err != nil {
					t.Fatal(err)
				}
				var gitSpec *sandbox.Spec
				f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
					if s.Entrypoint == "git" {
						cp := s
						gitSpec = &cp
						if tc.gitFail {
							return &sandbox.Result{Status: sandbox.Completed, ExitCode: 128, Stderr: "fatal: bad object\n"}, nil
						}
						write(t, s.OutDir, "commits.txt", tc.commits)
						return &sandbox.Result{Status: sandbox.Completed}, nil
					}
					write(t, s.OutDir, "gitleaks-history.sarif", gitleaksSARIF)
					write(t, s.OutDir, "gitleaks-log.txt", tc.log)
					return &sandbox.Result{Status: sandbox.Completed}, nil
				}}
				r, err := Run(context.Background(), f, []*manifest.Manifest{m}, o)
				if err != nil {
					t.Fatal(err)
				}
				if gitSpec == nil {
					t.Fatal("expected sandboxed git commit-count invocation")
				}
				if gitSpec.Network != "none" || gitSpec.StdoutFile != "commits.txt" ||
					gitSpec.Env["GIT_CONFIG_NOSYSTEM"] != "1" || gitSpec.Env["GIT_CONFIG_GLOBAL"] != "/dev/null" ||
					gitSpec.Env["GIT_CONFIG_KEY_0"] != "safe.directory" || gitSpec.Env["GIT_CONFIG_VALUE_0"] != sandbox.TargetMount ||
					gitSpec.Env["GIT_CONFIG_KEY_1"] != "log.showSignature" || gitSpec.Env["GIT_CONFIG_VALUE_1"] != "false" ||
					gitSpec.Env["GIT_CONFIG_KEY_2"] != "core.fsmonitor" || gitSpec.Env["GIT_CONFIG_VALUE_2"] != "false" {
					t.Errorf("unexpected git sandbox spec: %+v", gitSpec)
				}
				p := r.Plugins[0]
				if p.Status() != tc.wantStatus || p.Stop() != tc.wantStop || p.Completeness() != tc.wantComp || len(r.Findings) != 1 {
					t.Fatalf("got status=%s stop=%s comp=%s reason=%q findings=%d", p.Status(), p.Stop(), p.Completeness(), p.Reason(), len(r.Findings))
				}
				if tc.wantNote != "" && !strings.Contains(p.Reason(), tc.wantNote) {
					t.Errorf("reason %q does not mention %q", p.Reason(), tc.wantNote)
				}
			})
		}
	})
}

func TestActiveCompletenessSignals(t *testing.T) {
	t.Run("zap duration limits extracted from manifests", func(t *testing.T) {
		zp := zapDurationLimits(builtin(t, "zap"))
		if zp.SpiderMins != 5 || zp.PassiveWaitMins != 5 || zp.ActiveScanMins != 0 {
			t.Fatalf("zap limits = %+v", zp)
		}
		za := zapDurationLimits(builtin(t, "zap-active"))
		if za.SpiderMins != 5 || za.PassiveWaitMins != 0 || za.ActiveScanMins != 30 {
			t.Fatalf("zap-active limits = %+v", za)
		}
	})

	t.Run("zap stopped by activeScan cap and spider duration", func(t *testing.T) {
		za := builtin(t, "zap-active")
		r, err := RunURL(context.Background(), func(_ context.Context, sp sandbox.Spec, _ egress.Config) (*ActiveResult, error) {
			if sp.StdoutFile != "zap-out.txt" {
				t.Errorf("StdoutFile = %q, want zap-out.txt", sp.StdoutFile)
			}
			write(t, sp.OutDir, "zap.json", zapReport)
			write(t, sp.OutDir, "zap-stats.json", `{"statistics":{"stats.ascan.stopped":1},"afPlanErrors":[]}`)
			write(t, sp.OutDir, "zap-out.txt", "Job activeScan finished, time taken: 00:30:00\n")
			return &ActiveResult{Result: &sandbox.Result{Status: sandbox.Completed}, Stats: egress.Stats{Requests: 10}}, nil
		}, []*manifest.Manifest{za}, urlOpts(t))
		if err != nil {
			t.Fatal(err)
		}
		p := r.Plugins[0]
		if p.Status() != report.Failed || p.Stop() != report.StopToolLimit || len(r.Findings) != 1 {
			t.Fatalf("got %+v findings=%d", p, len(r.Findings))
		}
	})

	t.Run("zap missing stdout log fails closed when not stopped", func(t *testing.T) {
		zp := builtin(t, "zap")
		r, err := RunURL(context.Background(), func(_ context.Context, sp sandbox.Spec, _ egress.Config) (*ActiveResult, error) {
			write(t, sp.OutDir, "zap.json", zapReport)
			write(t, sp.OutDir, "zap-stats.json", `{"statistics":{"stats.ascan.stopped":0},"afPlanErrors":[]}`)
			return &ActiveResult{Result: &sandbox.Result{Status: sandbox.Completed}, Stats: egress.Stats{Requests: 10}}, nil
		}, []*manifest.Manifest{zp}, urlOpts(t))
		if err != nil {
			t.Fatal(err)
		}
		p := r.Plugins[0]
		if p.Status() != report.Failed || !strings.Contains(p.Reason(), "ZAP's output log") {
			t.Fatalf("got status=%s reason=%q", p.Status(), p.Reason())
		}
	})

	t.Run("zap skipped rules and passive oversized bodies recorded as gaps", func(t *testing.T) {
		za := builtin(t, "zap-active")
		r, err := RunURL(context.Background(), func(_ context.Context, sp sandbox.Spec, _ egress.Config) (*ActiveResult, error) {
			write(t, sp.OutDir, "zap.json", zapReport)
			write(t, sp.OutDir, "zap-stats.json", `{"statistics":{"stats.ascan.40026.skipped":1,"stats.ascan.99999.skipped":2,"stats.pscan.reqBodyTooBig":4,"stats.pscan.respBodyTooBig":12},"afPlanErrors":[]}`)
			write(t, sp.OutDir, "zap-out.txt", "Job activeScan finished, time taken: 00:01:00\n")
			return &ActiveResult{Result: &sandbox.Result{Status: sandbox.Completed}, Stats: egress.Stats{Requests: 10}}, nil
		}, []*manifest.Manifest{za}, urlOpts(t))
		if err != nil {
			t.Fatal(err)
		}
		p := r.Plugins[0]
		wantGaps := []report.Gap{
			{Cause: report.GapNotRun, Path: "rule 40026 (Cross Site Scripting (DOM Based))", Detail: "skipped"},
			{Cause: report.GapNotRun, Path: "rule 99999", Detail: "skipped"},
			{Cause: report.GapTooLarge, Path: "oversized request body(s)", Detail: "ZAP skipped 4 passive rule check(s) over its body size limit"},
			{Cause: report.GapTooLarge, Path: "oversized response body(s)", Detail: "ZAP skipped 12 passive rule check(s) over its body size limit"},
		}
		if p.Status() != report.Ran || p.Completeness() != report.WithGaps || !slices.Equal(p.Gaps(), wantGaps) {
			t.Fatalf("got status=%s comp=%s gaps=%+v, want %+v", p.Status(), p.Completeness(), p.Gaps(), wantGaps)
		}
		ledger := report.BuildLedger(r, "http://app.test:8000/", nil)
		if err := report.ValidateLedger(r, ledger); err != nil {
			t.Fatalf("ValidateLedger: %v", err)
		}
	})

	t.Run("nuclei stats complete, tool-limit, unresponsive, missing", func(t *testing.T) {
		m := builtin(t, "nuclei")
		opt := urlOpts(t)
		opt.FilesRoot = installed(t, m)
		for name, tc := range map[string]struct {
			stats      string
			writeStats bool
			wantStatus report.Status
			wantStop   report.Stop
		}{
			"complete":                      {`{"requests":"100","total":"100","percent":"100"}` + "\n", true, report.Ran, ""},
			"stop-at-first-match shortfall": {`{"requests":"14889","total":"14891","matched":"3"}` + "\n", true, report.Ran, ""},
			"partial":                       {`{"requests":"50","total":"100","percent":"50"}` + "\n", true, report.Failed, report.StopToolLimit},
			"large shortfall with match":    {`{"requests":"10000","total":"14891","matched":"1"}` + "\n", true, report.Failed, report.StopToolLimit},
			"max uint64":                    {`{"requests":"18446744073709551614","total":"18446744073709551615"}` + "\n", true, report.Failed, report.StopToolLimit},
			"unresponsive":                  {"[WRN] Skipped http://app.test:8000 from target list as found unresponsive permanently\n" + `{"requests":"5","total":"100"}` + "\n", true, report.Failed, report.StopTargetStopped},
			"no stats":                      {"[INF] banner\n", true, report.Failed, ""},
			"missing file":                  {"", false, report.Failed, ""},
		} {
			t.Run(name, func(t *testing.T) {
				r, err := RunURL(context.Background(), func(_ context.Context, sp sandbox.Spec, _ egress.Config) (*ActiveResult, error) {
					if sp.StderrFile != "nuclei-stats.txt" {
						t.Errorf("StderrFile = %q", sp.StderrFile)
					}
					write(t, sp.OutDir, "nuclei.jsonl", `{"template-id":"x","matched-at":"http://app.test:8000/","info":{"severity":"low"}}`+"\n")
					if tc.writeStats {
						write(t, sp.OutDir, "nuclei-stats.txt", tc.stats)
					}
					return &ActiveResult{Result: &sandbox.Result{Status: sandbox.Completed}, Stats: egress.Stats{Requests: 10}}, nil
				}, []*manifest.Manifest{m}, opt)
				if err != nil {
					t.Fatal(err)
				}
				p := r.Plugins[0]
				if p.Status() != tc.wantStatus || p.Stop() != tc.wantStop || len(r.Findings) != 1 {
					t.Fatalf("got status=%s stop=%s reason=%q findings=%d", p.Status(), p.Stop(), p.Reason(), len(r.Findings))
				}
				if name == "max uint64" && !strings.Contains(p.Reason(), "(99%)") {
					t.Errorf("max uint64 pct wrapped: %q", p.Reason())
				}
			})
		}
	})

	t.Run("nuclei template runtime and syntax errors recorded as not-run gaps", func(t *testing.T) {
		m := builtin(t, "nuclei")
		opt := urlOpts(t)
		opt.FilesRoot = installed(t, m)
		r, err := RunURL(context.Background(), func(_ context.Context, sp sandbox.Spec, _ egress.Config) (*ActiveResult, error) {
			write(t, sp.OutDir, "nuclei.jsonl", `{"template-id":"x","matched-at":"http://app.test:8000/","info":{"severity":"low"}}`+"\n")
			write(t, sp.OutDir, "nuclei-stats.txt",
				"[WRN] Found 262 templates with runtime error (use -validate flag for further examination)\n"+
					"[WRN] Found 3 templates with syntax error (use -validate flag for further examination)\n"+
					`{"requests":"100","total":"100","percent":"100"}`+"\n")
			return &ActiveResult{Result: &sandbox.Result{Status: sandbox.Completed}, Stats: egress.Stats{Requests: 10}}, nil
		}, []*manifest.Manifest{m}, opt)
		if err != nil {
			t.Fatal(err)
		}
		p := r.Plugins[0]
		wantGaps := []report.Gap{
			{Cause: report.GapNotRun, Path: "262 template(s)", Detail: "template failed at runtime (Nuclei names no template ID)"},
			{Cause: report.GapNotRun, Path: "3 template(s)", Detail: "template syntax error (Nuclei names no template ID)"},
		}
		if p.Status() != report.Ran || p.Completeness() != report.WithGaps || p.GapCount() != 2 || !slices.Equal(p.Gaps(), wantGaps) {
			t.Fatalf("got status=%s comp=%s count=%d gaps=%+v", p.Status(), p.Completeness(), p.GapCount(), p.Gaps())
		}
		ledger := report.BuildLedger(r, "http://app.test:8000/", nil)
		if err := report.ValidateLedger(r, ledger); err != nil {
			t.Fatalf("ValidateLedger: %v", err)
		}
	})

	t.Run("schemathesis complete, skipped junit gaps, fallback, corrupt junit, incomplete", func(t *testing.T) {
		m := builtin(t, "schemathesis")
		opt := urlOpts(t)
		opt.OpenAPI = &openapi.Spec{
			Data:   []byte(`{"openapi":"3.0.3","servers":[{"url":"/api"}],"paths":{"/a":{"get":{}},"/orders":{"post":{}},"/orders/{id}":{"delete":{}}}}`),
			Format: "json",
			Source: "spec.json",
		}
		for name, tc := range map[string]struct {
			doc          string
			junit        string
			writeJUnit   bool
			symlinkJUnit bool
			wantStatus   report.Status
			wantStop     report.Stop
			wantComp     report.Completeness
			wantGaps     []report.Gap
			wantReason   string
		}{
			"complete": {
				doc:        `{"complete":true,"operations":{"selected":2,"tested":2,"skipped":0},"errors":[],"failures":[{"code":"ST101","title":"Server error","operations":["GET /a"]}]}`,
				wantStatus: report.Ran, wantComp: report.Complete,
			},
			"skipped with junit names routes and updates ledger": {
				doc:        `{"complete":true,"operations":{"selected":3,"tested":1,"skipped":2,"skip_reasons":["No examples"]},"errors":[],"failures":[{"code":"ST101","title":"Server error","operations":["GET /a"]}]}`,
				junit:      `<testsuites><testsuite><testcase name="POST /orders"><skipped type="skipped">No examples</skipped></testcase><testcase name="DELETE /orders/{id}"><skipped type="skipped"/></testcase><testcase name="GET /a"/></testsuite></testsuites>`,
				writeJUnit: true,
				wantStatus: report.Ran, wantComp: report.WithGaps,
				wantGaps: []report.Gap{
					{Cause: report.GapNotRun, Path: "/api/orders", Detail: "POST (No examples)"},
					{Cause: report.GapNotRun, Path: "/api/orders/{id}", Detail: "DELETE"},
				},
			},
			"skipped summary fallback when junit lists fewer": {
				doc:        `{"complete":true,"operations":{"selected":3,"tested":1,"skipped":2,"skip_reasons":["No examples"]},"errors":[],"failures":[{"code":"ST101","title":"Server error","operations":["GET /a"]}]}`,
				junit:      `<testsuites/>`,
				writeJUnit: true,
				wantStatus: report.Ran, wantComp: report.WithGaps,
				wantGaps: []report.Gap{
					{Cause: report.GapNotRun, Path: "2 operation(s)", Detail: "No examples"},
				},
			},
			"corrupt junit fails check and keeps findings": {
				doc:        `{"complete":true,"operations":{"selected":2,"tested":1,"skipped":1,"skip_reasons":["No examples"]},"errors":[],"failures":[{"code":"ST101","title":"Server error","operations":["GET /a"]}]}`,
				junit:      `<<<corrupt`,
				writeJUnit: true,
				wantStatus: report.Failed,
				wantReason: "Schemathesis's JUnit report",
				wantGaps: []report.Gap{
					{Cause: report.GapNotRun, Path: "1 operation(s)", Detail: "No examples"},
				},
			},
			"missing junit fails check and keeps findings": {
				doc:        `{"complete":true,"operations":{"selected":2,"tested":1,"skipped":1,"skip_reasons":["No examples"]},"errors":[],"failures":[{"code":"ST101","title":"Server error","operations":["GET /a"]}]}`,
				writeJUnit: false,
				wantStatus: report.Failed,
				wantReason: "Schemathesis's JUnit report",
				wantGaps: []report.Gap{
					{Cause: report.GapNotRun, Path: "1 operation(s)", Detail: "No examples"},
				},
			},
			"symlinked junit refused and keeps findings": {
				doc:          `{"complete":true,"operations":{"selected":2,"tested":1,"skipped":1,"skip_reasons":["No examples"]},"errors":[],"failures":[{"code":"ST101","title":"Server error","operations":["GET /a"]}]}`,
				symlinkJUnit: true,
				wantStatus:   report.Failed,
				wantReason:   "Schemathesis's JUnit report",
				wantGaps: []report.Gap{
					{Cause: report.GapNotRun, Path: "1 operation(s)", Detail: "No examples"},
				},
			},
			"stopped early keeps findings": {
				doc:        `{"complete":false,"stop_reason":"max_failures","operations":{"selected":5,"tested":2,"skipped":0},"errors":[],"failures":[{"code":"ST101","title":"Server error","operations":["GET /a"]}]}`,
				wantStatus: report.Failed, wantStop: report.StopToolLimit,
			},
		} {
			t.Run(name, func(t *testing.T) {
				r, err := RunURL(context.Background(), func(_ context.Context, sp sandbox.Spec, _ egress.Config) (*ActiveResult, error) {
					write(t, sp.OutDir, "schemathesis.json", tc.doc)
					if tc.writeJUnit {
						write(t, sp.OutDir, "schemathesis-junit.xml", tc.junit)
					}
					if tc.symlinkJUnit {
						target := filepath.Join(sp.OutDir, "real.xml")
						write(t, sp.OutDir, "real.xml", `<testsuites/>`)
						if err := os.Symlink(target, filepath.Join(sp.OutDir, "schemathesis-junit.xml")); err != nil {
							t.Fatal(err)
						}
					}
					return &ActiveResult{Result: &sandbox.Result{Status: sandbox.Completed, ExitCode: 1}, Stats: egress.Stats{Requests: 10}}, nil
				}, []*manifest.Manifest{m}, opt)
				if err != nil {
					t.Fatal(err)
				}
				p := r.Plugins[0]
				if p.Status() != tc.wantStatus || p.Stop() != tc.wantStop || p.Completeness() != tc.wantComp || len(r.Findings) != 1 {
					t.Fatalf("got status=%s stop=%s comp=%s reason=%q findings=%d", p.Status(), p.Stop(), p.Completeness(), p.Reason(), len(r.Findings))
				}
				if tc.wantReason != "" && !strings.Contains(p.Reason(), tc.wantReason) {
					t.Fatalf("reason = %q, want substring %q", p.Reason(), tc.wantReason)
				}
				if !slices.Equal(p.Gaps(), tc.wantGaps) {
					t.Fatalf("gaps = %+v, want %+v", p.Gaps(), tc.wantGaps)
				}
				if name == "skipped with junit names routes and updates ledger" {
					events := []report.RouteEvent{
						{Method: "POST", Path: "/api/orders", Source: report.SourceOpenAPI},
						{Method: "DELETE", Path: "/api/orders/{id}", Source: report.SourceOpenAPI},
					}
					ledger := report.BuildLedger(r, "http://app.test:8000/", events)
					if err := report.ValidateLedger(r, ledger); err != nil {
						t.Fatalf("ValidateLedger: %v", err)
					}
					foundUntested := false
					for _, rt := range ledger.Routes {
						if rt.Method == "POST" && rt.Path == "/api/orders" {
							for _, ck := range rt.Checks {
								if ck.Check == "schemathesis" && ck.Status == report.RouteUntested && ck.Cause == string(report.GapNotRun) {
									foundUntested = true
								}
							}
						}
					}
					if !foundUntested {
						t.Fatalf("POST /api/orders not marked untested (not-run) in ledger: %+v", ledger.Routes)
					}
				}
			})
		}
	})

	t.Run("ffuf wordlist completeness and short run stop", func(t *testing.T) {
		m := builtin(t, "ffuf")
		opt := urlOpts(t)
		opt.FilesRoot = installed(t, m)
		for name, tc := range map[string]struct {
			stats      egress.Stats
			wantStatus report.Status
			wantStop   report.Stop
			wantComp   report.Completeness
		}{
			"complete":           {egress.Stats{Requests: 4758}, report.Ran, "", report.Complete},
			"unanswered partial": {egress.Stats{Requests: 4750, Unreached: egress.Unreached{Timeout: 5}}, report.Ran, "", report.NotProven},
			"short run stops":    {egress.Stats{Requests: 500}, report.Failed, report.StopToolLimit, ""},
		} {
			t.Run(name, func(t *testing.T) {
				r, err := RunURL(context.Background(), func(_ context.Context, sp sandbox.Spec, _ egress.Config) (*ActiveResult, error) {
					write(t, sp.OutDir, "ffuf.json", `{"results":[{"status":200,"length":3,"url":"http://app.test:8000/.env"}]}`)
					return &ActiveResult{Result: &sandbox.Result{Status: sandbox.Completed}, Stats: tc.stats}, nil
				}, []*manifest.Manifest{m}, opt)
				if err != nil {
					t.Fatal(err)
				}
				p := r.Plugins[0]
				if p.Status() != tc.wantStatus || p.Stop() != tc.wantStop || p.Completeness() != tc.wantComp || len(r.Findings) != 1 {
					t.Fatalf("got status=%s stop=%s comp=%s reason=%q findings=%d", p.Status(), p.Stop(), p.Completeness(), p.Reason(), len(r.Findings))
				}
			})
		}
	})
}

func TestFailureOutputSeeksTail(t *testing.T) {
	outDir := t.TempDir()
	body := strings.Repeat("info line\n", 10000) + "FATAL tail line\n"
	write(t, outDir, "zap-out.txt", body)
	got := lastLine(failureOutput("", outDir, builtin(t, "zap")))
	if got != "FATAL tail line" {
		t.Fatalf("lastLine = %q, want %q", got, "FATAL tail line")
	}
}
