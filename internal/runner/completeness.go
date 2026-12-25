package runner

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/bandit"
	"github.com/Gobbuwu/SiegeKit/internal/checkov"
	"github.com/Gobbuwu/SiegeKit/internal/gitleaks"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/mobsf"
	"github.com/Gobbuwu/SiegeKit/internal/nuclei"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
	"github.com/Gobbuwu/SiegeKit/internal/schemathesis"
	"github.com/Gobbuwu/SiegeKit/internal/trivy"
	"github.com/Gobbuwu/SiegeKit/internal/zap"
)

// reportMeta carries parser-extracted completeness metadata alongside findings
// without coupling parser packages to internal/report (ADR 0102).
type reportMeta struct {
	banditErrors        []bandit.ParseError
	schemathesis        *schemathesis.Result
	schemathesisSkipped []schemathesis.SkippedOperation
	schemathesisProblem string
	mobsf               *mobsf.Result
}

func addBanditGaps(f *report.Finish, errs []bandit.ParseError) {
	for _, e := range errs {
		f.AddGaps(report.GapsAt(report.GapNotParsed, e.Reason, e.Path)...)
	}
}

func addCheckovGaps(f *report.Finish, paths []string) {
	if len(paths) > 0 {
		f.AddGaps(report.GapsAt(report.GapNotParsed, "", paths...)...)
	}
}

func addTrivyGaps(f *report.Finish, errs []trivy.ParseError) {
	for _, e := range errs {
		f.AddGaps(report.GapsAt(report.GapNotParsed, e.Detail, e.Path)...)
	}
}

func addGitleaksGaps(f *report.Finish, skipped []gitleaks.Skipped) {
	for _, s := range skipped {
		f.AddGaps(report.GapsAt(gitleaksGapCause(s.Kind), s.Detail, s.Path)...)
	}
}

func addNucleiTemplateGaps(f *report.Finish, st nuclei.Stats) {
	if st.RuntimeErrorTemplates > 0 {
		f.AddGap(report.Gap{
			Cause:  report.GapNotRun,
			Path:   fmt.Sprintf("%d template(s)", st.RuntimeErrorTemplates),
			Detail: "template failed at runtime (Nuclei names no template ID)",
		})
	}
	if st.SyntaxErrorTemplates > 0 {
		f.AddGap(report.Gap{
			Cause:  report.GapNotRun,
			Path:   fmt.Sprintf("%d template(s)", st.SyntaxErrorTemplates),
			Detail: "template syntax error (Nuclei names no template ID)",
		})
	}
}

func addZAPGaps(f *report.Finish, zst zap.Status) {
	for _, r := range zst.SkippedRules {
		path := fmt.Sprintf("rule %d", r.ID)
		if r.Name != "" {
			path = fmt.Sprintf("rule %d (%s)", r.ID, r.Name)
		}
		f.AddGap(report.Gap{Cause: report.GapNotRun, Path: path, Detail: r.Reason})
	}
	if zst.ReqBodyTooBig > 0 {
		f.AddGap(report.Gap{
			Cause:  report.GapTooLarge,
			Path:   "oversized request body(s)",
			Detail: fmt.Sprintf("ZAP skipped %d passive rule check(s) over its body size limit", zst.ReqBodyTooBig),
		})
	}
	if zst.RespBodyTooBig > 0 {
		f.AddGap(report.Gap{
			Cause:  report.GapTooLarge,
			Path:   "oversized response body(s)",
			Detail: fmt.Sprintf("ZAP skipped %d passive rule check(s) over its body size limit", zst.RespBodyTooBig),
		})
	}
}

func gitleaksGapCause(k gitleaks.SkipKind) report.GapCause {
	switch k {
	case gitleaks.KindBinary:
		return report.GapBinary
	case gitleaks.KindSymlink:
		return report.GapSymlink
	case gitleaks.KindTooDeep:
		return report.GapTooDeep
	case gitleaks.KindTooLarge:
		return report.GapTooLarge
	default:
		return report.GapNotParsed
	}
}

// applyPassiveCompleteness reads companion completeness files and stderr logs
// for passive plugins after a normal (non-container-stopped) exit (ADR 0067,
// ADR 0102).
func applyPassiveCompleteness(ctx context.Context, ex Executor, f *report.Finish, m *manifest.Manifest, image, workDir, outDir, targetDir string, found int) {
	switch m.Output.Parser {
	case "bandit-json":
		f.Ran(found)
		f.MarkComplete()
	case "sarif-checkov":
		f.Ran(found)
		cf, err := openOutput(filepath.Join(outDir, "results_json.json"))
		if err != nil {
			f.Problem("could not read Checkov's JSON report: " + err.Error())
			return
		}
		defer cf.Close()
		paths, err := checkov.ReadParsingErrors(cf, sandbox.TargetMount)
		if err != nil {
			f.Problem("could not read Checkov's JSON report: " + err.Error())
			return
		}
		addCheckovGaps(f, paths)
		// Checkov drops unparsable Kubernetes YAML without recording it in
		// parsing_errors (ADR 0067), so 0 gaps stays not-proven.
	case "trivy-json":
		f.Ran(found)
		if m.Output.StderrFile == "" {
			return
		}
		lf, err := openOutput(filepath.Join(outDir, m.Output.StderrFile))
		if err != nil {
			f.Problem("could not read Trivy's log: " + err.Error())
			return
		}
		defer lf.Close()
		errs, err := trivy.ReadLog(lf, sandbox.TargetMount)
		if err != nil {
			f.Problem("could not read Trivy's log: " + err.Error())
			return
		}
		addTrivyGaps(f, errs)
		f.MarkComplete()
	case "sarif-gitleaks":
		if m.Output.StderrFile == "" {
			f.Ran(found)
			return
		}
		lf, err := openOutput(filepath.Join(outDir, m.Output.StderrFile))
		if err != nil {
			f.Ran(found)
			f.Problem("could not read Gitleaks's log: " + err.Error())
			return
		}
		defer lf.Close()
		sum, err := gitleaks.ReadLog(lf, sandbox.TargetMount, m.RequiresGit)
		if err != nil {
			f.Ran(found)
			f.Problem("could not read Gitleaks's log: " + err.Error())
			return
		}
		addGitleaksGaps(f, sum.Skipped)
		if sum.Aborted {
			f.Stop(report.StopToolLimit, "Gitleaks git log stopped before finishing")
			f.Keep(found)
			return
		}
		if m.RequiresGit {
			if !sum.SawCommitsLine {
				f.Ran(found)
				for _, p := range sum.Problems {
					f.Problem(p)
				}
				f.Problem("Gitleaks wrote no commit count to its log")
				return
			}
			stopped, reason, cerr := checkGitHistoryCount(ctx, ex, image, targetDir, workDir, sum.CommitsScanned, len(sum.Skipped))
			if cerr != nil {
				f.Ran(found)
				for _, p := range sum.Problems {
					f.Problem(p)
				}
				f.Note("could not verify repository commit count: " + cerr.Error())
				return
			}
			if stopped {
				f.Stop(report.StopToolLimit, reason)
				f.Keep(found)
				return
			}
		}
		f.Ran(found)
		for _, p := range sum.Problems {
			f.Problem(p)
		}
		if len(sum.Problems) == 0 {
			f.MarkComplete()
		}
	default:
		f.Ran(found)
	}
}

// applyStoppedPassiveGaps opportunistically records any gaps already written
// before a container stop, without adding problems when companion files were
// never created.
func applyStoppedPassiveGaps(f *report.Finish, m *manifest.Manifest, outDir string) {
	switch m.Output.Parser {
	case "sarif-checkov":
		if cf, err := openOutput(filepath.Join(outDir, "results_json.json")); err == nil {
			defer cf.Close()
			if paths, err := checkov.ReadParsingErrors(cf, sandbox.TargetMount); err == nil {
				addCheckovGaps(f, paths)
			}
		}
	case "trivy-json":
		if m.Output.StderrFile != "" {
			if lf, err := openOutput(filepath.Join(outDir, m.Output.StderrFile)); err == nil {
				defer lf.Close()
				if errs, err := trivy.ReadLog(lf, sandbox.TargetMount); err == nil {
					addTrivyGaps(f, errs)
				}
			}
		}
	case "sarif-gitleaks":
		if m.Output.StderrFile != "" {
			if lf, err := openOutput(filepath.Join(outDir, m.Output.StderrFile)); err == nil {
				defer lf.Close()
				if sum, err := gitleaks.ReadLog(lf, sandbox.TargetMount, m.RequiresGit); err == nil {
					addGitleaksGaps(f, sum.Skipped)
				}
			}
		}
	}
}

// checkGitHistoryCount compares Gitleaks's reported commit count against the
// target repository's non-merge commit count computed inside the sandboxed
// Gitleaks container so untrusted .git/config and symlinks never run host git
// (threat models T5 and T20, ADR 0067, ADR 0102).
func checkGitHistoryCount(ctx context.Context, ex Executor, image, targetDir, workDir string, scanned, skippedCount int) (stopped bool, reason string, err error) {
	countOut, err := os.MkdirTemp(workDir, "git-count-")
	if err != nil {
		return false, "", err
	}
	defer os.RemoveAll(countOut)
	res, err := ex.Run(ctx, sandbox.Spec{
		Image:      image,
		Entrypoint: "git",
		Args:       []string{"-C", sandbox.TargetMount, "rev-list", "--all", "--no-merges", "--count"},
		Env: map[string]string{
			"GIT_CONFIG_NOSYSTEM": "1",
			"GIT_CONFIG_GLOBAL":   "/dev/null",
			"GIT_CONFIG_COUNT":    "3",
			"GIT_CONFIG_KEY_0":    "safe.directory",
			"GIT_CONFIG_VALUE_0":  sandbox.TargetMount,
			"GIT_CONFIG_KEY_1":    "log.showSignature",
			"GIT_CONFIG_VALUE_1":  "false",
			"GIT_CONFIG_KEY_2":    "core.fsmonitor",
			"GIT_CONFIG_VALUE_2":  "false",
		},
		TargetDir:   targetDir,
		OutDir:      countOut,
		Network:     "none",
		CPUs:        1,
		MemoryMiB:   256,
		TmpMiB:      32,
		Timeout:     30 * time.Second,
		OutputLimit: 1 << 20,
		StdoutFile:  "commits.txt",
	})
	if err != nil {
		return false, "", err
	}
	if res.Status != sandbox.Completed || res.ExitCode != 0 {
		return false, "", fmt.Errorf("git rev-list exited with code %d: %s", res.ExitCode, lastLine(res.Stderr))
	}
	cf, err := openOutput(filepath.Join(countOut, "commits.txt"))
	if err != nil {
		return false, "", err
	}
	defer cf.Close()
	b, err := io.ReadAll(io.LimitReader(cf, 64))
	if err != nil {
		return false, "", err
	}
	total, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || total < 0 {
		return false, "", fmt.Errorf("parse commit count %q: %v", strings.TrimSpace(string(b)), err)
	}
	if total > 0 && scanned == 0 && skippedCount == 0 {
		return true, fmt.Sprintf("Gitleaks scanned 0 of %d repository commits", total), nil
	}
	if total >= 50 && scanned < total-total/5 {
		return true, fmt.Sprintf("Gitleaks scanned %d of %d repository commits", scanned, total), nil
	}
	return false, "", nil
}

// schemathesisJUnitFile returns the companion JUnit report filename inside
// {outdir} when m configures --report-junit-path, or "" otherwise.
func schemathesisJUnitFile(m *manifest.Manifest) string {
	if m.Run == nil {
		return ""
	}
	const prefix = "{outdir}/"
	for i, a := range m.Run.Args {
		var val string
		if a == "--report-junit-path" && i+1 < len(m.Run.Args) {
			val = m.Run.Args[i+1]
		} else if after, ok := strings.CutPrefix(a, "--report-junit-path="); ok {
			val = after
		}
		if name, ok := strings.CutPrefix(val, prefix); ok && name != "" && !strings.ContainsAny(name, `/\`) && name != "." && name != ".." {
			return name
		}
	}
	return ""
}

// zapHasStatsReport reports whether m's ZAP Automation Framework plan writes
// zap-stats.json via traditional-json-plus.
func zapHasStatsReport(m *manifest.Manifest) bool {
	if m.Run == nil || m.Run.Config == nil {
		return false
	}
	jobs, _ := m.Run.Config["jobs"].([]any)
	for _, j := range jobs {
		job, _ := j.(map[string]any)
		if job["type"] != "report" {
			continue
		}
		p, _ := job["parameters"].(map[string]any)
		if p["template"] == "traditional-json-plus" && p["reportFile"] == "zap-stats" {
			return true
		}
	}
	return false
}

// zapDurationLimits reads the configured minute caps of ZAP's spider,
// passiveScan-wait, and activeScan jobs from m.Run.Config.
func zapDurationLimits(m *manifest.Manifest) zap.DurationLimits {
	if m.Run == nil {
		return zap.DurationLimits{}
	}
	return zapDurationLimitsFromConfig(m.Run.Config)
}

func zapDurationLimitsFromConfig(cfg map[string]any) zap.DurationLimits {
	var lim zap.DurationLimits
	if cfg == nil {
		return lim
	}
	jobs, _ := cfg["jobs"].([]any)
	for _, j := range jobs {
		job, _ := j.(map[string]any)
		p, _ := job["parameters"].(map[string]any)
		switch job["type"] {
		case "spider":
			lim.SpiderMins = jsonInt(p["maxDuration"])
		case "passiveScan-wait":
			lim.PassiveWaitMins = jsonInt(p["maxDuration"])
		case "activeScan":
			lim.ActiveScanMins = jsonInt(p["maxScanDurationInMins"])
			lim.RuleMins = jsonInt(p["maxRuleDurationInMins"])
		}
	}
	return lim
}

func jsonInt(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	}
	return 0
}

// applyActiveCompleteness evaluates active-tool completeness and early-stop
// signals after a normal container exit (ADR 0067, ADR 0102). When the tool
// itself hit an internal cap or stopped early, it records f.Stop + f.Keep and
// returns (true, stopReason) so the caller can run cutShort and skip post-run
// active probes on the incomplete crawl.
func applyActiveCompleteness(f *report.Finish, m *manifest.Manifest, cfgMap map[string]any, outDir string, res *ActiveResult, meta reportMeta, wordlistCount, found int) (bool, string, bool) {
	switch m.Output.Parser {
	case "schemathesis-json":
		if st := meta.schemathesis; st != nil {
			if !st.Complete {
				why := st.StopReason
				if why == "" {
					why = "unknown reason"
				}
				reason := fmt.Sprintf("Schemathesis stopped before finishing (%s): tested %d of %d selected operations", why, st.Tested, st.Selected)
				f.Stop(report.StopToolLimit, reason)
				f.Keep(found)
				return true, reason, false
			}
			f.Ran(found)
			for _, op := range meta.schemathesisSkipped {
				detail := op.Method
				if op.Reason != "" {
					detail += " (" + op.Reason + ")"
				}
				f.AddGap(report.URLGap(report.GapNotRun, op.Path, detail))
			}
			if rem := st.Skipped - len(meta.schemathesisSkipped); rem > 0 {
				f.AddGap(report.Gap{
					Cause:  report.GapNotRun,
					Path:   fmt.Sprintf("%d operation(s)", rem),
					Detail: strings.Join(st.SkipReasons, "; "),
				})
			}
			if meta.schemathesisProblem != "" {
				f.Problem(meta.schemathesisProblem)
			} else if st.Skipped == 0 && st.Tested == st.Selected && st.Selected > 0 {
				f.MarkComplete()
			}
			return false, "", false
		}
		f.Ran(found)
		return false, "", false
	case "ffuf-json":
		un := res.Stats.Unreached
		unanswered := un.Timeout + un.Refused + un.Reset + un.Other
		attempted := res.Stats.Requests + unanswered
		if wordlistCount > 0 && attempted < wordlistCount {
			reason := fmt.Sprintf("ffuf sent %d of %d wordlist requests", attempted, wordlistCount)
			f.Stop(report.StopToolLimit, reason)
			f.Keep(found)
			return true, reason, false
		}
		f.Ran(found)
		if wordlistCount > 0 && unanswered == 0 {
			f.MarkComplete()
		}
		return false, "", false
	case "nuclei-jsonl":
		if m.Output.StderrFile == "" {
			f.Ran(found)
			return false, "", false
		}
		sf, err := openOutput(filepath.Join(outDir, m.Output.StderrFile))
		if err != nil {
			f.Ran(found)
			f.Problem("could not read Nuclei's statistics log: " + err.Error())
			return false, "", false
		}
		defer sf.Close()
		st, err := nuclei.ReadStats(sf)
		if err != nil {
			f.Ran(found)
			f.Problem("could not read Nuclei's statistics log: " + err.Error())
			return false, "", false
		}
		addNucleiTemplateGaps(f, st)
		if st.TargetUnresponsive {
			reason := "Nuclei stopped testing the target after repeated request failures"
			f.Stop(report.StopTargetStopped, reason)
			f.Keep(found)
			return true, reason, false
		}
		if !st.HasStats {
			f.Ran(found)
			f.Problem("Nuclei wrote no final statistics line")
			return false, "", false
		}
		if st.StoppedEarly() {
			pct := min(99, max(0, int(float64(st.Requests)*100/float64(st.Total))))
			reason := fmt.Sprintf("Nuclei finished at %d of %d planned requests (%d%%)", st.Requests, st.Total, pct)
			f.Stop(report.StopToolLimit, reason)
			f.Keep(found)
			return true, reason, false
		}
		f.Ran(found)
		return false, "", false
	case "sarif-zap":
		if !zapHasStatsReport(m) {
			f.Ran(found)
			return false, "", false
		}
		sf, err := openOutput(filepath.Join(outDir, "zap-stats.json"))
		if err != nil {
			f.Ran(found)
			f.Problem("could not read ZAP's statistics report: " + err.Error())
			return false, "", false
		}
		defer sf.Close()
		var of io.Reader
		var outErr error
		if m.Output.StdoutFile != "" {
			fOut, err := openOutput(filepath.Join(outDir, m.Output.StdoutFile))
			if err != nil {
				outErr = err
			} else {
				defer fOut.Close()
				of = fOut
			}
		}
		limits := zapDurationLimits(m)
		if cfgMap != nil {
			limits = zapDurationLimitsFromConfig(cfgMap)
		}
		zst, err := zap.ReadStatus(sf, of, limits)
		if err != nil {
			f.Ran(found)
			f.Problem("could not read ZAP's statistics report: " + err.Error())
			return false, "", false
		}
		addZAPGaps(f, zst)
		if zst.Stopped {
			f.Stop(report.StopToolLimit, zst.Reason)
			f.Keep(found)
			return true, zst.Reason, false
		}
		if outErr != nil {
			f.Ran(found)
			f.Problem("could not read ZAP's output log: " + outErr.Error())
			return false, "", false
		}
		f.Ran(found)
		if len(zst.PlanErrors) > 0 {
			f.Problem("ZAP automation error: " + strings.Join(zst.PlanErrors, "; "))
			return false, "", false
		}
		return false, "", zst.DOMXSSRan
	default:
		f.Ran(found)
		return false, "", false
	}
}

// failureOutput returns stderr when non-empty, or falls back to the tail of
// the captured stdout file so tools that log errors to stdout (such as ZAP)
// still produce a useful failure line when StdoutFile is set.
func failureOutput(stderr, outDir string, m *manifest.Manifest) string {
	if strings.TrimSpace(stderr) != "" {
		return stderr
	}
	name := stdoutFile(m)
	if name == "" || outDir == "" {
		return stderr
	}
	if f, err := openOutput(filepath.Join(outDir, name)); err == nil {
		defer f.Close()
		if st, serr := f.Stat(); serr == nil && st.Size() > 64<<10 {
			if _, seekErr := f.Seek(st.Size()-64<<10, io.SeekStart); seekErr == nil {
				if b, rerr := io.ReadAll(io.LimitReader(f, 64<<10)); rerr == nil {
					return string(b)
				}
				return stderr
			}
		}
		if b, rerr := io.ReadAll(io.LimitReader(f, 64<<10)); rerr == nil {
			return string(b)
		}
	}
	return stderr
}
