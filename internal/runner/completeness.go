package runner

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/bandit"
	"github.com/Gobbuwu/SiegeKit/internal/checkov"
	"github.com/Gobbuwu/SiegeKit/internal/gitleaks"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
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
	banditErrors []bandit.ParseError
	schemathesis *schemathesis.Result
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
// ADR 0102). It returns true if the tool itself stopped early (recording
// f.Stop + f.Keep), false if the caller should keep f.Ran(len(fs)).
func applyPassiveCompleteness(ctx context.Context, f *report.Finish, m *manifest.Manifest, outDir, targetDir string, meta reportMeta, found int) bool {
	switch m.Output.Parser {
	case "bandit-json":
		f.Ran(found)
		f.MarkComplete()
		return false
	case "sarif-checkov":
		f.Ran(found)
		cf, err := openOutput(filepath.Join(outDir, "results_json.json"))
		if err != nil {
			f.Problem("could not read Checkov's JSON report: " + err.Error())
			return false
		}
		defer cf.Close()
		paths, err := checkov.ReadParsingErrors(cf, sandbox.TargetMount)
		if err != nil {
			f.Problem("could not read Checkov's JSON report: " + err.Error())
			return false
		}
		addCheckovGaps(f, paths)
		// Checkov drops unparsable Kubernetes YAML without recording it in
		// parsing_errors (ADR 0067), so 0 gaps stays not-proven.
		return false
	case "trivy-json":
		f.Ran(found)
		if m.Output.StderrFile == "" {
			return false
		}
		lf, err := openOutput(filepath.Join(outDir, m.Output.StderrFile))
		if err != nil {
			f.Problem("could not read Trivy's log: " + err.Error())
			return false
		}
		defer lf.Close()
		errs, err := trivy.ReadLog(lf, sandbox.TargetMount)
		if err != nil {
			f.Problem("could not read Trivy's log: " + err.Error())
			return false
		}
		addTrivyGaps(f, errs)
		f.MarkComplete()
		return false
	case "sarif-gitleaks":
		if m.Output.StderrFile == "" {
			f.Ran(found)
			return false
		}
		lf, err := openOutput(filepath.Join(outDir, m.Output.StderrFile))
		if err != nil {
			f.Ran(found)
			f.Problem("could not read Gitleaks's log: " + err.Error())
			return false
		}
		defer lf.Close()
		sum, err := gitleaks.ReadLog(lf, sandbox.TargetMount, m.RequiresGit)
		if err != nil {
			f.Ran(found)
			f.Problem("could not read Gitleaks's log: " + err.Error())
			return false
		}
		addGitleaksGaps(f, sum.Skipped)
		if sum.Aborted {
			f.Stop(report.StopToolLimit, "Gitleaks git log stopped before finishing")
			f.Keep(found)
			return true
		}
		if m.RequiresGit {
			if !sum.SawCommitsLine {
				f.Ran(found)
				for _, p := range sum.Problems {
					f.Problem(p)
				}
				f.Problem("Gitleaks wrote no commit count to its log")
				return false
			}
			if stopped, reason := checkGitHistoryCount(ctx, targetDir, sum.CommitsScanned); stopped {
				f.Stop(report.StopToolLimit, reason)
				f.Keep(found)
				return true
			}
		}
		f.Ran(found)
		for _, p := range sum.Problems {
			f.Problem(p)
		}
		if len(sum.Problems) == 0 {
			f.MarkComplete()
		}
		return false
	default:
		f.Ran(found)
		return false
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
// target repository's non-delete commits on the host (ADR 0067, ADR 0102).
// Delete-only commits are excluded because Gitleaks v8.30.1 skips them.
func checkGitHistoryCount(ctx context.Context, targetDir string, scanned int) (stopped bool, reason string) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		return false, ""
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, gitBin, "-C", targetDir, "log", "--all", "--diff-filter=d", "--pretty=format:x") // #nosec G204 -- git found on PATH; fixed args on validated targetDir
	var buf bytes.Buffer
	cmd.Stdout = &buf
	if err := cmd.Run(); err != nil {
		return false, ""
	}
	expected := bytes.Count(buf.Bytes(), []byte{'x'})
	if expected > 0 && scanned == 0 {
		return true, fmt.Sprintf("Gitleaks scanned 0 of %d non-delete commits", expected)
	}
	if expected >= 50 && scanned*10 < expected*8 {
		return true, fmt.Sprintf("Gitleaks scanned %d of %d non-delete commits", scanned, expected)
	}
	return false, ""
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
	var lim zap.DurationLimits
	if m.Run == nil || m.Run.Config == nil {
		return lim
	}
	jobs, _ := m.Run.Config["jobs"].([]any)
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
func applyActiveCompleteness(f *report.Finish, m *manifest.Manifest, outDir string, res *ActiveResult, meta reportMeta, wordlistCount, found int) (bool, string) {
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
				return true, reason
			}
			f.Ran(found)
			if st.Skipped == 0 && st.Tested == st.Selected && st.Selected > 0 {
				f.MarkComplete()
			}
			return false, ""
		}
		f.Ran(found)
		return false, ""
	case "ffuf-json":
		un := res.Stats.Unreached
		unanswered := un.Timeout + un.Refused + un.Reset + un.Other
		attempted := res.Stats.Requests + unanswered
		if wordlistCount > 0 && attempted < wordlistCount {
			reason := fmt.Sprintf("ffuf sent %d of %d wordlist requests", attempted, wordlistCount)
			f.Stop(report.StopToolLimit, reason)
			f.Keep(found)
			return true, reason
		}
		f.Ran(found)
		if wordlistCount > 0 && unanswered == 0 {
			f.MarkComplete()
		}
		return false, ""
	case "nuclei-jsonl":
		if m.Output.StderrFile == "" {
			f.Ran(found)
			return false, ""
		}
		sf, err := openOutput(filepath.Join(outDir, m.Output.StderrFile))
		if err != nil {
			f.Ran(found)
			f.Problem("could not read Nuclei's statistics log: " + err.Error())
			return false, ""
		}
		defer sf.Close()
		st, err := nuclei.ReadStats(sf)
		if err != nil {
			f.Ran(found)
			f.Problem("could not read Nuclei's statistics log: " + err.Error())
			return false, ""
		}
		if st.TargetUnresponsive {
			reason := "Nuclei stopped testing the target after repeated request failures"
			f.Stop(report.StopTargetStopped, reason)
			f.Keep(found)
			return true, reason
		}
		if !st.HasStats {
			f.Ran(found)
			f.Problem("Nuclei wrote no final statistics line")
			return false, ""
		}
		if st.Total > 0 && st.Requests < st.Total {
			reason := fmt.Sprintf("Nuclei finished at %d of %d planned requests (%d%%)", st.Requests, st.Total, st.Requests*100/st.Total)
			f.Stop(report.StopToolLimit, reason)
			f.Keep(found)
			return true, reason
		}
		f.Ran(found)
		return false, ""
	case "sarif-zap":
		if !zapHasStatsReport(m) {
			f.Ran(found)
			return false, ""
		}
		sf, err := openOutput(filepath.Join(outDir, "zap-stats.json"))
		if err != nil {
			f.Ran(found)
			f.Problem("could not read ZAP's statistics report: " + err.Error())
			return false, ""
		}
		defer sf.Close()
		var of io.Reader
		if m.Output.StdoutFile != "" {
			if fOut, err := openOutput(filepath.Join(outDir, m.Output.StdoutFile)); err == nil {
				defer fOut.Close()
				of = fOut
			}
		}
		zst, err := zap.ReadStatus(sf, of, zapDurationLimits(m))
		if err != nil {
			f.Ran(found)
			f.Problem("could not read ZAP's statistics report: " + err.Error())
			return false, ""
		}
		if zst.Stopped {
			f.Stop(report.StopToolLimit, zst.Reason)
			f.Keep(found)
			return true, zst.Reason
		}
		f.Ran(found)
		if len(zst.PlanErrors) > 0 {
			f.Problem("ZAP automation error: " + strings.Join(zst.PlanErrors, "; "))
		}
		return false, ""
	default:
		f.Ran(found)
		return false, ""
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
	f, err := openOutput(filepath.Join(outDir, name))
	if err != nil {
		return stderr
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return stderr
	}
	return string(b)
}
