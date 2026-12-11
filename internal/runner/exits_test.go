package runner

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/checks"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
)

// zapSecret is a made-up credential that a ZAP finding about hard-coded
// credentials (CWE-798) quotes, in its message and its snippet.
const zapSecret = "sk_live_FAKE0123456789abcdef" // gitleaks:allow (a made-up test value)

const zapSecretReport = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"ZAP","rules":[{"id":"10027","name":"Information Disclosure - Suspicious Comments",
"relationships":[{"target":{"id":"798","toolComponent":{"name":"CWE"}}}]}]}},
"results":[{"ruleId":"10027","level":"warning","message":{"text":"The page holds the key '` + zapSecret + `'"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"http://app.test:8000/main.js"},"region":{"startLine":1,"snippet":{"text":"const key = \"` + zapSecret + `\""}}}}]}]}]}`

// banditSecret is the value Bandit's recorded B105 finding quotes.
const banditSecret = "PLACEHOLDER_NOT_A_REAL_TOKEN"

// TestCredentialsRedactedOnEveryExit checks that a tool's credential
// findings are masked on every path that keeps them (ADR 0007, ADR 0075,
// threat model T9): a run that ends normally, one cut short by its own
// limits or by SiegeKit's proxy, and one stopped because the host stopped
// serving the app (ADR 0071), which kept them unmasked before ADR 0075.
// Each path must keep the finding, or the test would pass on nothing.
func TestCredentialsRedactedOnEveryExit(t *testing.T) {
	zap := builtin(t, "zap")
	block := &egress.Block{Page: egress.Shape{Status: 403, Type: "text/html", Len: 25000}, Reason: "the host stopped serving the app: 10 answers in a row and the start page were the same page"}
	timeLimit := &sandbox.Result{Status: sandbox.TimedOut, ExitCode: -1, Stop: sandbox.StopTimeLimit, StopReason: "stopped after 600 seconds, its time limit"}
	for name, tc := range map[string]struct {
		res     *ActiveResult
		blockIn bool // the start page turns into the block page during the run (D1)
		stop    report.Stop
	}{
		"host blocked, seen by the proxy": {&ActiveResult{Result: &sandbox.Result{Status: sandbox.Failed, ExitCode: -1}, Stats: egress.Stats{Requests: 20}, Stopped: block.Reason, Block: block}, false, report.StopHostBlocked},
		"host blocked, seen after":        {&ActiveResult{Result: &sandbox.Result{Status: sandbox.Completed}, Stats: egress.Stats{Requests: 20}}, true, report.StopHostBlocked},
		"host blocked after a time limit": {&ActiveResult{Result: timeLimit, Stats: egress.Stats{Requests: 20}}, true, report.StopHostBlocked},
		"stopped by the proxy":            {&ActiveResult{Result: &sandbox.Result{Status: sandbox.Failed, ExitCode: -1}, Stats: egress.Stats{Requests: 20}, Stopped: "the target kept failing"}, false, report.StopTargetStopped},
		"time limit":                      {&ActiveResult{Result: timeLimit, Stats: egress.Stats{Requests: 20}}, false, report.StopTimeLimit},
		"ran":                             {&ActiveResult{Result: &sandbox.Result{Status: sandbox.Completed}, Stats: egress.Stats{Requests: 20}}, false, ""},
	} {
		sp, w := newStartPage(t)
		opt := urlOpts(t)
		opt.Watch = w
		r, err := RunURL(context.Background(), func(_ context.Context, s sandbox.Spec, _ egress.Config) (*ActiveResult, error) {
			if err := os.WriteFile(filepath.Join(s.OutDir, zap.Output.File), []byte(zapSecretReport), 0o600); err != nil {
				t.Fatal(err)
			}
			sp.blocked.Store(tc.blockIn || tc.res.Block != nil)
			return tc.res, nil
		}, []*manifest.Manifest{zap}, opt)
		if err != nil {
			t.Fatal(err)
		}
		if p := r.Plugins[0]; p.Stop() != tc.stop || p.Findings() != 1 || len(r.Findings) != 1 {
			t.Fatalf("%s: %+v, %d finding(s)", name, p, len(r.Findings))
		}
		checkNoSecret(t, "zap, "+name, r, zapSecret)
	}

	bandit := builtin(t, "bandit")
	recorded, err := os.ReadFile(filepath.Join("testdata", "recorded", "bandit.json"))
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		res  *sandbox.Result
		stop report.Stop
	}{
		"time limit":  {timeLimit, report.StopTimeLimit},
		"memory kill": {&sandbox.Result{Status: sandbox.Failed, ExitCode: -1, Stop: sandbox.StopMemoryKill, StopReason: "the kernel killed 1 process(es) of the tool"}, report.StopMemoryKill},
		"ran":         {&sandbox.Result{Status: sandbox.Completed}, ""},
	} {
		o := opts(t)
		write(t, o.TargetDir, "app.py", "")
		f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
			write(t, s.OutDir, bandit.Output.File, string(recorded))
			return tc.res, nil
		}}
		r, err := Run(context.Background(), f, []*manifest.Manifest{bandit}, o)
		if err != nil {
			t.Fatal(err)
		}
		if p := r.Plugins[0]; p.Stop() != tc.stop || p.Findings() == 0 || !strings.Contains(fmtFindings(r), "B105") {
			t.Fatalf("bandit, %s: %+v", name, p)
		}
		checkNoSecret(t, "bandit, "+name, r, banditSecret)
	}
}

func fmtFindings(r *report.Run) string {
	b, _ := json.Marshal(r.Findings)
	return string(b)
}

// checkNoSecret fails when the secret, or more than its first four
// characters, is anywhere in the run as the JSON report writes it.
func checkNoSecret(t *testing.T, name string, r *report.Run, secret string) {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), secret[:5]) {
		t.Errorf("%s: the credential reaches the report: %s", name, fmtFindings(r))
	}
}

// TestStoppedRunDoesEveryStep checks that a local run cut short keeps its
// findings with every step a normal end does (ADR 0075): the git-ignored
// note (ADR 0068), the suppressed count and the repository's ignore
// settings, the unreadable files (PR #21), and, in the reason, a missing
// input's note (ADR 0066) and old data. Every case here is incomplete (the
// unreadable file), so each names the input note.
func TestStoppedRunDoesEveryStep(t *testing.T) {
	oldUID, oldGID := getuid, getgid
	t.Cleanup(func() { getuid, getgid = oldUID, oldGID })
	getuid, getgid = func() int { return 0 }, func() int { return 0 }
	const sarif = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks"}},"results":[
{"ruleId":"generic-api-key","message":{"text":"found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"./.env.local"},"region":{"startLine":1}}}]},
{"ruleId":"github-pat","message":{"text":"found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/target/a.py"},"region":{"startLine":1}}}],"suppressions":[{"kind":"inSource"}]}]}]}`
	trivyReport, err := os.ReadFile(filepath.Join("testdata", "recorded", "trivy.json"))
	if err != nil {
		t.Fatal(err)
	}
	for name, res := range map[string]*sandbox.Result{
		"ran":         {Status: sandbox.Completed},
		"time limit":  {Status: sandbox.TimedOut, ExitCode: -1, Stop: sandbox.StopTimeLimit, StopReason: "stopped after 600 seconds, its time limit"},
		"memory kill": {Status: sandbox.Failed, ExitCode: -1, Stop: sandbox.StopMemoryKill, StopReason: "the kernel killed 1 process(es) of the tool"},
	} {
		f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
			if strings.Contains(s.Image, "gitleaks") {
				write(t, s.OutDir, "gitleaks.sarif", sarif)
				write(t, s.OutDir, "gitleaks-log.txt", "")
			} else {
				write(t, s.OutDir, "trivy.json", string(trivyReport))
				write(t, s.OutDir, "trivy-log.txt", "")
			}
			return res, nil
		}}
		o := opts(t)
		if err := os.Mkdir(filepath.Join(o.TargetDir, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		write(t, o.TargetDir, ".gitignore", ".env*.local\n")
		write(t, o.TargetDir, ".env.local", "KEY=1\n")
		write(t, o.TargetDir, ".gitleaksignore", "x\n")
		write(t, o.TargetDir, "a.py", "k = 1  # gitleaks:allow\n")
		write(t, o.TargetDir, "package-lock.json", "{}\n")
		write(t, o.TargetDir, "secret.txt", "x\n")
		if err := os.Chmod(filepath.Join(o.TargetDir, "secret.txt"), 0o600); err != nil {
			t.Fatal(err)
		}
		o.DataRoot = t.TempDir()
		if err := os.Mkdir(filepath.Join(o.DataRoot, "trivy"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := writeStamp(o.DataRoot, "trivy", time.Now().Add(-10*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
		o.Notes = map[string]string{"trivy": "The input note."}
		r, err := Run(context.Background(), f, []*manifest.Manifest{builtin(t, "gitleaks"), builtin(t, "trivy")}, o)
		if err != nil {
			t.Fatal(err)
		}
		gl, tv := r.Plugins[0], r.Plugins[1]
		if gl.Findings() != 1 || gl.Suppressed() != 1 || !slices.Equal(gl.RepoSettings(), []string{".gitleaksignore"}) || gl.IgnoreMarkers() != 1 ||
			!strings.Contains(gl.Reason(), "could not read 1 path(s): secret.txt") {
			t.Errorf("%s: gitleaks %+v", name, gl)
		}
		var noted bool
		for _, fd := range r.Findings {
			noted = noted || fd.Location.URI == ".env.local" && strings.HasSuffix(fd.Message, " "+checks.GitIgnoredNote)
		}
		if !noted {
			t.Errorf("%s: no git-ignored note: %+v", name, r.Findings)
		}
		if tv.Findings() == 0 || !strings.Contains(tv.Reason(), "data is 10 days old") || !strings.Contains(tv.Reason(), "The input note.") {
			t.Errorf("%s: trivy %+v", name, tv)
		}
	}
}

// TestIgnoreCountFailureKeepsFindings checks that a failure to count the
// repository's ignore comments, such as a folder SiegeKit cannot list,
// keeps the tool's findings on every exit path: the run is incomplete and
// says why (ADR 0075).
func TestIgnoreCountFailureKeepsFindings(t *testing.T) {
	old := countMarker
	t.Cleanup(func() { countMarker = old })
	countMarker = func(context.Context, string, string) (int, error) {
		return 0, errors.New("open pgdata: permission denied")
	}
	for name, tc := range map[string]struct {
		res    *sandbox.Result
		status report.Status
	}{
		"ran":        {&sandbox.Result{Status: sandbox.Completed}, report.Failed},
		"time limit": {&sandbox.Result{Status: sandbox.TimedOut, ExitCode: -1, Stop: sandbox.StopTimeLimit, StopReason: "stopped after 600 seconds, its time limit"}, report.TimedOut},
	} {
		f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
			write(t, s.OutDir, "gitleaks.sarif", gitleaksSARIF)
			write(t, s.OutDir, "gitleaks-log.txt", "")
			return tc.res, nil
		}}
		r, err := Run(context.Background(), f, []*manifest.Manifest{builtin(t, "gitleaks")}, opts(t))
		if err != nil {
			t.Fatal(err)
		}
		p := r.Plugins[0]
		if p.Status() != tc.status || p.Findings() != 1 || len(r.Findings) != 1 || !strings.Contains(p.Reason(), "open pgdata: permission denied") || r.Complete() {
			t.Errorf("%s: %+v, %d finding(s)", name, p, len(r.Findings))
		}
	}
}

// TestFailedEndNamesUnreadableFiles checks that a run that ends with its
// findings kept but incomplete names the files the tool's user could not
// read, as a run that ran or was cut short does (ADR 0075): an ignore-count
// failure, and gosec's own list of what it left out (ADR 0040).
func TestFailedEndNamesUnreadableFiles(t *testing.T) {
	oldUID, oldGID, oldCount := getuid, getgid, countMarker
	t.Cleanup(func() { getuid, getgid, countMarker = oldUID, oldGID, oldCount })
	getuid, getgid = func() int { return 0 }, func() int { return 0 }
	const noIssues = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gosec"}},"results":[]}]}`
	for name, tc := range map[string]struct {
		plugin, out, stdout string
		countErr            bool
		findings            int
	}{
		"ignore count failed":              {"gitleaks", gitleaksSARIF, "", true, 1},
		"gosec left files out":             {"gosec", gosecSARIF, `{"Golang errors": {}, "Issues": [], "Stats": {"files": 1}}`, false, 1},
		"gosec left files out, no finding": {"gosec", noIssues, `{"Golang errors": {}, "Issues": [], "Stats": {"files": 1}}`, false, 0},
	} {
		countMarker = oldCount
		if tc.countErr {
			countMarker = func(context.Context, string, string) (int, error) { return 0, errors.New("walk: input/output error") }
		}
		m := builtin(t, tc.plugin)
		f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
			write(t, s.OutDir, m.Output.File, tc.out)
			if s.StdoutFile != "" {
				write(t, s.OutDir, s.StdoutFile, tc.stdout)
			}
			if s.StderrFile != "" {
				write(t, s.OutDir, s.StderrFile, "")
			}
			return &sandbox.Result{Status: sandbox.Completed}, nil
		}}
		o := opts(t)
		write(t, o.TargetDir, "main.go", "package main\n")
		if err := os.MkdirAll(filepath.Join(o.TargetDir, "lib"), 0o755); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(o.TargetDir, "lib"), "lib.go", "package lib\n")
		write(t, o.TargetDir, "private.go", "package main\n")
		if err := os.Chmod(filepath.Join(o.TargetDir, "private.go"), 0o600); err != nil {
			t.Fatal(err)
		}
		r, err := Run(context.Background(), f, []*manifest.Manifest{m}, o)
		if err != nil {
			t.Fatal(err)
		}
		if p := r.Plugins[0]; p.Status() != report.Failed || p.Findings() != tc.findings || !strings.Contains(p.Reason(), "could not read 1 path(s): private.go") {
			t.Errorf("%s: %+v", name, p)
		}
	}
}

// dupSARIF is Gitleaks reporting two values of one rule on one line, as in
// a minified file: one finding once duplicates are merged.
const dupSARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks","rules":[{"id":"generic-api-key","shortDescription":{"text":"key"}}]}},"results":[
{"ruleId":"generic-api-key","message":{"text":"found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/target/app.min.js"},"region":{"startLine":1,"snippet":{"text":"aaaaaaaaaaaaaaaa"}}}}]},
{"ruleId":"generic-api-key","message":{"text":"found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/target/app.min.js"},"region":{"startLine":1,"snippet":{"text":"bbbbbbbbbbbbbbbb"}}}}]}]}]}`

// TestReasonCountIsTheCheckCount checks that the count a stopped run's
// reason gives is the check's own finding count, duplicates included as
// the known answers count them (ADR 0075).
func TestReasonCountIsTheCheckCount(t *testing.T) {
	f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
		write(t, s.OutDir, "gitleaks.sarif", dupSARIF)
		return &sandbox.Result{Status: sandbox.TimedOut, ExitCode: -1, Stop: sandbox.StopTimeLimit, StopReason: "stopped after 600 seconds, its time limit"}, nil
	}}
	r, err := Run(context.Background(), f, []*manifest.Manifest{builtin(t, "gitleaks")}, opts(t))
	if err != nil {
		t.Fatal(err)
	}
	p := r.Plugins[0]
	if p.Findings() != 2 || len(r.Findings) != 1 || p.Reason() != "stopped after 600 seconds, its time limit; the 2 finding(s) reported before the stop are kept" {
		t.Errorf("%+v, %d finding(s)", p, len(r.Findings))
	}
}

// TestHostBlockedKeepsEveryEarlierReason checks that a host block after a
// run cut short keeps all that run's reason, the steps' included, and that
// its counts are the findings it keeps (ADR 0075): the path served-secrets
// takes.
func TestHostBlockedKeepsEveryEarlierReason(t *testing.T) {
	old := countMarker
	t.Cleanup(func() { countMarker = old })
	countMarker = func(context.Context, string, string) (int, error) {
		return 0, errors.New("open pgdata: permission denied")
	}
	block := &egress.Block{Page: egress.Shape{Status: 403, Type: "text/html", Len: 25000}, Reason: "the host stopped serving the app"}
	for name, tc := range map[string]struct {
		fromBlockPage bool
		kept          string
	}{
		"finding kept":    {false, "; the 1 finding(s) reported before the stop are kept"},
		"finding dropped": {true, "; 1 finding(s) read from answers like the block page dropped"},
	} {
		f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
			write(t, s.OutDir, "gitleaks.sarif", gitleaksSARIF)
			return &sandbox.Result{Status: sandbox.TimedOut, ExitCode: -1, Stop: sandbox.StopTimeLimit, StopReason: "stopped after 600 seconds, its time limit"}, nil
		}}
		o := opts(t)
		o.Notes = map[string]string{"gitleaks": "The input note."}
		r, err := Run(context.Background(), f, []*manifest.Manifest{builtin(t, "gitleaks")}, o)
		if err != nil {
			t.Fatal(err)
		}
		if tc.fromBlockPage {
			r.Findings[0].Answers = []findings.Answer{{Status: 403, Length: 25000}}
		}
		pf, _ := r.Plugins[0].Reopen()
		fs := HostBlocked(pf, block, r.Findings)
		p := pf.Done()
		for _, want := range []string{"stopped by SiegeKit: the host stopped serving the app", "the tool was also cut short: ", "stopped after 600 seconds, its time limit", "open pgdata: permission denied", "The input note.", tc.kept} {
			if !strings.Contains(p.Reason(), want) {
				t.Errorf("%s: reason %q lacks %q", name, p.Reason(), want)
			}
		}
		if strings.Count(p.Reason(), "are kept") > 1 || (tc.fromBlockPage && strings.Contains(p.Reason(), "are kept")) || p.Findings() != len(fs) || p.Stop() != report.StopHostBlocked {
			t.Errorf("%s: %+v, %d finding(s)", name, p, len(fs))
		}
	}
}

// TestRunURLRecordsFailures checks that the proxy's failed requests reach
// the check's row by kind, on a run that ends and on one the proxy stops,
// and that a relay left running is said in the reason (ADR 0076).
func TestRunURLRecordsFailures(t *testing.T) {
	zap := builtin(t, "zap")
	stats := egress.Stats{Requests: 20, ServerErrors: 2, Unreached: egress.Unreached{Timeout: 3, Reset: 1}}
	for name, res := range map[string]*ActiveResult{
		"ran":                  {Result: &sandbox.Result{Status: sandbox.Completed}, Stats: stats, CleanupErr: errors.New("rm: engine did not answer")},
		"stopped by the proxy": {Result: &sandbox.Result{Status: sandbox.Failed, ExitCode: -1}, Stats: stats, Stopped: "the target kept failing", CleanupErr: errors.New("rm: engine did not answer")},
	} {
		_, w := newStartPage(t)
		opt := urlOpts(t)
		opt.Watch = w
		r, err := RunURL(context.Background(), func(_ context.Context, s sandbox.Spec, _ egress.Config) (*ActiveResult, error) {
			if err := os.WriteFile(filepath.Join(s.OutDir, zap.Output.File), []byte(zapSecretReport), 0o600); err != nil {
				t.Fatal(err)
			}
			return res, nil
		}, []*manifest.Manifest{zap}, opt)
		if err != nil {
			t.Fatal(err)
		}
		p := r.Plugins[0]
		if f := p.Failures(); f == nil || *f != (report.Failures{ServerErrors: 2, Timeout: 3, Reset: 1}) {
			t.Errorf("%s: failures %+v", name, p.Failures())
		}
		if !strings.Contains(p.Reason(), "cleanup failed, a container may still be running: rm: engine did not answer") {
			t.Errorf("%s: reason %q", name, p.Reason())
		}
		if h := r.Headline(); !strings.Contains(h, "4 request(s) got no answer in 1 check(s), so those checks tested less than they tried. 2 request(s) in 1 check(s) got a server error (5xx) from the target or its backend.") {
			t.Errorf("%s: headline %q", name, h)
		}
	}
}

// The proxy's counts are kept when the run ends in an error, and a tool
// container that could not be removed after the proxy stopped the run is
// not dropped with the cancel (fresh review, PR #102).
func TestRunURLKeepsCountsOnError(t *testing.T) {
	zap := builtin(t, "zap")
	_, w := newStartPage(t)
	opt := urlOpts(t)
	opt.Watch = w
	res := &ActiveResult{Stats: egress.Stats{Requests: 40, ServerErrors: 1, Unreached: egress.Unreached{Refused: 2}}}
	r, err := RunURL(context.Background(), func(context.Context, sandbox.Spec, egress.Config) (*ActiveResult, error) {
		return res, errors.New("SiegeKit's egress proxy stopped serving")
	}, []*manifest.Manifest{zap}, opt)
	if err != nil {
		t.Fatal(err)
	}
	p := r.Plugins[0]
	if p.Status() != report.Failed || p.Requests() != 40 || p.Failures() == nil || p.Failures().Requests() != 3 {
		t.Errorf("plugin %+v failures %+v", p, p.Failures())
	}

	rm := errors.New("SiegeKit could not remove container siegekit-x")
	if got := withoutCanceled(errors.Join(context.Canceled, rm)); got == nil || got.Error() != rm.Error() {
		t.Errorf("withoutCanceled kept %v", got)
	}
	if got := withoutCanceled(errors.Join(context.Canceled, nil)); got != nil {
		t.Errorf("withoutCanceled of a bare cancel: %v", got)
	}
	if got := withoutCanceled(context.Canceled); got != nil {
		t.Errorf("withoutCanceled(Canceled): %v", got)
	}
}

// Every exit of RunTargetOnly after the tool ran keeps the proxy's counts
// and a tool container that could not be removed (fresh reviews of PR
// #102, rounds 1 and 2).
func TestFinishEveryExit(t *testing.T) {
	rm := errors.New("SiegeKit could not remove container siegekit-x")
	relay := errors.New("relay")
	ran := &sandbox.Result{Status: sandbox.Completed}
	for name, c := range map[string]struct {
		stopped           string
		runErr, serveErr  error
		callerDone        bool
		wantErr, wantStop bool
		wantCleanup       []error
	}{
		"ran":                    {wantCleanup: nil},
		"proxy failed to serve":  {runErr: errors.Join(context.Canceled, rm), serveErr: errors.New("accept: closed"), wantErr: true, wantCleanup: []error{relay, rm}},
		"proxy stopped the run":  {stopped: "3 failed requests in a row", runErr: errors.Join(context.Canceled, rm), wantStop: true, wantCleanup: []error{relay, rm}},
		"proxy stopped, removed": {stopped: "3 failed requests in a row", runErr: errors.Join(context.Canceled, nil), wantStop: true, wantCleanup: []error{relay}},
		"caller interrupted":     {stopped: "x", runErr: errors.Join(context.Canceled, rm), callerDone: true, wantErr: true, wantCleanup: []error{relay, rm}},
		"run failed":             {runErr: errors.New("create stderr file: denied"), wantErr: true, wantCleanup: []error{relay}},
	} {
		in := &ActiveResult{Result: ran, Stats: egress.Stats{Requests: 5, ServerErrors: 1}, Stopped: c.stopped}
		if c.wantCleanup != nil {
			in.CleanupErr = relay
		}
		out, err := finish(in, c.runErr, c.serveErr, c.callerDone)
		if (err != nil) != c.wantErr || out == nil || out.Stats.Requests != 5 || out.Stats.ServerErrors != 1 {
			t.Errorf("%s: %+v, %v", name, out, err)
			continue
		}
		if c.wantStop != (out.Result.Status == sandbox.Failed && out.Result.ExitCode == -1) {
			t.Errorf("%s: result %+v", name, out.Result)
		}
		for _, w := range c.wantCleanup {
			if !errors.Is(out.CleanupErr, w) {
				t.Errorf("%s: cleanup %v, want %v in it", name, out.CleanupErr, w)
			}
		}
		if errors.Is(out.CleanupErr, context.Canceled) || (c.wantCleanup == nil) != (out.CleanupErr == nil) {
			t.Errorf("%s: cleanup %v", name, out.CleanupErr)
		}
	}
}
