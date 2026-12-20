package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/deps"
	"github.com/Gobbuwu/SiegeKit/internal/files"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
	"github.com/Gobbuwu/SiegeKit/internal/store"
	"github.com/Gobbuwu/SiegeKit/internal/urlcheck"
	"github.com/Gobbuwu/SiegeKit/plugins"
)

type fakeExec func(s sandbox.Spec) (*sandbox.Result, error)

func (f fakeExec) Run(_ context.Context, s sandbox.Spec) (*sandbox.Result, error) { return f(s) }

// fakeEngine runs tools with run and holds the images in have.
type fakeEngine struct {
	run        runner.Executor
	have       map[string]bool // nil: every image is present
	haveRef    map[string]bool // nil: every target image ref is present
	hasErr     error
	pullErr    error
	pulled     []string
	pulledRefs []string
	saveTar    []byte
	saveErr    error
	left       error // containers it could not remove
}

func (f *fakeEngine) Left() error {
	if f == nil {
		return nil
	}
	return f.left
}

func (f *fakeEngine) Run(ctx context.Context, s sandbox.Spec) (*sandbox.Result, error) {
	return f.run.Run(ctx, s)
}

func (f *fakeEngine) HasImage(_ context.Context, image string) (bool, error) {
	return f.have == nil || f.have[image], f.hasErr
}

func (f *fakeEngine) Pull(_ context.Context, image string) error {
	if f.pullErr != nil {
		return f.pullErr
	}
	f.pulled = append(f.pulled, image)
	if f.have != nil {
		f.have[image] = true
	}
	return nil
}

func (f *fakeEngine) HasAnyImage(_ context.Context, ref string) (bool, error) {
	return f.haveRef == nil || f.haveRef[ref], f.hasErr
}

func (f *fakeEngine) PullRef(_ context.Context, ref string) error {
	if f.pullErr != nil {
		return f.pullErr
	}
	f.pulledRefs = append(f.pulledRefs, ref)
	if f.haveRef != nil {
		f.haveRef[ref] = true
	}
	return nil
}

func writeTestTinyDockerTar(dst, repoTag string) error {
	var lbuf bytes.Buffer
	ltw := tar.NewWriter(&lbuf)
	body := []byte("hello\n")
	if err := ltw.WriteHeader(&tar.Header{Name: "app/readme.txt", Mode: 0o644, Size: int64(len(body))}); err != nil {
		return err
	}
	if _, err := ltw.Write(body); err != nil {
		return err
	}
	if err := ltw.Close(); err != nil {
		return err
	}
	lsum := sha256.Sum256(lbuf.Bytes())
	lh := hex.EncodeToString(lsum[:])
	lname := lh + "/layer.tar"
	cfg := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["sha256:` + lh + `"]}}`)
	csum := sha256.Sum256(cfg)
	cname := hex.EncodeToString(csum[:]) + ".json"
	man := []byte(`[{"Config":"` + cname + `","RepoTags":["` + repoTag + `"],"Layers":["` + lname + `"]}]`)

	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	for _, f := range []struct {
		name string
		data []byte
	}{{cname, cfg}, {lname, lbuf.Bytes()}, {"manifest.json", man}} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.data))}); err != nil {
			return err
		}
		if _, err := tw.Write(f.data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return os.WriteFile(dst, out.Bytes(), 0o644)
}

func (f *fakeEngine) SaveImage(_ context.Context, ref, dstTar string) error {
	if f.saveErr != nil {
		return f.saveErr
	}
	if f.saveTar != nil {
		return os.WriteFile(dstTar, f.saveTar, 0o644)
	}
	return writeTestTinyDockerTar(dstTar, ref)
}

type fakeSizer struct{}

func (fakeSizer) DownloadSize(context.Context, string, string) (int64, error) { return 42 << 20, nil }

// useExecutor makes every image present and runs tools with ex.
func useExecutor(t *testing.T, ex runner.Executor, err error) {
	t.Helper()
	var e *fakeEngine
	if ex != nil {
		e = &fakeEngine{run: ex}
	}
	useEngine(t, e, err)
}

func useEngine(t *testing.T, e *fakeEngine, err error) {
	t.Helper()
	old, oldSizer, oldIn, oldTTY, oldFetch := newEngine, sizer, stdin, stdinIsTerminal, deps.FetchFile
	newEngine = func(context.Context) (engine, error) {
		if err != nil {
			return nil, err
		}
		return e, nil
	}
	deps.FetchFile = func(_ context.Context, root string, a manifest.Artifact) error {
		if e != nil && e.pullErr != nil {
			return e.pullErr
		}
		dir := files.Dir(root, a)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		return os.WriteFile(dir+".ok", []byte(a.Ref+"\n"), 0o600)
	}
	sizer = fakeSizer{}
	stdin = strings.NewReader("")
	stdinIsTerminal = func() bool { return false }
	t.Cleanup(func() {
		newEngine, sizer, stdin, stdinIsTerminal, deps.FetchFile = old, oldSizer, oldIn, oldTTY, oldFetch
	})
}

// emptySARIF makes every plugin complete with no findings.
var emptySARIF = fakeExec(func(s sandbox.Spec) (*sandbox.Result, error) {
	if s.DataWritable { // an update run
		return &sandbox.Result{Status: sandbox.Completed}, os.WriteFile(filepath.Join(s.DataDir, "db"), []byte("x"), 0o644)
	}
	for _, name := range []string{"gitleaks.sarif", "results_sarif.sarif", "gosec.sarif", "opengrep.sarif", "opengrep-community.sarif"} {
		doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[]}]}`
		if err := os.WriteFile(filepath.Join(s.OutDir, name), []byte(doc), 0o644); err != nil {
			return nil, err
		}
	}
	// Trivy's JSON report with nothing found has no Results (ADR 0063).
	if err := os.WriteFile(filepath.Join(s.OutDir, "trivy.json"), []byte(`{"SchemaVersion":2,"ArtifactName":"/target"}`), 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(s.OutDir, "osv.json"), []byte(`{"results":[]}`), 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(s.OutDir, "sbom.cdx.json"), []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`), 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(s.OutDir, "grype.json"), []byte(`{"matches":[]}`), 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(s.OutDir, "bandit.json"), []byte(`{"errors":[],"metrics":{},"results":[]}`), 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(s.OutDir, "results_json.json"), []byte(`{"passed":0,"failed":0,"skipped":0,"parsing_errors":0}`), 0o644); err != nil {
		return nil, err
	}
	if s.StdoutFile != "" { // gosec's JSON on stdout: no package skipped (ADR 0040)
		if err := os.WriteFile(filepath.Join(s.OutDir, s.StdoutFile), []byte(`{"Golang errors": {}, "Stats": {"files": 1000}}`), 0o644); err != nil {
			return nil, err
		}
	}
	if s.StderrFile != "" {
		content := ""
		if s.StderrFile == "gitleaks-log.txt" {
			content = "10:00AM INF 0 commits scanned.\n"
		}
		if err := os.WriteFile(filepath.Join(s.OutDir, s.StderrFile), []byte(content), 0o644); err != nil {
			return nil, err
		}
	}
	return &sandbox.Result{Status: sandbox.Completed}, nil
})

func TestScan(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	target := t.TempDir()
	// Bandit, gosec, and opengrep run only when matching source files exist.
	for _, name := range []string{"app.py", "main.go", "web.js"} {
		if err := os.WriteFile(filepath.Join(target, name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	reports := filepath.Join(t.TempDir(), "rep")
	useExecutor(t, emptySARIF, nil)
	var out, errb bytes.Buffer
	// Without a terminal nothing is installed: grype, osv-scanner, trivy data and opengrep files are skipped and say why.
	if code := run([]string{"scan", target, "--no-save", "--report-dir", reports}, &out, &errb); code != exitOK || !strings.Contains(out.String(), "trivy data is not installed (no terminal to ask; use --yes)") || !strings.Contains(out.String(), "osv-scanner data is not installed (no terminal to ask; use --yes)") || !strings.Contains(out.String(), "grype data is not installed (no terminal to ask; use --yes)") || !strings.Contains(out.String(), "opengrep 2.1.0 file") {
		t.Fatalf("exit %d: %s %s", code, out.String(), errb.String())
	}
	// --require-all turns that into an incomplete run.
	if code := run([]string{"scan", target, "--no-save", "--require-all", "--report-dir", reports}, &out, &errb); code != 4 {
		t.Fatalf("--require-all: exit %d: %s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"scan", "--yes", "--update", target, "--report-dir", reports}, &out, &errb); code != exitOK {
		t.Fatalf("exit %d: %s %s", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "No issues found by the 11 check(s) that ran.") || !strings.Contains(out.String(), "Languages detected: Go, JavaScript, Python. Code analyzers ran for: Go, JavaScript, Python.") || !strings.Contains(out.String(), "Saved run") {
		t.Errorf("output: %s", out.String())
	}
	for _, name := range []string{"report.html", "report.json", "report.sarif", "sbom.cdx.json"} {
		st, err := os.Stat(filepath.Join(reports, name))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", name, st, err)
		}
	}
	if _, err := os.Stat(filepath.Join(reports, "ledger.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("directory scan must not write ledger.json, got err=%v", err)
	}
	var r struct {
		Findings  []any
		NotTested []string `json:"notTested"`
	}
	b, _ := os.ReadFile(filepath.Join(reports, "report.json"))
	if err := json.Unmarshal(b, &r); err != nil || r.Findings == nil {
		t.Errorf("findings must be an empty list, got %s", b)
	}
	if want := report.NotTested(urlcheck.NotTested(), false); !slices.Equal(r.NotTested, want) {
		t.Errorf("report.json notTested = %v, want %v", r.NotTested, want)
	}
}

func TestScanErrors(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	os.WriteFile(file, nil, 0o644)
	for _, tc := range []struct {
		name string
		args []string
		ex   runner.Executor
		err  error
		code int
		msg  string
	}{
		{"help", []string{"-h"}, nil, nil, exitOK, "Usage: siegekit scan"},
		{"no dir", nil, nil, nil, exitUsage, "Usage"},
		{"two dirs", []string{dir, dir}, nil, nil, exitUsage, "Usage"},
		{"bad flag", []string{"--nope", dir}, nil, nil, exitUsage, "flag provided but not defined"},
		{"bad level", []string{"--fail-on", "severe", dir}, nil, nil, exitUsage, "unknown severity"},
		{"missing dir", []string{filepath.Join(dir, "missing")}, nil, nil, exitInvalid, "no such file"},
		{"not a dir", []string{file}, nil, nil, exitInvalid, "not a directory"},
		{"unknown plugin", []string{"--only", "nmap", dir}, nil, nil, exitInvalid, `unknown plugin or family "nmap"`},
		{"yes and no-install", []string{"--yes", "--no-install", dir}, nil, nil, exitUsage, "cannot be used together"},
		{"no engine", []string{"--no-save", "--report-dir", filepath.Join(dir, "r0"), dir}, nil, sandbox.ErrNoEngine, exitOK, "SiegeKit does not install one"},
		// An engine that is installed but does not answer is said as such,
		// with its error, and its checks failed (fresh review round 4).
		{"engine not answering", []string{"--no-save", "--report-dir", filepath.Join(dir, "r1"), dir}, nil, errors.New("podman --version: the engine did not answer within 30s: timed out"), 4, "The container engine is not working, so only built-in checks run: podman --version: the engine did not answer within 30s"},
		{"incomplete", []string{"--no-save", "--report-dir", filepath.Join(dir, "r"), dir}, fakeExec(func(sandbox.Spec) (*sandbox.Result, error) {
			return &sandbox.Result{Status: sandbox.TimedOut, Stop: sandbox.StopTimeLimit, StopReason: "stopped after 30 seconds, its time limit"}, nil
		}), nil, 4, "incomplete"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useExecutor(t, tc.ex, tc.err)
			var out, errb bytes.Buffer
			code := run(append([]string{"scan"}, tc.args...), &out, &errb)
			if code != tc.code || !strings.Contains(out.String()+errb.String(), tc.msg) {
				t.Fatalf("exit %d (want %d), output %q (want %q)", code, tc.code, out.String()+errb.String(), tc.msg)
			}
		})
	}
}

func TestPluginsList(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"plugins", "list"}, &out, &errb); code != exitOK || !strings.Contains(out.String(), "gitleaks 8.30.1") {
		t.Fatalf("exit %d: %s", code, out.String())
	}
}

func TestUpdate(t *testing.T) {
	data := t.TempDir()
	t.Setenv("XDG_DATA_HOME", data)
	useExecutor(t, emptySARIF, nil)
	var out, errb bytes.Buffer
	if code := run([]string{"update"}, &out, &errb); code != exitOK || !strings.Contains(out.String(), "trivy      updated") || !strings.Contains(out.String(), "osv-scanner updated") || !strings.Contains(out.String(), "grype      updated") {
		t.Fatalf("exit %d: %s %s", code, out.String(), errb.String())
	}
	if _, err := os.Stat(filepath.Join(data, "siegekit", "data", "trivy", "db")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(data, "siegekit", "data", "osv-scanner", "db")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(data, "siegekit", "data", "grype", "db")); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"update", "--only", "gitleaks"}, {"update", "--only", "nope"}} {
		if code := run(args, &out, &errb); code != exitInvalid {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	if code := run([]string{"update", "extra"}, &out, &errb); code != exitUsage {
		t.Errorf("extra argument: exit %d", code)
	}
	useExecutor(t, fakeExec(func(sandbox.Spec) (*sandbox.Result, error) {
		return &sandbox.Result{Status: sandbox.Completed, ExitCode: 1, Stderr: "network unreachable"}, nil
	}), nil)
	out.Reset()
	if code := run([]string{"update"}, &out, &errb); code != exitInvalid || !strings.Contains(out.String(), "network unreachable") {
		t.Errorf("failed update: exit %d %s", code, out.String())
	}
}

func TestScanDependencyConsent(t *testing.T) {
	all, err := plugins.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	ref := map[string]string{}
	for _, m := range all {
		ref[m.ID], _ = runner.ImageFor(m)
	}
	oldLook := deps.LookPath
	deps.LookPath = func(name string) (string, error) {
		if name == "trivy" {
			return "/usr/local/bin/trivy", nil
		}
		return "", errors.New("not found")
	}
	t.Cleanup(func() { deps.LookPath = oldLook })

	for _, tc := range []struct {
		name    string
		args    []string
		answer  string
		eng     *fakeEngine
		code    int
		pulled  []string
		want    []string
		wantNot []string
	}{
		{
			name: "user picks one", args: nil, answer: "1\n",
			eng: &fakeEngine{run: emptySARIF, have: map[string]bool{}}, code: exitOK,
			pulled: []string{ref["bandit"]},
			want: []string{"1. bandit 1.9.4 container image (42 MiB download), needed by: bandit",
				"trivy was found on your system at /usr/local/bin/trivy, but SiegeKit uses its own sandboxed, pinned copy.",
				"bandit               ran", "gitleaks             skipped    0 finding(s) - you declined gitleaks 8.30.1 container image",
				"trivy                skipped    0 finding(s) - you declined trivy 0.76.2 container image",
				"Skipped because a dependency is not installed: checkov, gitleaks, gitleaks-history, gosec, grype, opengrep, osv-scanner, syft, trivy.", "3. gitleaks 8.30.1 container image (42 MiB download), needed by: gitleaks, gitleaks-history\n  4. gosec"},
		},
		{
			name: "invalid answers then none", answer: "99\nx\nq\n",
			eng: &fakeEngine{run: emptySARIF, have: map[string]bool{}}, code: exitOK,
			want: []string{"Please answer a, n, or numbers from the list.", "you declined bandit"},
		},
		{
			name: "images installed, data accepted", answer: "a\n",
			eng: &fakeEngine{run: emptySARIF}, code: exitOK,
			want:    []string{"Already installed (not downloaded again): bandit 1.9.4 container image", "1. grype data (size not known in advance), needed by: grype", "2. opengrep 2.1.0 file opengrep_linux_", "3. opengrep 2.1.0 file 1.2.0.tar.gz", "4. osv-scanner data (size not known in advance), needed by: osv-scanner", "5. trivy data (size not known in advance), needed by: trivy", "grype                ran", "osv-scanner          ran", "syft                 ran", "trivy                ran"},
			wantNot: []string{"was found on your system", "Skipped because"},
		},
		{
			name: "no-install", args: []string{"--no-install"},
			eng: &fakeEngine{run: emptySARIF, have: map[string]bool{}}, code: exitOK,
			want: []string{"bandit 1.9.4 container image is not installed (--no-install)"},
		},
		{
			name: "download fails", args: []string{"--yes"},
			eng: &fakeEngine{run: emptySARIF, have: map[string]bool{}, pullErr: errors.New("registry unreachable")}, code: 4,
			want: []string{"failed     0 finding(s) - could not install bandit 1.9.4 container image: registry unreachable"},
		},
		{
			name: "engine not working",
			eng:  &fakeEngine{run: emptySARIF, hasErr: errors.New("container engine is not working: daemon down")}, code: 4,
			want: []string{"The container engine is not working", "backend-rules        ran", "gitleaks             failed"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("XDG_DATA_HOME", t.TempDir())
			target := t.TempDir()
			for _, name := range []string{"app.py", "main.go"} {
				os.WriteFile(filepath.Join(target, name), nil, 0o644)
			}
			useEngine(t, tc.eng, nil)
			stdin = strings.NewReader(tc.answer)
			stdinIsTerminal = func() bool { return true }
			var out, errb bytes.Buffer
			args := append([]string{"scan", "--no-save", "--report-dir", filepath.Join(t.TempDir(), "r"), target}, tc.args...)
			code := run(args, &out, &errb)
			if code != tc.code {
				t.Errorf("exit %d, want %d", code, tc.code)
			}
			if !slices.Equal(tc.eng.pulled, tc.pulled) {
				t.Errorf("pulled %v, want %v", tc.eng.pulled, tc.pulled)
			}
			for _, w := range tc.want {
				if !strings.Contains(out.String(), w) {
					t.Errorf("missing %q", w)
				}
			}
			for _, w := range tc.wantNot {
				if strings.Contains(out.String(), w) {
					t.Errorf("unexpected %q", w)
				}
			}
			if t.Failed() {
				t.Log(out.String(), errb.String())
			}
		})
	}
}

func TestUpdateAsksForMissingImage(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	useEngine(t, &fakeEngine{run: emptySARIF, have: map[string]bool{}}, nil)
	var out, errb bytes.Buffer
	if code := run([]string{"update"}, &out, &errb); code != exitInvalid || !strings.Contains(out.String(), "trivy      skipped - trivy 0.76.2 container image is not installed (no terminal to ask; use --yes)") {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"update", "--yes"}, &out, &errb); code != exitOK || !strings.Contains(out.String(), "trivy      updated") {
		t.Fatalf("--yes: exit %d: %s", code, out.String())
	}
}

// A saved run of the same target is compared with the new one (ADR 0013),
// also with --no-save.
func TestScanComparesWithLastRun(t *testing.T) {
	data := t.TempDir()
	t.Setenv("XDG_DATA_HOME", data)
	target, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	gone := findings.Finding{RuleID: "aws-key", Title: "AWS key", Severity: findings.High, Location: findings.Location{URI: "a.env", StartLine: 1}, Sources: []findings.Source{{Plugin: "gitleaks", RuleID: "aws-key"}}}
	gone.ComputeFingerprint()
	st := &store.Store{Dir: filepath.Join(data, "siegekit", "runs")}
	if _, err := st.Save(&report.Run{SiegeKitVersion: "old", Target: target, Started: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), Findings: []findings.Finding{gone}}, "t"); err != nil {
		t.Fatal(err)
	}
	reports := filepath.Join(t.TempDir(), "rep")
	useExecutor(t, emptySARIF, nil)
	var out, errb bytes.Buffer
	if code := run([]string{"scan", target, "--no-save", "--report-dir", reports}, &out, &errb); code != exitOK {
		t.Fatalf("exit %d: %s %s", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "Since the last scan of this target (2026-11-01 00:00 UTC): 0 new, 1 fixed, 0 still present.") ||
		!strings.Contains(out.String(), "The previous run used SiegeKit old") {
		t.Errorf("output: %s", out.String())
	}
	var r report.Run
	b, _ := os.ReadFile(filepath.Join(reports, "report.json"))
	if err := json.Unmarshal(b, &r); err != nil || r.Comparison == nil || len(r.Comparison.Fixed) != 1 || r.Comparison.Fixed[0].Fingerprint != gone.Fingerprint {
		t.Fatalf("comparison in report.json: %s %v", b, err)
	}
	h, _ := os.ReadFile(filepath.Join(reports, "report.html"))
	if !strings.Contains(string(h), "Since the last scan") || !strings.Contains(string(h), "AWS key") {
		t.Errorf("HTML report has no comparison")
	}
	// Another target is not compared.
	out.Reset()
	if code := run([]string{"scan", t.TempDir(), "--no-save", "--report-dir", reports}, &out, &errb); code != exitOK || strings.Contains(out.String(), "Since the last scan") {
		t.Errorf("exit %d: %s", code, out.String())
	}
}

// TestScanEngineSettingNamesMissingEngine runs the real engine detection:
// SIEGEKIT_ENGINE naming an engine that is not installed, while the other
// one is, is said as that setting, not as "no engine found, install one"
// (fresh review round 5, PR #102).
func TestScanEngineSettingNamesMissingEngine(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "podman"), []byte("#!/bin/sh\necho 'podman version 5.7.0'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	t.Setenv(sandbox.EngineEnv, "docker")
	var out, errb bytes.Buffer
	code := run([]string{"scan", "--no-save", "--report-dir", filepath.Join(t.TempDir(), "r"), t.TempDir()}, &out, &errb)
	got := out.String() + errb.String()
	if code != 4 || !strings.Contains(got, "The container engine is not working, so only built-in checks run: SIEGEKIT_ENGINE=docker, but docker is not installed") || strings.Contains(got, "SiegeKit does not install one") {
		t.Fatalf("exit %d\n%s", code, got)
	}
}

func TestScanFuzzFlags(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	target := t.TempDir()
	// Plain non-fuzz repo skips fuzz plugins as no-files when --fuzz is given.
	if err := os.WriteFile(filepath.Join(target, "app.py"), []byte("def f(): return 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "web.js"), []byte("console.log(1);\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	reports := filepath.Join(t.TempDir(), "rep")
	useExecutor(t, emptySARIF, nil)
	var out, errb bytes.Buffer
	code := run([]string{"scan", "--yes", "--no-save", "--fuzz", "--fuzz-time", "10s", "--skip", "trivy,osv-scanner,grype", "--report-dir", reports, target}, &out, &errb)
	if code != exitOK {
		t.Fatalf("exit %d: %s\n%s", code, out.String(), errb.String())
	}
	for _, id := range []string{"go-fuzz", "atheris", "cargo-fuzz"} {
		if !strings.Contains(out.String(), id) {
			t.Errorf("expected %s in --fuzz scan output:\n%s", id, out.String())
		}
	}

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"fuzz with only", []string{"--fuzz", "--only", "sast", target}, "--fuzz cannot be combined with --only"},
		{"fuzz with quick profile", []string{"--fuzz", "--profile", "quick", target}, "fuzzing does not run with --profile quick"},
		{"only fuzz with quick profile", []string{"--only", "fuzz", "--profile", "quick", target}, "fuzzing does not run with --profile quick"},
		{"only go-fuzz with quick profile", []string{"--only", "go-fuzz", "--profile", "quick", target}, "fuzzing does not run with --profile quick"},
		{"fuzz-time too short", []string{"--fuzz-time", "500ms", target}, "--fuzz-time must be between 1s and 24h"},
		{"fuzz-time too long", []string{"--fuzz-time", "25h", target}, "--fuzz-time must be between 1s and 24h"},
		{"fuzz-time invalid", []string{"--fuzz-time", "forever", target}, "invalid value"},
		{"fuzz on URL", []string{"--fuzz", "http://127.0.0.1:3000"}, "--fuzz and --fuzz-time only apply to directory scans"},
		{"fuzz-time on URL", []string{"--fuzz-time", "10s", "http://127.0.0.1:3000"}, "--fuzz and --fuzz-time only apply to directory scans"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out.Reset()
			errb.Reset()
			c := run(append([]string{"scan"}, tc.args...), &out, &errb)
			if c != exitUsage || !strings.Contains(out.String()+errb.String(), tc.want) {
				t.Fatalf("exit %d (want %d), output %q (want %q)", c, exitUsage, out.String()+errb.String(), tc.want)
			}
		})
	}
}

func TestScanImage(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Run("flag and argument validation", func(t *testing.T) {
		wd := t.TempDir()
		oldWD, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chdir(wd); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chdir(oldWD) })

		var out, errb bytes.Buffer
		if code := run([]string{"scan", "image"}, &out, &errb); code != exitUsage || !strings.Contains(errb.String(), "missing image reference or .tar path") {
			t.Fatalf("missing image arg: exit %d stderr=%q", code, errb.String())
		}

		for _, tc := range []struct {
			name string
			args []string
			code int
		}{
			{"missing tar", []string{"image", "missing.tar"}, exitInvalid},
			{"fuzz with image", []string{"--fuzz", "image", "app:1.0"}, exitUsage},
			{"fuzz-time with image", []string{"--fuzz-time", "10s", "image", "app:1.0"}, exitUsage},
			{"accept commons clause with image", []string{"--accept-commons-clause", "image", "app:1.0"}, exitUsage},
			{"deployed with image", []string{"--deployed", "image", "app:1.0"}, exitUsage},
			{"extra positional after image", []string{"image", "app:1.0", "extra"}, exitUsage},
		} {
			t.Run(tc.name, func(t *testing.T) {
				out.Reset()
				errb.Reset()
				if code := run(append([]string{"scan"}, tc.args...), &out, &errb); code != tc.code {
					t.Fatalf("exit %d (want %d): out=%q err=%q", code, tc.code, out.String(), errb.String())
				}
			})
		}

		// When a real directory named ./image exists on disk, `siegekit scan image` scans it.
		if err := os.MkdirAll(filepath.Join(wd, "image"), 0o755); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errb.Reset()
		useExecutor(t, emptySARIF, nil)
		if code := run([]string{"scan", "--no-save", "--yes", "--report-dir", filepath.Join(t.TempDir(), "rep-dir"), "image"}, &out, &errb); code != exitOK {
			t.Fatalf("real ./image directory scan: exit %d out=%q err=%q", code, out.String(), errb.String())
		}
	})

	t.Run("missing image ref prompts on terminal and respects non-terminal", func(t *testing.T) {
		e := &fakeEngine{run: emptySARIF, haveRef: map[string]bool{}}
		useEngine(t, e, nil)
		var out, errb bytes.Buffer
		if code := run([]string{"scan", "--no-save", "--report-dir", filepath.Join(t.TempDir(), "r1"), "image", "app:1.0"}, &out, &errb); code != exitInvalid || !strings.Contains(errb.String(), "no terminal to ask") {
			t.Fatalf("non-tty refusal: exit %d out=%q err=%q", code, out.String(), errb.String())
		}

		t.Setenv("XDG_DATA_HOME", t.TempDir())
		stdin = strings.NewReader("a\nn\n")
		stdinIsTerminal = func() bool { return true }
		out.Reset()
		errb.Reset()
		if code := run([]string{"scan", "--no-save", "--report-dir", filepath.Join(t.TempDir(), "r2"), "image", "app:1.0"}, &out, &errb); code != exitInvalid || len(e.pulledRefs) != 0 {
			t.Fatalf("declined pull: exit %d pulled=%v out=%q err=%q", code, e.pulledRefs, out.String(), errb.String())
		}

		// Reset XDG_DATA_HOME so trivy data prompts consistently and then 'y' pulls target image.
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		stdin = strings.NewReader("a\ny\n")
		stdinIsTerminal = func() bool { return true }
		out.Reset()
		errb.Reset()
		if code := run([]string{"scan", "--no-save", "--report-dir", filepath.Join(t.TempDir(), "r3"), "image", "app:1.0"}, &out, &errb); code != exitOK || !slices.Equal(e.pulledRefs, []string{"app:1.0"}) {
			t.Fatalf("interactive pull: exit %d pulled=%v out=%q err=%q", code, e.pulledRefs, out.String(), errb.String())
		}
	})

	t.Run("tar archive scan runs gitleaks and trivy", func(t *testing.T) {
		tarPath := filepath.Join(t.TempDir(), "app.tar")
		if err := writeTestTinyDockerTar(tarPath, "demo:1.0"); err != nil {
			t.Fatal(err)
		}
		reports := filepath.Join(t.TempDir(), "rep")
		useExecutor(t, emptySARIF, nil)
		var out, errb bytes.Buffer
		code := run([]string{"scan", "--no-save", "--yes", "--report-dir", reports, "image", tarPath}, &out, &errb)
		if code != exitOK {
			t.Fatalf("exit %d: out=%s err=%s", code, out.String(), errb.String())
		}
		if !strings.Contains(out.String(), "trivy") || !strings.Contains(out.String(), "gitleaks") {
			t.Errorf("expected trivy and gitleaks in output:\n%s", out.String())
		}
		b, err := os.ReadFile(filepath.Join(reports, "report.json"))
		if err != nil {
			t.Fatal(err)
		}
		var r report.Run
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(r.Target, filepath.Base(tarPath)) || len(r.Plugins) != 2 {
			t.Errorf("target=%q plugins=%d", r.Target, len(r.Plugins))
		}
	})

	t.Run("missing image ref without pull permission fails without pulling", func(t *testing.T) {
		e := &fakeEngine{
			run:     emptySARIF,
			haveRef: map[string]bool{},
		}
		useEngine(t, e, nil)
		var out, errb bytes.Buffer
		code := run([]string{"scan", "--no-save", "--no-install", "--report-dir", filepath.Join(t.TempDir(), "rep"), "image", "app:missing"}, &out, &errb)
		if code != exitInvalid {
			t.Fatalf("exit %d (want %d): out=%q err=%q", code, exitInvalid, out.String(), errb.String())
		}
		if len(e.pulledRefs) != 0 {
			t.Errorf("pulled %v despite --no-install", e.pulledRefs)
		}
	})

	t.Run("missing image ref with --yes pulls, saves, and scans", func(t *testing.T) {
		e := &fakeEngine{
			run:     emptySARIF,
			haveRef: map[string]bool{},
		}
		useEngine(t, e, nil)
		reports := filepath.Join(t.TempDir(), "rep")
		var out, errb bytes.Buffer
		code := run([]string{"scan", "--no-save", "--yes", "--report-dir", reports, "image", "app:1.0"}, &out, &errb)
		if code != exitOK {
			t.Fatalf("exit %d: out=%s err=%s", code, out.String(), errb.String())
		}
		if !slices.Equal(e.pulledRefs, []string{"app:1.0"}) {
			t.Errorf("pulledRefs = %v, want [app:1.0]", e.pulledRefs)
		}
		b, err := os.ReadFile(filepath.Join(reports, "report.json"))
		if err != nil {
			t.Fatal(err)
		}
		var r report.Run
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatal(err)
		}
		if r.Target != "image app:1.0" || len(r.Plugins) != 2 {
			t.Errorf("target=%q plugins=%d", r.Target, len(r.Plugins))
		}
	})
}
