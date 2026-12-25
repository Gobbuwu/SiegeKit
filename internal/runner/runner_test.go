package runner

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/checks"
	"github.com/Gobbuwu/SiegeKit/internal/files"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
	"github.com/Gobbuwu/SiegeKit/internal/waiter"
	"github.com/Gobbuwu/SiegeKit/plugins"
)

// fake simulates the sandbox: act runs with the spec and may write into OutDir.
type fake struct {
	act   func(s sandbox.Spec) (*sandbox.Result, error)
	specs []sandbox.Spec
}

func (f *fake) Run(_ context.Context, s sandbox.Spec) (*sandbox.Result, error) {
	f.specs = append(f.specs, s)
	return f.act(s)
}

const gitleaksSARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks","rules":[{"id":"github-pat","shortDescription":{"text":"GitHub token"}}]}},"results":[
{"ruleId":"github-pat","message":{"text":"found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/target/config.py"},"region":{"startLine":1,"snippet":{"text":"ghp_0123456789abcdef"}}}}]}]}]}`

func builtin(t *testing.T, id string) *manifest.Manifest {
	t.Helper()
	all, err := plugins.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range all {
		if m.ID == id {
			return m
		}
	}
	t.Fatalf("no plugin %s", id)
	return nil
}

func opts(t *testing.T) Options {
	return Options{Version: "test", TargetDir: t.TempDir(), WorkDir: t.TempDir()}
}

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRunConvertsReport(t *testing.T) {
	f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
		write(t, s.OutDir, "gitleaks.sarif", gitleaksSARIF)
		write(t, s.OutDir, "gitleaks-log.txt", "")
		return &sandbox.Result{Status: sandbox.Completed}, nil
	}}
	o := opts(t)
	r, err := Run(context.Background(), f, []*manifest.Manifest{builtin(t, "gitleaks")}, o)
	if err != nil {
		t.Fatal(err)
	}
	s := f.specs[0]
	if s.TargetDir != o.TargetDir || s.Network != "none" || !strings.Contains(s.Image, "@sha256:") {
		t.Errorf("unexpected spec %+v", s)
	}
	// Gitleaks runs from the repository's top level (ADR 0068).
	if !s.InTarget || !slices.Contains(s.Args, ".") || slices.Contains(s.Args, "/target") || !slices.Contains(s.Args, "/out/gitleaks.sarif") {
		t.Errorf("placeholders not substituted or not run from the repository: %v %v", s.InTarget, s.Args)
	}
	if len(r.Plugins) != 1 || r.Plugins[0].Status() != report.Ran || r.Plugins[0].Findings() != 1 {
		t.Fatalf("plugins %+v", r.Plugins)
	}
	got := r.Findings[0]
	if got.Severity != findings.High || got.Location.URI != "config.py" || strings.Contains(got.Snippet, "0123456789") {
		t.Errorf("finding %+v", got)
	}
	if r.ExitCode(findings.High, false) != report.ExitFindings {
		t.Errorf("exit code %d", r.ExitCode(findings.High, false))
	}
	// The private work directory is removed after the run.
	if entries, _ := os.ReadDir(o.WorkDir); len(entries) != 0 {
		t.Errorf("work directory left behind: %v", entries)
	}
}

func TestRunRecordsFailures(t *testing.T) {
	cases := map[string]struct {
		act    func(s sandbox.Spec) (*sandbox.Result, error)
		status report.Status
		reason string
	}{
		"timeout": {func(sandbox.Spec) (*sandbox.Result, error) {
			return &sandbox.Result{Status: sandbox.TimedOut, ExitCode: -1, Stop: sandbox.StopTimeLimit, StopReason: "stopped after 30 seconds, its time limit"}, nil
		}, report.TimedOut, "stopped after"},
		"engine failure": {func(sandbox.Spec) (*sandbox.Result, error) {
			return &sandbox.Result{Status: sandbox.Failed, ExitCode: 125, Stderr: "pull failed\nno such image\n"}, nil
		}, report.Failed, "no such image"},
		"tool error": {func(sandbox.Spec) (*sandbox.Result, error) {
			return &sandbox.Result{Status: sandbox.Completed, ExitCode: 1, Stderr: "\x1b[31mboom\x1b[0m"}, nil
		}, report.Failed, "code 1: [31mboom[0m"},
		"sandbox refused": {func(sandbox.Spec) (*sandbox.Result, error) {
			return nil, errors.New("refused")
		}, report.Failed, "refused"},
		"no report": {func(sandbox.Spec) (*sandbox.Result, error) {
			return &sandbox.Result{Status: sandbox.Completed}, nil
		}, report.Failed, "wrote no report"},
		"bad report": {func(s sandbox.Spec) (*sandbox.Result, error) {
			write(t, s.OutDir, "gitleaks.sarif", `{"version":"1.0"}`)
			return &sandbox.Result{Status: sandbox.Completed}, nil
		}, report.Failed, "unsupported SARIF version"},
		"symlinked report": {func(s sandbox.Spec) (*sandbox.Result, error) {
			secret := filepath.Join(t.TempDir(), "secret")
			write(t, filepath.Dir(secret), "secret", gitleaksSARIF)
			if err := os.Symlink(secret, filepath.Join(s.OutDir, "gitleaks.sarif")); err != nil {
				t.Fatal(err)
			}
			return &sandbox.Result{Status: sandbox.Completed}, nil
		}, report.Failed, "open report"},
		"directory report": {func(s sandbox.Spec) (*sandbox.Result, error) {
			if err := os.Mkdir(filepath.Join(s.OutDir, "gitleaks.sarif"), 0o700); err != nil {
				t.Fatal(err)
			}
			return &sandbox.Result{Status: sandbox.Completed}, nil
		}, report.Failed, "not a regular file"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r, err := Run(context.Background(), &fake{act: tc.act}, []*manifest.Manifest{builtin(t, "gitleaks")}, opts(t))
			if err != nil {
				t.Fatal(err)
			}
			p := r.Plugins[0]
			if p.Status() != tc.status || !strings.Contains(p.Reason(), tc.reason) {
				t.Fatalf("got %s %q, want %s containing %q", p.Status(), p.Reason(), tc.status, tc.reason)
			}
			if strings.ContainsRune(p.Reason(), 0x1b) {
				t.Errorf("escape character kept in reason %q", p.Reason())
			}
			if r.Complete() || r.ExitCode(findings.High, false) != report.ExitIncomplete {
				t.Error("a failed plugin must make the run incomplete")
			}
		})
	}
}

func TestRunContinuesAfterFailure(t *testing.T) {
	f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
		if strings.Contains(s.Image, "checkov") {
			return &sandbox.Result{Status: sandbox.TimedOut, ExitCode: -1, Stop: sandbox.StopTimeLimit, StopReason: "stopped after 30 seconds, its time limit"}, nil
		}
		write(t, s.OutDir, "gitleaks.sarif", gitleaksSARIF)
		write(t, s.OutDir, "gitleaks-log.txt", "")
		return &sandbox.Result{Status: sandbox.Completed}, nil
	}}
	ms := []*manifest.Manifest{builtin(t, "checkov"), builtin(t, "gitleaks")}
	r, err := Run(context.Background(), f, ms, opts(t))
	if err != nil {
		t.Fatal(err)
	}
	if r.Plugins[0].Status() != report.TimedOut || r.Plugins[1].Status() != report.Ran || len(r.Findings) != 1 {
		t.Fatalf("got %+v", r.Plugins)
	}
}

func TestRunCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := &fake{act: func(sandbox.Spec) (*sandbox.Result, error) { t.Fatal("must not run"); return nil, nil }}
	if _, err := Run(ctx, f, []*manifest.Manifest{builtin(t, "gitleaks")}, opts(t)); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestRunRejectsRelativeTarget(t *testing.T) {
	o := opts(t)
	o.TargetDir = "rel"
	if _, err := Run(context.Background(), &fake{}, nil, o); err == nil {
		t.Fatal("expected rejection")
	}
}

func TestSelect(t *testing.T) {
	all, err := plugins.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	ids := func(ms []*manifest.Manifest) []string {
		var out []string
		for _, m := range ms {
			out = append(out, m.ID)
		}
		return out
	}
	if got, _, _ := Select(all, nil, "repo", nil, nil); !slices.Equal(ids(got), []string{"bandit", "checkov", "gitleaks", "gitleaks-history", "gosec", "grype", "opengrep", "osv-scanner", "syft", "trivy"}) {
		t.Errorf("all: %v", ids(got))
	}
	if got, _, _ := Select(all, nil, "repo", []string{"gitleaks"}, nil); !slices.Equal(ids(got), []string{"gitleaks"}) {
		t.Errorf("only: %v", ids(got))
	}
	if got, _, _ := Select(all, nil, "repo", []string{"opengrep-community"}, nil); !slices.Equal(ids(got), []string{"opengrep-community"}) {
		t.Errorf("only opt-in: %v", ids(got))
	}
	if got, _, _ := Select(all, nil, "repo", nil, []string{"gitleaks"}); !slices.Equal(ids(got), []string{"bandit", "checkov", "gitleaks-history", "gosec", "grype", "opengrep", "osv-scanner", "syft", "trivy"}) {
		t.Errorf("skip: %v", ids(got))
	}
	for name, c := range map[string][2][]string{
		"unknown only": {{"nope"}, nil},
		"unknown skip": {nil, {"nope"}},
		"nothing left": {{"gitleaks"}, {"gitleaks"}},
	} {
		if _, _, err := Select(all, nil, "repo", c[0], c[1]); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, _, err := Select(all, nil, "url", []string{"gitleaks"}, nil); err == nil {
		t.Error("wrong target kind: expected error")
	}
}

// TestSelectFamilies checks that --only and --skip accept family names
// (ADR 0004), mixed with IDs, and that a family with nothing for the
// target kind is an error.
func TestSelectFamilies(t *testing.T) {
	all, err := plugins.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	builtins := checks.Builtin()
	ids := func(ms []*manifest.Manifest, cs []checks.Check) []string {
		var out []string
		for _, m := range ms {
			out = append(out, m.ID)
		}
		for _, c := range builtins {
			if slices.ContainsFunc(cs, func(x checks.Check) bool { return x.ID == c.ID }) {
				out = append(out, c.ID)
			}
		}
		return out
	}
	for _, c := range []struct {
		kind       string
		only, skip []string
		want       []string
	}{
		{"repo", []string{"secrets"}, nil, []string{"gitleaks", "gitleaks-history", "dotenv-gitignore", "weak-passwords"}},
		{"repo", []string{"sast", "trivy"}, nil, []string{"bandit", "gosec", "opengrep", "trivy"}},
		{"repo", []string{"sca"}, nil, []string{"grype", "osv-scanner", "syft", "trivy"}},
		{"repo", []string{"fuzz"}, nil, []string{"atheris", "cargo-fuzz", "go-fuzz"}},
		{"repo", []string{"fuzz"}, []string{"cargo-fuzz"}, []string{"atheris", "go-fuzz"}},
		{"repo", nil, []string{"secrets", "iac"}, []string{"bandit", "gosec", "grype", "opengrep", "osv-scanner", "syft", "trivy"}},
		{"repo", []string{"secrets"}, []string{"gitleaks-history"}, []string{"gitleaks", "dotenv-gitignore", "weak-passwords"}},
		{"url", []string{"dast"}, []string{"zap-active"}, []string{"ffuf", "nuclei", "nuclei-default-login", "nuclei-intrusive", "schemathesis", "zap"}},
	} {
		ms, cs, err := Select(all, builtins, c.kind, c.only, c.skip)
		if got := ids(ms, cs); err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s only %v skip %v: %v %v, want %v", c.kind, c.only, c.skip, got, err, c.want)
		}
	}
	for _, c := range []struct {
		kind, name, err string
	}{
		{"url", "secrets", "no secrets plugin can scan a url target"},
		{"repo", "dast", "no dast plugin can scan a repo target"},
		{"repo", "sats", `unknown plugin or family "sats"`},
	} {
		if _, _, err := Select(all, builtins, c.kind, []string{c.name}, nil); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s %s: %v", c.kind, c.name, err)
		}
	}
	// A plugin or check named like a family would make --only ambiguous.
	for _, m := range all {
		if slices.Contains(manifest.Families, m.ID) {
			t.Errorf("plugin %s has a family's name", m.ID)
		}
	}
	for _, c := range builtins {
		if slices.Contains(manifest.Families, c.ID) {
			t.Errorf("check %s has a family's name", c.ID)
		}
	}
}

func TestSubstituteRejectsRateLimit(t *testing.T) {
	if _, err := substitute([]string{"--rate", "{ratelimit}"}, 1, ""); err == nil {
		t.Fatal("expected rejection")
	}
	if _, err := substitute([]string{"{data}"}, 1, ""); err == nil {
		t.Fatal("expected rejection of {data} without data")
	}
	got, err := substitute([]string{"{target}", "{outdir}/x", "{workdir}", "-j{threads}", "{data}"}, 3, "/tmp/db")
	if err != nil || !slices.Equal(got, []string{"/target", "/out/x", "/tmp/work", "-j3", "/tmp/db"}) {
		t.Fatalf("got %v %v", got, err)
	}
}

func TestLastLine(t *testing.T) {
	for in, want := range map[string]string{
		"":                       "no error output",
		"a\nb\n\n":               "b",
		"x\x07y\u0085z":          "xyz",
		strings.Repeat("é", 400): "…" + strings.Repeat("é", 300),
		"bad\xffutf8":            "badutf8",
	} {
		if got := lastLine(in); got != want {
			t.Errorf("lastLine(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSelectAndRunBuiltinChecks(t *testing.T) {
	all, err := plugins.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	ms, cs, err := Select(all, checks.Builtin(), "repo", []string{"backend-rules"}, nil)
	if err != nil || len(ms) != 0 || len(cs) != 1 {
		t.Fatalf("%d %d %v", len(ms), len(cs), err)
	}
	if _, cs, _ := Select(all, checks.Builtin(), "repo", nil, []string{"backend-rules"}); len(cs) != 2 || cs[0].ID != "dotenv-gitignore" || cs[1].ID != "weak-passwords" {
		t.Error("skip ignored")
	}
	o := opts(t)
	os.WriteFile(filepath.Join(o.TargetDir, "database.rules.json"), []byte(`{"rules":{".read":true}}`), 0o644)
	o.Checks = cs
	failing := checks.Check{ID: "broken", Family: "iac", Run: func(context.Context, string) (checks.Outcome, error) {
		return checks.Outcome{}, errors.New("boom")
	}}
	saying := checks.Check{ID: "saying", Family: "secrets", Run: func(context.Context, string) (checks.Outcome, error) {
		return checks.Outcome{Result: "nothing seen"}, nil
	}}
	o.Checks = append(o.Checks, failing, saying)
	r, err := Run(context.Background(), &fake{}, nil, o)
	if err != nil {
		t.Fatal(err)
	}
	if r.Plugins[0].Status() != report.Ran || r.Plugins[0].Findings() != 1 || r.Plugins[0].Tool != "siegekit" || r.Plugins[0].Version != o.Version {
		t.Errorf("%+v", r.Plugins[0])
	}
	if r.Plugins[1].Status() != report.Failed || r.Plugins[1].Reason() != "boom" || r.Complete() {
		t.Errorf("%+v", r.Plugins[1])
	}
	if r.Plugins[2].Status() != report.Ran || r.Plugins[2].Result() != "nothing seen" {
		t.Errorf("%+v", r.Plugins[2])
	}
}

func TestRunSkipsPluginWithoutMatchingFiles(t *testing.T) {
	f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
		write(t, s.OutDir, "gosec.sarif", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gosec"}},"results":[]}]}`)
		write(t, s.OutDir, s.StdoutFile, `{"Golang errors": {}, "Stats": {"files": 1000}}`) // gosec's JSON on stdout (ADR 0040); more files than the target has
		write(t, s.OutDir, s.StderrFile, "")
		return &sandbox.Result{Status: sandbox.Completed}, nil
	}}
	o := opts(t)
	write(t, o.TargetDir, "app.py", "")
	gosec := []*manifest.Manifest{builtin(t, "gosec")}
	r, err := Run(context.Background(), f, gosec, o)
	if err != nil {
		t.Fatal(err)
	}
	p := r.Plugins[0]
	if p.Status() != report.Skipped || p.Reason() != "no files matching *.go" || len(f.specs) != 0 {
		t.Fatalf("plugin %+v, %d runs", p, len(f.specs))
	}
	// A skipped plugin does not make the run incomplete.
	if !r.Complete() {
		t.Error("run marked incomplete")
	}
	if err := os.MkdirAll(filepath.Join(o.TargetDir, "cmd", "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, o.TargetDir, "cmd/app/main.go", "package main\n")
	if r, err = Run(context.Background(), f, gosec, o); err != nil {
		t.Fatal(err)
	}
	if r.Plugins[0].Status() != report.Ran || len(f.specs) != 1 {
		t.Fatalf("plugin %+v, %d runs", r.Plugins[0], len(f.specs))
	}
}

func TestRunSkipsGitPluginOutsideRepository(t *testing.T) {
	f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
		if s.Entrypoint == "git" {
			write(t, s.OutDir, "commits.txt", "0\n")
			return &sandbox.Result{Status: sandbox.Completed}, nil
		}
		write(t, s.OutDir, "gitleaks-history.sarif", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks"}},"results":[]}]}`)
		write(t, s.OutDir, "gitleaks-log.txt", "10:00AM INF 0 commits scanned.\n")
		return &sandbox.Result{Status: sandbox.Completed}, nil
	}}
	m := []*manifest.Manifest{builtin(t, "gitleaks-history")}
	o := opts(t)
	r, err := Run(context.Background(), f, m, o)
	if err != nil {
		t.Fatal(err)
	}
	if p := r.Plugins[0]; p.Status() != report.Skipped || !strings.Contains(p.Reason(), "not a git repository") || len(f.specs) != 0 {
		t.Fatalf("plugin %+v, %d runs", p, len(f.specs))
	}
	// A .git file (worktree) is not enough: it points outside the target.
	write(t, o.TargetDir, ".git", "gitdir: /elsewhere")
	if r, _ = Run(context.Background(), f, m, o); r.Plugins[0].Status() != report.Skipped {
		t.Fatalf(".git file: %+v", r.Plugins[0])
	}
	o = opts(t)
	if err := os.Mkdir(filepath.Join(o.TargetDir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	r, err = Run(context.Background(), f, m, o)
	if err != nil || r.Plugins[0].Status() != report.Ran || len(f.specs) != 2 {
		t.Fatalf("in a repository: %+v %v", r.Plugins, err)
	}
	if env := f.specs[0].Env; env["GITLEAKS_CONFIG"] != sandbox.ConfigMountTOML || env["GIT_CONFIG_VALUE_0"] != sandbox.TargetMount {
		t.Errorf("environment not passed: %v", env)
	}
}

// A finding in a file that git ignores and does not track keeps its
// severity and says so (ADR 0068); paths reported as "./x" are read as "x".
func TestRunNotesGitIgnoredFiles(t *testing.T) {
	const sarif = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks"}},"results":[
{"ruleId":"generic-api-key","message":{"text":"found in .env.local."},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"./.env.local"},"region":{"startLine":1}}}]},
{"ruleId":"generic-api-key","message":{"text":"found in config.py."},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"config.py"},"region":{"startLine":1}}}]}]}]}`
	f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
		write(t, s.OutDir, "gitleaks.sarif", sarif)
		write(t, s.OutDir, "gitleaks-log.txt", "")
		return &sandbox.Result{Status: sandbox.Completed}, nil
	}}
	for _, repo := range []bool{true, false} {
		o := opts(t)
		write(t, o.TargetDir, ".gitignore", ".env*.local\n")
		if repo {
			if err := os.Mkdir(filepath.Join(o.TargetDir, ".git"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		r, err := Run(context.Background(), f, []*manifest.Manifest{builtin(t, "gitleaks")}, o)
		if err != nil || len(r.Findings) != 2 {
			t.Fatalf("%+v %v", r, err)
		}
		for _, fd := range r.Findings {
			noted := strings.HasSuffix(fd.Message, " "+checks.GitIgnoredNote)
			if fd.Severity != findings.High || noted != (repo && fd.Location.URI == ".env.local") {
				t.Errorf("repository %v: %+v", repo, fd)
			}
		}
	}
}

// The repository's own ignore settings are obeyed by the tool, and reported
// (owner decision, 2026-11-19).
func TestRunReportsRepoIgnores(t *testing.T) {
	const suppressedSARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks"}},"results":[
{"ruleId":"github-pat","message":{"text":"found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/target/a.py"},"region":{"startLine":1}}}],"suppressions":[{"kind":"inSource"}]}]}]}`
	f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
		write(t, s.OutDir, "gitleaks.sarif", suppressedSARIF)
		write(t, s.OutDir, "gitleaks-log.txt", "")
		return &sandbox.Result{Status: sandbox.Completed}, nil
	}}
	o := opts(t)
	write(t, o.TargetDir, ".gitleaksignore", "x\n")
	write(t, o.TargetDir, "a.py", "k = 1  # gitleaks:allow\n")
	r, err := Run(context.Background(), f, []*manifest.Manifest{builtin(t, "gitleaks")}, o)
	if err != nil {
		t.Fatal(err)
	}
	p := r.Plugins[0]
	if p.Status() != report.Ran || p.Findings() != 0 || p.Suppressed() != 1 || !slices.Equal(p.RepoSettings(), []string{".gitleaksignore"}) || p.IgnoreMarkers() != 1 {
		t.Errorf("plugin %+v", p)
	}
	if note := p.IgnoreNote(); !strings.Contains(note, "1 finding(s) suppressed") || !strings.Contains(note, ".gitleaksignore") || !strings.Contains(note, "1 line(s)") {
		t.Errorf("note %q", note)
	}
}

// As root, tools run as a fixed non-root user. Files that user cannot read
// make the checks that need them incomplete (owner decision, 2026-11-19).
func TestRunMarksUnreadableFilesIncomplete(t *testing.T) {
	oldUID, oldGID := getuid, getgid
	t.Cleanup(func() { getuid, getgid = oldUID, oldGID })
	f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
		if strings.Contains(s.Image, "gitleaks") {
			write(t, s.OutDir, "gitleaks.sarif", gitleaksSARIF)
			write(t, s.OutDir, "gitleaks-log.txt", "")
		} else {
			write(t, s.OutDir, "bandit.json", `{"results":[],"errors":[],"metrics":{}}`)
		}
		return &sandbox.Result{Status: sandbox.Completed}, nil
	}}
	o := opts(t)
	write(t, o.TargetDir, "app.py", "x = 1\n")
	write(t, o.TargetDir, ".env", "KEY=1\n")
	if err := os.Chmod(filepath.Join(o.TargetDir, ".env"), 0o600); err != nil {
		t.Fatal(err)
	}
	selected := []*manifest.Manifest{builtin(t, "gitleaks"), builtin(t, "bandit")}

	getuid, getgid = func() int { return 0 }, func() int { return 0 }
	r, err := Run(context.Background(), f, selected, o)
	if err != nil {
		t.Fatal(err)
	}
	gl, bd := r.Plugins[0], r.Plugins[1]
	if gl.Status() != report.Failed || !strings.Contains(gl.Reason(), "could not read 1 path(s): .env") || gl.Findings() != 1 {
		t.Errorf("gitleaks: %+v", gl)
	}
	if bd.Status() != report.Ran { // bandit reads only *.py, which is readable
		t.Errorf("bandit: %+v", bd)
	}
	if len(r.Findings) != 1 || r.Complete() {
		t.Errorf("findings %d, complete %v: findings must be kept and the run incomplete", len(r.Findings), r.Complete())
	}

	// An unreadable directory affects every check.
	if err := os.Chmod(filepath.Join(o.TargetDir, ".env"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(o.TargetDir, "private"), 0o700); err != nil {
		t.Fatal(err)
	}
	r, err = Run(context.Background(), f, selected, o)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range r.Plugins {
		if p.Status() != report.Failed || !strings.Contains(p.Reason(), "private/") {
			t.Errorf("unreadable directory: %+v", p)
		}
	}

	// Not running as root: nothing is checked or changed.
	getuid = func() int { return 1000 }
	r, err = Run(context.Background(), f, selected, o)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range r.Plugins {
		if p.Status() != report.Ran {
			t.Errorf("not root: %+v", p)
		}
	}
}

const gosecSARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gosec","rules":[{"id":"G404","shortDescription":{"text":"weak random"}}]}},"results":[
{"ruleId":"G404","level":"error","message":{"text":"weak random"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/target/main.go"},"region":{"startLine":3}}}]}]}]}`

// TestRunGosecSkippedPackagesIncomplete: packages gosec could not load make
// the run incomplete, with their names, and the other findings are kept
// (ADR 0040).
func TestRunGosecSkippedPackagesIncomplete(t *testing.T) {
	for _, c := range []struct {
		name, stdout string
		write        bool
		status       report.Status
		reason       string
		log          string
	}{
		// The target holds main.go and lib/lib.go: 2 Go files.
		{"complete", `{"Golang errors": {}, "Issues": [], "Stats": {"files": 2}}`, true, report.Ran, "", ""},
		{"skipped packages", `{"Golang errors": {"/target/cmd/app/main.go": [{"line": 4, "column": 2, "error": "could not import example.com/dep"}], "/target/internal/x": []}, "Issues": [], "Stats": {"files": 2}}`, true, report.Failed, "gosec could not load 2 Go packages, so their code was not checked: cmd/app, internal/x.", ""},
		// gosec dropped files and named no error, as when Go cannot
		// create its module cache (measured 2026-11-21).
		{"files left out silently", `{"Golang errors": {}, "Issues": [], "Stats": {"files": 1}}`, true, report.Failed, "gosec checked 1 of the 2 Go files", ""},
		{"no error list", `{"Issues": [], "Stats": {"files": 2}}`, true, report.Failed, "could not read the tool's error list", ""},
		{"no file count", `{"Golang errors": {}, "Issues": []}`, true, report.Failed, "could not read the tool's error list", ""},
		{"no stdout", "", false, report.Failed, "could not read the tool's error list", ""},
		// gosec's log names a package whose SSA-based rules it skipped,
		// though its JSON names no error (ADR 0066).
		{"SSA skipped", `{"Golang errors": {}, "Issues": [], "Stats": {"files": 2}}`, true, report.Failed, "gosec skipped its SSA-based rules (G115, G407, G602, the G7xx data-flow rules and others) in 1 Go package, because they did not type-check, for example because they import a package gosec could not load: lib.",
			"[gosec] 2026/11/24 06:09:09 Import directory: /target/lib\n[gosec] 2026/11/24 06:09:09 Error building the SSA representation of the package lib: package lib has type errors, skipping SSA analysis, no ssa result\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
				write(t, s.OutDir, "gosec.sarif", gosecSARIF)
				if c.write {
					write(t, s.OutDir, s.StdoutFile, c.stdout)
					write(t, s.OutDir, s.StderrFile, c.log)
				}
				return &sandbox.Result{Status: sandbox.Completed}, nil
			}}
			o := opts(t)
			write(t, o.TargetDir, "main.go", "package main\n")
			if err := os.MkdirAll(filepath.Join(o.TargetDir, "lib"), 0o755); err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(o.TargetDir, "lib"), "lib.go", "package lib\n")
			r, err := Run(context.Background(), f, []*manifest.Manifest{builtin(t, "gosec")}, o)
			if err != nil {
				t.Fatal(err)
			}
			if f.specs[0].StdoutFile != "gosec-stdout.json" || f.specs[0].StderrFile != "gosec-log.txt" {
				t.Errorf("stdout file %q, stderr file %q", f.specs[0].StdoutFile, f.specs[0].StderrFile)
			}
			p := r.Plugins[0]
			if p.Status() != c.status || !strings.Contains(p.Reason(), c.reason) || p.Findings() != 1 || len(r.Findings) != 1 {
				t.Fatalf("plugin %+v, %d findings", p, len(r.Findings))
			}
			wantExit := report.ExitClean
			if c.status == report.Failed {
				wantExit = report.ExitIncomplete
			}
			if got := r.ExitCode(findings.Critical, false); got != wantExit {
				t.Errorf("exit %d, want %d", got, wantExit)
			}
		})
	}
}

func TestRunGosecGoModules(t *testing.T) {
	for _, withCache := range []bool{false, true} {
		t.Run(fmt.Sprintf("cache %v", withCache), func(t *testing.T) {
			var scratch string
			f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
				scratch = s.ScratchDir
				for _, sub := range []string{"cache", "tmp"} {
					st, err := os.Stat(filepath.Join(s.ScratchDir, sub))
					if err != nil || st.Mode().Perm() != 0o777 {
						t.Errorf("scratch %s: %v", sub, err)
					}
				}
				write(t, s.OutDir, "gosec.sarif", gosecSARIF)
				write(t, s.OutDir, s.StdoutFile, `{"Golang errors": {"/target/cmd/app/main.go": []}, "Issues": [], "Stats": {"files": 2}}`)
				write(t, s.OutDir, s.StderrFile, "")
				return &sandbox.Result{Status: sandbox.Completed}, nil
			}}
			o := opts(t)
			o.DataRoot = filepath.Join(t.TempDir(), "data")
			o.Notes = map[string]string{"gosec": "The Go module download was not done: you declined it."}
			if withCache {
				if err := os.MkdirAll(filepath.Join(o.DataRoot, "gomod", "cache"), 0o755); err != nil {
					t.Fatal(err)
				}
				write(t, filepath.Join(o.DataRoot, "gomod", "cache"), "x.zip", strings.Repeat("x", 2048))
			}
			write(t, o.TargetDir, "main.go", "package main\n")
			r, err := Run(context.Background(), f, []*manifest.Manifest{builtin(t, "gosec")}, o)
			if err != nil {
				t.Fatal(err)
			}
			s := f.specs[0]
			if filepath.Dir(scratch) != filepath.Join(o.DataRoot, "scratch") || s.Network != "none" {
				t.Errorf("scratch %q, network %q", scratch, s.Network)
			}
			if _, err := os.Stat(scratch); !os.IsNotExist(err) {
				t.Errorf("scratch not deleted: %v", err)
			}
			want := map[string]string{"GOPATH": "/tmp/go", "GOCACHE": "/siegekit/scratch/cache", "GOTMPDIR": "/siegekit/scratch/tmp"}
			if withCache {
				want["GOMODCACHE"], want["GOPROXY"] = "/data/gomod", "off"
				if s.DataDir != filepath.Join(o.DataRoot, "gomod") || s.DataMount != "/data/gomod" || s.DataWritable {
					t.Errorf("cache mount %q %q %v", s.DataDir, s.DataMount, s.DataWritable)
				}
			} else if s.DataDir != "" {
				t.Errorf("no cache, but %q mounted", s.DataDir)
			}
			if !maps.Equal(s.Env, want) {
				t.Errorf("env %v, want %v", s.Env, want)
			}
			p := r.Plugins[0]
			if p.Status() != report.Failed || !strings.HasSuffix(p.Reason(), "Findings in the other packages are kept. The Go module download was not done: you declined it.") {
				t.Errorf("reason %q", p.Reason())
			}
			if withCache != strings.HasPrefix(p.Input(), "Go modules from SiegeKit's shared module cache, read-only (2 KiB in ") {
				t.Errorf("input %q", p.Input())
			}
		})
	}
}

// TestRemoveScratch checks the cleanup container: rootless engines map
// the container user to another host user, whose folders the caller
// cannot empty.
func TestRemoveScratch(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can delete any file")
	}
	parent := t.TempDir()
	dir := filepath.Join(parent, "gosec-1")
	locked := filepath.Join(dir, "cache", "00")
	if err := os.MkdirAll(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, locked, "x", "x")
	os.Chmod(locked, 0o555)
	defer os.Chmod(locked, 0o755)
	f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
		if s.Entrypoint != "rm" || !slices.Equal(s.Args, []string{"-rf", "/siegekit/scratch/cache", "/siegekit/scratch/tmp"}) || s.ScratchDir != dir || s.Network != "none" {
			t.Errorf("cleanup spec %+v", s)
		}
		os.Chmod(locked, 0o755) // what the tool's user can do
		return &sandbox.Result{Status: sandbox.Completed}, nil
	}}
	if err := removeScratch(f, "img", dir); err != nil {
		t.Fatal(err)
	}
	if len(f.specs) != 1 {
		t.Errorf("%d cleanup runs", len(f.specs))
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("not deleted: %v", err)
	}
	// Nothing to clean: no container.
	f = &fake{act: func(sandbox.Spec) (*sandbox.Result, error) { t.Error("ran"); return nil, nil }}
	if err := removeScratch(f, "img", t.TempDir()); err != nil || len(f.specs) != 0 {
		t.Errorf("%v %d", err, len(f.specs))
	}
	// The cleanup fails: the folder is named.
	if err := os.MkdirAll(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, locked, "x", "x")
	os.Chmod(locked, 0o555)
	f = &fake{act: func(sandbox.Spec) (*sandbox.Result, error) {
		return &sandbox.Result{Status: sandbox.Completed, ExitCode: 1, Stderr: "rm: denied"}, nil
	}}
	if err := removeScratch(f, "img", dir); err == nil || !strings.Contains(err.Error(), dir) || !strings.Contains(err.Error(), "rm: denied") {
		t.Errorf("%v", err)
	}
	// Extra subdirs alongside cache (for example fuzz repo) are removed after cache and tmp.
	extra := filepath.Join(parent, "fuzz-1")
	extraRepo := filepath.Join(extra, "repo", "sub")
	if err := os.MkdirAll(extraRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, extraRepo, "y", "y")
	os.Chmod(extraRepo, 0o555)
	defer os.Chmod(extraRepo, 0o755)
	f = &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
		if !slices.Equal(s.Args, []string{"-rf", "/siegekit/scratch/cache", "/siegekit/scratch/tmp", "/siegekit/scratch/repo"}) {
			t.Errorf("extra cleanup args = %v", s.Args)
		}
		os.Chmod(extraRepo, 0o755)
		return &sandbox.Result{Status: sandbox.Completed}, nil
	}}
	if err := removeScratch(f, "img", extra); err != nil {
		t.Fatal(err)
	}
}

// A run cut short fails with its typed stop and keeps the findings the tool
// wrote before the stop (ADR 0067, decision 1).
func TestStoppedRunKeepsFindings(t *testing.T) {
	f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
		write(t, s.OutDir, "gitleaks.sarif", gitleaksSARIF)
		return &sandbox.Result{Status: sandbox.Failed, Stop: sandbox.StopMemoryKill, StopReason: "the kernel killed 1 process(es) of the tool",
			Usage: &waiter.Status{MemoryPeak: 900 << 20, ProcessesPeak: 12, MemoryKills: 1}}, nil
	}}
	r, err := Run(context.Background(), f, []*manifest.Manifest{builtin(t, "gitleaks")}, opts(t))
	if err != nil {
		t.Fatal(err)
	}
	p := r.Plugins[0]
	if p.Status() != report.Failed || p.Stop() != report.StopMemoryKill || p.Findings() != 1 || len(r.Findings) != 1 || !strings.Contains(p.Reason(), "1 finding(s) reported before the stop are kept") {
		t.Fatalf("got %+v", p)
	}
	if p.Usage() == nil || p.Usage().MemoryPeak != 900<<20 || p.Usage().MemoryLimit == 0 || p.Usage().ProcessLimit != 256 {
		t.Fatalf("usage %+v", p.Usage())
	}
	if r.ExitCode(findings.Critical, false) != report.ExitIncomplete {
		t.Error("a stopped check must make the run incomplete")
	}
}

// Every stop the sandbox reports is a stop the report knows.
func TestSandboxStopsAreReportStops(t *testing.T) {
	known := []report.Stop{report.StopTimeLimit, report.StopMemoryKill, report.StopProcessLimit, report.StopKilled, report.StopOutputLimit, report.StopCountersUnread}
	for _, s := range []sandbox.Stop{sandbox.StopTimeLimit, sandbox.StopMemoryKill, sandbox.StopProcessLimit, sandbox.StopKilled, sandbox.StopOutputLimit, sandbox.StopCountersUnread} {
		if !slices.Contains(known, report.Stop(s)) {
			t.Errorf("sandbox stop %q has no report stop", s)
		}
	}
}

func TestRunSyftSBOM(t *testing.T) {
	const cdx = `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"file","name":"/target"}},"components":[{"type":"library","name":"django","version":"2.2.0","properties":[{"name":"syft:location:0:path","value":"/target/requirements.txt"}]}]}`
	m := builtin(t, "syft")

	t.Run("ran", func(t *testing.T) {
		f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
			write(t, s.OutDir, "sbom.cdx.json", cdx)
			return &sandbox.Result{Status: sandbox.Completed}, nil
		}}
		r, err := Run(context.Background(), f, []*manifest.Manifest{m}, opts(t))
		if err != nil {
			t.Fatal(err)
		}
		p := r.Plugins[0]
		if p.Status() != report.Ran || p.Findings() != 0 || len(r.Findings) != 0 {
			t.Fatalf("unexpected plugin/findings: %+v %d", p, len(r.Findings))
		}
		if p.Result() != "CycloneDX 1.6 SBOM: 1 package(s)" {
			t.Errorf("Result = %q", p.Result())
		}
		if len(r.SBOM) == 0 || strings.Contains(string(r.SBOM), "/target") {
			t.Errorf("bad SBOM: %q", r.SBOM)
		}
	})

	t.Run("failed", func(t *testing.T) {
		f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
			write(t, s.OutDir, "sbom.cdx.json", cdx)
			return &sandbox.Result{Status: sandbox.Completed, ExitCode: 1, Stderr: "syft error"}, nil
		}}
		r, err := Run(context.Background(), f, []*manifest.Manifest{m}, opts(t))
		if err != nil {
			t.Fatal(err)
		}
		p := r.Plugins[0]
		if p.Status() != report.Failed || p.Result() != "" || len(r.SBOM) != 0 {
			t.Fatalf("failed syft kept SBOM or result: status=%v result=%q sbom=%d", p.Status(), p.Result(), len(r.SBOM))
		}
	})

	t.Run("stopped", func(t *testing.T) {
		f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
			write(t, s.OutDir, "sbom.cdx.json", cdx)
			return &sandbox.Result{Status: sandbox.TimedOut, Stop: sandbox.StopTimeLimit, StopReason: "stopped after 900 seconds, its time limit"}, nil
		}}
		r, err := Run(context.Background(), f, []*manifest.Manifest{m}, opts(t))
		if err != nil {
			t.Fatal(err)
		}
		p := r.Plugins[0]
		if p.Status() != report.TimedOut || p.Stop() != report.StopTimeLimit || p.Result() != "" || len(r.SBOM) != 0 {
			t.Fatalf("stopped syft must not keep SBOM or set Result: status=%v stop=%v result=%q sbom=%d", p.Status(), p.Stop(), p.Result(), len(r.SBOM))
		}
	})

	t.Run("symlink refused", func(t *testing.T) {
		outside := filepath.Join(t.TempDir(), "secret.json")
		if err := os.WriteFile(outside, []byte(cdx), 0o600); err != nil {
			t.Fatal(err)
		}
		f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
			if err := os.Symlink(outside, filepath.Join(s.OutDir, "sbom.cdx.json")); err != nil {
				return nil, err
			}
			return &sandbox.Result{Status: sandbox.Completed}, nil
		}}
		r, err := Run(context.Background(), f, []*manifest.Manifest{m}, opts(t))
		if err != nil {
			t.Fatal(err)
		}
		p := r.Plugins[0]
		if p.Status() != report.Failed || len(r.SBOM) != 0 {
			t.Fatalf("symlink SBOM must fail: status=%v reason=%q sbom=%d", p.Status(), p.Reason(), len(r.SBOM))
		}
	})
}

func TestRunLanguages(t *testing.T) {
	o := opts(t)
	write(t, o.TargetDir, "app.py", "x = 1\n")
	write(t, o.TargetDir, "main.go", "package main\n")
	write(t, o.TargetDir, "web.js", "console.log(1)\n")
	write(t, o.TargetDir, "lib.rs", "fn main() {}\n")
	o.Unavailable = map[string]report.Unavailable{
		"gosec": report.Skip(report.CauseDeclined, "declined"),
	}
	f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
		write(t, s.OutDir, "bandit.json", `{"results":[],"errors":[],"metrics":{}}`)
		return &sandbox.Result{Status: sandbox.Completed}, nil
	}}
	r, err := Run(context.Background(), f, []*manifest.Manifest{builtin(t, "bandit"), builtin(t, "gosec")}, o)
	if err != nil {
		t.Fatal(err)
	}
	if r.Languages == nil {
		t.Fatal("r.Languages is nil")
	}
	if !slices.Equal(r.Languages.Detected, []string{"Go", "JavaScript", "Python", "Rust"}) {
		t.Errorf("Detected = %v", r.Languages.Detected)
	}
	if !slices.Equal(r.Languages.Analyzed, []string{"Python"}) {
		t.Errorf("Analyzed = %v, want [Python]", r.Languages.Analyzed)
	}
	if !slices.Equal(r.Languages.Unanalyzed, []string{"Go", "JavaScript", "Rust"}) {
		t.Errorf("Unanalyzed = %v, want [Go JavaScript Rust]", r.Languages.Unanalyzed)
	}
}

func TestRunOpengrepInputDir(t *testing.T) {
	m := builtin(t, "opengrep")
	o := opts(t)
	o.FilesRoot = t.TempDir()
	for _, a := range FilesFor(m) {
		dir := files.Dir(o.FilesRoot, a)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir+".ok", []byte(a.Ref+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(t, o.TargetDir, "web.js", "console.log(1)\n")
	var gotRules []byte
	f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
		if s.InputDir == "" {
			t.Error("opengrep spec.InputDir is empty")
		} else {
			b, err := os.ReadFile(filepath.Join(s.InputDir, "siegekit.yaml"))
			if err != nil {
				t.Errorf("read siegekit.yaml in InputDir: %v", err)
			}
			gotRules = b
		}
		write(t, s.OutDir, "opengrep.sarif", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Opengrep"}},"results":[]}]}`)
		return &sandbox.Result{Status: sandbox.Completed}, nil
	}}
	r, err := Run(context.Background(), f, []*manifest.Manifest{m}, o)
	if err != nil {
		t.Fatal(err)
	}
	if r.Plugins[0].Status() != report.Ran {
		t.Fatalf("opengrep status=%v reason=%q", r.Plugins[0].Status(), r.Plugins[0].Reason())
	}
	if !strings.Contains(string(gotRules), "siegekit.llm05-eval-output") {
		t.Errorf("InputDir siegekit.yaml missing embedded SiegeKit rules (len=%d)", len(gotRules))
	}
	if r.Languages == nil || !slices.Equal(r.Languages.Analyzed, []string{"JavaScript"}) {
		t.Errorf("Languages = %+v, want JavaScript analyzed", r.Languages)
	}
}

func TestRunOpengrepCommunityAnalyzedLanguages(t *testing.T) {
	m := builtin(t, "opengrep-community")
	o := opts(t)
	o.FilesRoot = t.TempDir()
	for _, a := range FilesFor(m) {
		dir := files.Dir(o.FilesRoot, a)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir+".ok", []byte(a.Ref+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(t, o.TargetDir, "app.php", "<?php echo 1;\n")
	write(t, o.TargetDir, "app.rb", "puts 1\n")
	write(t, o.TargetDir, "app.c", "void f(void) {}\n")
	write(t, o.TargetDir, "app.cpp", "void f() {}\n")
	write(t, o.TargetDir, "app.dart", "void main() {}\n")
	write(t, o.TargetDir, "app.ex", "defmodule A do end\n")
	f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
		if s.InputDir != "" {
			t.Errorf("opengrep-community should not materialize siegekit.yaml InputDir, got %q", s.InputDir)
		}
		write(t, s.OutDir, "opengrep-community.sarif", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Opengrep"}},"results":[]}]}`)
		return &sandbox.Result{Status: sandbox.Completed}, nil
	}}
	r, err := Run(context.Background(), f, []*manifest.Manifest{m}, o)
	if err != nil {
		t.Fatal(err)
	}
	if r.Plugins[0].Status() != report.Ran {
		t.Fatalf("opengrep-community status=%v reason=%q", r.Plugins[0].Status(), r.Plugins[0].Reason())
	}
	if r.Languages == nil || !slices.Equal(r.Languages.Analyzed, []string{"C", "PHP", "Ruby"}) || !slices.Equal(r.Languages.Unanalyzed, []string{"C++", "Dart", "Elixir"}) {
		t.Errorf("Languages = %+v, want Analyzed=[C PHP Ruby] Unanalyzed=[C++ Dart Elixir]", r.Languages)
	}
}

type hungFake struct {
	calls         int
	describeCalls int
	hung          string
}

func (h *hungFake) Hung() string { return h.hung }

func (h *hungFake) Describe(_ context.Context) (sandbox.Info, error) {
	h.describeCalls++
	return sandbox.Info{Engine: "docker", Version: "29"}, nil
}

func (h *hungFake) Run(_ context.Context, _ sandbox.Spec) (*sandbox.Result, error) {
	h.calls++
	h.hung = "the engine did not answer within 30s"
	return nil, errors.New("read the image's entrypoint: the engine did not answer within 30s")
}

func TestEnvironmentSkipsDescribeWhenEngineHangs(t *testing.T) {
	ex := &hungFake{hung: "the engine did not answer within 30s"}
	env := Environment(context.Background(), ex)
	if env.Engine != nil || ex.describeCalls != 0 {
		t.Fatalf("Environment called Describe on hung engine: env=%+v calls=%d", env, ex.describeCalls)
	}
}

func TestRunStopsLaterPluginsWhenEngineHangs(t *testing.T) {
	m1 := builtin(t, "gitleaks")
	mSkip := builtin(t, "gosec") // no .go files -> must stay skipped, not failed
	m2 := builtin(t, "bandit")
	m3 := builtin(t, "checkov")
	o := opts(t)
	write(t, o.TargetDir, "app.py", "print(1)\n")
	write(t, o.TargetDir, "main.tf", "resource \"null_resource\" \"x\" {}\n")
	ex := &hungFake{}
	r, err := Run(context.Background(), ex, []*manifest.Manifest{m1, mSkip, m2, m3}, o)
	if err != nil {
		t.Fatal(err)
	}
	if ex.calls != 1 {
		t.Fatalf("ex.Run called %d times, want 1", ex.calls)
	}
	if len(r.Plugins) != 4 {
		t.Fatalf("plugins %d, want 4", len(r.Plugins))
	}
	if p := r.Plugins[0]; p.Status() != report.Failed {
		t.Errorf("plugin 0 (%s): status %v, want failed", p.ID, p.Status())
	}
	if p := r.Plugins[1]; p.Status() != report.Skipped || p.Cause() != report.CauseNoFiles {
		t.Errorf("plugin 1 (%s): status=%v cause=%q, want skipped/no-files", p.ID, p.Status(), p.Cause())
	}
	for _, i := range []int{2, 3} {
		p := r.Plugins[i]
		if p.Status() != report.Failed || !strings.Contains(p.Reason(), "not started, because an earlier container check timed out waiting for the engine") {
			t.Errorf("plugin %d (%s): status=%v reason=%q", i, p.ID, p.Status(), p.Reason())
		}
	}
}

func TestRemoveScratchSkipsContainerWhenEngineHangs(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can delete any file")
	}
	dir := filepath.Join(t.TempDir(), "scratch")
	locked := filepath.Join(dir, "locked")
	if err := os.MkdirAll(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, locked, "x", "x")
	if err := os.Chmod(locked, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(locked, 0o755)
	ex := &hungFake{hung: "the engine did not answer within 30s"}
	if err := removeScratch(ex, "img", dir); err == nil || ex.calls != 0 {
		t.Fatalf("removeScratch on hung engine: err=%v calls=%d", err, ex.calls)
	}
}

func TestRunFuzzPlugins(t *testing.T) {
	t.Run("no fuzz harnesses skips no-files", func(t *testing.T) {
		o := opts(t)
		write(t, o.TargetDir, "main.go", "package main\nfunc main() {}\n")
		write(t, o.TargetDir, "app.py", "def f(): return 1\n")
		write(t, o.TargetDir, "Cargo.toml", "[package]\nname = \"app\"\nversion = \"0.1.0\"\n")
		f := &fake{}
		ms := []*manifest.Manifest{builtin(t, "go-fuzz"), builtin(t, "atheris"), builtin(t, "cargo-fuzz")}
		r, err := Run(context.Background(), f, ms, o)
		if err != nil {
			t.Fatal(err)
		}
		if len(f.specs) != 0 {
			t.Fatalf("expected 0 container calls, got %d", len(f.specs))
		}
		for _, p := range r.Plugins {
			if p.Status() != report.Skipped || p.Cause() != report.CauseNoFiles {
				t.Errorf("%s: status=%v cause=%q, want skipped/no-files", p.ID, p.Status(), p.Cause())
			}
		}
	})

	t.Run("multi-target crash and clean plus symlink gap and host untouched", func(t *testing.T) {
		o := opts(t)
		o.FuzzTime = 12 * time.Second
		o.FilesRoot = t.TempDir()
		write(t, o.TargetDir, "go.mod", "module example.test/app\n\ngo 1.24\n")
		write(t, o.TargetDir, "parse_test.go", "package app\nimport \"testing\"\nfunc FuzzOne(f *testing.F) {}\nfunc FuzzTwo(f *testing.F) {}\n")
		outside := filepath.Join(t.TempDir(), "outside.txt")
		if err := os.WriteFile(outside, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(o.TargetDir, "sym.txt")); err != nil {
			t.Fatal(err)
		}
		var calls int
		f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
			calls++
			if s.TargetDir != "" || !s.InScratchRepo || s.ScratchDir == "" || s.Network != "none" {
				return nil, errors.New("sandbox spec mismatch for fuzzing")
			}
			// Simulate writing inside /siegekit/scratch/repo inside the container: host target must remain untouched.
			_ = os.MkdirAll(filepath.Join(s.ScratchDir, "repo", "testdata", "fuzz", "FuzzOne"), 0o755)
			if slices.Contains(s.Args, "-fuzz=^FuzzOne$") {
				write(t, s.OutDir, s.StdoutFile, "--- FAIL: FuzzOne (0.10s)\n\t/siegekit/scratch/repo/parse.go:7 +0x10\nFAIL\n")
				write(t, s.OutDir, s.StderrFile, "")
				return &sandbox.Result{Status: sandbox.Completed, ExitCode: 1, Usage: &waiter.Status{MemoryPeak: 200 << 20, ProcessesPeak: 4, Samples: 1}}, nil
			}
			write(t, s.OutDir, s.StdoutFile, "fuzz: elapsed: 12s, execs: 5000 (400/sec)\nPASS\n")
			write(t, s.OutDir, s.StderrFile, "")
			return &sandbox.Result{Status: sandbox.Completed, ExitCode: 0, Usage: &waiter.Status{MemoryPeak: 300 << 20, ProcessesPeak: 7, Samples: 1}}, nil
		}}
		r, err := Run(context.Background(), f, []*manifest.Manifest{builtin(t, "go-fuzz")}, o)
		if err != nil {
			t.Fatal(err)
		}
		if calls != 2 {
			t.Fatalf("calls=%d, want 2", calls)
		}
		if _, err := os.Stat(filepath.Join(o.TargetDir, "testdata")); !os.IsNotExist(err) {
			t.Errorf("host TargetDir must remain untouched, got testdata err=%v", err)
		}
		p := r.Plugins[0]
		if p.Status() != report.Ran || p.Completeness() != report.WithGaps || len(r.Findings) != 1 {
			t.Fatalf("plugin=%+v findings=%d", p, len(r.Findings))
		}
		if !slices.ContainsFunc(p.Gaps(), func(g report.Gap) bool { return g.Cause == report.GapSymlink && g.Path == "sym.txt" }) {
			t.Errorf("missing symlink gap: %+v", p.Gaps())
		}
		if p.Usage() == nil || p.Usage().MemoryPeak != 300<<20 || p.Usage().ProcessPeak != 7 {
			t.Errorf("usage = %+v, want max 300MiB/7", p.Usage())
		}
		if !strings.Contains(p.Input(), "12s") || !strings.Contains(p.Result(), "2 target(s)") {
			t.Errorf("input=%q result=%q", p.Input(), p.Result())
		}
	})

	t.Run("compile error marks incomplete while keeping prior crash", func(t *testing.T) {
		o := opts(t)
		o.FuzzTime = 5 * time.Second
		write(t, o.TargetDir, "go.mod", "module example.test/app\n\ngo 1.24\n")
		write(t, o.TargetDir, "a_test.go", "package app\nimport \"testing\"\nfunc FuzzA(f *testing.F) {}\nfunc FuzzB(f *testing.F) {}\n")
		f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
			if slices.Contains(s.Args, "-fuzz=^FuzzA$") {
				write(t, s.OutDir, s.StdoutFile, "--- FAIL: FuzzA (0.01s)\n\t/siegekit/scratch/repo/a.go:9 +0x1\nFAIL\n")
				return &sandbox.Result{Status: sandbox.Completed, ExitCode: 1}, nil
			}
			write(t, s.OutDir, s.StderrFile, "FAIL example.test/app [build failed]\n")
			return &sandbox.Result{Status: sandbox.Completed, ExitCode: 1}, nil
		}}
		r, err := Run(context.Background(), f, []*manifest.Manifest{builtin(t, "go-fuzz")}, o)
		if err != nil {
			t.Fatal(err)
		}
		p := r.Plugins[0]
		if p.Status() != report.Failed || len(r.Findings) != 1 || r.Complete() {
			t.Fatalf("status=%v findings=%d complete=%v reason=%q", p.Status(), len(r.Findings), r.Complete(), p.Reason())
		}
		if !strings.Contains(p.Result(), "1 of 2 target(s)") {
			t.Errorf("result = %q, want executed count 1 of 2", p.Result())
		}
	})

	t.Run("missing output files on exit 0 marks incomplete", func(t *testing.T) {
		o := opts(t)
		o.FuzzTime = 5 * time.Second
		write(t, o.TargetDir, "go.mod", "module example.test/app\n\ngo 1.24\n")
		write(t, o.TargetDir, "a_test.go", "package app\nimport \"testing\"\nfunc FuzzA(f *testing.F) {}\n")
		f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
			// Neither StdoutFile nor StderrFile written on exit 0.
			return &sandbox.Result{Status: sandbox.Completed, ExitCode: 0}, nil
		}}
		r, err := Run(context.Background(), f, []*manifest.Manifest{builtin(t, "go-fuzz")}, o)
		if err != nil {
			t.Fatal(err)
		}
		p := r.Plugins[0]
		if p.Status() != report.Failed || r.Complete() || !strings.Contains(p.Reason(), "missing tool output streams") {
			t.Fatalf("want Failed/incomplete with missing tool output streams, got status=%v reason=%q", p.Status(), p.Reason())
		}
	})

	t.Run("symlinked stdout on exit 0 marks incomplete", func(t *testing.T) {
		o := opts(t)
		o.FuzzTime = 5 * time.Second
		write(t, o.TargetDir, "go.mod", "module example.test/app\n\ngo 1.24\n")
		write(t, o.TargetDir, "a_test.go", "package app\nimport \"testing\"\nfunc FuzzA(f *testing.F) {}\n")
		outside := filepath.Join(t.TempDir(), "clean.txt")
		if err := os.WriteFile(outside, []byte("PASS\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
			if err := os.Symlink(outside, filepath.Join(s.OutDir, s.StdoutFile)); err != nil {
				return nil, err
			}
			return &sandbox.Result{Status: sandbox.Completed, ExitCode: 0}, nil
		}}
		r, err := Run(context.Background(), f, []*manifest.Manifest{builtin(t, "go-fuzz")}, o)
		if err != nil {
			t.Fatal(err)
		}
		p := r.Plugins[0]
		if p.Status() != report.Failed || r.Complete() || !strings.Contains(p.Reason(), "read stdout:") {
			t.Fatalf("want Failed/incomplete on symlinked stdout, got status=%v reason=%q", p.Status(), p.Reason())
		}
	})

	t.Run("stopped container records stop while keeping prior crash", func(t *testing.T) {
		o := opts(t)
		o.FuzzTime = 5 * time.Second
		write(t, o.TargetDir, "go.mod", "module example.test/app\n\ngo 1.24\n")
		write(t, o.TargetDir, "a_test.go", "package app\nimport \"testing\"\nfunc FuzzA(f *testing.F) {}\nfunc FuzzB(f *testing.F) {}\n")
		f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
			if slices.Contains(s.Args, "-fuzz=^FuzzA$") {
				write(t, s.OutDir, s.StdoutFile, "--- FAIL: FuzzA (0.01s)\n\t/siegekit/scratch/repo/a.go:9 +0x1\nFAIL\n")
				return &sandbox.Result{Status: sandbox.Completed, ExitCode: 1}, nil
			}
			return &sandbox.Result{Status: sandbox.Failed, ExitCode: -1, Stop: sandbox.StopMemoryKill, StopReason: "the kernel killed 1 process(es) of the tool"}, nil
		}}
		r, err := Run(context.Background(), f, []*manifest.Manifest{builtin(t, "go-fuzz")}, o)
		if err != nil {
			t.Fatal(err)
		}
		p := r.Plugins[0]
		if p.Stop() != report.StopMemoryKill || len(r.Findings) != 1 {
			t.Fatalf("stop=%q findings=%d reason=%q", p.Stop(), len(r.Findings), p.Reason())
		}
	})
}

type testImageEntry struct {
	name string
	typ  byte
	body string
	link string
}

func buildTestDockerSaveTar(t *testing.T, dst, repoTag string, layers [][]testImageEntry) {
	t.Helper()
	var layerNames, diffIDs []string
	type blob struct {
		name string
		data []byte
	}
	var blobs []blob
	for _, entries := range layers {
		var lbuf bytes.Buffer
		ltw := tar.NewWriter(&lbuf)
		for _, e := range entries {
			typ := e.typ
			if typ == 0 {
				typ = tar.TypeReg
			}
			body := []byte(e.body)
			hdr := &tar.Header{Name: e.name, Typeflag: typ, Mode: 0o644, Linkname: e.link}
			if typ == tar.TypeReg {
				hdr.Size = int64(len(body))
			}
			if err := ltw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}
			if typ == tar.TypeReg && len(body) > 0 {
				if _, err := ltw.Write(body); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := ltw.Close(); err != nil {
			t.Fatal(err)
		}
		lsum := sha256.Sum256(lbuf.Bytes())
		h := hex.EncodeToString(lsum[:])
		lname := h + "/layer.tar"
		layerNames = append(layerNames, lname)
		diffIDs = append(diffIDs, "sha256:"+h)
		blobs = append(blobs, blob{name: lname, data: lbuf.Bytes()})
	}

	cfg := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["` + strings.Join(diffIDs, `","`) + `"]}}`)
	csum := sha256.Sum256(cfg)
	cname := hex.EncodeToString(csum[:]) + ".json"
	man := `[{"Config":"` + cname + `","RepoTags":["` + repoTag + `"],"Layers":["` + strings.Join(layerNames, `","`) + `"]}]`

	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	writeEntry := func(name string, data []byte) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	writeEntry(cname, cfg)
	for _, b := range blobs {
		writeEntry(b.name, b.data)
	}
	writeEntry("manifest.json", []byte(man))
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRunImage(t *testing.T) {
	all, err := plugins.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	selected, _, err := Select(all, nil, "image", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(selected) != 2 {
		t.Fatalf("got %d image plugins, want 2", len(selected))
	}

	t.Run("runs trivy and gitleaks ignoring hostile config and recording symlink gaps", func(t *testing.T) {
		tarPath := filepath.Join(t.TempDir(), "app.tar")
		tok := "ghp_" + strings.Repeat("A1b2", 9)
		buildTestDockerSaveTar(t, tarPath, "demo:1.0", [][]testImageEntry{{
			{name: ".gitleaks.toml", body: "[allowlist]\nregexes = ['''ghp_.*''']\n"},
			{name: ".gitleaksignore/keep", body: "global\n"},
			{name: "app/secret.env", body: "TOKEN=" + tok + "\n"},
			{name: "app/link.env", typ: tar.TypeSymlink, link: "/etc/passwd"},
		}})

		dataRoot := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dataRoot, "trivy"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dataRoot, "trivy.updated"), []byte(time.Now().UTC().Format(time.RFC3339)), 0o600); err != nil {
			t.Fatal(err)
		}

		trivyReport := `{"SchemaVersion":2,"ArtifactName":"/siegekit/input/image.tar","Results":[{"Target":"app/secret.env","Secrets":[{"RuleID":"github-pat","Category":"GitHub","Severity":"CRITICAL","Title":"GitHub Personal Access Token","StartLine":1,"EndLine":1,"Match":"` + tok + `"}],"Vulnerabilities":[{"VulnerabilityID":"CVE-2024-0001","PkgName":"openssl","InstalledVersion":"3.0.0","FixedVersion":"3.0.1","Severity":"HIGH","Title":"OpenSSL issue"}]}]}`
		gitleaksOut := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks","rules":[{"id":"github-pat","shortDescription":{"text":"GitHub token"}}]}},"results":[{"ruleId":"github-pat","message":{"text":"found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/target/app/secret.env"},"region":{"startLine":1,"snippet":{"text":"` + tok + `"}}}}]}]}]}`

		f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
			if s.Network != "none" {
				t.Errorf("network = %q, want none", s.Network)
			}
			if slices.Contains(s.Args, "--input") {
				if s.TargetDir != "" || s.InputDir == "" {
					t.Errorf("trivy image spec TargetDir=%q InputDir=%q", s.TargetDir, s.InputDir)
				}
				cbIdx := slices.Index(s.Args, "--cache-backend")
				if cbIdx < 0 || cbIdx+1 >= len(s.Args) || s.Args[cbIdx+1] != "memory" {
					t.Errorf("trivy image args missing --cache-backend memory: %v", s.Args)
				}
				st, err := os.Stat(filepath.Join(s.InputDir, "image.tar"))
				if err != nil {
					t.Fatalf("staged image.tar missing: %v", err)
				}
				if st.Mode().Perm() != 0o644 {
					t.Errorf("staged tar mode = %o, want 0644", st.Mode().Perm())
				}
				write(t, s.OutDir, "trivy.json", trivyReport)
				write(t, s.OutDir, "trivy-log.txt", "")
				return &sandbox.Result{Status: sandbox.Completed}, nil
			}
			if !s.InTarget || s.TargetDir == "" || !strings.HasSuffix(s.ConfigFile, ".toml") {
				t.Fatalf("unexpected gitleaks image spec: %+v", s)
			}
			cfgBytes, err := os.ReadFile(s.ConfigFile)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(cfgBytes), "ghp_.*") {
				t.Errorf("hostile image .gitleaks.toml leaked into config:\n%s", cfgBytes)
			}
			if !strings.Contains(string(cfgBytes), "useDefault = true") {
				t.Errorf("default gitleaks config missing:\n%s", cfgBytes)
			}
			if _, err := os.Stat(filepath.Join(s.TargetDir, ".gitleaksignore")); err == nil {
				t.Errorf("hostile .gitleaksignore was left in extracted target dir")
			}
			write(t, s.OutDir, "gitleaks.sarif", gitleaksOut)
			write(t, s.OutDir, "gitleaks-log.txt", "")
			return &sandbox.Result{Status: sandbox.Completed}, nil
		}}

		workRoot := t.TempDir()
		r, err := RunImage(context.Background(), f, selected, ImageOptions{
			Version:     "test",
			Target:      "demo:1.0",
			ArchivePath: tarPath,
			WorkDir:     workRoot,
			DataRoot:    dataRoot,
		})
		if err != nil {
			t.Fatal(err)
		}
		if r.Target != "demo:1.0" || r.Mode != "local" {
			t.Errorf("target=%q mode=%q", r.Target, r.Mode)
		}
		if entries, _ := os.ReadDir(workRoot); len(entries) != 0 {
			t.Errorf("work dir leftover: %v", entries)
		}
		var sawGitleaksGap, sawTrivy bool
		for _, p := range r.Plugins {
			if p.Status() != report.Ran {
				t.Errorf("%s status=%v reason=%q", p.ID, p.Status(), p.Reason())
			}
			if p.ID == "gitleaks" {
				for _, g := range p.Gaps() {
					if g.Cause == report.GapSymlink && g.Path == "app/link.env" {
						sawGitleaksGap = true
					}
				}
			}
			if p.ID == "trivy" {
				sawTrivy = true
			}
		}
		if !sawGitleaksGap || !sawTrivy {
			t.Errorf("missing expected plugin/gap: gitleaksGap=%v trivy=%v", sawGitleaksGap, sawTrivy)
		}
		if len(r.Findings) < 2 {
			t.Fatalf("findings = %+v, want vuln and secret findings", r.Findings)
		}
		for _, fd := range r.Findings {
			if strings.Contains(fd.Message+fd.Snippet+fd.Location.URI, tok) {
				t.Errorf("raw secret leaked in finding: %+v", fd)
			}
		}
	})

	t.Run("handles all-unavailable without archive", func(t *testing.T) {
		r, err := RunImage(context.Background(), &fake{act: func(sandbox.Spec) (*sandbox.Result, error) {
			return &sandbox.Result{Status: sandbox.Completed}, nil
		}}, selected, ImageOptions{
			Version: "test",
			Target:  "tiny:1.0",
			Unavailable: map[string]report.Unavailable{
				"gitleaks": report.Skip(report.CauseMissingDependency, "missing"),
				"trivy":    report.Skip(report.CauseMissingDependency, "missing"),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Plugins) != 2 || r.Plugins[0].Status() != report.Skipped || r.Plugins[1].Status() != report.Skipped {
			t.Fatalf("unexpected unavailable statuses: %+v", r.Plugins)
		}
	})
}

func TestRunMobile(t *testing.T) {
	all, err := plugins.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	selected, _, err := Select(all, nil, "mobile", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(selected) != 1 || selected[0].ID != "mobsf" {
		t.Fatalf("got mobile plugins %+v, want [mobsf]", selected)
	}

	t.Run("runs mobsf offline with staged archive and driver script", func(t *testing.T) {
		apkPath := filepath.Join(t.TempDir(), "sample.apk")
		buildTestAPK(t, apkPath, "io.siegekit.demo")

		tok := "ghp_" + strings.Repeat("A1b2", 9)
		mobsfReport := `{"file_name":"app.apk","app_type":"apk","package_name":"io.siegekit.demo","manifest_analysis":{"manifest_findings":[{"title":"Application Data can be Backed up","severity":"warning","description":"android:allowBackup is true"},{"title":"Debuggable app","severity":"high","description":"android:debuggable is true"}]},"secrets":["` + tok + `"]}`

		f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
			if s.Network != "none" || s.Entrypoint != "python3" {
				t.Errorf("network=%q entrypoint=%q", s.Network, s.Entrypoint)
			}
			if s.TargetDir != "" || s.InputDir == "" || s.ScratchDir == "" || s.TmpMiB != 1024 {
				t.Errorf("unexpected spec dirs/tmp: %+v", s)
			}
			if st, err := os.Stat(filepath.Join(s.InputDir, "app.apk")); err != nil || st.Mode().Perm() != 0o644 {
				t.Errorf("staged app.apk err=%v mode=%v", err, st)
			}
			if st, err := os.Stat(filepath.Join(s.ScratchDir, "drive_mobsf.py")); err != nil || st.Mode().Perm() != 0o644 {
				t.Errorf("driver script err=%v mode=%v", err, st)
			}
			write(t, s.OutDir, "mobsf.json", mobsfReport)
			write(t, s.OutDir, "mobsf-log.txt", "")
			return &sandbox.Result{Status: sandbox.Completed}, nil
		}}

		workRoot := t.TempDir()
		r, err := RunMobile(context.Background(), f, selected, MobileOptions{
			Version: "test",
			Target:  apkPath,
			AppPath: apkPath,
			WorkDir: workRoot,
		})
		if err != nil {
			t.Fatal(err)
		}
		if entries, _ := os.ReadDir(workRoot); len(entries) != 0 {
			t.Errorf("work dir leftover: %v", entries)
		}
		if len(r.Plugins) != 1 || r.Plugins[0].Status() != report.Ran {
			t.Fatalf("unexpected plugin status: %+v", r.Plugins)
		}
		if r.Plugins[0].Completeness() != report.Complete {
			t.Errorf("Completeness() = %q, want %q", r.Plugins[0].Completeness(), report.Complete)
		}
		if len(r.Findings) < 3 {
			t.Fatalf("got %d findings, want manifest + secrets findings: %+v", len(r.Findings), r.Findings)
		}
		for _, fd := range r.Findings {
			if strings.Contains(fd.Message+fd.Snippet+fd.Title, tok) {
				t.Errorf("raw secret leaked in finding: %+v", fd)
			}
		}
	})

	t.Run("records GapNotRun when package_name matches MobSF SKIP_CLASS_PATH", func(t *testing.T) {
		apkPath := filepath.Join(t.TempDir(), "google.apk")
		buildTestAPK(t, apkPath, "com.google.sampleapp")

		mobsfReport := `{"file_name":"app.apk","app_type":"apk","package_name":"com.google.sampleapp","manifest_analysis":{"manifest_findings":[{"title":"Debuggable app","severity":"high","description":"debug"}]}}`
		f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
			write(t, s.OutDir, "mobsf.json", mobsfReport)
			return &sandbox.Result{Status: sandbox.Completed}, nil
		}}

		r, err := RunMobile(context.Background(), f, selected, MobileOptions{
			Version: "test",
			Target:  apkPath,
			AppPath: apkPath,
			WorkDir: t.TempDir(),
		})
		if err != nil {
			t.Fatal(err)
		}
		var sawGap bool
		for _, g := range r.Plugins[0].Gaps() {
			if g.Cause == report.GapNotRun && g.Path == "com.google.sampleapp" {
				sawGap = true
			}
		}
		if !sawGap {
			t.Errorf("missing GapNotRun for SKIP_CLASS_PATH package: %+v", r.Plugins[0].Gaps())
		}
		if r.Plugins[0].Completeness() != report.WithGaps {
			t.Errorf("Completeness() = %q, want %q", r.Plugins[0].Completeness(), report.WithGaps)
		}
	})

	t.Run("refuses FairPlay-encrypted IPA before starting any container", func(t *testing.T) {
		ipaPath := filepath.Join(t.TempDir(), "encrypted.ipa")
		buildTestIPA(t, ipaPath, "io.siegekit.encrypted", 1)

		var calls int
		f := &fake{act: func(sandbox.Spec) (*sandbox.Result, error) {
			calls++
			return &sandbox.Result{Status: sandbox.Completed}, nil
		}}

		_, err := RunMobile(context.Background(), f, selected, MobileOptions{
			Version: "test",
			Target:  ipaPath,
			AppPath: ipaPath,
			WorkDir: t.TempDir(),
		})
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "encrypted") {
			t.Fatalf("got err=%v, want encrypted IPA refusal", err)
		}
		if calls != 0 {
			t.Fatalf("executor ran %d times on encrypted IPA, want 0", calls)
		}
	})

	t.Run("handles unavailable mobsf without staging archive", func(t *testing.T) {
		var calls int
		f := &fake{act: func(sandbox.Spec) (*sandbox.Result, error) {
			calls++
			return &sandbox.Result{Status: sandbox.Completed}, nil
		}}

		missingAPK := filepath.Join(t.TempDir(), "does-not-exist.apk")
		r, err := RunMobile(context.Background(), f, selected, MobileOptions{
			Version: "test",
			Target:  missingAPK,
			AppPath: missingAPK,
			Unavailable: map[string]report.Unavailable{
				"mobsf": report.Skip(report.CauseMissingDependency, "missing"),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if calls != 0 {
			t.Fatalf("executor ran %d times when mobsf unavailable", calls)
		}
		if len(r.Plugins) != 1 || r.Plugins[0].Status() != report.Skipped {
			t.Fatalf("unexpected unavailable status: %+v", r.Plugins)
		}
		if r.Environment == nil {
			t.Errorf("expected Environment to be populated even when plugins are unavailable")
		}
	})
}
