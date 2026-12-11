package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/deps"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/report"
)

// TestOpengrepCommunityCommonsClause verifies DoD 1.9 and ADR 0101:
// opengrep-rules is never downloaded without dedicated Commons Clause
// acceptance (even with --yes), and explicit acceptance works interactively
// and via --accept-commons-clause.
func TestOpengrepCommunityCommonsClause(t *testing.T) {
	t.Run("default scan with --yes never selects or downloads opengrep-rules", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		target := t.TempDir()
		if err := os.WriteFile(filepath.Join(target, "app.php"), []byte("<?php echo 1;\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		useExecutor(t, emptySARIF, nil)
		var fetched []string
		prevFetch := deps.FetchFile
		deps.FetchFile = func(ctx context.Context, root string, a manifest.Artifact) error {
			fetched = append(fetched, a.Ref)
			return prevFetch(ctx, root, a)
		}
		var out, errb bytes.Buffer
		reports := filepath.Join(t.TempDir(), "rep")
		if code := run([]string{"scan", "--yes", "--no-save", "--report-dir", reports, target}, &out, &errb); code != exitOK {
			t.Fatalf("exit %d: %s %s", code, out.String(), errb.String())
		}
		for _, ref := range fetched {
			if strings.Contains(ref, "opengrep-rules") {
				t.Fatalf("downloaded opengrep-rules without acceptance: %s", ref)
			}
		}
		if strings.Contains(out.String(), "opengrep-community") {
			t.Errorf("default scan should not include opengrep-community: %s", out.String())
		}
	})

	t.Run("--yes --only opengrep-community without acceptance never downloads and skips not-confirmed", func(t *testing.T) {
		for name, tc := range map[string]struct {
			tty   bool
			input string
		}{
			"non-tty with --yes":      {false, ""},
			"tty typing yes":          {true, "yes\n"},
			"tty pressing enter":      {true, "\n"},
			"tty typing wrong phrase": {true, "accept\n"},
		} {
			t.Run(name, func(t *testing.T) {
				t.Setenv("XDG_DATA_HOME", t.TempDir())
				target := t.TempDir()
				if err := os.WriteFile(filepath.Join(target, "app.php"), []byte("<?php echo 1;\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				useExecutor(t, emptySARIF, nil)
				stdinIsTerminal = func() bool { return tc.tty }
				stdin = strings.NewReader(tc.input)
				deps.FetchFile = func(_ context.Context, _ string, a manifest.Artifact) error {
					t.Fatalf("FetchFile must not be called without Commons Clause acceptance: %s", a.Ref)
					return nil
				}
				var out, errb bytes.Buffer
				reports := filepath.Join(t.TempDir(), "rep")
				code := run([]string{"scan", "--yes", "--only", "opengrep-community", "--no-save", "--report-dir", reports, target}, &out, &errb)
				if code != report.ExitIncomplete {
					t.Fatalf("exit %d, want %d: %s %s", code, report.ExitIncomplete, out.String(), errb.String())
				}
				b, err := os.ReadFile(filepath.Join(reports, "report.json"))
				if err != nil {
					t.Fatal(err)
				}
				var doc struct {
					Plugins []struct {
						ID     string `json:"id"`
						Status string `json:"status"`
						Cause  string `json:"cause"`
					} `json:"plugins"`
				}
				if err := json.Unmarshal(b, &doc); err != nil {
					t.Fatal(err)
				}
				if len(doc.Plugins) != 1 || doc.Plugins[0].ID != "opengrep-community" || doc.Plugins[0].Status != string(report.Skipped) || doc.Plugins[0].Cause != string(report.CauseNotConfirmed) {
					t.Fatalf("plugins = %+v, want opengrep-community skipped not-confirmed", doc.Plugins)
				}
			})
		}
	})

	t.Run("interactive typed acceptance persists 0600 stamp and enables subsequent scans", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_DATA_HOME", xdg)
		target := t.TempDir()
		if err := os.WriteFile(filepath.Join(target, "app.php"), []byte("<?php echo 1;\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		useExecutor(t, emptySARIF, nil)
		stdinIsTerminal = func() bool { return true }
		// First line accepts Commons Clause; second line answers deps.Ask "all".
		stdin = strings.NewReader("accept commons clause\na\n")
		var fetched []string
		prevFetch := deps.FetchFile
		deps.FetchFile = func(ctx context.Context, root string, a manifest.Artifact) error {
			fetched = append(fetched, a.Ref)
			return prevFetch(ctx, root, a)
		}
		var out, errb bytes.Buffer
		reports := filepath.Join(t.TempDir(), "rep1")
		if code := run([]string{"scan", "--only", "opengrep-community", "--report-dir", reports, target}, &out, &errb); code != exitOK {
			t.Fatalf("exit %d: %s %s", code, out.String(), errb.String())
		}
		if !slices.ContainsFunc(fetched, func(r string) bool { return strings.Contains(r, "opengrep-rules") }) {
			t.Fatalf("expected opengrep-rules download after acceptance, fetched=%v", fetched)
		}
		if !strings.Contains(out.String(), "Languages detected: PHP. Code analyzers ran for: PHP.") {
			t.Errorf("expected PHP analyzed after opengrep-community ran: %s", out.String())
		}
		stamp := filepath.Join(xdg, "siegekit", "consents", "opengrep-rules-commons-clause")
		st, err := os.Lstat(stamp)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0o600 {
			t.Fatalf("consent stamp: %v %v", st, err)
		}

		// Subsequent non-TTY default scan (empty --only) picks up opengrep-community from the persisted stamp.
		stdinIsTerminal = func() bool { return false }
		stdin = strings.NewReader("")
		out.Reset()
		errb.Reset()
		reports2 := filepath.Join(t.TempDir(), "rep2")
		if code := run([]string{"scan", "--yes", "--report-dir", reports2, target}, &out, &errb); code != exitOK {
			t.Fatalf("default scan exit %d: %s %s", code, out.String(), errb.String())
		}
		if !strings.Contains(out.String(), "opengrep-community") || !strings.Contains(out.String(), "Code analyzers ran for: PHP.") {
			t.Errorf("default scan did not run opengrep-community from persisted consent: %s", out.String())
		}

		// --only sast --skip bandit,gosec,opengrep must select opengrep-community once accepted (not "no plugins selected").
		out.Reset()
		errb.Reset()
		reports2b := filepath.Join(t.TempDir(), "rep2b")
		if code := run([]string{"scan", "--yes", "--only", "sast", "--skip", "bandit,gosec,opengrep", "--report-dir", reports2b, target}, &out, &errb); code != exitOK {
			t.Fatalf("only-sast-skip-others exit %d: %s %s", code, out.String(), errb.String())
		}
		if !strings.Contains(out.String(), "opengrep-community") || !strings.Contains(out.String(), "Code analyzers ran for: PHP.") {
			t.Errorf("only-sast-skip-others did not run opengrep-community: %s", out.String())
		}

		// --skip opengrep-community still excludes it even after acceptance.
		out.Reset()
		errb.Reset()
		reports3 := filepath.Join(t.TempDir(), "rep3")
		if code := run([]string{"scan", "--yes", "--only", "sast", "--skip", "opengrep-community", "--report-dir", reports3, target}, &out, &errb); code != report.ExitIncomplete {
			t.Fatalf("skip scan exit %d, want %d: %s %s", code, report.ExitIncomplete, out.String(), errb.String())
		}
		if strings.Contains(out.String(), "opengrep-community") {
			t.Errorf("--skip opengrep-community was ignored: %s", out.String())
		}
	})

	t.Run("--accept-commons-clause with --no-save runs without writing stamp", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_DATA_HOME", xdg)
		target := t.TempDir()
		if err := os.WriteFile(filepath.Join(target, "app.c"), []byte("void f(void) {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		useExecutor(t, emptySARIF, nil)
		var fetched []string
		prevFetch := deps.FetchFile
		deps.FetchFile = func(ctx context.Context, root string, a manifest.Artifact) error {
			fetched = append(fetched, a.Ref)
			return prevFetch(ctx, root, a)
		}
		var out, errb bytes.Buffer
		reports := filepath.Join(t.TempDir(), "rep")
		if code := run([]string{"scan", "--yes", "--accept-commons-clause", "--no-save", "--only", "sast", "--report-dir", reports, target}, &out, &errb); code != exitOK {
			t.Fatalf("exit %d: %s %s", code, out.String(), errb.String())
		}
		if !slices.ContainsFunc(fetched, func(r string) bool { return strings.Contains(r, "opengrep-rules") }) {
			t.Fatalf("expected opengrep-rules download with --accept-commons-clause, fetched=%v", fetched)
		}
		if !strings.Contains(out.String(), "Code analyzers ran for: C.") {
			t.Errorf("expected C analyzed: %s", out.String())
		}
		stamp := filepath.Join(xdg, "siegekit", "consents", "opengrep-rules-commons-clause")
		if _, err := os.Lstat(stamp); err == nil {
			t.Fatalf("--no-save must not persist consent stamp at %s", stamp)
		}
	})

	t.Run("--accept-commons-clause persists 0600 stamp and enables follow-up default scan", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_DATA_HOME", xdg)
		target := t.TempDir()
		if err := os.WriteFile(filepath.Join(target, "app.c"), []byte("void f(void) {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		useExecutor(t, emptySARIF, nil)
		var out, errb bytes.Buffer
		reports := filepath.Join(t.TempDir(), "rep1")
		if code := run([]string{"scan", "--yes", "--accept-commons-clause", "--only", "opengrep-community", "--report-dir", reports, target}, &out, &errb); code != exitOK {
			t.Fatalf("exit %d: %s %s", code, out.String(), errb.String())
		}
		stamp := filepath.Join(xdg, "siegekit", "consents", "opengrep-rules-commons-clause")
		st, err := os.Lstat(stamp)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0o600 {
			t.Fatalf("consent stamp: %v %v", st, err)
		}
		out.Reset()
		errb.Reset()
		reports2 := filepath.Join(t.TempDir(), "rep2")
		if code := run([]string{"scan", "--yes", "--report-dir", reports2, target}, &out, &errb); code != exitOK {
			t.Fatalf("follow-up scan exit %d: %s %s", code, out.String(), errb.String())
		}
		if !strings.Contains(out.String(), "opengrep-community") || !strings.Contains(out.String(), "Code analyzers ran for: C.") {
			t.Errorf("follow-up scan did not run opengrep-community from persisted stamp: %s", out.String())
		}
	})

	t.Run("symlink consent stamp is refused", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_DATA_HOME", xdg)
		consentDir := filepath.Join(xdg, "siegekit", "consents")
		if err := os.MkdirAll(consentDir, 0o700); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(t.TempDir(), "fake")
		if err := os.WriteFile(outside, []byte("ok\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(consentDir, "opengrep-rules-commons-clause")); err != nil {
			t.Fatal(err)
		}
		target := t.TempDir()
		if err := os.WriteFile(filepath.Join(target, "app.php"), []byte("<?php echo 1;\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		useExecutor(t, emptySARIF, nil)
		deps.FetchFile = func(_ context.Context, _ string, a manifest.Artifact) error {
			t.Fatalf("symlink stamp must not authorize download: %s", a.Ref)
			return nil
		}
		var out, errb bytes.Buffer
		if code := run([]string{"scan", "--yes", "--only", "opengrep-community", "--no-save", "--report-dir", filepath.Join(t.TempDir(), "rep"), target}, &out, &errb); code != report.ExitIncomplete {
			t.Fatalf("exit %d, want %d: %s %s", code, report.ExitIncomplete, out.String(), errb.String())
		}
		if !strings.Contains(out.String(), "skipped") {
			t.Errorf("expected skipped when stamp is symlink: %s", out.String())
		}
		// Writing through the symlink via --accept-commons-clause must fail safely.
		out.Reset()
		errb.Reset()
		if code := run([]string{"scan", "--yes", "--accept-commons-clause", "--only", "opengrep-community", "--report-dir", filepath.Join(t.TempDir(), "rep2"), target}, &out, &errb); code == exitOK {
			t.Fatalf("expected error writing consent stamp through symlink, got exit 0")
		}
	})

	t.Run("symlink consents directory is refused", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_DATA_HOME", xdg)
		outsideDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(outsideDir, "opengrep-rules-commons-clause"), []byte("ok\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(xdg, "siegekit"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideDir, filepath.Join(xdg, "siegekit", "consents")); err != nil {
			t.Fatal(err)
		}
		target := t.TempDir()
		if err := os.WriteFile(filepath.Join(target, "app.php"), []byte("<?php echo 1;\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		useExecutor(t, emptySARIF, nil)
		deps.FetchFile = func(_ context.Context, _ string, a manifest.Artifact) error {
			t.Fatalf("symlink consents dir must not authorize download: %s", a.Ref)
			return nil
		}
		var out, errb bytes.Buffer
		if code := run([]string{"scan", "--yes", "--only", "opengrep-community", "--no-save", "--report-dir", filepath.Join(t.TempDir(), "rep"), target}, &out, &errb); code != report.ExitIncomplete {
			t.Fatalf("exit %d, want %d: %s %s", code, report.ExitIncomplete, out.String(), errb.String())
		}
		if !strings.Contains(out.String(), "skipped") {
			t.Errorf("expected skipped when consents dir is symlink: %s", out.String())
		}
		out.Reset()
		errb.Reset()
		if code := run([]string{"scan", "--yes", "--accept-commons-clause", "--only", "opengrep-community", "--report-dir", filepath.Join(t.TempDir(), "rep2"), target}, &out, &errb); code == exitOK {
			t.Fatalf("expected error writing consent stamp into symlinked consents dir, got exit 0")
		}
	})

	t.Run("symlink data root is refused without creating consents inside target", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_DATA_HOME", xdg)
		outside := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(xdg, "siegekit")); err != nil {
			t.Fatal(err)
		}
		target := t.TempDir()
		if err := os.WriteFile(filepath.Join(target, "app.php"), []byte("<?php echo 1;\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		useExecutor(t, emptySARIF, nil)
		deps.FetchFile = func(_ context.Context, _ string, a manifest.Artifact) error {
			t.Fatalf("symlink data root must not authorize download: %s", a.Ref)
			return nil
		}
		var out, errb bytes.Buffer
		if code := run([]string{"scan", "--yes", "--accept-commons-clause", "--only", "opengrep-community", "--report-dir", filepath.Join(t.TempDir(), "rep"), target}, &out, &errb); code == exitOK {
			t.Fatalf("expected error writing consent stamp under symlinked data root, got exit 0")
		}
		if _, err := os.Lstat(filepath.Join(outside, "consents")); err == nil {
			t.Fatalf("saveCommonsClauseAcceptance created consents inside symlink target %s", outside)
		}
		// Even if the symlink target already contains a stamp, reading through the symlinked data root is refused.
		if err := os.MkdirAll(filepath.Join(outside, "consents"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outside, "consents", "opengrep-rules-commons-clause"), []byte("ok\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errb.Reset()
		if code := run([]string{"scan", "--yes", "--only", "opengrep-community", "--no-save", "--report-dir", filepath.Join(t.TempDir(), "rep2"), target}, &out, &errb); code != report.ExitIncomplete {
			t.Fatalf("exit %d, want %d: %s %s", code, report.ExitIncomplete, out.String(), errb.String())
		}
		if !strings.Contains(out.String(), "skipped") {
			t.Errorf("expected skipped when data root is symlink: %s", out.String())
		}
	})

	t.Run("--accept-commons-clause rejected on URL targets", func(t *testing.T) {
		var out, errb bytes.Buffer
		if code := run([]string{"scan", "--accept-commons-clause", "http://127.0.0.1:8080"}, &out, &errb); code != exitUsage {
			t.Fatalf("exit %d, want %d: %s %s", code, exitUsage, out.String(), errb.String())
		}
	})

	t.Run("--accept-commons-clause with --no-install installs nothing", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		target := t.TempDir()
		if err := os.WriteFile(filepath.Join(target, "app.php"), []byte("<?php echo 1;\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		useExecutor(t, emptySARIF, nil)
		deps.FetchFile = func(_ context.Context, _ string, a manifest.Artifact) error {
			t.Fatalf("--no-install must not download %s", a.Ref)
			return nil
		}
		var out, errb bytes.Buffer
		reports := filepath.Join(t.TempDir(), "rep")
		if code := run([]string{"scan", "--accept-commons-clause", "--no-install", "--no-save", "--only", "opengrep-community", "--report-dir", reports, target}, &out, &errb); code != report.ExitIncomplete {
			t.Fatalf("exit %d, want %d: %s %s", code, report.ExitIncomplete, out.String(), errb.String())
		}
		if !strings.Contains(out.String(), "Not installing anything (--no-install)") {
			t.Errorf("expected --no-install notice: %s", out.String())
		}
	})

	t.Run("invalid --only with --accept-commons-clause does not persist consent", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_DATA_HOME", xdg)
		target := t.TempDir()
		useExecutor(t, emptySARIF, nil)
		var out, errb bytes.Buffer
		if code := run([]string{"scan", "--accept-commons-clause", "--only", "nope", target}, &out, &errb); code != exitInvalid {
			t.Fatalf("exit %d, want %d: %s %s", code, exitInvalid, out.String(), errb.String())
		}
		stamp := filepath.Join(xdg, "siegekit", "consents", "opengrep-rules-commons-clause")
		if _, err := os.Lstat(stamp); err == nil {
			t.Fatalf("invalid --only must not persist consent stamp at %s", stamp)
		}
	})
}
