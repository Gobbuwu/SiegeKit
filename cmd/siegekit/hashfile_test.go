package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/files"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
	"github.com/Gobbuwu/SiegeKit/internal/store"
	"github.com/Gobbuwu/SiegeKit/plugins"
)

func installDummyHashcatFiles(t *testing.T, xdgDataHome string) {
	t.Helper()
	all, err := plugins.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	filesRoot := filepath.Join(xdgDataHome, "siegekit", "files")
	for _, m := range all {
		if m.ID != "hashcat" {
			continue
		}
		for _, a := range runner.FilesFor(m) {
			d := files.Dir(filesRoot, a)
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(d+".ok", []byte("ok\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestScanHashfile(t *testing.T) {
	prevEngine := newEngine
	t.Cleanup(func() { newEngine = prevEngine })

	t.Run("scans hashfile offline and writes reports", func(t *testing.T) {
		tmp := t.TempDir()
		xdg := filepath.Join(tmp, "xdg")
		installDummyHashcatFiles(t, xdg)
		t.Setenv("XDG_DATA_HOME", xdg)

		sha256Hash := "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"
		hashPath := filepath.Join(tmp, "hashes.txt")
		if err := os.WriteFile(hashPath, []byte("alice:"+sha256Hash+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		repDir := filepath.Join(tmp, "report")

		newEngine = func(context.Context) (engine, error) {
			return &fakeEngine{run: fakeExec(func(s sandbox.Spec) (*sandbox.Result, error) {
				if s.OutDir == "" {
					return &sandbox.Result{Status: sandbox.Completed}, nil
				}
				payload := `{"results":[{"mode":1400,"exit_code":0,"cracked_hashes":["` + sha256Hash + `"]}]}`
				if err := os.WriteFile(filepath.Join(s.OutDir, "hashcat.json"), []byte(payload), 0o600); err != nil {
					t.Fatal(err)
				}
				return &sandbox.Result{Status: sandbox.Completed}, nil
			})}, nil
		}

		var out, errOut bytes.Buffer
		code := run([]string{"scan", "--yes", "--report-dir", repDir, "hashfile", hashPath}, &out, &errOut)
		if code != report.ExitFindings {
			t.Fatalf("exit=%d want %d; stdout=%s stderr=%s", code, report.ExitFindings, out.String(), errOut.String())
		}
		for _, name := range []string{"report.json", "report.html", "report.sarif"} {
			if _, err := os.Stat(filepath.Join(repDir, name)); err != nil {
				t.Errorf("missing report file %s: %v", name, err)
			}
		}
		st := &store.Store{Dir: filepath.Join(xdg, "siegekit", "runs")}
		id, saved, err := st.Latest(hashPath)
		if err != nil || saved == nil || !strings.Contains(id, "hashfile-hashes-txt") {
			t.Errorf("saved run lookup: id=%q saved=%v err=%v", id, saved != nil, err)
		}
	})

	t.Run("accepts explicit --hash-mode 1000 and rejects unsupported mode", func(t *testing.T) {
		tmp := t.TempDir()
		xdg := filepath.Join(tmp, "xdg")
		installDummyHashcatFiles(t, xdg)
		t.Setenv("XDG_DATA_HOME", xdg)

		ntlmHash := "31d6cfe0d16ae931b73c59d7e0c089c0"
		hashPath := filepath.Join(tmp, "ntlm.txt")
		if err := os.WriteFile(hashPath, []byte("svc:"+ntlmHash+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		repDir := filepath.Join(tmp, "report")

		var saw1000 bool
		newEngine = func(context.Context) (engine, error) {
			return &fakeEngine{run: fakeExec(func(s sandbox.Spec) (*sandbox.Result, error) {
				if s.OutDir == "" {
					return &sandbox.Result{Status: sandbox.Completed}, nil
				}
				if _, err := os.Stat(filepath.Join(s.InputDir, "1000.hashes")); err == nil {
					saw1000 = true
				}
				if err := os.WriteFile(filepath.Join(s.OutDir, "hashcat.json"), []byte(`{"results":[{"mode":1000,"exit_code":1,"cracked_hashes":[]}]}`), 0o600); err != nil {
					t.Fatal(err)
				}
				return &sandbox.Result{Status: sandbox.Completed}, nil
			})}, nil
		}

		var out, errOut bytes.Buffer
		code := run([]string{"scan", "--yes", "--hash-mode", "1000", "--report-dir", repDir, "hashfile", hashPath}, &out, &errOut)
		if code != exitOK || !saw1000 {
			t.Fatalf("explicit NTLM exit=%d saw1000=%v stderr=%s", code, saw1000, errOut.String())
		}

		out.Reset()
		errOut.Reset()
		if bad := run([]string{"scan", "--hash-mode", "99999", "hashfile", hashPath}, &out, &errOut); bad != exitUsage {
			t.Fatalf("unsupported --hash-mode exit=%d, want %d; stderr=%s", bad, exitUsage, errOut.String())
		}
	})

	t.Run("rejects --hash-mode on non-hashfile targets", func(t *testing.T) {
		tmp := t.TempDir()
		apk := filepath.Join(tmp, "app.apk")
		if err := os.WriteFile(apk, []byte("zip"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{
			{"scan", "--hash-mode", "1000", tmp},
			{"scan", "--hash-mode", "1000", "http://127.0.0.1:8080"},
			{"scan", "--hash-mode", "1000", "image", "alpine:latest"},
			{"scan", "--hash-mode", "1000", apk},
		} {
			var out, errOut bytes.Buffer
			if code := run(args, &out, &errOut); code != exitUsage {
				t.Errorf("%v: exit=%d want %d; stderr=%s", args, code, exitUsage, errOut.String())
			}
		}
	})

	t.Run("refuses symlink and empty hashfile", func(t *testing.T) {
		tmp := t.TempDir()
		empty := filepath.Join(tmp, "empty.txt")
		if err := os.WriteFile(empty, []byte("# comment\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		if code := run([]string{"scan", "hashfile", empty}, &out, &errOut); code != exitInvalid {
			t.Errorf("empty exit=%d, want %d; stderr=%s", code, exitInvalid, errOut.String())
		}

		realPath := filepath.Join(tmp, "real.txt")
		if err := os.WriteFile(realPath, []byte("5f4dcc3b5aa765d61d8327deb882cf99\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(tmp, "link.txt")
		if err := os.Symlink(realPath, link); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink unavailable on Windows: %v", err)
			}
			t.Fatal(err)
		}
		out.Reset()
		errOut.Reset()
		if code := run([]string{"scan", "hashfile", link}, &out, &errOut); code != exitInvalid {
			t.Errorf("symlink exit=%d, want %d; stderr=%s", code, exitInvalid, errOut.String())
		}
	})
}
