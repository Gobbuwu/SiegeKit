package runner

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/files"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
	"github.com/Gobbuwu/SiegeKit/plugins"
)

func TestRunHashfile(t *testing.T) {
	all, err := plugins.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	selected, _, err := Select(all, nil, "hashfile", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(selected) != 1 || selected[0].ID != "hashcat" {
		t.Fatalf("got hashfile plugins %+v, want [hashcat]", selected)
	}

	stagePinned := func(t *testing.T) string {
		t.Helper()
		root := t.TempDir()
		for _, a := range FilesFor(selected[0]) {
			d := files.Dir(root, a)
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(d+".ok", []byte("ok\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}

	t.Run("runs hashcat offline with staged jobs wordlist and driver script", func(t *testing.T) {
		filesRoot := stagePinned(t)
		sha256Hash := "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"
		md5Hash := "0192023a7bbd73250516f069df18b500"
		hashPath := filepath.Join(t.TempDir(), "users.hashes")
		body := strings.Join([]string{
			"alice:" + sha256Hash,
			"bob:" + md5Hash,
			"not-a-valid-hash",
		}, "\n") + "\n"
		if err := os.WriteFile(hashPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}

		f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
			if s.OutDir == "" {
				// removeScratch cleanup container call
				return &sandbox.Result{Status: sandbox.Completed}, nil
			}
			if s.Network != "none" || s.Entrypoint != "python3" {
				t.Errorf("network=%q entrypoint=%q", s.Network, s.Entrypoint)
			}
			if s.TargetDir != "" || s.InputDir == "" || s.ScratchDir == "" || s.TmpMiB != 1024 {
				t.Errorf("unexpected spec dirs/tmp: %+v", s)
			}
			for _, name := range []string{"wordlist.txt", "jobs.json", "0.hashes", "1400.hashes"} {
				if st, err := os.Stat(filepath.Join(s.InputDir, name)); err != nil || st.Mode().Perm() != 0o644 {
					t.Errorf("staged %s err=%v mode=%v", name, err, st)
				}
			}
			if st, err := os.Stat(filepath.Join(s.ScratchDir, "drive_hashcat.py")); err != nil || st.Mode().Perm() != 0o644 {
				t.Errorf("driver script err=%v mode=%v", err, st)
			}
			if st, err := os.Stat(filepath.Join(s.ScratchDir, "pocl-cache")); err != nil || !st.IsDir() {
				t.Errorf("pocl-cache dir err=%v", err)
			}
			jobsBytes, err := os.ReadFile(filepath.Join(s.InputDir, "jobs.json"))
			if err != nil {
				t.Fatal(err)
			}
			var jobs struct {
				Modes    []int  `json:"modes"`
				Wordlist string `json:"wordlist"`
			}
			if err := json.Unmarshal(jobsBytes, &jobs); err != nil || len(jobs.Modes) != 2 || jobs.Wordlist == "" {
				t.Errorf("unexpected jobs.json: %s (%v)", jobsBytes, err)
			}
			write(t, s.OutDir, "hashcat.json", `{"results":[{"mode":1400,"exit_code":0,"cracked_hashes":["`+sha256Hash+`"]},{"mode":0,"exit_code":1,"cracked_hashes":["`+md5Hash+`"]}]}`)
			return &sandbox.Result{Status: sandbox.Completed}, nil
		}}

		workRoot := t.TempDir()
		r, err := RunHashfile(context.Background(), f, selected, HashfileOptions{
			Version:   "test",
			Target:    hashPath,
			HashPath:  hashPath,
			WorkDir:   workRoot,
			FilesRoot: filesRoot,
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
		if r.Plugins[0].Completeness() != report.WithGaps || r.Plugins[0].GapCount() != 1 {
			t.Errorf("Completeness=%q gaps=%d, want WithGaps/1", r.Plugins[0].Completeness(), r.Plugins[0].GapCount())
		}
		if len(r.Findings) != 2 {
			t.Fatalf("got %d findings, want 2: %+v", len(r.Findings), r.Findings)
		}
		for _, fd := range r.Findings {
			if strings.Contains(fd.Message+fd.Snippet, sha256Hash) || strings.Contains(fd.Message+fd.Snippet, md5Hash) {
				t.Errorf("raw hash leaked into finding: %+v", fd)
			}
		}
	})

	t.Run("marks unavailable plugin skipped without running container", func(t *testing.T) {
		hashPath := filepath.Join(t.TempDir(), "one.hashes")
		if err := os.WriteFile(hashPath, []byte("5f4dcc3b5aa765d61d8327deb882cf99\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		called := false
		f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
			called = true
			return &sandbox.Result{Status: sandbox.Completed}, nil
		}}
		r, err := RunHashfile(context.Background(), f, selected, HashfileOptions{
			Version:  "test",
			Target:   hashPath,
			HashPath: hashPath,
			WorkDir:  t.TempDir(),
			Unavailable: map[string]report.Unavailable{
				"hashcat": report.Skip(report.CauseMissingDependency, "hashcat archive not installed"),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if called {
			t.Fatal("executor called when hashcat unavailable")
		}
		if len(r.Plugins) != 1 || r.Plugins[0].Status() != report.Skipped || r.Plugins[0].Cause() != report.CauseMissingDependency {
			t.Fatalf("unexpected skipped plugin: %+v", r.Plugins)
		}
	})
}
