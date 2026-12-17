package runner

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
)

func TestUpdateReplacesDataOnlyOnSuccess(t *testing.T) {
	m := builtin(t, "trivy")
	root := filepath.Join(t.TempDir(), "data")
	write1 := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
		if s.Network != "egress" || s.TargetDir != "" || !s.DataWritable || s.DataMount != "/tmp/trivy/db" || s.TmpMiB != 1024 || !slices.Equal(s.AllowedHosts, m.Data.AllowedHosts) {
			t.Errorf("unsafe update spec %+v", s)
		}
		if strings.Join(s.Args, " ") != "image --cache-dir /tmp/trivy --download-db-only --no-progress" {
			t.Errorf("args %v", s.Args)
		}
		return &sandbox.Result{Status: sandbox.Completed}, os.WriteFile(filepath.Join(s.DataDir, "trivy.db"), []byte("v1"), 0o644)
	}}
	res, err := Update(context.Background(), write1, []*manifest.Manifest{builtin(t, "gitleaks"), m}, root, t.TempDir(), sandbox.Egress{})
	if err != nil || len(res) != 1 || res[0].Err != nil {
		t.Fatalf("%+v %v", res, err)
	}
	if st, _ := os.Stat(root); st.Mode().Perm() != 0o700 {
		t.Errorf("data root mode %v", st.Mode().Perm())
	}
	if b, _ := os.ReadFile(filepath.Join(root, "trivy", "trivy.db")); string(b) != "v1" {
		t.Fatalf("data %q", b)
	}
	if _, warn, err := dataFor(root, m, time.Now()); err != nil || warn != "" {
		t.Fatalf("fresh data: %q %v", warn, err)
	}

	for name, act := range map[string]func(s sandbox.Spec) (*sandbox.Result, error){
		"tool error": func(s sandbox.Spec) (*sandbox.Result, error) {
			os.WriteFile(filepath.Join(s.DataDir, "trivy.db"), []byte("partial"), 0o644)
			return &sandbox.Result{Status: sandbox.Completed, ExitCode: 1}, nil
		},
		"timeout": func(sandbox.Spec) (*sandbox.Result, error) {
			return &sandbox.Result{Status: sandbox.TimedOut, Stop: sandbox.StopTimeLimit, StopReason: "stopped after 30 seconds, its time limit"}, nil
		},
		"no data": func(sandbox.Spec) (*sandbox.Result, error) {
			return &sandbox.Result{Status: sandbox.Completed}, nil
		},
	} {
		res, err := Update(context.Background(), &fake{act: act}, []*manifest.Manifest{m}, root, t.TempDir(), sandbox.Egress{})
		if err != nil || res[0].Err == nil {
			t.Errorf("%s: expected failure, got %+v %v", name, res, err)
		}
		if b, _ := os.ReadFile(filepath.Join(root, "trivy", "trivy.db")); string(b) != "v1" {
			t.Errorf("%s: old data lost, got %q", name, b)
		}
	}
	entries, _ := os.ReadDir(root)
	if len(entries) != 2 { // trivy/ and trivy.updated
		t.Errorf("leftover entries: %v", entries)
	}
}

func TestUpdateRejectsRelativeRoot(t *testing.T) {
	if _, err := Update(context.Background(), &fake{}, nil, "rel", "", sandbox.Egress{}); err == nil {
		t.Fatal("expected rejection")
	}
}

func TestDataFor(t *testing.T) {
	m := builtin(t, "trivy")
	root := t.TempDir()
	now := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	if _, _, err := dataFor(root, m, now); err == nil || !strings.Contains(err.Error(), "siegekit update") {
		t.Fatalf("missing data: %v", err)
	}
	if _, _, err := dataFor("", m, now); err == nil {
		t.Fatal("empty root accepted")
	}
	os.Mkdir(filepath.Join(root, "trivy"), 0o755)
	if _, warn, _ := dataFor(root, m, now); !strings.Contains(warn, "unknown") {
		t.Errorf("no stamp: %q", warn)
	}
	writeStamp(root, "trivy", now.Add(-10*24*time.Hour))
	if _, warn, _ := dataFor(root, m, now); warn != "data is 10 days old; run 'siegekit update'" {
		t.Errorf("stale: %q", warn)
	}
}

func TestScanMountsDataReadOnly(t *testing.T) {
	m := builtin(t, "trivy")
	o := opts(t)
	o.DataRoot = t.TempDir()
	os.Mkdir(filepath.Join(o.DataRoot, "trivy"), 0o755)
	writeStamp(o.DataRoot, "trivy", time.Now())
	f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
		if s.DataWritable || s.Network != "none" || s.DataDir != filepath.Join(o.DataRoot, "trivy") || s.DataMount != "/tmp/trivy/db" {
			t.Errorf("scan spec %+v", s)
		}
		doc := `{"SchemaVersion":2,"ArtifactName":"/target"}`
		write(t, s.OutDir, "trivy-log.txt", "")
		return &sandbox.Result{Status: sandbox.Completed}, os.WriteFile(filepath.Join(s.OutDir, "trivy.json"), []byte(doc), 0o644)
	}}
	r, err := Run(context.Background(), f, []*manifest.Manifest{m}, o)
	if err != nil || r.Plugins[0].Status() != report.Ran {
		t.Fatalf("%+v %v", r.Plugins, err)
	}
}

func TestRemoveLeftovers(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{".trivy-new-abc", ".trivy-old-xyz", "trivy", ".other-new-1"} {
		if err := os.MkdirAll(filepath.Join(root, d, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := removeLeftovers(root, "trivy", os.RemoveAll); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(root)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != ".other-new-1,trivy" {
		t.Errorf("left %v", names)
	}
}

func TestUpdateOSVScanner(t *testing.T) {
	m := builtin(t, "osv-scanner")
	// Add a test env var on a copy to verify updateOne forwards m.Run.Env.
	cp := *m
	runCopy := *m.Run
	runCopy.Env = map[string]string{"TEST_UPDATE_ENV": "1"}
	cp.Run = &runCopy

	root := filepath.Join(t.TempDir(), "data")
	wantEcosystems := []string{
		"CRAN", "GitHub Actions", "Go", "Hackage", "Hex", "Maven", "NuGet",
		"OSS-Fuzz", "Packagist", "Pub", "PyPI", "RubyGems", "SwiftURL",
		"crates.io", "npm",
	}
	var gotEnv string
	var gotEcosystems []string
	write := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
		if s.Network != "egress" || s.TargetDir != "" || !s.DataWritable || s.DataMount != "/data/osv" || s.InputDir == "" || !slices.Equal(s.AllowedHosts, m.Data.AllowedHosts) {
			t.Errorf("unsafe osv update spec %+v", s)
		}
		gotEnv = s.Env["TEST_UPDATE_ENV"]
		stubPath := filepath.Join(s.InputDir, "osv-scanner-custom.json")
		st, err := os.Stat(stubPath)
		if err != nil {
			t.Fatalf("missing osv-scanner-custom.json in InputDir: %v", err)
		}
		if st.Mode().Perm() != 0o644 {
			t.Errorf("osv-scanner-custom.json mode = %v, want 0644", st.Mode().Perm())
		}
		b, err := os.ReadFile(stubPath)
		if err != nil {
			t.Fatalf("read osv-scanner-custom.json: %v", err)
		}
		var doc struct {
			Results []struct {
				Packages []struct {
					Package struct {
						Name      string `json:"name"`
						Version   string `json:"version"`
						Ecosystem string `json:"ecosystem"`
					} `json:"package"`
				} `json:"packages"`
			} `json:"results"`
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatalf("bad stub json: %v", err)
		}
		for _, r := range doc.Results {
			for _, p := range r.Packages {
				gotEcosystems = append(gotEcosystems, p.Package.Ecosystem)
			}
		}
		sub := filepath.Join(s.DataDir, "osv-scalibr")
		if err := os.MkdirAll(sub, 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(sub, "npm.zip"), []byte("zip"), 0o644); err != nil {
			return nil, err
		}
		return &sandbox.Result{Status: sandbox.Completed}, nil
	}}
	res, err := Update(context.Background(), write, []*manifest.Manifest{&cp}, root, t.TempDir(), sandbox.Egress{})
	if err != nil || len(res) != 1 || res[0].Err != nil {
		t.Fatalf("%+v %v", res, err)
	}
	if gotEnv != "1" {
		t.Errorf("m.Run.Env not passed to updateOne: %q", gotEnv)
	}
	slices.Sort(gotEcosystems)
	wantSorted := slices.Clone(wantEcosystems)
	slices.Sort(wantSorted)
	if !slices.Equal(gotEcosystems, wantSorted) {
		t.Errorf("stub ecosystems = %v, want %v", gotEcosystems, wantSorted)
	}
	if slices.Contains(gotEcosystems, "ConanCenter") {
		t.Errorf("ConanCenter must not be in stub ecosystems")
	}
	if b, err := os.ReadFile(filepath.Join(root, "osv-scanner", "osv-scalibr", "npm.zip")); err != nil || string(b) != "zip" {
		t.Errorf("stored db: %q %v", b, err)
	}
}

func TestRemoveLeftoversUsesWaiterOnPermissionDenied(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can delete any file")
	}
	m := builtin(t, "osv-scanner")
	root := filepath.Join(t.TempDir(), "data")
	leftover := filepath.Join(root, ".osv-scanner-new-abc")
	locked := filepath.Join(leftover, "osv-scalibr")
	if err := os.MkdirAll(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(locked, "npm.zip"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(locked, 0o755)
	var opened int
	f := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
		if s.OpenDataOnly {
			opened++
			if s.Network != "none" || !s.DataWritable || s.TargetDir != "" || s.DataDir != leftover || s.DataMount != m.Data.Mount {
				t.Errorf("bad OpenDataOnly spec %+v", s)
			}
			_ = os.Chmod(locked, 0o777)
			return &sandbox.Result{Status: sandbox.Completed}, nil
		}
		return &sandbox.Result{Status: sandbox.Completed}, os.WriteFile(filepath.Join(s.DataDir, "db"), []byte("ok"), 0o644)
	}}
	res, err := Update(context.Background(), f, []*manifest.Manifest{m}, root, t.TempDir(), sandbox.Egress{})
	if err != nil || len(res) != 1 || res[0].Err != nil {
		t.Fatalf("%+v %v", res, err)
	}
	if opened != 1 {
		t.Errorf("expected 1 OpenDataOnly cleanup container, got %d", opened)
	}
	if _, err := os.Stat(leftover); !os.IsNotExist(err) {
		t.Errorf("leftover still present: %v", err)
	}
}

func TestRemoveDataTreePropagatesRecoveryFailure(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can delete any file")
	}
	makeLocked := func(t *testing.T) string {
		t.Helper()
		dir := filepath.Join(t.TempDir(), ".osv-scanner-new-locked")
		locked := filepath.Join(dir, "osv-scalibr")
		if err := os.MkdirAll(locked, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(locked, "npm.zip"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(locked, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
		return dir
	}

	t.Run("mkdirtemp error joined", func(t *testing.T) {
		dir := makeLocked(t)
		missingWork := filepath.Join(t.TempDir(), "does-not-exist")
		err := removeDataTree(context.Background(), &fake{}, "img@sha256:0", "/data/osv", missingWork, dir)
		if !errors.Is(err, fs.ErrPermission) || !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("got %v, want joined permission + not-exist error", err)
		}
	})

	t.Run("runner error joined", func(t *testing.T) {
		dir := makeLocked(t)
		runErr := errors.New("engine down")
		f := &fake{act: func(sandbox.Spec) (*sandbox.Result, error) { return nil, runErr }}
		err := removeDataTree(context.Background(), f, "img@sha256:0", "/data/osv", t.TempDir(), dir)
		if !errors.Is(err, fs.ErrPermission) || !errors.Is(err, runErr) {
			t.Fatalf("got %v, want joined permission + runner error", err)
		}
	})

	t.Run("failed container stderr included", func(t *testing.T) {
		dir := makeLocked(t)
		f := &fake{act: func(sandbox.Spec) (*sandbox.Result, error) {
			return &sandbox.Result{Status: sandbox.Failed, ExitCode: 1, Stderr: "open data directory: chmod denied"}, nil
		}}
		err := removeDataTree(context.Background(), f, "img@sha256:0", "/data/osv", t.TempDir(), dir)
		if !errors.Is(err, fs.ErrPermission) || !strings.Contains(err.Error(), "chmod denied") {
			t.Fatalf("got %v, want permission error with chmod denied detail", err)
		}
	})
}

func TestUpdateGrype(t *testing.T) {
	m := builtin(t, "grype")
	root := filepath.Join(t.TempDir(), "data")
	var got sandbox.Spec
	write := &fake{act: func(s sandbox.Spec) (*sandbox.Result, error) {
		got = s
		if err := os.MkdirAll(filepath.Join(s.DataDir, "6"), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(s.DataDir, "6", "vulnerability.db"), []byte("db"), 0o644); err != nil {
			return nil, err
		}
		return &sandbox.Result{Status: sandbox.Completed}, nil
	}}
	res, err := Update(context.Background(), write, []*manifest.Manifest{m}, root, t.TempDir(), sandbox.Egress{})
	if err != nil || len(res) != 1 || res[0].Err != nil {
		t.Fatalf("%+v %v", res, err)
	}
	if got.Network != "egress" || got.TargetDir != "" || !got.DataWritable || got.DataMount != "/data/grype" || !slices.Equal(got.AllowedHosts, m.Data.AllowedHosts) {
		t.Errorf("unsafe grype update spec %+v", got)
	}
	if got.MemoryMiB != 3072 || got.TmpMiB != 1536 {
		t.Errorf("memory=%d tmp=%d, want 3072/1536", got.MemoryMiB, got.TmpMiB)
	}
	if !slices.Equal(got.Args, []string{"db", "update"}) {
		t.Errorf("args = %v, want [db update]", got.Args)
	}
	for k, want := range map[string]string{
		"GRYPE_CHECK_FOR_APP_UPDATE": "false",
		"GRYPE_DB_AUTO_UPDATE":       "false",
		"GRYPE_DB_CACHE_DIR":         "/data/grype",
		"GRYPE_DB_VALIDATE_AGE":      "false",
	} {
		if got.Env[k] != want {
			t.Errorf("env %s = %q, want %q", k, got.Env[k], want)
		}
	}
	if b, err := os.ReadFile(filepath.Join(root, "grype", "6", "vulnerability.db")); err != nil || string(b) != "db" {
		t.Errorf("stored db: %q %v", b, err)
	}
}

func TestUpdateStopsLaterPluginsWhenEngineHangs(t *testing.T) {
	m1 := builtin(t, "trivy")
	m2 := builtin(t, "grype")
	root := t.TempDir()
	ex := &hungFake{}
	res, err := Update(context.Background(), ex, []*manifest.Manifest{m1, m2}, root, t.TempDir(), sandbox.Egress{})
	if err != nil {
		t.Fatal(err)
	}
	if ex.calls != 1 || len(res) != 2 || res[0].Err == nil || res[1].Err == nil ||
		!strings.Contains(res[1].Err.Error(), "not started, because an earlier update timed out waiting for the engine") {
		t.Fatalf("calls=%d res=%+v", ex.calls, res)
	}
}

func TestRemoveDataTreeSkipsContainerWhenEngineHangs(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can delete any file")
	}
	m := builtin(t, "osv-scanner")
	tree := filepath.Join(t.TempDir(), ".osv-scanner-new-hung")
	locked := filepath.Join(tree, "osv-scalibr")
	if err := os.MkdirAll(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(locked, "npm.zip"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(locked, 0o755)
	ex := &hungFake{hung: "the engine did not answer within 30s"}
	if err := removeDataTree(context.Background(), ex, "img", m.Data.Mount, t.TempDir(), tree); err == nil || ex.calls != 0 {
		t.Fatalf("removeDataTree on hung engine: err=%v calls=%d", err, ex.calls)
	}
}
