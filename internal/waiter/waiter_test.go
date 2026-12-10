package waiter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseStatus(t *testing.T) {
	good := `{"version":1,"exit":0,"cgroup":"v2","memoryKills":1,"processesRefused":0,"memoryPeak":10,"processesPeak":3,"samples":2,"openDataError":"chmod denied"}`
	st, err := ParseStatus([]byte(good))
	if err != nil || st.MemoryKills != 1 || st.Cgroup != "v2" || st.OpenDataError != "chmod denied" {
		t.Fatalf("%+v %v", st, err)
	}
	for name, bad := range map[string]string{
		"empty":          ``,
		"other version":  `{"version":2,"exit":0}`,
		"unknown field":  `{"version":1,"exit":0,"oomKilled":false}`,
		"negative":       `{"version":1,"exit":0,"memoryKills":-1}`,
		"exit range":     `{"version":1,"exit":300}`,
		"too large":      `{"version":1,"exit":0,"errors":["` + strings.Repeat("x", MaxStatusSize) + `"]}`,
		"big open error": `{"version":1,"exit":1,"openDataError":"` + strings.Repeat("x", 3000) + `"}`,
		"two values":     good + good,
	} {
		if _, err := ParseStatus([]byte(bad)); err == nil {
			t.Errorf("%s: accepted %.80q", name, bad)
		}
	}
}

func TestStatValue(t *testing.T) {
	p := filepath.Join(t.TempDir(), "memory.events")
	if err := os.WriteFile(p, []byte("low 0\nhigh 0\nmax 4\noom 2\noom_kill 1\noom_group_kill 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, err := statValue(p, "oom_kill"); err != nil || v != 1 {
		t.Fatalf("oom_kill %d %v", v, err)
	}
	if _, err := statValue(p, "anon"); err == nil {
		t.Fatal("a missing key must be an error, never 0")
	}
}

func TestOpenDataTree(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(root, "osv-scalibr")
	if err := os.Mkdir(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(sub, "npm.zip")
	if err := os.WriteFile(db, []byte("zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(db, 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(sub, "link")); err != nil {
		t.Fatal(err)
	}
	outDir := t.TempDir()
	outDirFile := filepath.Join(outDir, "nested-secret")
	if err := os.WriteFile(outDirFile, []byte("secret2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outDir, filepath.Join(sub, "dirlink")); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(sub, "locked")
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	lockedFile := filepath.Join(locked, "data.bin")
	if err := os.WriteFile(lockedFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(locked, 0o755)
	if err := openDataTree(root); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(root); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("root mode changed: %v %v", st, err)
	}
	if st, err := os.Stat(sub); err != nil || st.Mode().Perm() != 0o777 {
		t.Errorf("subdir mode = %v (%v), want 0777", st, err)
	}
	if st, err := os.Stat(db); err != nil || st.Mode().Perm() != 0o644 {
		t.Errorf("file mode = %v (%v), want 0644", st, err)
	}
	if st, err := os.Stat(locked); err != nil || st.Mode().Perm() != 0o777 {
		t.Errorf("locked subdir mode = %v (%v), want 0777", st, err)
	}
	if st, err := os.Stat(lockedFile); err != nil || st.Mode().Perm() != 0o644 {
		t.Errorf("locked file mode = %v (%v), want 0644", st, err)
	}
	if st, err := os.Stat(outside); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("symlink target mode changed: %v %v", st, err)
	}
	if st, err := os.Stat(outDirFile); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("dir-symlink target file mode changed: %v %v", st, err)
	}
}

// FuzzStatus feeds hostile status files to the parser: the tool can write
// the file, so it is untrusted (threat model T30).
func FuzzStatus(f *testing.F) {
	f.Add([]byte(`{"version":1,"exit":0,"cgroup":"v2","memoryKills":0,"processesRefused":0,"memoryPeak":1,"processesPeak":1,"samples":1}`))
	f.Add([]byte(`{"version":1,"exit":137,"errors":["pids.events: open: no such file"]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		st, err := ParseStatus(b)
		if err == nil && (st.Version != StatusVersion || st.Exit < 0 || st.Exit > 255 || st.MemoryKills < 0 || len(st.Errors) > 32) {
			t.Fatalf("accepted out-of-range status %+v", st)
		}
	})
}
