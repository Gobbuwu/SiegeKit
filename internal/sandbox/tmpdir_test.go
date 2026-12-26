package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMkdirTemp(t *testing.T) {
	restore := func() {
		oldGOOS, oldHome, oldTmp := goos, userHomeDir, osTempDir
		t.Cleanup(func() {
			goos, userHomeDir, osTempDir = oldGOOS, oldHome, oldTmp
		})
	}

	t.Run("explicit parent always wins", func(t *testing.T) {
		restore()
		goos = "darwin"
		parent := t.TempDir()
		dir, err := MkdirTemp(parent, "explicit-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		if filepath.Dir(dir) != parent {
			t.Fatalf("dir %q not inside explicit parent %q", dir, parent)
		}
	})

	t.Run("linux uses OS temp dir even outside home", func(t *testing.T) {
		restore()
		root := t.TempDir()
		home := filepath.Join(root, "home")
		osTmp := filepath.Join(root, "var-tmp")
		if err := os.MkdirAll(home, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(osTmp, 0o755); err != nil {
			t.Fatal(err)
		}
		goos = "linux"
		userHomeDir = func() (string, error) { return home, nil }
		osTempDir = func() string { return osTmp }
		t.Setenv("TMPDIR", osTmp)

		dir, err := MkdirTemp("", "linux-run-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		if filepath.Dir(dir) != osTmp {
			t.Fatalf("linux dir = %q, want under %q", dir, osTmp)
		}
	})

	t.Run("darwin relocates outside TMPDIR into home .local/share/siegekit/tmp with 0700", func(t *testing.T) {
		restore()
		root := resolveClean(t.TempDir())
		home := filepath.Join(root, "Users", "alice")
		outside := filepath.Join(root, "var", "folders", "xx", "T")
		if err := os.MkdirAll(home, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(outside, 0o755); err != nil {
			t.Fatal(err)
		}
		goos = "darwin"
		userHomeDir = func() (string, error) { return home, nil }
		osTempDir = func() string { return outside }
		t.Setenv("XDG_DATA_HOME", "")

		dir, err := MkdirTemp("", "siegekit-run-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)

		wantParent := filepath.Join(home, ".local", "share", "siegekit", "tmp")
		if filepath.Dir(dir) != wantParent {
			t.Fatalf("dir = %q, want parent %q", dir, wantParent)
		}
		if st, err := os.Stat(wantParent); err != nil || st.Mode().Perm() != 0o700 {
			t.Fatalf("tmp root mode = %v (%v), want 0700", st.Mode().Perm(), err)
		}
		if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o700 {
			t.Fatalf("dir mode = %v (%v), want 0700", st.Mode().Perm(), err)
		}
	})

	t.Run("darwin uses XDG_DATA_HOME/siegekit/tmp when inside home", func(t *testing.T) {
		restore()
		root := resolveClean(t.TempDir())
		home := filepath.Join(root, "Users", "alice")
		xdg := filepath.Join(home, "xdg-data")
		outside := filepath.Join(root, "var", "folders", "T")
		if err := os.MkdirAll(xdg, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(outside, 0o755); err != nil {
			t.Fatal(err)
		}
		goos = "darwin"
		userHomeDir = func() (string, error) { return home, nil }
		osTempDir = func() string { return outside }
		t.Setenv("XDG_DATA_HOME", xdg)

		dir, err := MkdirTemp("", "siegekit-run-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)

		wantParent := filepath.Join(xdg, "siegekit", "tmp")
		if filepath.Dir(dir) != wantParent {
			t.Fatalf("dir = %q, want parent %q", dir, wantParent)
		}
	})

	t.Run("darwin ignores XDG_DATA_HOME outside home and prefix-trick siblings", func(t *testing.T) {
		restore()
		root := resolveClean(t.TempDir())
		home := filepath.Join(root, "Users", "bob")
		sibling := filepath.Join(root, "Users", "bobby", "T") // prefix attack /Users/bob vs /Users/bobby
		outsideXDG := filepath.Join(root, "var", "folders", "xdg")
		for _, p := range []string{home, sibling, outsideXDG} {
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		goos = "darwin"
		userHomeDir = func() (string, error) { return home, nil }
		osTempDir = func() string { return sibling }
		t.Setenv("XDG_DATA_HOME", outsideXDG)

		dir, err := MkdirTemp("", "siegekit-run-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)

		wantParent := filepath.Join(home, ".local", "share", "siegekit", "tmp")
		if filepath.Dir(dir) != wantParent {
			t.Fatalf("dir = %q, want parent %q (sibling/outside XDG must not match)", dir, wantParent)
		}
	})

	t.Run("darwin rejects TMPDIR equal to home", func(t *testing.T) {
		restore()
		root := resolveClean(t.TempDir())
		home := filepath.Join(root, "Users", "alice")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		goos = "darwin"
		userHomeDir = func() (string, error) { return home, nil }
		osTempDir = func() string { return home }
		t.Setenv("XDG_DATA_HOME", "")

		dir, err := MkdirTemp("", "siegekit-run-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)

		wantParent := filepath.Join(home, ".local", "share", "siegekit", "tmp")
		if filepath.Dir(dir) != wantParent {
			t.Fatalf("dir = %q, want relocated parent %q instead of home", dir, wantParent)
		}
	})

	t.Run("darwin rejects group-writable TMPDIR inside home on unix", func(t *testing.T) {
		restore()
		root := resolveClean(t.TempDir())
		home := filepath.Join(root, "Users", "alice")
		shared := filepath.Join(home, "shared-tmp")
		if err := os.MkdirAll(shared, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(shared, 0o755)
		st, err := os.Lstat(shared)
		if err != nil || st.Mode().Perm()&0o077 == 0 {
			t.Skip("host filesystem does not enforce POSIX permission bits")
		}
		goos = "darwin"
		userHomeDir = func() (string, error) { return home, nil }
		osTempDir = func() string { return shared }
		t.Setenv("XDG_DATA_HOME", "")

		dir, err := MkdirTemp("", "siegekit-run-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)

		wantParent := filepath.Join(home, ".local", "share", "siegekit", "tmp")
		if filepath.Dir(dir) != wantParent {
			t.Fatalf("dir = %q, want relocated parent %q when TMPDIR has 0755", dir, wantParent)
		}
	})

	t.Run("darwin respects private 0700 TMPDIR already inside home even with trailing slash", func(t *testing.T) {
		restore()
		root := resolveClean(t.TempDir())
		home := filepath.Join(root, "Users", "alice")
		inside := filepath.Join(home, "sk-tmp")
		if err := os.MkdirAll(inside, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(inside, 0o700)
		goos = "darwin"
		userHomeDir = func() (string, error) { return home, nil }
		osTempDir = func() string { return inside + string(filepath.Separator) }

		dir, err := MkdirTemp("", "siegekit-run-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)

		if filepath.Dir(dir) != inside {
			t.Fatalf("dir = %q, want parent %q", dir, inside)
		}
	})

	t.Run("darwin refuses symlink at siegekit tmp root", func(t *testing.T) {
		restore()
		root := t.TempDir()
		home := filepath.Join(root, "Users", "alice")
		target := filepath.Join(root, "evil")
		parent := filepath.Join(home, ".local", "share", "siegekit")
		for _, p := range []string{target, parent} {
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(target, filepath.Join(parent, "tmp")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		goos = "darwin"
		userHomeDir = func() (string, error) { return home, nil }
		osTempDir = func() string { return filepath.Join(root, "var", "folders", "T") }
		t.Setenv("XDG_DATA_HOME", "")

		if dir, err := MkdirTemp("", "siegekit-run-"); err == nil {
			os.RemoveAll(dir)
			t.Fatalf("expected symlink refusal, got %q", dir)
		} else if !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("unexpected error for symlink: %v", err)
		}
	})

	t.Run("darwin refuses symlink at intermediate parent under home", func(t *testing.T) {
		restore()
		root := t.TempDir()
		home := filepath.Join(root, "Users", "alice")
		evil := filepath.Join(root, "evil")
		share := filepath.Join(home, ".local", "share")
		for _, p := range []string{evil, share} {
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(evil, filepath.Join(share, "siegekit")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		goos = "darwin"
		userHomeDir = func() (string, error) { return home, nil }
		osTempDir = func() string { return filepath.Join(root, "var", "folders", "T") }
		t.Setenv("XDG_DATA_HOME", "")

		if dir, err := MkdirTemp("", "siegekit-run-"); err == nil {
			os.RemoveAll(dir)
			t.Fatalf("expected intermediate symlink refusal, got %q", dir)
		} else if !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("unexpected error for intermediate symlink: %v", err)
		}
	})

	t.Run("darwin ignores non-existent XDG_DATA_HOME beneath escaping symlink", func(t *testing.T) {
		restore()
		root := t.TempDir()
		home := filepath.Join(root, "Users", "alice")
		outside := filepath.Join(root, "outside")
		for _, p := range []string{home, outside} {
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(outside, filepath.Join(home, "link")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		goos = "darwin"
		userHomeDir = func() (string, error) { return home, nil }
		osTempDir = func() string { return filepath.Join(root, "var", "folders", "T") }
		t.Setenv("XDG_DATA_HOME", filepath.Join(home, "link", "nonexistent-xdg"))

		dir, err := MkdirTemp("", "siegekit-run-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)

		wantParent := resolveClean(filepath.Join(home, ".local", "share", "siegekit", "tmp"))
		if filepath.Dir(dir) != wantParent {
			t.Fatalf("dir = %q, want parent %q (must ignore escaping XDG link)", dir, wantParent)
		}
	})

	t.Run("darwin resolves symlinked home ancestor for non-existent XDG_DATA_HOME", func(t *testing.T) {
		restore()
		root := t.TempDir()
		realHome := filepath.Join(root, "Volumes", "Data", "alice")
		linkHome := filepath.Join(root, "Users", "alice")
		for _, p := range []string{realHome, filepath.Dir(linkHome)} {
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(realHome, linkHome); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		goos = "darwin"
		userHomeDir = func() (string, error) { return linkHome, nil }
		osTempDir = func() string { return filepath.Join(root, "var", "folders", "T") }
		t.Setenv("XDG_DATA_HOME", filepath.Join(linkHome, "custom-xdg"))

		dir, err := MkdirTemp("", "siegekit-run-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)

		wantParent := resolveClean(filepath.Join(realHome, "custom-xdg", "siegekit", "tmp"))
		if filepath.Dir(dir) != wantParent {
			t.Fatalf("dir = %q, want parent %q", dir, wantParent)
		}
	})

	t.Run("darwin falls back to os.MkdirTemp if home cannot be read", func(t *testing.T) {
		restore()
		osTmp := t.TempDir()
		oldTMP := os.Getenv("TMPDIR")
		t.Setenv("TMPDIR", osTmp)
		_ = oldTMP

		goos = "darwin"
		userHomeDir = func() (string, error) { return "", errors.New("no home") }
		osTempDir = func() string { return osTmp }

		dir, err := MkdirTemp("", "fallback-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		if filepath.Dir(dir) != osTmp {
			t.Fatalf("fallback dir = %q, want %q", dir, osTmp)
		}
	})
}
