//go:build unix

package files

import (
	"archive/tar"
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestUnpackRestrictiveUmask verifies that Unpack and Fetch produce
// container-readable permissions (0755 dirs/executables, 0644 files) even when
// the host process has a restrictive umask like 0077, and that Unpack refuses
// to traverse a pre-existing directory symlink inside dir.
func TestUnpackRestrictiveUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(old) })

	body := tgz(t,
		entry{"tool-1.0/", tar.TypeDir, 0o755, "", ""},
		entry{"tool-1.0/empty/", tar.TypeDir, 0o755, "", ""},
		entry{"tool-1.0/sub/bin/tool", tar.TypeReg, 0o755, "#!", ""},
		entry{"tool-1.0/README", tar.TypeReg, 0o600, "hi", ""},
	)

	dir := t.TempDir()
	if err := Unpack(body, "/r/t.tar.gz", "archive", dir); err != nil {
		t.Fatalf("Unpack archive: %v", err)
	}
	for _, rel := range []string{"tool-1.0", "tool-1.0/empty", "tool-1.0/sub", "tool-1.0/sub/bin"} {
		st, err := os.Stat(filepath.Join(dir, rel))
		if err != nil {
			t.Fatalf("stat %s: %v", rel, err)
		}
		if got := st.Mode().Perm(); got != 0o755 {
			t.Errorf("%s mode = %04o, want 0755", rel, got)
		}
	}
	if st, err := os.Stat(filepath.Join(dir, "tool-1.0/sub/bin/tool")); err != nil || st.Mode().Perm() != 0o755 {
		t.Errorf("executable mode = %v, err = %v", st, err)
	}
	if st, err := os.Stat(filepath.Join(dir, "tool-1.0/README")); err != nil || st.Mode().Perm() != 0o644 {
		t.Errorf("regular file mode = %v, err = %v", st, err)
	}

	binDir := t.TempDir()
	if err := Unpack([]byte("ELF"), "/r/tool", "binary", binDir); err != nil {
		t.Fatalf("Unpack binary: %v", err)
	}
	if st, err := os.Stat(filepath.Join(binDir, "tool")); err != nil || st.Mode().Perm() != 0o755 {
		t.Errorf("binary mode = %v, err = %v", st, err)
	}

	// Fetch must leave the cache directory itself and all unpacked directories at 0755.
	c := server(t, "tool.tar.gz", body)
	root := t.TempDir()
	a := pin(body, "https://github.com/owner/tool/releases/download/v1/tool.tar.gz")
	if err := Fetch(context.Background(), c, root, a); err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	for _, p := range []string{
		Dir(root, a),
		filepath.Join(Dir(root, a), "tool-1.0"),
		filepath.Join(Dir(root, a), "tool-1.0/sub/bin"),
	} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if got := st.Mode().Perm(); got != 0o755 {
			t.Errorf("%s mode = %04o, want 0755", p, got)
		}
	}

	// Unpack must refuse to traverse a pre-existing symlink directory.
	symDir := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(symDir, "tool-1.0")); err != nil {
		t.Fatal(err)
	}
	if err := Unpack(body, "/r/t.tar.gz", "archive", symDir); err == nil {
		t.Fatal("Unpack traversed pre-existing symlink directory")
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("wrote through symlink directory: %v", entries)
	}
}
