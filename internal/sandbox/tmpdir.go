package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Test hooks for MkdirTemp.
var (
	userHomeDir = os.UserHomeDir
	osTempDir   = os.TempDir
)

// MkdirTemp creates a private 0700 directory matching pattern inside parent,
// just like os.MkdirTemp. On macOS (darwin), when parent is "", container
// VMs (Colima, Lima, Podman Machine) share $HOME by default rather than
// /var/folders, so MkdirTemp keeps explicit TMPDIR paths already under
// $HOME and otherwise relocates the directory under
// $XDG_DATA_HOME/siegekit/tmp (when inside $HOME) or
// $HOME/.local/share/siegekit/tmp (ADR 0095).
func MkdirTemp(parent, pattern string) (string, error) {
	if parent != "" || goos != "darwin" {
		return os.MkdirTemp(parent, pattern)
	}
	root, err := darwinTempRoot()
	if err != nil {
		return "", err
	}
	return os.MkdirTemp(root, pattern)
}

func darwinTempRoot() (string, error) {
	homeRaw, err := userHomeDir()
	if err != nil || homeRaw == "" {
		return "", nil
	}
	home := resolveClean(homeRaw)
	if tmpRaw := osTempDir(); tmpRaw != "" {
		tmp := resolveClean(tmpRaw)
		if tmp != home && isWithin(home, tmp) {
			if st, err := os.Lstat(tmp); err == nil && st.IsDir() && st.Mode()&os.ModeSymlink == 0 && st.Mode().Perm()&0o077 == 0 {
				return tmp, nil
			}
		}
	}
	target := filepath.Join(home, ".local", "share", "siegekit", "tmp")
	if xdg := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(xdg) {
		xdgResolved := resolveClean(xdg)
		if isWithin(home, xdgResolved) {
			target = filepath.Join(xdgResolved, "siegekit", "tmp")
		}
	}
	if err := ensureSafeHierarchy(home, target); err != nil {
		return "", err
	}
	return target, nil
}

// resolveClean cleans p and resolves its deepest existing ancestor so a
// symlink above a not-yet-created suffix cannot bypass containment checks.
func resolveClean(p string) string {
	p = filepath.Clean(p)
	cur := p
	var suffix []string
	for {
		if real, err := filepath.EvalSymlinks(cur); err == nil {
			if len(suffix) == 0 {
				return real
			}
			parts := make([]string, 0, 1+len(suffix))
			parts = append(parts, real)
			for i := len(suffix) - 1; i >= 0; i-- {
				parts = append(parts, suffix[i])
			}
			return filepath.Join(parts...)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
}

func isWithin(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func ensureSafeHierarchy(home, target string) error {
	rel, err := filepath.Rel(home, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("temp root %q escapes home %q", target, home)
	}
	cur := home
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		st, err := os.Lstat(cur)
		if os.IsNotExist(err) {
			if err := os.Mkdir(cur, 0o700); err != nil && !os.IsExist(err) {
				return err
			}
			st, err = os.Lstat(cur)
		}
		if err != nil {
			return err
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("temp root %q must not traverse symlink %q", target, cur)
		}
		if !st.IsDir() {
			return fmt.Errorf("temp root %q is not a directory at %q", target, cur)
		}
	}
	if !isWithin(home, resolveClean(cur)) {
		return fmt.Errorf("temp root %q resolves outside home %q", cur, home)
	}
	return os.Chmod(cur, 0o700) // #nosec G302 -- private owner-only temp root under $HOME
}
