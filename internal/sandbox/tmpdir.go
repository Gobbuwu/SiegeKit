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
		if isWithin(home, tmp) {
			return filepath.Clean(tmpRaw), nil
		}
	}
	root := filepath.Join(filepath.Clean(homeRaw), ".local", "share", "siegekit", "tmp")
	if xdg := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(xdg) && isWithin(home, resolveClean(xdg)) {
		root = filepath.Join(filepath.Clean(xdg), "siegekit", "tmp")
	}
	if err := ensurePrivateDir(root); err != nil {
		return "", err
	}
	return root, nil
}

func resolveClean(p string) string {
	p = filepath.Clean(p)
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real
	}
	return p
}

func isWithin(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func ensurePrivateDir(dir string) error {
	if st, err := os.Lstat(dir); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("temp root %q must not be a symlink", dir)
		}
		if !st.IsDir() {
			return fmt.Errorf("temp root %q is not a directory", dir)
		}
	} else if !os.IsNotExist(err) {
		return err
	} else {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		st, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return fmt.Errorf("temp root %q must be a real directory", dir)
		}
	}
	return os.Chmod(dir, 0o700) // #nosec G302 -- private owner-only temp root under $HOME
}
