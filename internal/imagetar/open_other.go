//go:build !unix

package imagetar

import "os"

func openArchiveNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY, 0) // #nosec G304 -- non-unix Lstat check guards symlinks before open
}
