//go:build unix

package imagetar

import (
	"os"
	"syscall"
)

func openArchiveNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- path verified as non-symlink regular file
}
