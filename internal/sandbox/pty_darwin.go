package sandbox

import (
	"bytes"
	"os"
	"syscall"
	"unsafe"
)

// ptsName grants and unlocks the pty and names its terminal end (macOS:
// TIOCPTYGRANT, TIOCPTYUNLK, TIOCPTYGNAME, as posix_openpt's grantpt,
// unlockpt and ptsname do).
func ptsName(ptm *os.File) (string, error) {
	if err := ioctl(ptm, syscall.TIOCPTYGRANT, nil); err != nil {
		return "", err
	}
	if err := ioctl(ptm, syscall.TIOCPTYUNLK, nil); err != nil {
		return "", err
	}
	var b [128]byte
	if err := ioctl(ptm, syscall.TIOCPTYGNAME, unsafe.Pointer(&b)); err != nil { // #nosec G103 -- the ioctl writes the name here
		return "", err
	}
	n := bytes.IndexByte(b[:], 0)
	if n < 0 {
		n = len(b)
	}
	return string(b[:n]), nil
}
