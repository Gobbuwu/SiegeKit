package sandbox

import (
	"bytes"
	"os"
	"syscall"
	"unsafe"
)

// openPeer opens the pty's terminal end by its name.
func openPeer(ptm *os.File) (*os.File, error) {
	name, err := ptsName(ptm)
	if err != nil {
		return nil, err
	}
	return os.OpenFile(name, os.O_RDWR|syscall.O_NOCTTY, 0) // #nosec G304 -- the kernel's name for this pty's terminal end
}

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
