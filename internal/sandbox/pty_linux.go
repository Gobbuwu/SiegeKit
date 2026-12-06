package sandbox

import (
	"errors"
	"os"
	"strconv"
	"syscall"
	"unsafe"
)

// tiocgptpeer is TIOCGPTPEER, _IO('T', 0x41) on amd64 and arm64 (Linux
// 4.13, include/uapi/asm-generic/ioctls.h; the syscall package has no name
// for it).
const tiocgptpeer = 0x5441

// openPeer opens the pty's terminal end from the master itself
// (TIOCGPTPEER), so it is this pty's even where /dev/pts is another devpts
// instance than the one behind /dev/ptmx (some containers and chroots).
// Kernels before 4.13 answer ENOTTY or EINVAL: then the name is used.
func openPeer(ptm *os.File) (*os.File, error) {
	name, err := ptsName(ptm)
	if err != nil {
		return nil, err
	}
	fd, err := ioctl(ptm, tiocgptpeer, uintptr(os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC))
	switch {
	case err == nil:
		return os.NewFile(fd, name), nil
	case errors.Is(err, syscall.ENOTTY), errors.Is(err, syscall.EINVAL):
		return openByName(name)
	default:
		return nil, err
	}
}

// ptsName unlocks the pty and names its terminal end (Linux: TIOCSPTLCK,
// TIOCGPTN).
func ptsName(ptm *os.File) (string, error) {
	var unlock int32
	if _, err := ioctl(ptm, syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); err != nil { // #nosec G103 -- the unlock ioctl reads this value
		return "", err
	}
	var n uint32
	if _, err := ioctl(ptm, syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n))); err != nil { // #nosec G103 -- the ioctl writes the pty number here
		return "", err
	}
	return "/dev/pts/" + strconv.FormatUint(uint64(n), 10), nil
}
