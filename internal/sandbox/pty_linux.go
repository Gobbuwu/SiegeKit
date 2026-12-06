package sandbox

import (
	"os"
	"strconv"
	"syscall"
	"unsafe"
)

// ptsName unlocks the pty and names its terminal end (Linux: TIOCSPTLCK,
// TIOCGPTN).
func ptsName(ptm *os.File) (string, error) {
	var unlock int32
	if err := ioctl(ptm, syscall.TIOCSPTLCK, unsafe.Pointer(&unlock)); err != nil { // #nosec G103 -- the unlock ioctl reads this value
		return "", err
	}
	var n uint32
	if err := ioctl(ptm, syscall.TIOCGPTN, unsafe.Pointer(&n)); err != nil { // #nosec G103 -- the ioctl writes the pty number here
		return "", err
	}
	return "/dev/pts/" + strconv.FormatUint(uint64(n), 10), nil
}
