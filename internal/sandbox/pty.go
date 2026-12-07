//go:build linux || darwin

package sandbox

import (
	"os"
	"syscall"
	"unsafe"
)

// openPTY opens a pseudo-terminal pair for an engine pull (ADR 0086):
// Docker and Podman print byte progress only to a terminal, and Podman
// only to one with a window size. The child gets the terminal end; the
// caller reads the other. Neither end is ever the caller's own terminal.
// The ioctls go through SyscallConn, not Fd, which would put the file in
// blocking mode so that Close no longer ends a Read in progress.
func openPTY() (ptm, pts *os.File, err error) {
	ptm, err = os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	if pts, err = openPeer(ptm); err != nil {
		_ = ptm.Close()
		return nil, nil, err
	}
	// 40 rows, 160 columns: Podman draws no bars in a 0x0 window.
	ws := [4]uint16{40, 160, 0, 0}
	if _, err = ioctl(pts, syscall.TIOCSWINSZ, uintptr(unsafe.Pointer(&ws))); err != nil { // #nosec G103 -- the window-size ioctl reads this struct
		_ = ptm.Close()
		_ = pts.Close()
		return nil, nil, err
	}
	return ptm, pts, nil
}

// openByName opens a pty's terminal end by the name the kernel gave.
func openByName(name string) (*os.File, error) {
	return os.OpenFile(name, os.O_RDWR|syscall.O_NOCTTY, 0) // #nosec G304 -- the kernel's name for this pty's terminal end
}

// ioctl runs an ioctl on f and returns its result.
func ioctl(f *os.File, req, arg uintptr) (uintptr, error) {
	c, err := f.SyscallConn()
	if err != nil {
		return 0, err
	}
	var r uintptr
	var errno syscall.Errno
	if err := c.Control(func(fd uintptr) {
		r, _, errno = syscall.Syscall(syscall.SYS_IOCTL, fd, req, arg)
	}); err != nil {
		return 0, err
	}
	if errno != 0 {
		return 0, errno
	}
	return r, nil
}
