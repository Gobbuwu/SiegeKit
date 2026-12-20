package sandbox

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"
)

// MaxImageArchiveBytes caps a user-supplied or engine-saved image tar archive.
const MaxImageArchiveBytes int64 = 2 << 30 // 2 GiB

// CheckImageRef verifies that a user-supplied container image reference is
// non-empty, bounded, printable ASCII, and does not begin with '-' (flag
// injection prevention, ADR 0115 / threat model T1).
func CheckImageRef(ref string) error {
	if len(ref) == 0 || len(ref) > 256 {
		return fmt.Errorf("image reference must be 1 to 256 characters")
	}
	c0 := ref[0]
	isAlnum := (c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || (c0 >= '0' && c0 <= '9')
	if !isAlnum {
		return fmt.Errorf("image reference %q must start with a letter or digit", ref)
	}
	for i := 0; i < len(ref); i++ {
		if ref[i] < '!' || ref[i] > '~' {
			return fmt.Errorf("image reference %q contains whitespace or invalid characters", ref)
		}
	}
	return nil
}

// HasAnyImage reports whether the container engine already has ref (which may
// be a tag, digest ref, or image ID rather than only a digest-pinned tool
// image) without pulling.
func (e *Engine) HasAnyImage(ctx context.Context, ref string) (bool, error) {
	if err := CheckImageRef(ref); err != nil {
		return false, err
	}
	return e.hasImageRef(ctx, ref)
}

// PullRef pulls a user target image ref (tag or digest) using SiegeKit's bounded
// retry pull loop.
func (e *Engine) PullRef(ctx context.Context, ref string) error {
	if err := CheckImageRef(ref); err != nil {
		return err
	}
	return e.pullWithRetry(ctx, ref)
}

// SaveImage exports a locally present image ref from the container engine into
// dstTar via `<engine> image save`, capped at MaxImageArchiveBytes.
func (e *Engine) SaveImage(ctx context.Context, ref, dstTar string) error {
	if err := CheckImageRef(ref); err != nil {
		return err
	}
	if err := requirePrivateParent(dstTar); err != nil {
		return err
	}
	f, err := os.OpenFile(dstTar, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644) // #nosec G302 G304 -- exclusive archive in private work parent, readable by container user
	if err != nil {
		return fmt.Errorf("create image archive: %w", err)
	}
	if err := os.Chmod(dstTar, 0o644); err != nil { // #nosec G302 -- readable inside read-only input dir by container UID
		_ = f.Close()
		_ = os.Remove(dstTar)
		return err
	}

	cmd := e.command(ctx, 15*time.Minute, "image", "save", ref)
	defer cmd.cancel()
	var errOut tailBuffer
	cmd.Stderr = &errOut

	lw := &limitedWriter{w: f, max: MaxImageArchiveBytes}
	cmd.Stdout = lw
	runErr := cmd.Run()
	clErr := f.Close()

	if lw.overflow {
		_ = os.Remove(dstTar)
		return fmt.Errorf("saved image %q exceeds %d MiB limit", ref, MaxImageArchiveBytes>>20)
	}
	if runErr != nil {
		_ = os.Remove(dstTar)
		msg := strings.TrimSpace(lastLine(errOut.String(), runErr))
		if msg == "" {
			msg = cmd.failure("", runErr).Error()
		}
		return fmt.Errorf("save image %q: %s", ref, msg)
	}
	if clErr != nil {
		_ = os.Remove(dstTar)
		return clErr
	}
	if lw.written == 0 {
		_ = os.Remove(dstTar)
		return fmt.Errorf("save image %q wrote 0 bytes", ref)
	}
	return nil
}

type limitedWriter struct {
	w        io.Writer
	max      int64
	written  int64
	overflow bool
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.overflow {
		return 0, fmt.Errorf("archive exceeds %d bytes", l.max)
	}
	if int64(len(p)) > l.max-l.written {
		l.overflow = true
		return 0, fmt.Errorf("archive exceeds %d bytes", l.max)
	}
	n, err := l.w.Write(p)
	l.written += int64(n)
	return n, err
}
