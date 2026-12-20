package fuzz

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Gobbuwu/SiegeKit/internal/checks"
	"github.com/Gobbuwu/SiegeKit/internal/report"
)

// Staging size caps protect host disk during ephemeral workspace copies.
const (
	MaxStageFileBytes  int64 = 32 << 20
	MaxStageTotalBytes int64 = 512 << 20
)

// StageRepo copies regular files from src into dst without following symlinks
// or mutating src. Directory permissions inside dst are opened so unprivileged
// container users can write build caches, corpora, and crash artifacts into
// the disposable scratch workspace while the parent scratch directory remains
// owner-only (0700).
func StageRepo(ctx context.Context, src, dst string) ([]report.Gap, error) {
	srcRoot, err := os.OpenRoot(src)
	if err != nil {
		return nil, fmt.Errorf("open target root: %w", err)
	}
	defer srcRoot.Close()

	if err := os.MkdirAll(dst, 0o777); err != nil { // #nosec G301 -- inside owner-only private scratch directory
		return nil, err
	}
	if err := os.Chmod(dst, 0o777); err != nil { // #nosec G302 -- container user may differ from host caller
		return nil, err
	}

	var (
		gaps       []report.Gap
		count      int
		totalBytes int64
	)
	err = filepath.WalkDir(src, func(p string, d fs.DirEntry, werr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if werr != nil {
			return werr
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		slashRel := filepath.ToSlash(rel)
		if slashRel == "." {
			return nil
		}
		count++
		if count > checks.MaxFiles {
			return checks.ErrTooManyFiles
		}
		if d.Type()&os.ModeSymlink != 0 {
			gaps = append(gaps, report.Gap{
				Cause:  report.GapSymlink,
				Path:   slashRel,
				Detail: "symlink skipped while staging fuzz workspace",
			})
			return nil
		}
		outPath := filepath.Join(dst, rel)
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			if err := os.MkdirAll(outPath, 0o777); err != nil { // #nosec G301 -- inside owner-only private scratch directory
				return err
			}
			return os.Chmod(outPath, 0o777) // #nosec G302 -- container user may differ from host caller
		}
		if !d.Type().IsRegular() {
			gaps = append(gaps, report.Gap{
				Cause:  report.GapNotParsed,
				Path:   slashRel,
				Detail: "non-regular file skipped while staging fuzz workspace",
			})
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > MaxStageFileBytes {
			gaps = append(gaps, report.Gap{
				Cause:  report.GapTooLarge,
				Path:   slashRel,
				Detail: fmt.Sprintf("file exceeds %d MiB staging limit", MaxStageFileBytes>>20),
			})
			return nil
		}
		if totalBytes+info.Size() > MaxStageTotalBytes {
			gaps = append(gaps, report.Gap{
				Cause:  report.GapOverLimit,
				Path:   slashRel,
				Detail: fmt.Sprintf("repository exceeds %d MiB staging limit", MaxStageTotalBytes>>20),
			})
			return nil
		}

		in, err := srcRoot.Open(rel)
		if err != nil {
			gaps = append(gaps, report.Gap{
				Cause:  report.GapNotParsed,
				Path:   slashRel,
				Detail: err.Error(),
			})
			return nil
		}
		defer in.Close()

		mode := os.FileMode(0o644)
		if info.Mode()&0o111 != 0 {
			mode = 0o755
		}
		out, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) // #nosec G302 G304 -- newly staged inside private scratch workspace
		if err != nil {
			return err
		}
		n, copyErr := io.Copy(out, io.LimitReader(in, MaxStageFileBytes))
		if copyErr == nil {
			copyErr = out.Chmod(mode)
		}
		if cerr := out.Close(); copyErr == nil {
			copyErr = cerr
		}
		if copyErr != nil {
			return copyErr
		}
		totalBytes += n
		return nil
	})
	return gaps, err
}
