package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
)

// osvEcosystems are the 15 source/lockfile ecosystems SiegeKit downloads for
// offline OSV-Scanner runs (ADR 0098). OS/distro and GIT feeds are deferred
// to M3, and ConanCenter has no offline zip on OSV's bucket.
var osvEcosystems = []string{
	"CRAN",
	"GitHub Actions",
	"Go",
	"Hackage",
	"Hex",
	"Maven",
	"NuGet",
	"OSS-Fuzz",
	"Packagist",
	"Pub",
	"PyPI",
	"RubyGems",
	"SwiftURL",
	"crates.io",
	"npm",
}

// MaxDataSize caps what one data update may leave on disk.
const MaxDataSize int64 = 8 << 30

// stampName is the file, next to the data directory, that records when
// SiegeKit last updated it. The tool cannot write it: it lives outside the
// directory mounted into the update container.
func stampName(root, id string) string { return filepath.Join(root, id+".updated") }

// dataFor returns the data directory for m and a warning if the data is old.
func dataFor(root string, m *manifest.Manifest, now time.Time) (dir, warning string, err error) {
	if root == "" {
		return "", "", errors.New("no data directory configured")
	}
	dir = filepath.Join(root, m.ID)
	st, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return "", "", fmt.Errorf("no %s data yet: run 'siegekit update' first", m.Tool.Name)
	}
	if err != nil {
		return "", "", err
	}
	if !st.IsDir() {
		return "", "", fmt.Errorf("%s is not a directory", dir)
	}
	b, err := os.ReadFile(stampName(root, m.ID))
	if err != nil {
		return dir, "data age unknown; run 'siegekit update'", nil
	}
	updated, err := time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
	if err != nil {
		return dir, "data age unknown; run 'siegekit update'", nil
	}
	if days := int(now.Sub(updated).Hours() / 24); days > m.Data.MaxAgeDays {
		warning = fmt.Sprintf("data is %d days old; run 'siegekit update'", days)
	}
	return dir, warning, nil
}

// UpdateResult is the outcome of updating one plugin's data.
type UpdateResult struct {
	ID  string
	Err error
}

// Update downloads data for each selected plugin that declares a data
// section (ADR 0014). Each update runs in its own container with network
// access but no target or user files mounted, through egress when set
// (ADR 0066). New data replaces the old only
// after the update succeeds, so a failed update leaves the previous data.
func Update(ctx context.Context, ex Executor, selected []*manifest.Manifest, root, workDir string, egress sandbox.Egress) ([]UpdateResult, error) {
	if !filepath.IsAbs(root) {
		return nil, fmt.Errorf("data directory %q must be an absolute path", root)
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	// The sandbox opens each new data directory to any container user, which
	// is only safe while the parent is private.
	if err := os.Chmod(root, 0o700); err != nil { // #nosec G302 -- a directory: owner-only is the strictest useful mode
		return nil, err
	}
	work, err := sandbox.MkdirTemp(workDir, "siegekit-update-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	var out []UpdateResult
	for _, m := range selected {
		if m.Data == nil {
			continue
		}
		if err := ctx.Err(); err != nil {
			return out, err
		}
		if why := engineHung(ex); why != "" {
			out = append(out, UpdateResult{ID: m.ID, Err: fmt.Errorf("not started, because an earlier update timed out waiting for the engine (%s)", why)})
			continue
		}
		out = append(out, UpdateResult{ID: m.ID, Err: updateOne(ctx, ex, m, root, work, egress)})
	}
	return out, ctx.Err()
}

func updateOne(ctx context.Context, ex Executor, m *manifest.Manifest, root, work string, egress sandbox.Egress) error {
	image, ok := ImageFor(m)
	if !ok {
		return fmt.Errorf("no container image for linux/%s", runtime.GOARCH)
	}
	rm := func(dir string) error {
		return removeDataTree(ctx, ex, image, m.Data.Mount, work, dir)
	}
	if err := removeLeftovers(root, m.ID, rm); err != nil {
		return err
	}
	cpus := min(m.Resources.CPUs, runtime.NumCPU())
	args := make([]string, len(m.Data.UpdateArgs))
	r := strings.NewReplacer("{data}", m.Data.Mount, "{threads}", strconv.Itoa(cpus))
	for i, a := range m.Data.UpdateArgs {
		args[i] = r.Replace(a)
	}
	fresh, err := os.MkdirTemp(root, "."+m.ID+"-new-")
	if err != nil {
		return err
	}
	keep := false
	defer func() {
		if !keep {
			_ = rm(fresh) // best effort; removeLeftovers retries next time
		}
	}()
	out, err := os.MkdirTemp(work, m.ID+"-")
	if err != nil {
		return err
	}
	var inputDir string
	if m.ID == "osv-scanner" {
		inputDir, err = writeOSVUpdateStub(work)
		if err != nil {
			return err
		}
	}
	res, err := ex.Run(ctx, sandbox.Spec{
		Image: image, Args: args, Env: m.Run.Env, OutDir: out, InputDir: inputDir, Network: "egress", Egress: egress,
		AllowedHosts: slices.Clone(m.Data.AllowedHosts),
		DataDir:      fresh, DataMount: m.Data.Mount, DataWritable: true,
		CPUs: cpus, MemoryMiB: m.Resources.MemoryMiB,
		// Downloads are staged in /tmp (Trivy keeps two copies of its
		// 134 MiB archive), so updates get half the memory limit there.
		TmpMiB:  m.Resources.MemoryMiB / 2,
		Timeout: time.Duration(m.Resources.TimeoutSeconds) * time.Second,
	})
	switch {
	case err != nil:
		return err
	case res.Status == sandbox.TimedOut:
		return fmt.Errorf("stopped after %d seconds", m.Resources.TimeoutSeconds)
	case res.Status == sandbox.Failed || res.ExitCode != 0:
		return fmt.Errorf("update failed (exit code %d): %s", res.ExitCode, lastLine(res.Stderr))
	}
	size, files, err := treeSize(fresh)
	if err != nil {
		return err
	}
	if files == 0 {
		return errors.New("update wrote no data")
	}
	if size > MaxDataSize {
		return fmt.Errorf("update wrote %d bytes, more than the %d byte limit", size, MaxDataSize)
	}

	// Swap in the new data: move the old directory aside, rename the new one
	// into place, then delete the old one.
	dir := filepath.Join(root, m.ID)
	var old string
	if _, err := os.Lstat(dir); err == nil {
		old = filepath.Join(root, "."+m.ID+"-old-"+strconv.FormatInt(time.Now().UnixNano(), 36))
		if err := os.Rename(dir, old); err != nil {
			return err
		}
	}
	if err := os.Rename(fresh, dir); err != nil {
		if old != "" {
			if rerr := os.Rename(old, dir); rerr != nil {
				return fmt.Errorf("%w; the previous data is in %s and could not be moved back: %v", err, old, rerr)
			}
		}
		return err
	}
	keep = true
	if old != "" {
		// A failure leaves the old copy behind; the next update removes it.
		_ = rm(old)
	}
	return writeStamp(root, m.ID, time.Now().UTC())
}

// removeDataTree removes a plugin data directory, falling back to an
// OpenDataOnly waiter container when an interrupted update under a rootless
// engine left subordinate-UID subdirectories the host user cannot unlink
// directly (ADR 0098).
func removeDataTree(ctx context.Context, ex Executor, image, mount, work, dir string) error {
	err := os.RemoveAll(dir)
	if err == nil || !errors.Is(err, fs.ErrPermission) || ex == nil || engineHung(ex) != "" || image == "" || mount == "" || work == "" || ctx.Err() != nil {
		return err
	}
	out, merr := os.MkdirTemp(work, "open-data-")
	if merr != nil {
		return errors.Join(err, merr)
	}
	defer os.RemoveAll(out)
	res, rerr := ex.Run(ctx, sandbox.Spec{
		Image: image, OutDir: out, Network: "none",
		DataDir: dir, DataMount: mount, DataWritable: true, OpenDataOnly: true,
		CPUs: 1, MemoryMiB: 128, Timeout: 60 * time.Second,
	})
	if remErr := os.RemoveAll(dir); remErr != nil {
		if rerr != nil {
			return errors.Join(remErr, rerr)
		}
		if res != nil && res.Status != sandbox.Completed {
			return fmt.Errorf("%w (open-data container %s: %s)", remErr, res.Status, lastLine(res.Stderr))
		}
		return remErr
	}
	return nil
}

// removeLeftovers deletes the new and old data directories that an
// interrupted or partly failed update left in root, which can be large.
func removeLeftovers(root, id string, rm func(string) error) error {
	if rm == nil {
		rm = os.RemoveAll
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() && (strings.HasPrefix(n, "."+id+"-new-") || strings.HasPrefix(n, "."+id+"-old-")) {
			if err := rm(filepath.Join(root, n)); err != nil {
				return fmt.Errorf("remove leftover %s: %w", n, err)
			}
		}
	}
	return nil
}

func writeStamp(root, id string, t time.Time) error {
	tmp, err := os.CreateTemp(root, ".stamp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(t.Format(time.RFC3339) + "\n"); err != nil {
		tmp.Close() // #nosec G104 -- the write error is returned instead
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), stampName(root, id))
}

// treeSize returns the total size and count of regular files under dir,
// without following symlinks.
func treeSize(dir string) (size int64, files int, err error) {
	err = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			info, err := d.Info()
			if err != nil {
				return err
			}
			size += info.Size()
			files++
		}
		return nil
	})
	return size, files, err
}

// writeOSVUpdateStub creates a read-only input directory holding an
// osv-scanner-custom.json lockfile with one synthetic package per supported
// source/lockfile ecosystem so osv-scanner downloads only those offline DBs
// (ADR 0098).
func writeOSVUpdateStub(work string) (string, error) {
	dir, err := os.MkdirTemp(work, "osv-input-")
	if err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o755); err != nil { // #nosec G302 -- read-only input dir inside 0700 work dir, readable by container user
		return "", err
	}
	type pkg struct {
		Name      string `json:"name"`
		Version   string `json:"version"`
		Ecosystem string `json:"ecosystem"`
	}
	type pkgEntry struct {
		Package pkg `json:"package"`
	}
	type resultEntry struct {
		Source struct {
			Path string `json:"path"`
			Type string `json:"type"`
		} `json:"source"`
		Packages []pkgEntry `json:"packages"`
	}
	var entry resultEntry
	entry.Source.Path = "stub"
	entry.Source.Type = "lockfile"
	for _, eco := range osvEcosystems {
		entry.Packages = append(entry.Packages, pkgEntry{
			Package: pkg{Name: "siegekit-offline-db-stub", Version: "0.0.0", Ecosystem: eco},
		})
	}
	b, err := json.Marshal(struct {
		Results []resultEntry `json:"results"`
	}{Results: []resultEntry{entry}})
	if err != nil {
		return "", err
	}
	stubPath := filepath.Join(dir, "osv-scanner-custom.json")
	if err := os.WriteFile(stubPath, b, 0o644); err != nil { // #nosec G306 -- non-secret stub inside 0700 work dir
		return "", err
	}
	if err := os.Chmod(stubPath, 0o644); err != nil { // #nosec G302 -- readable by container user even under a restrictive host umask
		return "", err
	}
	return dir, nil
}
