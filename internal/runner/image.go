package runner

import (
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"syscall"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/imagetar"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
)

// ImageOptions configures a local container image or archive scan (ADR 0115).
type ImageOptions struct {
	Version     string
	Environment *report.Environment
	Target      string // display label recorded in the report (ref or archive path)
	ArchivePath string // absolute host path to image tar archive
	WorkDir     string // root for private temp directories; "" uses OS temp dir
	DataRoot    string // host path holding vulnerability DBs
	FilesRoot   string // host path holding pinned plugin artifacts
	Unavailable map[string]report.Unavailable
	Notes       map[string]string
}

// RunImage executes selected container-image-capable plugins offline against an
// image archive (ADR 0115).
func RunImage(ctx context.Context, ex Executor, selected []*manifest.Manifest, opt ImageOptions) (*report.Run, error) {
	if opt.Target == "" {
		return nil, fmt.Errorf("image target label is required")
	}
	work, err := sandbox.MkdirTemp(opt.WorkDir, "siegekit-image-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(work) }()

	run := &report.Run{
		SiegeKitVersion: opt.Version,
		Target:          opt.Target,
		Mode:            "local",
		Started:         time.Now().UTC(),
		Environment:     opt.Environment,
	}
	if run.Environment == nil {
		run.Environment = Environment(ctx, ex)
	}

	var archiveDir string
	var extractDir string
	var extractRes imagetar.Result
	var needExtract bool
	hasRunnable := false
	for _, m := range selected {
		if _, ok := opt.Unavailable[m.ID]; !ok {
			hasRunnable = true
			if m.ID != "trivy" {
				needExtract = true
			}
		}
	}

	if hasRunnable {
		archiveDir, err = stageImageArchive(opt.ArchivePath, filepath.Join(work, "archive"))
		if err != nil {
			return nil, err
		}
		if needExtract {
			extractDir = filepath.Join(work, "extracted")
			if err := os.MkdirAll(extractDir, 0o755); err != nil { // #nosec G301 -- inside 0700 work dir; readable by container UID
				return nil, fmt.Errorf("create extracted image dir: %w", err)
			}
			if err := os.Chmod(extractDir, 0o755); err != nil { // #nosec G302 -- readable by non-root container user
				return nil, fmt.Errorf("chmod extracted image dir: %w", err)
			}
			extractRes, err = imagetar.Extract(ctx, filepath.Join(archiveDir, "image.tar"), extractDir)
			if err != nil {
				return nil, fmt.Errorf("extract image archive: %w", err)
			}
			// Remove any layer-provided .gitleaksignore without following links
			// so untrusted image layers cannot hide findings (T22).
			extRoot, err := os.OpenRoot(extractDir)
			if err != nil {
				return nil, fmt.Errorf("open extracted image root: %w", err)
			}
			if err := extRoot.RemoveAll(".gitleaksignore"); err != nil {
				_ = extRoot.Close()
				return nil, fmt.Errorf("remove image .gitleaksignore: %w", err)
			}
			if err := extRoot.Close(); err != nil {
				return nil, fmt.Errorf("close extracted image root: %w", err)
			}
		}
	}

	var all []findings.Finding
	for _, m := range selected {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if u, ok := opt.Unavailable[m.ID]; ok {
			run.Plugins = append(run.Plugins, u.Result(m.ID, m.Family, m.Tool.Name, m.Tool.Version))
			continue
		}
		f, fs := runImagePlugin(ctx, ex, m, opt, work, archiveDir, extractDir, extractRes)
		run.Plugins = append(run.Plugins, f.Done())
		all = append(all, fs...)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	findings.RedactCredentialsSlice(all)
	run.Findings = findings.Dedupe(all)
	if run.Findings == nil {
		run.Findings = []findings.Finding{}
	}
	run.Finished = time.Now().UTC()
	return run, nil
}

func runImagePlugin(ctx context.Context, ex Executor, m *manifest.Manifest, opt ImageOptions, work, archiveDir, extractDir string, extractRes imagetar.Result) (*report.Finish, []findings.Finding) {
	f := report.NewFinish(m.ID, m.Family, m.Tool.Name, m.Tool.Version)
	fail := func(format string, a ...any) (*report.Finish, []findings.Finding) {
		f.Fail("", fmt.Sprintf(format, a...))
		return f, nil
	}
	if !slices.Contains(m.Targets, "image") {
		f.Skip(report.CauseUnsupported, fmt.Sprintf("plugin %s does not support image targets", m.ID))
		return f, nil
	}
	image, ok := ImageFor(m)
	if !ok {
		f.Skip(report.CausePlatform, fmt.Sprintf("no container image for linux/%s", runtime.GOARCH))
		return f, nil
	}
	if why := engineHung(ex); why != "" {
		return fail("not started, because an earlier container check timed out waiting for the engine (%s)", why)
	}

	var dataDir, dataMount, warning string
	if m.Data != nil {
		var err error
		dataDir, warning, err = dataFor(opt.DataRoot, m, time.Now())
		if err != nil {
			return fail("%v", err)
		}
		dataMount = m.Data.Mount
	}
	fileMounts, err := FileMounts(m, opt.FilesRoot)
	if err != nil {
		return fail("%v", err)
	}
	out, err := os.MkdirTemp(work, m.ID+"-")
	if err != nil {
		return fail("create output directory: %v", err)
	}

	cpus := min(m.Resources.CPUs, runtime.NumCPU())
	spec := sandbox.Spec{
		Image:      image,
		OutDir:     out,
		Network:    "none",
		DataDir:    dataDir,
		DataMount:  dataMount,
		Files:      fileMounts,
		CPUs:       cpus,
		MemoryMiB:  m.Resources.MemoryMiB,
		Timeout:    time.Duration(m.Resources.TimeoutSeconds) * time.Second,
		StdoutFile: stdoutFile(m),
		StderrFile: stderrFile(m),
	}

	if m.ID == "trivy" {
		spec.Args = []string{
			"image",
			"--input", sandbox.InputMount + "/image.tar",
			"--cache-dir", "/tmp/trivy",
			"--cache-backend", "memory",
			"--skip-db-update",
			"--skip-java-db-update",
			"--skip-check-update",
			"--offline-scan",
			"--scanners", "vuln,secret",
			"--list-all-pkgs",
			"--format", "json",
			"--output", sandbox.OutMount + "/" + m.Output.File,
			"--debug",
			"--no-progress",
		}
		spec.Env = m.Run.Env
		spec.InputDir = archiveDir
	} else {
		if extractRes.TooManyFiles {
			f.Stop(report.StopFileLimit, "image archive exceeded 200,000 extracted files")
			addImageExtractGaps(f, extractRes.Skipped)
			return f, nil
		}
		args, err := substitute(m.Run.Args, cpus, dataMount)
		if err != nil {
			return fail("%v", err)
		}
		env, configFile := m.Run.Env, ""
		if m.Run.GitleaksRules != "" {
			var input string
			env, configFile, input, err = gitleaksImageConfig(m, work)
			if err != nil {
				return fail("%v", err)
			}
			f.SetInput(input)
		}
		spec.Args = args
		spec.Env = env
		spec.ConfigFile = configFile
		spec.TargetDir = extractDir
		spec.InTarget = m.Run.InRepoRoot
	}

	res, err := ex.Run(ctx, spec)
	if err == nil {
		f.SetUsage(usage(res, spec))
	}

	var kept bool
	keep := func() ([]findings.Finding, error) {
		var suppressed int
		fs, meta, err := readReportWithMeta(filepath.Join(out, m.Output.File), m, &suppressed, reportContext{})
		if err != nil {
			return nil, err
		}
		addBanditGaps(f, meta.banditErrors)
		kept = true
		f.SetSuppressed(suppressed)
		return fs, nil
	}

	var fs []findings.Finding
	switch {
	case err != nil:
		return fail("%v", err)
	case res.Stop != "":
		fs = stopped(f, report.Stop(res.Stop), res.StopReason, keep)
		if kept {
			applyStoppedPassiveGaps(f, m, out)
		}
	case res.Status == sandbox.Failed:
		return fail("%s", lastLine(failureOutput(res.Stderr, out, m)))
	case res.ExitCode != 0 && !slices.Contains(m.Run.FindingsExitCodes, res.ExitCode):
		return fail("tool exited with code %d: %s", res.ExitCode, lastLine(failureOutput(res.Stderr, out, m)))
	default:
		var kerr error
		if fs, kerr = keep(); kerr != nil {
			return fail("%v", kerr)
		}
		applyPassiveCompleteness(ctx, ex, f, m, image, work, out, spec.TargetDir, len(fs))
	}
	if !kept {
		return f, fs
	}
	if m.ID != "trivy" {
		addImageExtractGaps(f, extractRes.Skipped)
	}
	f.InputNote(opt.Notes[m.ID])
	if warning != "" {
		f.Note(warning)
	}
	return f, fs
}

func stageImageArchive(srcPath, archiveDir string) (string, error) {
	return stageInputFile(srcPath, archiveDir, "image.tar", "image archive", sandbox.MaxImageArchiveBytes)
}

func stageInputFile(srcPath, dstDir, dstName, label string, maxBytes int64) (string, error) {
	if !filepath.IsAbs(srcPath) {
		return "", fmt.Errorf("%s %q must be an absolute path", label, srcPath)
	}
	src, err := os.OpenFile(srcPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- user-selected input file; symlinks refused
	if err != nil {
		return "", fmt.Errorf("open %s %q: %w", label, srcPath, err)
	}
	defer func() { _ = src.Close() }()

	st, err := src.Stat()
	if err != nil {
		return "", fmt.Errorf("stat %s %q: %w", label, srcPath, err)
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s %q must be a regular file", label, srcPath)
	}
	if st.Size() == 0 {
		return "", fmt.Errorf("%s %q is empty", label, srcPath)
	}
	if st.Size() > maxBytes {
		return "", fmt.Errorf("%s %q exceeds %d MiB limit", label, srcPath, maxBytes>>20)
	}

	if err := os.MkdirAll(dstDir, 0o755); err != nil { // #nosec G301 -- inside 0700 work dir; readable by container UID
		return "", fmt.Errorf("create staged %s dir: %w", label, err)
	}
	if err := os.Chmod(dstDir, 0o755); err != nil { // #nosec G302 -- readable by non-root container user
		return "", fmt.Errorf("chmod staged %s dir: %w", label, err)
	}
	dstPath := filepath.Join(dstDir, dstName)
	dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644) // #nosec G302 G304 -- staged inside private 0700 work dir; readable by non-root container user
	if err != nil {
		return "", fmt.Errorf("create staged %s: %w", label, err)
	}
	if err := os.Chmod(dstPath, 0o644); err != nil { // #nosec G302 -- readable inside read-only input mount by container UID
		_ = dst.Close()
		return "", fmt.Errorf("chmod staged %s: %w", label, err)
	}

	n, cpErr := io.Copy(dst, io.LimitReader(src, maxBytes+1))
	clErr := dst.Close()
	if cpErr != nil {
		return "", fmt.Errorf("copy %s: %w", label, cpErr)
	}
	if clErr != nil {
		return "", fmt.Errorf("close staged %s: %w", label, clErr)
	}
	if n == 0 {
		return "", fmt.Errorf("%s %q is empty", label, srcPath)
	}
	if n > maxBytes {
		return "", fmt.Errorf("%s %q exceeds %d MiB limit", label, srcPath, maxBytes>>20)
	}
	return dstDir, nil
}

// gitleaksImageConfig writes a Gitleaks config containing only SiegeKit's
// pinned defaults and custom rules, ignoring any .gitleaks.toml or
// .gitleaksignore inside the container image layers (threat model T22).
func gitleaksImageConfig(m *manifest.Manifest, work string) (env map[string]string, file, input string, err error) {
	file = filepath.Join(work, m.ID+"-config.toml")
	cfg := gitleaksDefaults + "\n\n" + m.Run.GitleaksRules
	if err := os.WriteFile(file, []byte(cfg), 0o644); err != nil { // #nosec G306 -- read-only non-root container config inside 0700 work dir
		return nil, "", "", fmt.Errorf("write gitleaks image config: %w", err)
	}
	if err := os.Chmod(file, 0o644); err != nil { // #nosec G302 -- readable by non-root container user
		return nil, "", "", fmt.Errorf("chmod gitleaks image config: %w", err)
	}
	env = maps.Clone(m.Run.Env)
	if env == nil {
		env = map[string]string{}
	}
	env["GITLEAKS_CONFIG"] = sandbox.ConfigMountTOML
	return env, file, "Gitleaks default rules, SiegeKit extra rules (image layers)", nil
}

func addImageExtractGaps(f *report.Finish, skipped []imagetar.Skipped) {
	for _, s := range skipped {
		cause := report.GapNotParsed
		switch s.Kind {
		case imagetar.SkipSymlink:
			cause = report.GapSymlink
		case imagetar.SkipTooLarge:
			cause = report.GapTooLarge
		}
		f.AddGap(report.Gap{Cause: cause, Path: s.Path, Detail: s.Detail})
	}
}
