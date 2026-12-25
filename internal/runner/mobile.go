package runner

import (
	"context"
	_ "embed"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/mobsf"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
)

//go:embed drive_mobsf.py
var driveMobSFScript []byte

// MaxMobileArchiveBytes is the largest .apk, .aab, or .ipa archive SiegeKit
// stages for static mobile analysis (ADR 0116).
const MaxMobileArchiveBytes int64 = 512 << 20

// IsMobileArchivePath reports whether path carries a supported mobile archive
// extension (.apk, .aab, or .ipa).
func IsMobileArchivePath(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".apk", ".aab", ".ipa":
		return true
	default:
		return false
	}
}

// MobileOptions configures an offline mobile application scan (ADR 0033,
// ADR 0116).
type MobileOptions struct {
	Version     string
	Environment *report.Environment
	Target      string // display label recorded in the report
	AppPath     string // absolute host path to .apk, .aab, or .ipa file
	WorkDir     string // root for private temp directories; "" uses OS temp dir
	DataRoot    string
	FilesRoot   string
	Unavailable map[string]report.Unavailable
	Notes       map[string]string
}

// RunMobile executes selected mobile-capable plugins offline against a single
// .apk, .aab, or .ipa archive (ADR 0033, ADR 0116).
func RunMobile(ctx context.Context, ex Executor, selected []*manifest.Manifest, opt MobileOptions) (*report.Run, error) {
	if opt.Target == "" {
		return nil, fmt.Errorf("mobile target label is required")
	}
	if !IsMobileArchivePath(opt.AppPath) {
		return nil, fmt.Errorf("mobile archive %q must have a .apk, .aab, or .ipa extension", opt.AppPath)
	}
	work, err := sandbox.MkdirTemp(opt.WorkDir, "siegekit-mobile-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(work) }()

	if !hasRunnableMobile(selected, opt.Unavailable) {
		return runWithoutStaging(ctx, ex, selected, opt)
	}
	inputDir, scratchDir, stagedName, err := stageMobileApp(opt.AppPath, work)
	if err != nil {
		return nil, err
	}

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

	var all []findings.Finding
	for _, m := range selected {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if u, ok := opt.Unavailable[m.ID]; ok {
			run.Plugins = append(run.Plugins, u.Result(m.ID, m.Family, m.Tool.Name, m.Tool.Version))
			continue
		}
		f, fs := runMobilePlugin(ctx, ex, m, opt, work, inputDir, scratchDir, stagedName)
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

func runMobilePlugin(ctx context.Context, ex Executor, m *manifest.Manifest, opt MobileOptions, work, inputDir, scratchDir, stagedName string) (*report.Finish, []findings.Finding) {
	f := report.NewFinish(m.ID, m.Family, m.Tool.Name, m.Tool.Version)
	fail := func(format string, a ...any) (*report.Finish, []findings.Finding) {
		f.Fail("", fmt.Sprintf(format, a...))
		return f, nil
	}
	if !slices.Contains(m.Targets, "mobile") {
		f.Skip(report.CauseUnsupported, fmt.Sprintf("plugin %s does not support mobile targets", m.ID))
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

	fileMounts, err := FileMounts(m, opt.FilesRoot)
	if err != nil {
		return fail("%v", err)
	}
	out, err := os.MkdirTemp(work, m.ID+"-")
	if err != nil {
		return fail("create output directory: %v", err)
	}

	cpus := min(m.Resources.CPUs, runtime.NumCPU())
	env := maps.Clone(m.Run.Env)
	if env == nil {
		env = map[string]string{}
	}
	env["TMPDIR"] = "/tmp/java-tmp"
	env["JAVA_TOOL_OPTIONS"] = "-XX:-UseBASE64Intrinsics -Djava.io.tmpdir=/tmp/java-tmp"

	spec := sandbox.Spec{
		Image:      image,
		Entrypoint: "python3",
		Args: []string{
			sandbox.ScratchMount + "/drive_mobsf.py",
			sandbox.InputMount + "/" + stagedName,
			sandbox.OutMount + "/" + m.Output.File,
		},
		OutDir:     out,
		Network:    "none",
		InputDir:   inputDir,
		ScratchDir: scratchDir,
		Files:      fileMounts,
		CPUs:       cpus,
		MemoryMiB:  m.Resources.MemoryMiB,
		TmpMiB:     1024,
		Timeout:    time.Duration(m.Resources.TimeoutSeconds) * time.Second,
		Env:        env,
		StdoutFile: stdoutFile(m),
		StderrFile: stderrFile(m),
	}

	res, err := ex.Run(ctx, spec)
	if err == nil {
		f.SetUsage(usage(res, spec))
	}

	var kept bool
	var parsedMeta reportMeta
	keep := func() ([]findings.Finding, error) {
		var suppressed int
		fs, meta, err := readReportWithMeta(filepath.Join(out, m.Output.File), m, &suppressed, reportContext{MobileFile: filepath.Base(opt.AppPath)})
		if err != nil {
			return nil, err
		}
		parsedMeta = meta
		if meta.mobsf != nil && meta.mobsf.SkippedPrefix != "" {
			f.AddGap(report.Gap{
				Cause:  report.GapNotRun,
				Path:   meta.mobsf.PackageName,
				Detail: fmt.Sprintf("MobSF skips decompiled Android classes under %s (SKIP_CLASS_PATH), so this package's own code was not analyzed for code-level issues", meta.mobsf.SkippedPrefix),
			})
			f.Note(fmt.Sprintf("MobSF skips code under %s (%s); manifest, certificate, and binary checks still ran", meta.mobsf.SkippedPrefix, meta.mobsf.PackageName))
		}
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
	case res.Status == sandbox.Failed:
		return fail("%s", lastLine(failureOutput(res.Stderr, out, m)))
	case res.ExitCode != 0 && !slices.Contains(m.Run.FindingsExitCodes, res.ExitCode):
		return fail("tool exited with code %d: %s", res.ExitCode, lastLine(failureOutput(res.Stderr, out, m)))
	default:
		var kerr error
		if fs, kerr = keep(); kerr != nil {
			return fail("%v", kerr)
		}
		f.Ran(len(fs))
		if parsedMeta.mobsf != nil && parsedMeta.mobsf.SkippedPrefix == "" {
			f.MarkComplete()
		}
	}
	if !kept {
		return f, fs
	}
	f.InputNote(opt.Notes[m.ID])
	return f, fs
}

func stageMobileApp(appPath, work string) (inputDir, scratchDir, stagedName string, err error) {
	ext := strings.ToLower(filepath.Ext(appPath))
	stagedName = "app" + ext
	inputDir, err = stageInputFile(appPath, filepath.Join(work, "input"), stagedName, "mobile archive", MaxMobileArchiveBytes)
	if err != nil {
		return "", "", "", err
	}
	if ext == ".ipa" {
		if err := mobsf.CheckUnencryptedIPA(filepath.Join(inputDir, stagedName)); err != nil {
			return "", "", "", err
		}
	}
	scratchDir = filepath.Join(work, "scratch")
	if err := os.MkdirAll(scratchDir, 0o755); err != nil { // #nosec G301 -- inside 0700 work dir; readable by container UID
		return "", "", "", fmt.Errorf("create mobile scratch dir: %w", err)
	}
	if err := os.Chmod(scratchDir, 0o755); err != nil { // #nosec G302 -- readable by non-root container user
		return "", "", "", fmt.Errorf("chmod mobile scratch dir: %w", err)
	}
	driverPath := filepath.Join(scratchDir, "drive_mobsf.py")
	if err := os.WriteFile(driverPath, driveMobSFScript, 0o644); err != nil { // #nosec G306 -- read-only driver script inside 0700 work dir
		return "", "", "", fmt.Errorf("write mobile driver script: %w", err)
	}
	if err := os.Chmod(driverPath, 0o644); err != nil { // #nosec G302 -- readable by non-root container user
		return "", "", "", fmt.Errorf("chmod mobile driver script: %w", err)
	}
	return inputDir, scratchDir, stagedName, nil
}

func hasRunnableMobile(selected []*manifest.Manifest, unavailable map[string]report.Unavailable) bool {
	for _, m := range selected {
		if _, ok := unavailable[m.ID]; !ok {
			return true
		}
	}
	return false
}

func runWithoutStaging(ctx context.Context, ex Executor, selected []*manifest.Manifest, opt MobileOptions) (*report.Run, error) {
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
	for _, m := range selected {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if u, ok := opt.Unavailable[m.ID]; ok {
			run.Plugins = append(run.Plugins, u.Result(m.ID, m.Family, m.Tool.Name, m.Tool.Version))
		}
	}
	run.Findings = []findings.Finding{}
	run.Finished = time.Now().UTC()
	return run, nil
}
