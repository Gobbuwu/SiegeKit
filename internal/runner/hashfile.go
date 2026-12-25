package runner

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/checks"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/hashcat"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
)

//go:embed drive_hashcat.py
var driveHashcatScript []byte

// HashfileOptions configures an offline password hashfile audit (ADR 0117).
type HashfileOptions struct {
	Version      string
	Environment  *report.Environment
	Target       string // display label recorded in the report
	HashPath     string // absolute host path to the regular hashfile
	HashMode     int    // explicit hashcat -m mode when ExplicitMode is true
	ExplicitMode bool
	WorkDir      string // root for private temp directories; "" uses OS temp dir
	FilesRoot    string
	Unavailable  map[string]report.Unavailable
	Notes        map[string]string
}

type hashcatJobsSpec struct {
	Modes    []int  `json:"modes"`
	Wordlist string `json:"wordlist"`
}

// RunHashfile executes selected hashfile plugins offline against a single
// regular password hash file (ADR 0117).
func RunHashfile(ctx context.Context, ex Executor, selected []*manifest.Manifest, opt HashfileOptions) (*report.Run, error) {
	if opt.Target == "" {
		return nil, fmt.Errorf("hashfile target label is required")
	}
	parsed, err := hashcat.ReadInputFile(opt.HashPath, hashcat.ParseInputOptions{
		ExplicitMode: opt.ExplicitMode,
		Mode:         opt.HashMode,
	})
	if err != nil {
		return nil, err
	}
	work, err := sandbox.MkdirTemp(opt.WorkDir, "siegekit-hashfile-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(work) }()

	if !hasRunnablePlugin(selected, opt.Unavailable) {
		return runHashfileWithoutStaging(ctx, ex, selected, opt)
	}
	inputDir, err := stageHashfileInputs(work, parsed)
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
		f, fs := runHashfilePlugin(ctx, ex, m, opt, parsed, work, inputDir)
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

func runHashfilePlugin(ctx context.Context, ex Executor, m *manifest.Manifest, opt HashfileOptions, parsed hashcat.InputResult, work, inputDir string) (*report.Finish, []findings.Finding) {
	f := report.NewFinish(m.ID, m.Family, m.Tool.Name, m.Tool.Version)
	fail := func(format string, a ...any) (*report.Finish, []findings.Finding) {
		f.Fail("", fmt.Sprintf(format, a...))
		return f, nil
	}
	if !slices.Contains(m.Targets, "hashfile") {
		f.Skip(report.CauseUnsupported, fmt.Sprintf("plugin %s does not support hashfile targets", m.ID))
		return f, nil
	}
	image, ok := ImageFor(m)
	if !ok {
		f.Skip(report.CausePlatform, fmt.Sprintf("no container image for linux/%s", runtime.GOARCH))
		return f, nil
	}
	scratchDir, err := stageHashfilePluginScratch(work, m.ID)
	if err != nil {
		return fail("%v", err)
	}
	defer func() {
		if err := removeScratch(ex, image, scratchDir); err != nil {
			f.Problem(fmt.Sprintf("cleanup scratch directory: %v", err))
		}
	}()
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

	spec := sandbox.Spec{
		Image:      image,
		Entrypoint: "python3",
		Args: []string{
			sandbox.ScratchMount + "/drive_hashcat.py",
			sandbox.InputMount,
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

	targetBase := filepath.Base(opt.HashPath)
	for _, g := range parsed.Gaps {
		f.AddGap(report.Gap{
			Cause:  g.Cause,
			Path:   fmt.Sprintf("%s:%d", targetBase, g.Line),
			Detail: g.Reason,
		})
	}

	var kept bool
	keep := func() ([]findings.Finding, error) {
		var suppressed int
		fs, _, err := readReportWithMeta(filepath.Join(out, m.Output.File), m, &suppressed, reportContext{
			HashfileTarget: targetBase,
			HashEntries:    parsed.Entries,
		})
		if err != nil {
			return nil, err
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
		if len(parsed.Gaps) == 0 {
			f.MarkComplete()
		}
	}
	if !kept {
		return f, fs
	}
	f.InputNote(opt.Notes[m.ID])
	return f, fs
}

func stageHashfileInputs(work string, parsed hashcat.InputResult) (string, error) {
	inputDir := filepath.Join(work, "input")
	if err := os.MkdirAll(inputDir, 0o755); err != nil { // #nosec G301 -- inside 0700 work dir; readable by container UID
		return "", fmt.Errorf("create hashfile input dir: %w", err)
	}
	if err := os.Chmod(inputDir, 0o755); err != nil { // #nosec G302 -- readable by non-root container user
		return "", fmt.Errorf("chmod hashfile input dir: %w", err)
	}
	writeInput := func(name string, data []byte) error {
		p := filepath.Join(inputDir, name)
		if err := os.WriteFile(p, data, 0o644); err != nil { // #nosec G306 -- read-only staged file inside 0700 work dir
			return fmt.Errorf("write %s: %w", name, err)
		}
		if err := os.Chmod(p, 0o644); err != nil { // #nosec G302 -- readable by non-root container user
			return fmt.Errorf("chmod %s: %w", name, err)
		}
		return nil
	}
	if err := writeInput("wordlist.txt", checks.WeakPasswordWordlist()); err != nil {
		return "", err
	}
	for _, mode := range parsed.Modes {
		if err := writeInput(strconv.Itoa(mode)+".hashes", parsed.NormalizedForMode(mode)); err != nil {
			return "", err
		}
	}
	jobsBytes, err := json.Marshal(hashcatJobsSpec{
		Modes:    parsed.Modes,
		Wordlist: sandbox.InputMount + "/wordlist.txt",
	})
	if err != nil {
		return "", fmt.Errorf("marshal hashcat jobs: %w", err)
	}
	if err := writeInput("jobs.json", jobsBytes); err != nil {
		return "", err
	}
	return inputDir, nil
}

func stageHashfilePluginScratch(work, pluginID string) (string, error) {
	scratchDir := filepath.Join(work, pluginID+"-scratch")
	if err := os.MkdirAll(scratchDir, 0o755); err != nil { // #nosec G301 -- inside 0700 work dir; readable by container UID
		return "", fmt.Errorf("create hashfile scratch dir: %w", err)
	}
	if err := os.Chmod(scratchDir, 0o755); err != nil { // #nosec G302 -- readable by non-root container user
		return "", fmt.Errorf("chmod hashfile scratch dir: %w", err)
	}
	driverPath := filepath.Join(scratchDir, "drive_hashcat.py")
	if err := os.WriteFile(driverPath, driveHashcatScript, 0o644); err != nil { // #nosec G306 -- read-only driver script inside 0700 work dir
		return "", fmt.Errorf("write hashcat driver script: %w", err)
	}
	if err := os.Chmod(driverPath, 0o644); err != nil { // #nosec G302 -- readable by non-root container user
		return "", fmt.Errorf("chmod hashcat driver script: %w", err)
	}
	poclCache := filepath.Join(scratchDir, "pocl-cache")
	if err := os.Mkdir(poclCache, 0o777); err != nil { // #nosec G301 -- inside private 0700 work dir
		return "", fmt.Errorf("create pocl cache dir: %w", err)
	}
	if err := os.Chmod(poclCache, 0o777); err != nil { // #nosec G302 -- writable by non-root container UID
		return "", fmt.Errorf("chmod pocl cache dir: %w", err)
	}
	return scratchDir, nil
}

func runHashfileWithoutStaging(ctx context.Context, ex Executor, selected []*manifest.Manifest, opt HashfileOptions) (*report.Run, error) {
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
