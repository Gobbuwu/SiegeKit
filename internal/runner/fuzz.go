package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/checks"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/fuzz"
	"github.com/Gobbuwu/SiegeKit/internal/gomod"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
)

const defaultFuzzTime = 30 * time.Second

func resolveFuzzDuration(d time.Duration) (int, string) {
	if d <= 0 {
		d = defaultFuzzTime
	}
	sec := max(1, int((d+time.Second-1)/time.Second))
	return sec, strconv.Itoa(sec) + "s"
}

func substituteFuzzArgs(args []string, cpus, fuzzSec int, fuzzTimeStr, fuzzDir, fuzzPkg, fuzzTarget string) []string {
	r := strings.NewReplacer(
		"{outdir}", sandbox.OutMount,
		"{workdir}", sandbox.WorkDir,
		"{threads}", strconv.Itoa(cpus),
		"{fuzzdir}", fuzzDir,
		"{fuzzpkg}", fuzzPkg,
		"{fuzztarget}", fuzzTarget,
		"{fuzztime}", fuzzTimeStr,
		"{fuzzseconds}", strconv.Itoa(fuzzSec),
	)
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = r.Replace(a)
	}
	return out
}

func parseFuzzStreamReader(parserID string, r *os.File, opt fuzz.ParseOptions) (fuzz.ParseResult, error) {
	b, err := io.ReadAll(io.LimitReader(r, 4<<20))
	if err != nil {
		return fuzz.ParseResult{}, err
	}
	return parseFuzzStream(parserID, b, opt)
}

func parseFuzzStream(parserID string, data []byte, opt fuzz.ParseOptions) (fuzz.ParseResult, error) {
	switch parserID {
	case "go-fuzz-text":
		return fuzz.ParseGoFuzz(bytes.NewReader(data), opt), nil
	case "atheris-text":
		return fuzz.ParseAtheris(bytes.NewReader(data), opt), nil
	case "cargo-fuzz-text":
		return fuzz.ParseCargoFuzz(bytes.NewReader(data), opt), nil
	default:
		return fuzz.ParseResult{}, fmt.Errorf("unknown fuzz parser %q", parserID)
	}
}

func discoverFuzzTargets(ctx context.Context, m *manifest.Manifest, targetDir string) ([]fuzz.Target, []report.Gap, error) {
	switch m.ID {
	case "go-fuzz":
		return fuzz.DiscoverGo(ctx, targetDir)
	case "atheris":
		return fuzz.DiscoverAtheris(ctx, targetDir)
	case "cargo-fuzz":
		return fuzz.DiscoverCargoFuzz(ctx, targetDir)
	default:
		return nil, nil, fmt.Errorf("unsupported fuzz plugin %q", m.ID)
	}
}

func runFuzzPlugin(ctx context.Context, ex Executor, m *manifest.Manifest, opt Options, work string, unread *unreadable, image string, cpus int, f *report.Finish) ([]findings.Finding, []byte) {
	fail := func(format string, a ...any) ([]findings.Finding, []byte) {
		f.Fail("", fmt.Sprintf(format, a...))
		return nil, nil
	}

	targets, discGaps, err := discoverFuzzTargets(ctx, m, opt.TargetDir)
	switch {
	case errors.Is(err, checks.ErrTooManyFiles):
		f.Stop(report.StopFileLimit, fmt.Sprintf("stopped at %d files and folders while searching for %s fuzz targets", checks.MaxFiles, m.Tool.Name))
		return nil, nil
	case err != nil:
		return fail("discover fuzz targets: %v", err)
	case len(targets) == 0 && len(discGaps) == 0:
		f.Skip(report.CauseNoFiles, fmt.Sprintf("no %s targets found", m.Tool.Name))
		return nil, nil
	}
	for _, g := range discGaps {
		f.AddGap(g)
	}
	if len(targets) == 0 {
		f.Ran(0)
		f.SetResult("0 runnable fuzz targets (see gaps)")
		return nil, nil
	}
	if why := engineHung(ex); why != "" {
		return fail("not started, because an earlier container check timed out waiting for the engine (%s)", why)
	}
	fileMounts, err := FileMounts(m, opt.FilesRoot)
	if err != nil {
		return fail("%v", err)
	}

	fuzzSec, fuzzTimeStr := resolveFuzzDuration(opt.FuzzTime)
	displays := make([]string, len(targets))
	for i, tgt := range targets {
		displays[i] = tgt.Display
	}
	f.SetInput(fmt.Sprintf("%d target(s) for %s each (%s)", len(targets), fuzzTimeStr, strings.Join(displays, ", ")))

	scratchParent := work
	if opt.DataRoot != "" {
		scratchParent = filepath.Join(opt.DataRoot, "scratch")
		if err := os.MkdirAll(scratchParent, 0o700); err != nil {
			return fail("create fuzz scratch directory: %v", err)
		}
		if err := os.Chmod(scratchParent, 0o700); err != nil { // #nosec G302 -- private parent required by sandbox.Spec.validate
			return fail("chmod fuzz scratch directory: %v", err)
		}
	}

	var goCacheMount, goCacheHost string
	if m.Run.GoModules && opt.DataRoot != "" {
		cache := gomod.CacheDir(opt.DataRoot)
		if st, err := os.Lstat(cache); err == nil && st.IsDir() {
			goCacheHost, goCacheMount = cache, gomod.CacheMount
		}
	}

	timeout := time.Duration(m.Resources.TimeoutSeconds) * time.Second
	if need := time.Duration(fuzzSec)*time.Second + 2*time.Minute; need > timeout {
		timeout = need
	}
	if maxT := time.Duration(m.Resources.MaxTimeoutSeconds) * time.Second; maxT > 0 && timeout > maxT {
		timeout = maxT
	}

	var (
		allFS        []findings.Finding
		maxMemPeak   int64
		maxProcPeak  int64
		usageLimitM  = int64(m.Resources.MemoryMiB) << 20
		usageLimitP  = int64(512)
		hasUsage     bool
		stopped      bool
		problemCount int
		cleanTargets int
		crashTargets int
		gapSeen      = map[string]bool{}
	)
	for _, g := range discGaps {
		gapSeen[string(g.Cause)+"|"+g.Path] = true
	}

	for i, tgt := range targets {
		if ctx.Err() != nil {
			break
		}
		if why := engineHung(ex); why != "" {
			problemCount++
			f.Problem(fmt.Sprintf("%s: not started because the container engine stopped answering (%s)", tgt.Display, why))
			break
		}

		res, combOut, stageGaps, cleanErr, runErr := runOneFuzzTarget(ctx, ex, m, opt.TargetDir, work, scratchParent, fileMounts, image, cpus, fuzzSec, fuzzTimeStr, timeout, tgt, goCacheHost, goCacheMount)
		if i == 0 {
			for _, g := range stageGaps {
				k := string(g.Cause) + "|" + g.Path
				if !gapSeen[k] {
					gapSeen[k] = true
					f.AddGap(g)
				}
			}
		}
		if cleanErr != nil {
			f.Note(cleanErr.Error())
		}
		if runErr != nil {
			problemCount++
			f.Problem(fmt.Sprintf("%s: %v", tgt.Display, runErr))
			continue
		}
		if res.Usage != nil {
			hasUsage = true
			maxMemPeak = max(maxMemPeak, res.Usage.MemoryPeak)
			maxProcPeak = max(maxProcPeak, res.Usage.ProcessesPeak)
		}

		parsed, perr := parseFuzzStream(m.Output.Parser, combOut, fuzz.ParseOptions{
			Plugin:    m.ID,
			Family:    m.Family,
			MountPath: sandbox.ScratchMount + "/repo",
			ExitCode:  res.ExitCode,
			Target:    tgt,
		})
		if perr != nil {
			problemCount++
			f.Problem(fmt.Sprintf("%s: %v", tgt.Display, perr))
		} else {
			findings.RedactCredentialsSlice(parsed.Findings)
			allFS = append(allFS, parsed.Findings...)
			if len(parsed.Findings) > 0 {
				crashTargets++
			} else if res.Stop == "" && res.Status != sandbox.Failed && parsed.Problem == "" {
				cleanTargets++
			}
		}

		switch {
		case res.Stop != "":
			stopped = true
			f.Stop(report.Stop(res.Stop), fmt.Sprintf("%s: %s", tgt.Display, res.StopReason))
		case res.Status == sandbox.Failed:
			problemCount++
			f.Problem(fmt.Sprintf("%s: %s", tgt.Display, lastLine(string(combOut)+"\n"+res.Stderr)))
		case parsed.Problem != "":
			problemCount++
			f.Problem(fmt.Sprintf("%s: %s", tgt.Display, parsed.Problem))
		}
	}

	if hasUsage {
		f.SetUsage(&report.Usage{
			MemoryPeak:   maxMemPeak,
			MemoryLimit:  usageLimitM,
			ProcessPeak:  maxProcPeak,
			ProcessLimit: usageLimitP,
		})
	}
	f.SetResult(fmt.Sprintf("%d of %d target(s) fuzzed (%d crash(es), %d clean) at %s each", crashTargets+cleanTargets, len(targets), crashTargets, cleanTargets, fuzzTimeStr))
	if stopped {
		f.Keep(len(allFS))
	} else {
		f.Ran(len(allFS))
		if len(discGaps) == 0 && problemCount == 0 && !unread.affects(m) && len(gapSeen) == 0 {
			f.MarkComplete()
		}
	}
	if unread.affects(m) {
		f.Problem(unread.reason())
	}
	f.InputNote(opt.Notes[m.ID])
	return allFS, nil
}

func runOneFuzzTarget(
	ctx context.Context,
	ex Executor,
	m *manifest.Manifest,
	targetDir, work, scratchParent string,
	fileMounts []sandbox.FileMount,
	image string,
	cpus, fuzzSec int,
	fuzzTimeStr string,
	timeout time.Duration,
	tgt fuzz.Target,
	goCacheHost, goCacheMount string,
) (res *sandbox.Result, combined []byte, stageGaps []report.Gap, cleanupErr, runErr error) {
	outDir, err := os.MkdirTemp(work, m.ID+"-tgt-")
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("create output directory: %w", err)
	}
	scratchDir, err := os.MkdirTemp(scratchParent, m.ID+"-")
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("create scratch directory: %w", err)
	}
	defer func() {
		cleanupErr = removeScratch(ex, image, scratchDir)
	}()

	stageGaps, err = fuzz.StageRepo(ctx, targetDir, filepath.Join(scratchDir, "repo"))
	if err != nil {
		return nil, nil, stageGaps, cleanupErr, fmt.Errorf("stage repository: %w", err)
	}

	env := maps.Clone(m.Run.Env)
	if env == nil {
		env = map[string]string{}
	}
	if m.Run.GoModules {
		for _, sub := range []string{scratchCache, scratchTmp} {
			p := filepath.Join(scratchDir, sub)
			if err := os.Mkdir(p, 0o777); err != nil { // #nosec G301 -- inside private 0700 parent
				return nil, nil, stageGaps, cleanupErr, fmt.Errorf("create Go scratch directory: %w", err)
			}
			if err := os.Chmod(p, 0o777); err != nil { // #nosec G302 -- container user may differ from host caller
				return nil, nil, stageGaps, cleanupErr, err
			}
		}
		env["GOCACHE"] = sandbox.ScratchMount + "/" + scratchCache
		env["GOTMPDIR"] = sandbox.ScratchMount + "/" + scratchTmp
		if goCacheHost != "" {
			env["GOMODCACHE"] = goCacheMount
			env["GOPROXY"] = "off"
		}
	}
	if m.ID == "cargo-fuzz" {
		for _, sub := range []string{"cargo-home", "cargo-target"} {
			p := filepath.Join(scratchDir, sub)
			if err := os.Mkdir(p, 0o777); err != nil { // #nosec G301 -- inside private 0700 parent
				return nil, nil, stageGaps, cleanupErr, fmt.Errorf("create Cargo scratch directory: %w", err)
			}
			if err := os.Chmod(p, 0o777); err != nil { // #nosec G302 -- container user may differ from host caller
				return nil, nil, stageGaps, cleanupErr, err
			}
		}
		cfg := "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n[source.vendored-sources]\ndirectory = \"/siegekit/files/cargo-fuzz/vendor\"\n"
		if err := os.WriteFile(filepath.Join(scratchDir, "cargo-home", "config.toml"), []byte(cfg), 0o644); err != nil { // #nosec G306 -- non-secret offline cargo config inside 0700 scratch parent, readable by container user
			return nil, nil, stageGaps, cleanupErr, fmt.Errorf("write cargo offline config: %w", err)
		}
	}

	args := substituteFuzzArgs(m.Run.Args, cpus, fuzzSec, fuzzTimeStr, tgt.Dir, tgt.Pkg, tgt.Name)
	const stdoutName, stderrName = "stdout.txt", "stderr.txt"
	spec := sandbox.Spec{
		Image:         image,
		Args:          args,
		Env:           env,
		OutDir:        outDir,
		ScratchDir:    scratchDir,
		InScratchRepo: true,
		DataDir:       goCacheHost,
		DataMount:     goCacheMount,
		Files:         fileMounts,
		Network:       "none",
		CPUs:          cpus,
		MemoryMiB:     m.Resources.MemoryMiB,
		PidsLimit:     512,
		Timeout:       timeout,
		StdoutFile:    stdoutName,
		StderrFile:    stderrName,
	}
	res, err = ex.Run(ctx, spec)
	if err != nil {
		return nil, nil, stageGaps, cleanupErr, err
	}
	var buf bytes.Buffer
	outBytes, oerr := readRegularBounded(filepath.Join(outDir, stdoutName), 4<<20)
	if oerr != nil && !errors.Is(oerr, os.ErrNotExist) {
		return nil, nil, stageGaps, cleanupErr, fmt.Errorf("read stdout: %w", oerr)
	}
	buf.Write(outBytes)
	errBytes, eerr := readRegularBounded(filepath.Join(outDir, stderrName), 4<<20)
	if eerr != nil && !errors.Is(eerr, os.ErrNotExist) {
		return nil, nil, stageGaps, cleanupErr, fmt.Errorf("read stderr: %w", eerr)
	}
	if buf.Len() > 0 && len(errBytes) > 0 && !bytes.HasSuffix(buf.Bytes(), []byte("\n")) {
		buf.WriteByte('\n')
	}
	buf.Write(errBytes)
	if res.Status == sandbox.Completed && res.Stop == "" && oerr != nil && eerr != nil {
		return nil, nil, stageGaps, cleanupErr, fmt.Errorf("missing tool output streams (stdout: %v; stderr: %v)", oerr, eerr)
	}
	if buf.Len() == 0 && res.Stderr != "" {
		buf.WriteString(res.Stderr)
	}
	return res, buf.Bytes(), stageGaps, cleanupErr, nil
}

func readRegularBounded(p string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- file in private output directory; symlinks refused
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", filepath.Base(p))
	}
	return io.ReadAll(io.LimitReader(f, limit))
}
