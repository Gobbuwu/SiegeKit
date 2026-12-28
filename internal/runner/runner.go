// Package runner runs the selected plugins against one target and builds the
// run report. In M1 it runs passive plugins against a source directory.
package runner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/Gobbuwu/SiegeKit/internal/bandit"
	"github.com/Gobbuwu/SiegeKit/internal/checks"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/ffuf"
	"github.com/Gobbuwu/SiegeKit/internal/files"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/fuzz"
	"github.com/Gobbuwu/SiegeKit/internal/gosec"
	"github.com/Gobbuwu/SiegeKit/internal/grype"
	"github.com/Gobbuwu/SiegeKit/internal/hashcat"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/mobsf"
	"github.com/Gobbuwu/SiegeKit/internal/nuclei"
	"github.com/Gobbuwu/SiegeKit/internal/opengrep"
	"github.com/Gobbuwu/SiegeKit/internal/osv"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
	"github.com/Gobbuwu/SiegeKit/internal/sarif"
	"github.com/Gobbuwu/SiegeKit/internal/schemathesis"
	"github.com/Gobbuwu/SiegeKit/internal/syft"
	"github.com/Gobbuwu/SiegeKit/internal/trivy"
)

// Executor runs one sandboxed tool. *sandbox.Engine implements it.
type Executor interface {
	Run(ctx context.Context, s sandbox.Spec) (*sandbox.Result, error)
}

// describer is an Executor that can say which engine it is.
type describer interface {
	Describe(ctx context.Context) (sandbox.Info, error)
}

// hungChecker is an Executor that reports when its container engine timed out
// waiting for a metadata command (engine-hang circuit breaker, ADR 0105).
type hungChecker interface {
	Hung() string
}

func engineHung(ex Executor) string {
	if h, ok := ex.(hungChecker); ok && ex != nil {
		return h.Hung()
	}
	return ""
}

// Environment names the machine and the engine behind ex (ADR 0038). The
// engine part is left out when ex is nil or does not answer.
func Environment(ctx context.Context, ex Executor) *report.Environment {
	env := &report.Environment{OS: runtime.GOOS, Arch: runtime.GOARCH, Go: runtime.Version()}
	if d, ok := ex.(describer); ok && ex != nil && engineHung(ex) == "" {
		if i, err := d.Describe(ctx); err == nil {
			env.Engine = &report.Engine{Name: i.Engine, Version: i.Version, Rootless: i.Rootless, Cgroup: i.Cgroup}
		}
	}
	return env
}

// Select returns the plugins and built-in checks that apply to targetKind,
// narrowed by --only and --skip. Each name is a plugin or check ID, or a
// family such as "secrets" or "dast" (ADR 0004), which stands for every
// plugin and check of that family. A name that is unknown, or that has
// nothing for this kind of target, is an error.
func Select(all []*manifest.Manifest, builtins []checks.Check, targetKind string, only, skip []string) ([]*manifest.Manifest, []checks.Check, error) {
	type entry struct {
		family  string
		targets []string
	}
	byID := map[string]entry{}
	for _, m := range all {
		byID[m.ID] = entry{m.Family, m.Targets}
	}
	for _, c := range builtins {
		byID[c.ID] = entry{c.Family, c.Targets}
	}
	for _, name := range slices.Concat(only, skip) {
		if e, ok := byID[name]; ok {
			if !slices.Contains(e.targets, targetKind) {
				return nil, nil, fmt.Errorf("plugin %q cannot scan a %s target", name, targetKind)
			}
			continue
		}
		if !slices.Contains(manifest.Families, name) {
			return nil, nil, fmt.Errorf("unknown plugin or family %q (families: %s)", name, strings.Join(manifest.Families, ", "))
		}
		found := false
		for _, e := range byID {
			found = found || e.family == name && slices.Contains(e.targets, targetKind)
		}
		if !found {
			return nil, nil, fmt.Errorf("no %s plugin can scan a %s target", name, targetKind)
		}
	}
	optInFamily := map[string]bool{}
	nonOptInFamily := map[string]bool{}
	for _, m := range all {
		if !slices.Contains(m.Targets, targetKind) {
			continue
		}
		if m.OptIn {
			optInFamily[m.Family] = true
		} else {
			nonOptInFamily[m.Family] = true
		}
	}
	for _, c := range builtins {
		if slices.Contains(c.Targets, targetKind) {
			nonOptInFamily[c.Family] = true
		}
	}
	named := func(list []string, id, family string) bool {
		return slices.Contains(list, id) || slices.Contains(list, family)
	}
	want := func(id, family string, t []string, optIn bool) bool {
		if !slices.Contains(t, targetKind) || named(skip, id, family) {
			return false
		}
		if optIn {
			return slices.Contains(only, id) || (!nonOptInFamily[family] && optInFamily[family] && slices.Contains(only, family))
		}
		return len(only) == 0 || named(only, id, family)
	}
	var ms []*manifest.Manifest
	for _, m := range all {
		if want(m.ID, m.Family, m.Targets, m.OptIn) {
			ms = append(ms, m)
		}
	}
	var cs []checks.Check
	for _, c := range builtins {
		if want(c.ID, c.Family, c.Targets, false) {
			cs = append(cs, c)
		}
	}
	if len(ms)+len(cs) == 0 {
		return nil, nil, errors.New("no plugins selected")
	}
	return ms, cs, nil
}

// Profiles are the values of --profile (owner decision 2026-11-20): full,
// the default, runs every selected check; quick leaves out the attack tests
// (destructive plugins), which only URL scans of local targets run.
var Profiles = []string{"full", "quick"}

// ProfileReason says why m does not run in profile, or "".
func ProfileReason(m *manifest.Manifest, profile string) string {
	return ProfileSkip(m.Destructive != nil && *m.Destructive, profile)
}

// ProfileSkip says why a check that is destructive or not does not run in
// profile, or "". SiegeKit's own login throttling check uses it too.
//
// Its cause is report.CauseProfile.
func ProfileSkip(destructive bool, profile string) string {
	if profile == "quick" && destructive {
		return "not run with --profile quick, which leaves out attack tests; use --profile full (the default) to run it"
	}
	return ""
}

// Options for one run.
type Options struct {
	Version string // SiegeKit version recorded in the report
	// Environment names the machine and engine for the report (ADR 0038);
	// nil means Run asks the engine itself.
	Environment *report.Environment
	TargetDir   string         // absolute path of the source directory to scan
	WorkDir     string         // parent for the private temporary directory; "" means the OS default
	DataRoot    string         // where 'siegekit update' keeps tool data (ADR 0014)
	FilesRoot   string         // where pinned files are kept (ADR 0024)
	Checks      []checks.Check // built-in checks to run (ADR 0015)
	// Unavailable records plugins that cannot run because a dependency is
	// missing (ADR 0016), keyed by plugin ID. They are reported, not run.
	Unavailable map[string]report.Unavailable
	// Notes say, by plugin ID, why an input a plugin can use is missing,
	// such as a declined Go module download (ADR 0066). A note is added to
	// the plugin's reason when a run that kept its findings did not run to
	// the end (ADR 0075).
	Notes map[string]string
	// FuzzTime is the per-target fuzz duration for fuzz plugins (default 30s).
	FuzzTime time.Duration
}

// getuid and getgid are replaced in tests.
var getuid, getgid = os.Getuid, os.Getgid

// countMarker counts a repository's ignore comments; tests replace it.
var countMarker = checks.CountMarker

// unreadable records which target files a tool cannot read (see
// checks.Unreadable). It is only filled in when SiegeKit runs as root.
type unreadable struct {
	paths []string
	err   error // the list could not be made; every check is then incomplete
}

// findUnreadable lists target files the tools cannot read when SiegeKit runs
// as root (owner decision, 2026-11-19). It returns nil otherwise.
func findUnreadable(ctx context.Context, root string) *unreadable {
	if getuid() != 0 {
		return nil
	}
	uid, gid := sandbox.ToolIdentity(getuid(), getgid())
	paths, err := checks.Unreadable(ctx, root, uint32(uid), uint32(gid)) // #nosec G115 -- ToolIdentity returns a fixed non-root ID for root
	// A tree too large to check fully leaves err set: files after the cap
	// may be unreadable too, so the run cannot be called complete (ADR 0067).
	return &unreadable{paths: paths, err: err}
}

// affects reports whether the unreadable paths matter to plugin m: every
// unreadable directory does, and a file does if m reads files like it.
func (u *unreadable) affects(m *manifest.Manifest) bool {
	if u == nil {
		return false
	}
	if u.err != nil || len(m.AppliesTo) == 0 {
		return u.err != nil || len(u.paths) > 0
	}
	for _, p := range u.paths {
		if strings.HasSuffix(p, "/") {
			return true
		}
		for _, pat := range m.AppliesTo {
			if ok, _ := path.Match(pat, path.Base(p)); ok {
				return true
			}
		}
	}
	return false
}

// reason explains the problem in the report.
func (u *unreadable) reason() string {
	if u.err != nil {
		return fmt.Sprintf("incomplete: SiegeKit runs as root, so the tool runs as user %d, and SiegeKit could not check which files that user can read (%v). Run SiegeKit as a normal user.", nonRootUser(), u.err)
	}
	const show = 5
	list := strings.Join(u.paths[:min(show, len(u.paths))], ", ")
	if len(u.paths) > show {
		list += fmt.Sprintf(" and %d more", len(u.paths)-show)
	}
	return fmt.Sprintf("incomplete: SiegeKit runs as root, so the tool runs as user %d and could not read %d path(s): %s. Run SiegeKit as a normal user, or make these readable (chmod o+r, and o+rx for directories).", nonRootUser(), len(u.paths), list)
}

func nonRootUser() int {
	uid, _ := sandbox.ToolIdentity(0, 0)
	return uid
}

// MaxReportSize is the largest tool report read, matching the SARIF limit.
const MaxReportSize = sarif.MaxSize

// Run executes each plugin in turn and returns the combined report. A plugin
// that fails or times out is recorded as such and the run continues; the
// report then says the run is incomplete. Only setup problems return an error.
func Run(ctx context.Context, ex Executor, selected []*manifest.Manifest, opt Options) (*report.Run, error) {
	if !filepath.IsAbs(opt.TargetDir) {
		return nil, fmt.Errorf("target %q must be an absolute path", opt.TargetDir)
	}
	// MkdirTemp creates the directory with mode 0700, which the sandbox
	// requires of the parent of each output directory.
	work, err := sandbox.MkdirTemp(opt.WorkDir, "siegekit-run-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)

	run := &report.Run{
		SiegeKitVersion: opt.Version,
		Target:          opt.TargetDir,
		Mode:            "local",
		Started:         time.Now().UTC(),
		Environment:     opt.Environment,
	}
	if run.Environment == nil {
		run.Environment = Environment(ctx, ex)
	}
	var all []findings.Finding
	for _, c := range opt.Checks {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f := report.NewFinish(c.ID, c.Family, "siegekit", opt.Version)
		o, err := c.Run(ctx, opt.TargetDir)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var na checks.NotApplicable
		switch {
		case errors.As(err, &na):
			f.Skip(report.CauseNoFiles, na.Reason)
		case errors.Is(err, checks.ErrTooManyFiles):
			// A cap reached: a run cut short (ADR 0067).
			f.Stop(report.StopFileLimit, fmt.Sprintf("stopped at %d files and folders, the most SiegeKit's own checks read", checks.MaxFiles))
		case err != nil:
			f.Fail("", err.Error())
		default:
			f.Ran(len(o.Findings))
			f.SetResult(o.Result)
			for _, g := range o.Gaps {
				f.AddGap(g)
			}
			// SiegeKit's own checks read every file they want, within
			// limits that are named as gaps when reached.
			f.MarkComplete()
			all = append(all, o.Findings...)
		}
		run.Plugins = append(run.Plugins, f.Done())
	}
	var unread *unreadable
	checked := false
	for _, m := range selected {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if u, ok := opt.Unavailable[m.ID]; ok {
			run.Plugins = append(run.Plugins, u.Result(m.ID, m.Family, m.Tool.Name, m.Tool.Version))
			continue
		}
		if !checked && engineHung(ex) == "" {
			unread, checked = findUnreadable(ctx, opt.TargetDir), true
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
		f, fs, sbom := runPlugin(ctx, ex, m, opt, work, unread)
		done := f.Done()
		run.Plugins = append(run.Plugins, done)
		all = append(all, fs...)
		if done.Status() == report.Ran && len(sbom) > 0 {
			run.SBOM = sbom
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	run.Languages = runLanguages(ctx, opt.TargetDir, run.Plugins)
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

// analyzerLanguages maps SAST plugin IDs to the canonical language names they
// analyze when they run to completion (ADR 0009, ADR 0100).
var analyzerLanguages = map[string][]string{
	"bandit":             {"Python"},
	"gosec":              {"Go"},
	"opengrep":           {"JavaScript", "TypeScript", "Java", "Kotlin", "Swift", "Objective-C"},
	"opengrep-community": {"C", "C#", "Go", "Java", "JavaScript", "Kotlin", "PHP", "Python", "Ruby", "Rust", "Scala", "Shell", "Solidity", "Swift", "TypeScript"},
}

func runLanguages(ctx context.Context, targetDir string, results []report.PluginResult) *report.Languages {
	detected, err := checks.DetectLanguages(ctx, targetDir)
	if err != nil && !errors.Is(err, checks.ErrTooManyFiles) {
		return nil
	}
	ranLangs := map[string]bool{}
	for _, p := range results {
		if p.Status() != report.Ran {
			continue
		}
		for _, lang := range analyzerLanguages[p.ID] {
			ranLangs[lang] = true
		}
	}
	analyzed := []string{}
	unanalyzed := []string{}
	for _, lang := range detected {
		if ranLangs[lang] {
			analyzed = append(analyzed, lang)
		} else {
			unanalyzed = append(unanalyzed, lang)
		}
	}
	return &report.Languages{
		Detected:   detected,
		Analyzed:   analyzed,
		Unanalyzed: unanalyzed,
	}
}

func runPlugin(ctx context.Context, ex Executor, m *manifest.Manifest, opt Options, work string, unread *unreadable) (*report.Finish, []findings.Finding, []byte) {
	// Each step adds facts to the finish; the caller renders its reason
	// once, after every step, deferred ones included (ADR 0075, ADR 0077).
	f := report.NewFinish(m.ID, m.Family, m.Tool.Name, m.Tool.Version)
	fail := func(format string, a ...any) (*report.Finish, []findings.Finding, []byte) {
		f.Fail("", fmt.Sprintf(format, a...))
		return f, nil, nil
	}
	skip := func(cause report.Cause, format string, a ...any) (*report.Finish, []findings.Finding, []byte) {
		f.Skip(cause, fmt.Sprintf(format, a...))
		return f, nil, nil
	}
	if m.Mode != "passive" && !(m.Mode == "offline" && m.Family == "fuzz") {
		return skip(report.CauseUnsupported, "%s plugins are not supported yet", m.Mode)
	}
	if len(m.AppliesTo) > 0 {
		// A tree too large to search is scanned anyway.
		found, err := checks.HasFile(ctx, opt.TargetDir, m.AppliesTo)
		switch {
		case errors.Is(err, checks.ErrTooManyFiles):
		case err != nil:
			return fail("look for files to scan: %v", err)
		case !found:
			return skip(report.CauseNoFiles, "no files matching %s", strings.Join(m.AppliesTo, ", "))
		}
	}
	if m.RequiresGit {
		// A .git file (worktree or submodule) points outside the target, so
		// only a .git directory counts.
		st, err := os.Lstat(filepath.Join(opt.TargetDir, ".git"))
		if err != nil || !st.IsDir() {
			return skip(report.CauseNoFiles, "not a git repository (no .git directory at the top level)")
		}
	}
	image, ok := ImageFor(m)
	if !ok {
		return skip(report.CausePlatform, "no container image for linux/%s", runtime.GOARCH)
	}
	cpus := min(m.Resources.CPUs, runtime.NumCPU())
	if m.Mode == "offline" && m.Family == "fuzz" {
		fs, sbom := runFuzzPlugin(ctx, ex, m, opt, work, unread, image, cpus, f)
		return f, fs, sbom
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
	args, err := substitute(m.Run.Args, cpus, dataMount)
	if err != nil {
		return fail("%v", err)
	}
	out, err := os.MkdirTemp(work, m.ID+"-")
	if err != nil {
		return fail("create output directory: %v", err)
	}
	env, configFile := m.Run.Env, ""
	if m.Run.GitleaksRules != "" {
		var input string
		env, configFile, input, err = gitleaksConfig(m, opt.TargetDir, work)
		if err != nil {
			return fail("%v", err)
		}
		f.SetInput(input)
	}
	var scratch string
	if m.Run.GoModules {
		var g goRun
		g, err = goSetup(m, opt.DataRoot, work)
		if err != nil {
			return fail("%v", err)
		}
		scratch, env = g.scratch, g.env
		f.SetInput(g.input)
		dataDir, dataMount = g.cache, g.cacheMount
		// The scratch can hold gigabytes; it is deleted whatever the
		// outcome, and a failure to delete it is reported.
		defer func() {
			if err := removeScratch(ex, image, scratch); err != nil {
				f.Note(err.Error())
			}
		}()
	}
	var inputDir string
	if m.ID == "opengrep" {
		inputDir, err = opengrep.WriteInputDir(work)
		if err != nil {
			return fail("prepare opengrep rules: %v", err)
		}
	}
	spec := sandbox.Spec{
		Image: image, Args: args, Env: env, TargetDir: opt.TargetDir, OutDir: out, InputDir: inputDir, Network: m.Network,
		DataDir: dataDir, DataMount: dataMount, Files: fileMounts, ConfigFile: configFile, ScratchDir: scratch,
		CPUs: cpus, MemoryMiB: m.Resources.MemoryMiB, InTarget: m.Run.InRepoRoot,
		Timeout:    time.Duration(m.Resources.TimeoutSeconds) * time.Second,
		StdoutFile: stdoutFile(m),
		StderrFile: stderrFile(m),
	}
	res, err := ex.Run(ctx, spec)
	if err == nil {
		f.SetUsage(usage(res, spec))
	}
	// kept is set once the tool's report is read: every step about kept
	// findings depends on that alone, never on the status (ADR 0075).
	var kept bool
	var ignoreErr error
	var sbom []byte
	// keep reads the tool's findings and does every step they need. Every
	// path that keeps them, a run cut short included, goes through it.
	keep := func() ([]findings.Finding, error) {
		var suppressed int
		var fs []findings.Finding
		var err error
		if m.Output.Parser == "syft-cdx-json" {
			var res syft.Result
			res, err = readSBOM(filepath.Join(out, m.Output.File))
			if err != nil {
				return nil, err
			}
			sbom = res.SBOM
			f.SetResult(res.Summary)
		} else {
			var meta reportMeta
			fs, meta, err = readReportWithMeta(filepath.Join(out, m.Output.File), m, &suppressed, reportContext{})
			if err != nil {
				return nil, err
			}
			addBanditGaps(f, meta.banditErrors)
			var note string
			fs, note, err = filterRepoStaticNoise(m, opt.TargetDir, fs, &suppressed)
			if err != nil {
				return nil, err
			}
			if note != "" {
				f.SetResult(note)
			}
		}
		kept = true
		if m.Output.GitIgnoredNote {
			// Severity stays: an ignored file can still leave the machine,
			// such as in a container image built with COPY . (ADR 0068).
			g := checks.NewGitState(opt.TargetDir)
			for i := range fs {
				if g.IgnoredUntracked(fs[i].Location.URI) {
					fs[i].Message = strings.TrimSpace(fs[i].Message + " " + checks.GitIgnoredNote)
				}
			}
		}
		f.SetSuppressed(suppressed)
		ignoreErr = repoIgnores(ctx, f, m, opt.TargetDir)
		return fs, nil
	}
	var fs []findings.Finding
	switch {
	case err != nil:
		return fail("%v", err)
	case res.Stop != "":
		if m.Output.Parser == "syft-cdx-json" {
			// A stopped SBOM run discards any partial sbom.cdx.json and has no
			// findings to keep, so record the stop without reading partial output.
			f.Stop(report.Stop(res.Stop), res.StopReason)
		} else {
			fs = stopped(f, report.Stop(res.Stop), res.StopReason, keep)
			if kept {
				applyStoppedPassiveGaps(f, m, out)
			}
		}
	case res.Status == sandbox.Failed:
		return fail("%s", lastLine(failureOutput(res.Stderr, out, m)))
	case res.ExitCode != 0 && !slices.Contains(m.Run.FindingsExitCodes, res.ExitCode):
		// Built-in plugins exit 0, or with a code their manifest lists, when
		// they find issues, so any other exit code means the tool failed.
		return fail("tool exited with code %d: %s", res.ExitCode, lastLine(failureOutput(res.Stderr, out, m)))
	default:
		var err error
		if fs, err = keep(); err != nil {
			return fail("%v", err)
		}
		if o := m.Output.Stdout; o != nil {
			f.Ran(len(fs))
			// What the tool did not do (ADR 0040): its findings are kept, but
			// the run is incomplete (exit code 4), as for unreadable files.
			missed, err := notDone(filepath.Join(out, o.File), filepath.Join(out, o.StderrFile), o.Parser, opt.TargetDir)
			switch {
			case err != nil:
				f.Problem(err.Error())
			case missed != "":
				f.Problem(missed)
			default:
				// The tool's own list of what it could not do was read and
				// is empty (ADR 0040).
				f.MarkComplete()
			}
		} else {
			applyPassiveCompleteness(ctx, ex, f, m, image, work, out, opt.TargetDir, len(fs))
		}
	}
	if !kept {
		return f, fs, nil
	}
	// Every path that kept the tool's findings, whatever its status, ends
	// here and gets every step, once (ADR 0075). A step that finds a
	// problem marks the run incomplete (exit code 4) and never drops the
	// findings.
	if ignoreErr != nil {
		f.Problem(ignoreErr.Error())
	}
	if unread.affects(m) {
		f.Problem(unread.reason())
	}
	f.InputNote(opt.Notes[m.ID])
	if warning != "" {
		f.Note(warning)
	}
	return f, fs, sbom
}

// stopped records a run cut short (ADR 0067): failed, or timed out, with
// its typed stop, keeping the findings the tool wrote before the stop. read
// gets them and does every step they need, as on a normal end (ADR 0075).
func stopped(f *report.Finish, stop report.Stop, reason string, read func() ([]findings.Finding, error)) []findings.Finding {
	f.Stop(stop, reason)
	fs, err := read()
	if err != nil {
		f.Lost(err.Error())
		return nil
	}
	f.Keep(len(fs))
	return fs
}

// HostBlocked fails a check that the host stopped serving partway through
// (ADR 0071): its stop is host-blocked, and of the findings it reported,
// those read from any answer like the block page are dropped (F2); the
// others were found before the block and are kept. Findings that carry no
// answers, such as Nuclei's and ZAP's, cannot be told apart and are kept.
// Stops compose (ADR 0075): the block is added to the check's facts, so its
// reason leads and every earlier fact, an error included (#107), follows.
func HostBlocked(f *report.Finish, b *egress.Block, fs []findings.Finding) []findings.Finding {
	f.Stop(report.StopHostBlocked, "stopped by SiegeKit: "+b.Reason)
	kept := fs[:0:0]
	for _, x := range fs {
		if slices.ContainsFunc(x.Answers, func(a findings.Answer) bool { return b.Matches(a.Status, a.Length) }) {
			f.DropBlockPage(x)
			continue
		}
		kept = append(kept, x)
	}
	f.Keep(len(kept))
	return kept
}

// usage is what a run's container used against its limits, or nil when
// the waiter wrote no counters.
func usage(res *sandbox.Result, s sandbox.Spec) *report.Usage {
	if res.Usage == nil {
		return nil
	}
	return &report.Usage{
		MemoryPeak: res.Usage.MemoryPeak, MemoryLimit: int64(s.MemoryMiB) << 20,
		ProcessPeak: res.Usage.ProcessesPeak, ProcessLimit: int64(s.ProcessLimit()),
	}
}

// stderrFile is the file that also receives m's standard error, if any.
func stderrFile(m *manifest.Manifest) string {
	if m.Output == nil {
		return ""
	}
	if m.Output.StderrFile != "" {
		return m.Output.StderrFile
	}
	if m.Output.Stdout != nil {
		return m.Output.Stdout.StderrFile
	}
	return ""
}

// stdoutFile is the file that receives m's standard output, if any.
func stdoutFile(m *manifest.Manifest) string {
	if m.Output == nil {
		return ""
	}
	if m.Output.StdoutFile != "" {
		return m.Output.StdoutFile
	}
	if m.Output.Stdout != nil {
		return m.Output.Stdout.File
	}
	return ""
}

// notDone reads the saved standard output, and the saved standard error
// when the parser needs it, with parser and says what the tool did not do
// in target, "" if nothing. Unreadable output is an error: the run cannot
// be called complete without it.
func notDone(path, logPath, parser, target string) (string, error) {
	f, err := openOutput(path)
	if err != nil {
		return "", fmt.Errorf("could not read the tool's error list: %w", err)
	}
	defer f.Close()
	switch parser {
	case "gosec-errors":
		lf, err := openOutput(logPath)
		if err != nil {
			return "", fmt.Errorf("could not read the tool's log: %w", err)
		}
		defer lf.Close()
		why, err := gosec.Check(f, lf, target, sandbox.TargetMount)
		if err != nil {
			return "", fmt.Errorf("could not read the tool's error list: %w", err)
		}
		return why, nil
	}
	return "", fmt.Errorf("unknown stdout parser %q", parser)
}

// repoIgnores records what the scanned repository told the tool to ignore:
// its settings files at the top level and the lines with the tool's ignore
// comment (owner decision, 2026-11-19).
func repoIgnores(ctx context.Context, pr *report.Finish, m *manifest.Manifest, root string) error {
	r := m.RepoIgnores
	if r == nil {
		return nil
	}
	for _, f := range r.Files {
		if st, err := os.Lstat(filepath.Join(root, f)); err == nil && st.Mode().IsRegular() {
			pr.AddRepoSetting(f)
		}
	}
	n, err := countMarker(ctx, root, r.Marker)
	if errors.Is(err, checks.ErrTooManyFiles) {
		pr.AddGap(report.Gap{Cause: report.GapOverLimit, Path: ".", Detail: fmt.Sprintf("%q comments were counted in the first %d files and folders only, so ignoreMarkers may be low", r.Marker, checks.MaxFiles)})
	} else if err != nil {
		return fmt.Errorf("count %q comments: %w", r.Marker, err)
	}
	pr.SetIgnoreMarkers(n)
	return nil
}

// ImageFor picks the plugin's OCI image. Containers run Linux on every host
// (macOS engines use a Linux VM), so the platform is linux/<arch> or "any".
func ImageFor(m *manifest.Manifest) (string, bool) {
	for _, a := range m.Tool.Artifacts {
		if a.Kind == "oci-image" && (a.Platform == "any" || a.Platform == "linux/"+runtime.GOARCH) {
			return a.Ref, true
		}
	}
	return "", false
}

// FilesFor returns the pinned archives and binaries m needs on this machine
// (ADR 0024). Containers run Linux, so the platform is linux/GOARCH.
func FilesFor(m *manifest.Manifest) []manifest.Artifact {
	var out []manifest.Artifact
	for _, a := range m.Tool.Artifacts {
		if (a.Kind == "archive" || a.Kind == "binary") && (a.Platform == "any" || a.Platform == "linux/"+runtime.GOARCH) {
			out = append(out, a)
		}
	}
	return out
}

// FileMounts returns the read-only mounts of m's pinned files under root.
// A file that is not installed is an error: the dependency step reports
// plugins whose files are missing, so this is only a safety net.
func FileMounts(m *manifest.Manifest, root string) ([]sandbox.FileMount, error) {
	var out []sandbox.FileMount
	for _, a := range FilesFor(m) {
		if root == "" || !files.Installed(root, a) {
			return nil, fmt.Errorf("pinned file %s is not installed", path.Base(a.Ref))
		}
		out = append(out, sandbox.FileMount{Host: files.Dir(root, a), Mount: a.Mount})
	}
	return out, nil
}

// substitute replaces placeholders with their in-container values. The
// manifest validator already allows only known placeholders.
func substitute(args []string, cpus int, dataMount string) ([]string, error) {
	r := strings.NewReplacer(
		"{target}", sandbox.TargetMount,
		"{outdir}", sandbox.OutMount,
		"{workdir}", sandbox.WorkDir,
		"{threads}", strconv.Itoa(cpus),
		"{data}", dataMount,
	)
	out := make([]string, len(args))
	for i, a := range args {
		for _, p := range []string{"{target-base}", "{target-origin}", "{wordlist}", "{openapi}"} {
			if strings.Contains(a, p) {
				return nil, fmt.Errorf("%s is only available to plugins that scan URLs", p)
			}
		}
		for _, p := range []string{"{fuzzdir}", "{fuzzpkg}", "{fuzztarget}", "{fuzztime}", "{fuzzseconds}"} {
			if strings.Contains(a, p) {
				return nil, fmt.Errorf("%s is only available to offline fuzz plugins", p)
			}
		}
		if strings.Contains(a, "{ratelimit}") {
			return nil, errors.New("{ratelimit} is only available to active plugins, which are not supported yet")
		}
		if strings.Contains(a, "{data}") && dataMount == "" {
			return nil, errors.New("{data} used without a data section")
		}
		out[i] = r.Replace(a)
	}
	return out, nil
}

// reportContext is what a plugin's parser needs to know about the run.
type reportContext struct {
	Origin         string // the target's scheme, host and port
	BasePath       string // the OpenAPI spec's base path, if BaseKnown
	BaseKnown      bool
	MobileFile     string // base filename of the scanned mobile archive
	HashfileTarget string // base filename of the scanned hashfile
	HashEntries    []hashcat.InputEntry
}

// readReport reads the tool's report and masks the credentials its
// findings quote (ADR 0007, threat model T9). It is the only way a tool's
// output becomes findings, so no exit path, a stop included, can keep a
// finding that was not masked (ADR 0075).
func readReport(path string, m *manifest.Manifest, suppressed *int, rc reportContext) ([]findings.Finding, error) {
	fs, _, err := readReportWithMeta(path, m, suppressed, rc)
	return fs, err
}

func readReportWithMeta(path string, m *manifest.Manifest, suppressed *int, rc reportContext) ([]findings.Finding, reportMeta, error) {
	fs, meta, err := parseReport(path, m, suppressed, rc)
	findings.RedactCredentialsSlice(fs)
	return fs, meta, err
}

// parseReport opens the tool's report without following symlinks, because
// the output directory was writable by the tool (threat model T7).
func parseReport(path string, m *manifest.Manifest, suppressed *int, rc reportContext) ([]findings.Finding, reportMeta, error) {
	f, err := openOutput(path)
	if err != nil {
		return nil, reportMeta{}, err
	}
	defer f.Close()
	mount := sandbox.TargetMount
	if m.Network == "target-only" {
		mount = "" // locations are URLs; nothing is mounted at /target
	}
	if m.Output.Parser == "nuclei-jsonl" {
		fs, err := nuclei.ToFindings(f, nuclei.Options{Plugin: m.ID, Family: m.Family})
		return fs, reportMeta{}, err
	}
	if m.Output.Parser == "ffuf-json" {
		fs, err := ffuf.ToFindings(f, ffuf.Options{Plugin: m.ID, Family: m.Family})
		return fs, reportMeta{}, err
	}
	if m.Output.Parser == "schemathesis-json" {
		res, err := schemathesis.Parse(f, schemathesis.Options{Plugin: m.ID, Family: m.Family, Origin: rc.Origin, BasePath: rc.BasePath, BaseKnown: rc.BaseKnown})
		if err != nil {
			return nil, reportMeta{}, err
		}
		var skipped []schemathesis.SkippedOperation
		var junitProblem string
		if res.Complete && res.Skipped > 0 {
			if jf := schemathesisJUnitFile(m); jf != "" {
				jFile, jErr := openOutput(filepath.Join(filepath.Dir(path), jf))
				if jErr != nil {
					junitProblem = "could not read Schemathesis's JUnit report: " + jErr.Error()
				} else {
					defer jFile.Close()
					ops, rErr := schemathesis.ReadJUnitSkipped(jFile, rc.BasePath, rc.BaseKnown)
					if rErr != nil {
						junitProblem = "could not read Schemathesis's JUnit report: " + rErr.Error()
					} else {
						skipped = ops
					}
				}
			}
		}
		return res.Findings, reportMeta{schemathesis: &res, schemathesisSkipped: skipped, schemathesisProblem: junitProblem}, nil
	}
	if m.Output.Parser == "bandit-json" {
		fs, errs, err := bandit.Parse(f, bandit.Options{Plugin: m.ID, Family: m.Family, MountPath: mount, Suppressed: suppressed})
		return fs, reportMeta{banditErrors: errs}, err
	}
	if m.Output.Parser == "trivy-json" {
		fs, err := trivy.ToFindings(f, trivy.Options{Plugin: m.ID, Family: m.Family, MountPath: mount})
		return fs, reportMeta{}, err
	}
	if m.Output.Parser == "osv-json" {
		fs, err := osv.ToFindings(f, osv.Options{Plugin: m.ID, Family: m.Family, MountPath: mount})
		return fs, reportMeta{}, err
	}
	if m.Output.Parser == "mobsf-json" {
		res, err := mobsf.Parse(f, mobsf.Options{Plugin: m.ID, Family: m.Family, TargetFile: rc.MobileFile})
		if err != nil {
			return nil, reportMeta{}, err
		}
		return res.Findings, reportMeta{mobsf: &res}, nil
	}
	if m.Output.Parser == "hashcat-json" {
		fs, err := hashcat.Parse(f, hashcat.ParseOptions{Plugin: m.ID, Family: m.Family, TargetFile: rc.HashfileTarget, Entries: rc.HashEntries})
		return fs, reportMeta{}, err
	}
	if m.Output.Parser == "grype-json" {
		fs, err := grype.ToFindings(f, grype.Options{Plugin: m.ID, Family: m.Family, MountPath: mount})
		return fs, reportMeta{}, err
	}
	if m.Output.Parser == "go-fuzz-text" || m.Output.Parser == "atheris-text" || m.Output.Parser == "cargo-fuzz-text" {
		res, err := parseFuzzStreamReader(m.Output.Parser, f, fuzz.ParseOptions{Plugin: m.ID, Family: m.Family, MountPath: sandbox.ScratchMount + "/repo", ExitCode: 1})
		return res.Findings, reportMeta{}, err
	}
	log, err := sarif.Read(f)
	if err != nil {
		return nil, reportMeta{}, err
	}
	fs, err := sarif.ToFindings(log, sarif.Options{
		Plugin: m.ID, Family: m.Family, Parser: m.Output.Parser, MountPath: mount,
		Suppressed: suppressed,
	})
	return fs, reportMeta{}, err
}

// lastLine returns the last non-empty line of a tool's output for the
// one-line reason shown in reports. Tool output is untrusted, so control
// characters (including terminal escape sequences) are removed and the line
// is cut to its last 300 characters.
func lastLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' {
			return r
		}
		if r < 0x20 || (r >= 0x7f && r < 0xa0) || r == utf8.RuneError {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	lines := strings.Split(strings.TrimSpace(s), "\n")
	l := []rune(strings.TrimSpace(lines[len(lines)-1]))
	if len(l) == 0 {
		return "no error output"
	}
	// Keep the end: tools put the root cause last ("...: no space left").
	if len(l) > 300 {
		l = append([]rune{'…'}, l[len(l)-300:]...)
	}
	return string(l)
}

// openOutput opens a file the tool wrote in SiegeKit's private output
// directory: a regular file, not a link.
func openOutput(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- a file the tool wrote in our private output directory; symlinks refused
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("tool wrote no report %q", filepath.Base(path))
	}
	if err != nil {
		return nil, fmt.Errorf("open report: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close() // read-only; the Stat error is the one to report
		return nil, err
	}
	if !st.Mode().IsRegular() {
		_ = f.Close() // read-only; nothing was read
		return nil, fmt.Errorf("report %q is not a regular file", filepath.Base(path))
	}
	return f, nil
}

// readSBOM opens Syft's CycloneDX JSON report without following symlinks and
// validates/sanitizes it (ADR 0099, threat model T7).
func readSBOM(path string) (syft.Result, error) {
	f, err := openOutput(path)
	if err != nil {
		return syft.Result{}, err
	}
	defer f.Close()
	return syft.Parse(f, syft.Options{MountPath: sandbox.TargetMount})
}
