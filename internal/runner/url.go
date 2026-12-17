package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/openapi"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
	"github.com/Gobbuwu/SiegeKit/internal/target"
	"github.com/Gobbuwu/SiegeKit/internal/wordlists"
)

// Limits are the egress proxy's limits for one active run (ADR 0005, 0018).
type Limits struct {
	Rate            float64 // requests per second
	Burst           int
	MaxConns        int
	MaxServerErrors int // consecutive 5xx or unreachable answers before the run stops
}

// Provisional limits until M2.10 measures them (ADR 0023). Deployed targets
// get a low rate and stop early; local targets are the user's own copy.
var (
	LocalLimits    = Limits{Rate: 100, Burst: 20, MaxConns: 16, MaxServerErrors: 100}
	DeployedLimits = Limits{Rate: 10, Burst: 5, MaxConns: 8, MaxServerErrors: 10}
)

// Opt-in ZAP browser sandbox and scan limits applied solely to zap-active when
// --zap-browser is enabled for DOM XSS rule 40026 (DoD 1.16, ADR 0106).
const (
	ZAPBrowserMemoryMiB = 6144
	ZAPBrowserTmpMiB    = 1024
	ZAPBrowserShmMiB    = 512
	ZAPBrowserPidsLimit = 2048
	ZAPBrowserRuleMins  = 15
	ZAPBrowserScanMins  = 45
	ZAPBrowserTimeout   = 60 * time.Minute
)

// ActiveRunner runs one target-only spec behind an egress proxy configured
// by cfg. Production uses RunTargetOnly; tests replace it.
type ActiveRunner func(ctx context.Context, s sandbox.Spec, cfg egress.Config) (*ActiveResult, error)

// URLOptions describe one active run against a URL target.
type URLOptions struct {
	Version  string
	Target   *target.URL
	Addrs    []netip.Addr // pinned under ADR 0005
	Deployed bool
	Limits   Limits
	WorkDir  string // parent for the private temporary directory; "" means the OS default
	// FilesRoot is where pinned files are kept (ADR 0024).
	FilesRoot string
	// Environment names the machine and engine for the report (ADR 0038).
	Environment *report.Environment
	// Unavailable records plugins that cannot run because a dependency is
	// missing (ADR 0016), keyed by plugin ID.
	Unavailable map[string]report.Unavailable
	// OpenAPI is the spec for plugins that use {openapi}. When it is nil
	// they are skipped, with NoOpenAPI as the reason (ADR 0028).
	OpenAPI   *openapi.Spec
	NoOpenAPI string
	// OpenAPIGaps names what could not be read where the spec was looked
	// for, such as files in --source too large to read; each plugin that
	// tests from the spec carries them (ADR 0077).
	OpenAPIGaps []report.Gap
	// Recorded are the requests of the person's HAR file, for
	// plugins with run.recordedRequests (ADR 0047); RecordedFrom names the file.
	Recorded     []authz.RecordedRequest
	RecordedFrom string
	// RecordedGaps names the recorded requests over authz.MaxRecorded,
	// not sent to the plugins that take them (ADR 0087).
	RecordedGaps []report.Gap
	// SeedURLs are same-origin GET URLs extracted from the app's start
	// page and its scripts, shared across ZAP plugins when no HAR file
	// is supplied (ADR 0104).
	SeedURLs []string
	// SeedGaps names extracted GET URLs over the shared URL list cap
	// (ADR 0104).
	SeedGaps []report.Gap
	// Header is added to every request the plugins send to the target, by
	// the host-side proxy, so it never enters a tool container (ADR 0070).
	Header http.Header
	// Watch watches the host for the run (ADR 0071): each plugin is a
	// check of its own, stopped when the host stops serving the app. Nil
	// watches nothing.
	Watch *egress.Watch
	// OriginTest says whether the forms ZAP flags for no anti-CSRF token
	// may be posted to test the app's Origin check (ADR 0088).
	OriginTest OriginTest
	// EngineHung, when non-nil, returns a non-empty reason once the container
	// engine has timed out on a metadata call during this scan, so remaining
	// active container plugins fail immediately instead of waiting out their
	// own limits (ADR 0105).
	EngineHung func() string
	// ZAPBrowser enables headless Firefox for zap-active's DOM XSS rule 40026
	// on local targets (executable /tmp, 2048 processes, 6144 MiB memory;
	// DoD 1.16, ADR 0106). All other plugins keep the strict noexec sandbox.
	ZAPBrowser bool
	// originSend replaces the Origin test's transport in tests.
	originSend egress.Sender
	// recheckSend replaces the re-check's transport in tests (ADR 0091).
	recheckSend egress.Sender
}

// RunURL runs each selected active plugin against the target in turn, each
// behind its own egress proxy and relay (ADR 0019, ADR 0023). A plugin that
// fails is recorded and the run continues. Only setup problems return an
// error.
func RunURL(ctx context.Context, run ActiveRunner, selected []*manifest.Manifest, opt URLOptions) (*report.Run, error) {
	if opt.Target == nil || len(opt.Addrs) == 0 {
		return nil, errors.New("target and pinned addresses are required")
	}
	work, err := sandbox.MkdirTemp(opt.WorkDir, "siegekit-run-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	mode := "local"
	if opt.Deployed {
		mode = "deployed"
	}
	out := &report.Run{SiegeKitVersion: opt.Version, Target: opt.Target.String(), Mode: mode, Started: time.Now().UTC(), Environment: opt.Environment}
	var seedDir string
	if len(opt.SeedURLs) > 0 && slices.ContainsFunc(selected, func(m *manifest.Manifest) bool {
		_, unavail := opt.Unavailable[m.ID]
		return !unavail && SkipReason(m, opt.Deployed) == "" && UsesSeedURLs(m) && !(m.Run.Recorded && len(opt.Recorded) > 0)
	}) {
		seedDir, err = writeSeedURLs(work, opt.SeedURLs)
		if err != nil {
			return nil, fmt.Errorf("write shared URL list: %w", err)
		}
	}
	var all []findings.Finding
	org := newOriginRun(opt.OriginTest, opt.Deployed)
	for _, m := range selected {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if u, ok := opt.Unavailable[m.ID]; ok {
			out.Plugins = append(out.Plugins, u.Result(m.ID, m.Family, m.Tool.Name, m.Tool.Version))
			continue
		}
		f, fs, domXSSRan := runActive(ctx, run, m, opt, org, work, seedDir)
		for i := range fs {
			fs[i].Replay = nil // it can hold a session (ADR 0091)
		}
		pr := f.Done()
		if opt.ZAPBrowser && m.ID == "zap-active" && domXSSRan && pr.Status() == report.Ran && pr.Stop() == "" {
			out.DOMXSSTested = true
		}
		out.Plugins = append(out.Plugins, pr)
		all = append(all, fs...)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out.Findings = findings.Dedupe(all)
	if out.Findings == nil {
		out.Findings = []findings.Finding{}
	}
	out.Finished = time.Now().UTC()
	return out, nil
}

// SkipReason says why m does not run against a target in this mode, or "".
func SkipReason(m *manifest.Manifest, deployed bool) string {
	switch {
	case m.Mode != "active" || m.Network != "target-only":
		return "only active plugins scan URLs"
	case deployed && m.LocalOnly:
		return "runs only on local targets: deployed targets get passive checks until request limits are measured (M2.10)"
	case deployed && *m.Destructive:
		return "can change data on the target, so it does not run on deployed targets (no opt-in before request limits are measured in M2.10)"
	}
	return ""
}

// SkipCause is the cause of a non-empty SkipReason.
func SkipCause(m *manifest.Manifest) report.Cause {
	if m.Mode != "active" || m.Network != "target-only" {
		return report.CauseUnsupported
	}
	return report.CauseTargetMode
}

func runActive(ctx context.Context, run ActiveRunner, m *manifest.Manifest, opt URLOptions, org *originRun, work, seedDir string) (*report.Finish, []findings.Finding, bool) {
	// The caller renders its reason from the finish's facts (ADR 0075,
	// ADR 0077).
	f := report.NewFinish(m.ID, m.Family, m.Tool.Name, m.Tool.Version)
	fail := func(format string, a ...any) (*report.Finish, []findings.Finding, bool) {
		f.Fail("", fmt.Sprintf(format, a...))
		return f, nil, false
	}
	skip := func(cause report.Cause, format string, a ...any) (*report.Finish, []findings.Finding, bool) {
		f.Skip(cause, fmt.Sprintf(format, a...))
		return f, nil, false
	}
	if r := SkipReason(m, opt.Deployed); r != "" {
		return skip(SkipCause(m), "%s", r)
	}
	image, ok := ImageFor(m)
	if !ok {
		return skip(report.CausePlatform, "no container image for linux/%s", runtime.GOARCH)
	}
	if UsesOpenAPI(m) && opt.OpenAPI == nil {
		reason := opt.NoOpenAPI
		if reason == "" {
			reason = "no OpenAPI spec was given"
		}
		return skip(report.CauseNoInput, "%s", reason)
	}
	if opt.EngineHung != nil {
		if why := opt.EngineHung(); why != "" {
			return fail("not started, because an earlier container check timed out waiting for the engine (%s)", why)
		}
	}
	fileMounts, err := FileMounts(m, opt.FilesRoot)
	if err != nil {
		return fail("%v", err)
	}
	var wordlistCount int
	if w := m.Run.Wordlist; w != nil {
		name := w.Local
		if opt.Deployed {
			name = w.Deployed
		}
		dir, err := writeWordlist(work, m.ID, name)
		if err != nil {
			return fail("write wordlist: %v", err)
		}
		wordlistCount, err = wordlists.Count(name)
		if err != nil {
			return fail("count wordlist: %v", err)
		}
		fileMounts = append(fileMounts, sandbox.FileMount{Host: dir, Mount: WordlistMount})
	}
	rc := reportContext{Origin: opt.Target.Origin()}
	specFile := ""
	if UsesOpenAPI(m) {
		dir, name, err := writeSpec(work, m.ID, opt.OpenAPI)
		if err != nil {
			return fail("write OpenAPI spec: %v", err)
		}
		fileMounts = append(fileMounts, sandbox.FileMount{Host: dir, Mount: OpenAPIMount})
		specFile = OpenAPIMount + "/" + name
		rc.BasePath, rc.BaseKnown = openapi.BasePath(opt.OpenAPI.Data, opt.OpenAPI.Format)
		f.SetInput("OpenAPI spec " + opt.OpenAPI.Source)
		f.AddGaps(opt.OpenAPIGaps...)
	}
	recorded := m.Run.Recorded && len(opt.Recorded) > 0
	if recorded {
		dir, err := writeRecorded(work, m.ID, opt.Recorded)
		if err != nil {
			return fail("write recorded requests: %v", err)
		}
		fileMounts = append(fileMounts, sandbox.FileMount{Host: dir, Mount: RecordedMount})
		f.SetInput(fmt.Sprintf("%d recorded request(s) from %s", len(opt.Recorded), opt.RecordedFrom))
		f.AddGaps(opt.RecordedGaps...)
	}
	seeded := !recorded && UsesSeedURLs(m) && len(opt.SeedURLs) > 0
	if seeded {
		fileMounts = append(fileMounts, sandbox.FileMount{Host: seedDir, Mount: URLListMount})
		f.SetInput(fmt.Sprintf("%d GET URL(s) from the app's pages and scripts", len(opt.SeedURLs)))
	}
	if !recorded && UsesSeedURLs(m) && len(opt.SeedGaps) > 0 {
		f.AddGaps(opt.SeedGaps...)
	}
	cpus := min(m.Resources.CPUs, runtime.NumCPU())
	u := opt.Target.String()
	zapBrowser := opt.ZAPBrowser && m.ID == "zap-active"
	args := substituteURL(m.Run.Args, opt.Target, cpus, opt.Limits.Rate, specFile)
	if zapBrowser {
		args = withZAPBrowserArgs(args)
	}
	var configFile string
	var cfgMap map[string]any
	if m.Run.Config != nil {
		c := configFor(m.Run.Config, u).(map[string]any)
		switch {
		case recorded:
			c["jobs"] = withImport(c["jobs"].([]any), "har", RecordedMount+"/"+recordedFile)
		case seeded:
			c["jobs"] = withImport(c["jobs"].([]any), "url", URLListMount+"/"+urlListFile)
		}
		if zapBrowser {
			withZAPBrowserConfig(c)
		}
		cfgMap = c
		b, err := json.Marshal(c)
		if err != nil {
			return fail("write tool configuration: %v", err)
		}
		configFile = filepath.Join(work, m.ID+"-config.json")
		// The container user may differ from ours; the file holds nothing
		// secret (the target URL and fixed settings).
		if err := os.WriteFile(configFile, b, 0o644); err != nil { // #nosec G306 -- read by the tool's user; no secrets
			return fail("write tool configuration: %v", err)
		}
	}
	outDir, err := os.MkdirTemp(work, m.ID+"-")
	if err != nil {
		return fail("create output directory: %v", err)
	}
	// The start page first (ADR 0071): a host that already answers with
	// another page gets no requests from this plugin.
	watch := opt.Watch.Begin(ctx)
	if b := watch.Block(); b != nil {
		return f, HostBlocked(f, b, nil), false
	}
	cfg := egress.Config{
		Watch:  watch,
		Target: opt.Target, Addrs: opt.Addrs, VerifyTLS: opt.Deployed,
		Rate: opt.Limits.Rate, Burst: opt.Limits.Burst, MaxConns: opt.Limits.MaxConns,
		MaxServerErrors: opt.Limits.MaxServerErrors, Version: opt.Version, Header: opt.Header,
		// Deployed targets get read-only requests from plugins that are not
		// destructive, whatever the tool's own settings (ADR 0023).
		ReadOnly: opt.Deployed && !*m.Destructive,
	}
	spec := sandbox.Spec{
		Image: image, Args: args, Env: m.Run.Env, OutDir: outDir, ConfigFile: configFile, Files: fileMounts,
		CPUs: cpus, MemoryMiB: m.Resources.MemoryMiB,
		Timeout: time.Duration(m.Resources.TimeoutSeconds) * time.Second,
		// Java tools keep their working files in /tmp.
		TmpMiB:     m.Resources.MemoryMiB / 2,
		StdoutFile: stdoutFile(m),
		StderrFile: stderrFile(m),
	}
	if zapBrowser {
		spec.ExecTmp = true
		spec.MemoryMiB = ZAPBrowserMemoryMiB
		spec.TmpMiB = ZAPBrowserTmpMiB
		spec.ShmMiB = ZAPBrowserShmMiB
		spec.PidsLimit = ZAPBrowserPidsLimit
		spec.Timeout = ZAPBrowserTimeout
		spec.Env = withZAPBrowserEnv(m.Run.Env)
	}
	res, err := run(ctx, spec, cfg)
	if res != nil {
		// What the proxy counted holds on an error too.
		f.AddRequests(res.Stats.Requests)
		f.Refused(res.Stats.Refused, res.Stats.RefusedTo)
		un := res.Stats.Unreached
		f.AddFailures(report.Failures{ServerErrors: res.Stats.ServerErrors, Timeout: un.Timeout, ConnRefused: un.Refused, Reset: un.Reset, Other: un.Other})
		if res.CleanupErr != nil {
			f.Note("cleanup failed, a container may still be running: " + res.CleanupErr.Error())
		}
	}
	if err != nil {
		return fail("%v", err)
	}
	f.SetUsage(usage(res.Result, spec))
	readFindings := func() ([]findings.Finding, error) {
		return readReport(filepath.Join(outDir, m.Output.File), m, nil, rc)
	}
	// cutShort says on ZAP's flagged forms of a run cut short that they
	// were not posted, and why (ADR 0088).
	cutShort := func(fs []findings.Finding, why string) []findings.Finding {
		if TestsOrigin(m) {
			notTested(fs, m.ID+" was cut short: "+why)
		}
		return fs
	}
	blocked := res.Block
	if blocked == nil && res.Stopped == "" {
		// The start page again, after the plugin (D1, ADR 0071): a block
		// in its last answers is too short for the proxy to see.
		blocked = watch.End(ctx)
	}
	switch {
	case blocked != nil:
		if res.Stop != "" {
			f.Stop(report.Stop(res.Stop), res.StopReason)
		}
		fs, err := readFindings()
		if err != nil {
			f.Lost(err.Error())
		}
		return f, HostBlocked(f, blocked, cutShort(fs, blocked.Reason)), false
	case res.Stopped != "":
		// SiegeKit's proxy stopped the run: the target kept failing (ADR
		// 0018). A run cut short (ADR 0067).
		return f, cutShort(stopped(f, report.StopTargetStopped, "stopped by SiegeKit: "+res.Stopped, readFindings), res.Stopped), false
	case res.Stop != "":
		return f, cutShort(stopped(f, report.Stop(res.Stop), res.StopReason, readFindings), res.StopReason), false
	case res.Status == sandbox.Failed:
		return fail("%s", lastLine(failureOutput(res.Stderr, outDir, m)))
	case res.ExitCode != 0 && !slices.Contains(m.Run.FindingsExitCodes, res.ExitCode):
		return fail("tool exited with code %d: %s", res.ExitCode, lastLine(failureOutput(res.Stderr, outDir, m)))
	case res.Stats.Requests == 0:
		// A tool that never reached the target found nothing because it
		// tested nothing (ADR 0009).
		return fail("the target answered no request from the tool")
	}
	fs, meta, err := readReportWithMeta(filepath.Join(outDir, m.Output.File), m, nil, rc)
	if err != nil {
		return fail("%v", err)
	}
	toolStopped, stopReason, domXSSRan := applyActiveCompleteness(f, m, cfgMap, outDir, res, meta, wordlistCount, len(fs))
	if toolStopped {
		return f, cutShort(fs, stopReason), false
	}
	// The tool's findings SiegeKit can send again (ADR 0091).
	fs, hostBlocked := recheckFindings(ctx, m, opt, cfg, f, fs)
	if TestsOrigin(m) && !hostBlocked {
		// The forms ZAP flagged for no anti-CSRF token (ADR 0088).
		return f, org.run(ctx, opt, cfg, f, fs), domXSSRan
	}
	return f, fs, domXSSRan && !hostBlocked
}

// withZAPBrowserArgs pins ZAP's DOM XSS rule (40026) to headless Firefox
// before -autorun (ADR 0106).
func withZAPBrowserArgs(args []string) []string {
	out := slices.Clone(args)
	if i := slices.Index(out, "-autorun"); i >= 0 {
		return slices.Insert(out, i, "-config", "rules.domxss.browserid=firefox-headless")
	}
	return append(out, "-config", "rules.domxss.browserid=firefox-headless")
}

// withZAPBrowserConfig raises activeScan's per-rule and total minute budgets
// in the freshly constructed Automation Framework plan so browser-driven DOM
// XSS (40026) is not truncated at the default 5-minute rule limit (ADR 0106).
func withZAPBrowserConfig(c map[string]any) {
	jobs, _ := c["jobs"].([]any)
	for _, j := range jobs {
		jm, _ := j.(map[string]any)
		if jm["type"] != "activeScan" {
			continue
		}
		p, _ := jm["parameters"].(map[string]any)
		if p == nil {
			p = map[string]any{}
			jm["parameters"] = p
		}
		p["maxRuleDurationInMins"] = ZAPBrowserRuleMins
		p["maxScanDurationInMins"] = ZAPBrowserScanMins
	}
}

// withZAPBrowserEnv returns a fresh environment map for zap-active when
// --zap-browser is set. Rootless Podman's seccomp allows CLONE_NEWUSER inside
// a --cap-drop ALL no-new-privileges container, causing Firefox's inner nested
// namespace/process sandboxes to crash child processes; SiegeKit's outer OCI
// container sandbox (target-only relay, read-only rootfs, no-new-privileges,
// noexec /dev/shm, cgroup caps) isolates the entire browser (ADR 0106).
func withZAPBrowserEnv(base map[string]string) map[string]string {
	out := make(map[string]string, len(base)+7)
	maps.Copy(out, base)
	out["MOZ_ASSUME_USER_NS"] = "0"
	out["MOZ_DISABLE_CONTENT_SANDBOX"] = "1"
	out["MOZ_DISABLE_GMP_SANDBOX"] = "1"
	out["MOZ_DISABLE_RDD_SANDBOX"] = "1"
	out["MOZ_DISABLE_SOCKET_PROCESS_SANDBOX"] = "1"
	out["MOZ_DISABLE_UTILITY_SANDBOX"] = "1"
	out["MOZ_CRASHREPORTER_DISABLE"] = "1"
	return out
}

// substituteURL replaces placeholders for an active run. The manifest
// validator already allows only known placeholders; {target} is the URL
// and specFile the mounted OpenAPI spec, if any.
func substituteURL(args []string, t *target.URL, cpus int, rate float64, specFile string) []string {
	u := t.String()
	r := strings.NewReplacer(
		// Scheme, host and port: Schemathesis keeps the spec's base path
		// when given only the origin (ADR 0028).
		"{target-origin}", t.Origin(),
		"{openapi}", specFile,
		"{target}", u,
		// The target without a trailing slash, for tools that append paths
		// to it: Nuclei turns "http://host/" into "http://host//.env", which
		// servers that redirect double slashes never answer (ADR 0026).
		"{target-base}", strings.TrimSuffix(u, "/"),
		"{outdir}", sandbox.OutMount,
		"{workdir}", sandbox.WorkDir,
		"{threads}", strconv.Itoa(cpus),
		"{ratelimit}", strconv.Itoa(max(1, int(rate))),
		"{config}", sandbox.ConfigMount,
		"{wordlist}", WordlistMount+"/"+wordlistFile,
	)
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = r.Replace(a)
	}
	return out
}

// WordlistMount is where a plugin's path list is mounted (ADR 0027).
const WordlistMount = manifest.WordlistMount

// OpenAPIMount is where the OpenAPI spec is mounted (ADR 0028).
const OpenAPIMount = manifest.OpenAPIMount

// UsesOpenAPI reports whether m tests from an OpenAPI spec ({openapi}).
func UsesOpenAPI(m *manifest.Manifest) bool {
	return m.Run != nil && slices.ContainsFunc(m.Run.Args, func(a string) bool { return strings.Contains(a, "{openapi}") })
}

// writeSpec writes the spec into a new directory under work, as spec.json
// or spec.yaml, and returns the directory, which is mounted read-only.
func writeSpec(work, id string, s *openapi.Spec) (string, string, error) {
	if s.Format != "json" && s.Format != "yaml" {
		return "", "", fmt.Errorf("unknown spec format %q", s.Format)
	}
	dir, err := os.MkdirTemp(work, id+"-openapi-")
	if err != nil {
		return "", "", err
	}
	// Read by the tool's user, which may differ from ours. The spec is the
	// user's own API description; it is not kept after the run.
	if err := os.Chmod(dir, 0o755); err != nil { // #nosec G302 -- read by the tool's user; removed with the run directory
		return "", "", err
	}
	name := "spec." + s.Format
	if err := os.WriteFile(filepath.Join(dir, name), s.Data, 0o644); err != nil { // #nosec G306 -- read by the tool's user; removed with the run directory
		return "", "", err
	}
	return dir, name, nil
}

// RecordedMount is where the recorded requests are mounted (ADR 0047).
const RecordedMount = manifest.RecordedMount

const recordedFile = "requests.har"

// URLListMount is where the shared URL list is mounted (ADR 0104).
const URLListMount = manifest.URLListMount

const urlListFile = "urls.txt"

// UsesSeedURLs reports whether m is a ZAP plugin whose automation plan
// has a spider job and can receive the shared URL list (ADR 0104).
func UsesSeedURLs(m *manifest.Manifest) bool {
	if m == nil || m.Tool == nil || m.Tool.Name != "zap" || m.Run == nil || m.Run.Config == nil {
		return false
	}
	jobs, _ := m.Run.Config["jobs"].([]any)
	return slices.ContainsFunc(jobs, func(j any) bool {
		o, _ := j.(map[string]any)
		return o["type"] == "spider"
	})
}

// withImport returns ZAP automation jobs with an "import" job for kind
// ("har" or "url") and file before the first spider job, so the spider
// and attack scan that follow include them.
func withImport(jobs []any, kind, file string) []any {
	imp := map[string]any{"type": "import", "parameters": map[string]any{"type": kind, "fileName": file}}
	i := slices.IndexFunc(jobs, func(j any) bool { o, _ := j.(map[string]any); return o["type"] == "spider" })
	if i < 0 {
		i = len(jobs) // not allowed by the manifest check
	}
	return slices.Concat(jobs[:i:i], []any{imp}, jobs[i:])
}

// writeSeedURLs writes urls as one URL per line into a new directory
// under work and returns the directory, which is mounted read-only for
// every ZAP plugin in the run (ADR 0104).
func writeSeedURLs(work string, urls []string) (string, error) {
	var b strings.Builder
	for _, u := range urls {
		if strings.ContainsAny(u, "\r\n") {
			return "", fmt.Errorf("seed URL contains newline: %q", u)
		}
		b.WriteString(u)
		b.WriteByte('\n')
	}
	dir, err := os.MkdirTemp(work, "seed-urls-")
	if err != nil {
		return "", err
	}
	// Read by the tool's user, which may differ from ours. The list holds
	// same-origin GET URLs from the app's pages and scripts, no secrets.
	if err := os.Chmod(dir, 0o755); err != nil { // #nosec G302 -- read by the tool's user; removed with the run directory
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, urlListFile), []byte(b.String()), 0o644); err != nil { // #nosec G306 -- read by the tool's user; removed with the run directory
		return "", err
	}
	return dir, nil
}

// writeRecorded writes the requests as a HAR 1.2 file into a new directory
// under work and returns the directory, which is mounted read-only. The
// file holds the recording's session headers; it is removed with the run.
func writeRecorded(work, id string, reqs []authz.RecordedRequest) (string, error) {
	type nv struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	entries := make([]any, 0, len(reqs))
	for _, r := range reqs {
		hs := []nv{}
		for _, k := range slices.Sorted(maps.Keys(r.Header)) {
			for _, v := range r.Header[k] {
				hs = append(hs, nv{k, v})
			}
		}
		if r.Body != "" {
			// ZAP sends an imported request's headers exactly as the HAR
			// gives them and adds no Content-Length, so without one the
			// body was not part of the request: the proxy read it as the
			// start of the next request on the connection and answered
			// that one 400 (ADR 0065).
			hs = append(hs, nv{"Content-Length", strconv.Itoa(len(r.Body))})
		}
		req := map[string]any{
			"method": r.Method, "url": r.URL, "httpVersion": "HTTP/1.1", "headers": hs, "queryString": []nv{}, "cookies": []nv{},
			"headersSize": -1, "bodySize": len(r.Body),
		}
		if r.Body != "" {
			req["postData"] = map[string]any{"mimeType": r.MimeType, "text": zapBodyText(r.Body)}
		}
		entries = append(entries, map[string]any{
			"startedDateTime": "1970-01-01T00:00:00.000Z", "time": 0,
			"request": req,
			"response": map[string]any{
				"status": 0, "statusText": "", "httpVersion": "HTTP/1.1", "headers": []nv{}, "cookies": []nv{},
				"content": map[string]any{"size": 0, "mimeType": "", "text": ""}, "redirectURL": "", "headersSize": -1, "bodySize": -1,
			},
			"cache": map[string]any{}, "timings": map[string]any{"send": 0, "wait": 0, "receive": 0},
		})
	}
	b, err := json.Marshal(map[string]any{"log": map[string]any{"version": "1.2", "creator": map[string]any{"name": "SiegeKit", "version": "1"}, "entries": entries}})
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(work, id+"-recorded-")
	if err != nil {
		return "", err
	}
	// Read by the tool's user, which may differ from ours. The run
	// directory above it is private and removed after the run.
	if err := os.Chmod(dir, 0o755); err != nil { // #nosec G302 -- read by the tool's user; removed with the run directory
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, recordedFile), b, 0o644); err != nil { // #nosec G306 -- read by the tool's user; removed with the run directory
		return "", err
	}
	return dir, nil
}

// zapBodyText returns body as HAR text that ZAP's import turns back into
// exactly body's bytes: one character U+0000 to U+00FF per byte. ZAP makes
// the request body from the text in ISO-8859-1, so text with other
// characters would reach the target changed (each such character as one
// "?") and shorter than its Content-Length (measured, ADR 0065).
func zapBodyText(body string) string {
	rs := make([]rune, len(body))
	for i := range len(body) {
		rs[i] = rune(body[i])
	}
	return string(rs)
}

const wordlistFile = "paths.txt"

// writeWordlist writes the shipped list name into a new directory under
// work and returns the directory, which is mounted read-only.
func writeWordlist(work, id, name string) (string, error) {
	b, err := wordlists.Get(name)
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(work, id+"-wordlist-")
	if err != nil {
		return "", err
	}
	// Read by the tool's user, which may differ from ours; the list is
	// public and holds nothing secret.
	if err := os.Chmod(dir, 0o755); err != nil { // #nosec G302 -- read by the tool's user; public data
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, wordlistFile), b, 0o644); err != nil { // #nosec G306 -- read by the tool's user; public data
		return "", err
	}
	return dir, nil
}

// configFor substitutes {target} and {target-regex} in every string of a
// run.config value. The result is marshalled as JSON, so the target can
// only ever be a string value.
func configFor(v any, u string) any {
	r := strings.NewReplacer("{target-regex}", regexp.QuoteMeta(u), "{target}", u)
	var walk func(any) any
	walk = func(v any) any {
		switch t := v.(type) {
		case string:
			return r.Replace(t)
		case map[string]any:
			m := make(map[string]any, len(t))
			for k, x := range t {
				m[k] = walk(x)
			}
			return m
		case []any:
			s := make([]any, len(t))
			for i, x := range t {
				s[i] = walk(x)
			}
			return s
		}
		return v
	}
	return walk(v)
}
