package runner

import (
	"bufio" // TEMP-PHASE-A
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io" // TEMP-PHASE-A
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
	"sync"    // TEMP-PHASE-A
	"syscall" // TEMP-PHASE-A
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind" // TEMP-PHASE-A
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
	work, err := os.MkdirTemp(opt.WorkDir, "siegekit-run-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	mode := "local"
	if opt.Deployed {
		mode = "deployed"
	}
	out := &report.Run{SiegeKitVersion: opt.Version, Target: opt.Target.String(), Mode: mode, Started: time.Now().UTC(), Environment: opt.Environment}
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
		f, fs := runActive(ctx, run, m, opt, org, work)
		for i := range fs {
			fs[i].Replay = nil // it can hold a session (ADR 0091)
		}
		out.Plugins = append(out.Plugins, f.Done())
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

func runActive(ctx context.Context, run ActiveRunner, m *manifest.Manifest, opt URLOptions, org *originRun, work string) (*report.Finish, []findings.Finding) {
	// The caller renders its reason from the finish's facts (ADR 0075,
	// ADR 0077).
	f := report.NewFinish(m.ID, m.Family, m.Tool.Name, m.Tool.Version)
	fail := func(format string, a ...any) (*report.Finish, []findings.Finding) {
		f.Fail("", fmt.Sprintf(format, a...))
		return f, nil
	}
	skip := func(cause report.Cause, format string, a ...any) (*report.Finish, []findings.Finding) {
		f.Skip(cause, fmt.Sprintf(format, a...))
		return f, nil
	}
	if r := SkipReason(m, opt.Deployed); r != "" {
		return skip(SkipCause(m), "%s", r)
	}
	image, ok := ImageFor(m)
	if !ok {
		return skip(report.CausePlatform, "no container image for linux/%s", runtime.GOARCH)
	}
	fileMounts, err := FileMounts(m, opt.FilesRoot)
	if err != nil {
		return fail("%v", err)
	}
	if w := m.Run.Wordlist; w != nil {
		name := w.Local
		if opt.Deployed {
			name = w.Deployed
		}
		dir, err := writeWordlist(work, m.ID, name)
		if err != nil {
			return fail("write wordlist: %v", err)
		}
		fileMounts = append(fileMounts, sandbox.FileMount{Host: dir, Mount: WordlistMount})
	}
	rc := reportContext{Origin: opt.Target.Origin()}
	specFile := ""
	if UsesOpenAPI(m) {
		if opt.OpenAPI == nil {
			reason := opt.NoOpenAPI
			if reason == "" {
				reason = "no OpenAPI spec was given"
			}
			return skip(report.CauseNoInput, "%s", reason)
		}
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
	cpus := min(m.Resources.CPUs, runtime.NumCPU())
	u := opt.Target.String()
	args := substituteURL(m.Run.Args, opt.Target, cpus, opt.Limits.Rate, specFile)
	var configFile string
	if m.Run.Config != nil {
		c := configFor(m.Run.Config, u).(map[string]any)
		if recorded {
			c["jobs"] = withImport(c["jobs"].([]any))
		}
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
		return f, HostBlocked(f, b, nil)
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
		TmpMiB: m.Resources.MemoryMiB / 2,
	}
	// TEMP-PHASE-A: temporary CI-only diagnostic capture for zap-active when SIEGEKIT_ZAP_DIAG_DIR is set.
	var diagDir string
	var closeDiagLog func()
	if m.ID == "zap-active" {
		if rawDiag := os.Getenv("SIEGEKIT_ZAP_DIAG_DIR"); rawDiag != "" {
			cleanDir, cerr := filepath.Abs(filepath.Clean(rawDiag))
			if cerr != nil {
				return fail("invalid diagnostic directory: %v", cerr)
			}
			if cerr := os.MkdirAll(cleanDir, 0o700); cerr != nil { // #nosec G703 -- TEMP-PHASE-A CI diagnostic directory from SIEGEKIT_ZAP_DIAG_DIR
				return fail("create diagnostic directory: %v", cerr)
			}
			diagDir = cleanDir
			spec.StdoutFile = "zap-stdout.log"
			spec.StderrFile = "zap-stderr.log"
			reqPath := filepath.Join(diagDir, "egress-requests.log")
			reqFile, oerr := os.OpenFile(reqPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600) // #nosec G304 G703 -- TEMP-PHASE-A CI diagnostic log; symlinks refused
			if oerr != nil {
				return fail("open diagnostic request log: %v", oerr)
			}
			var reqMu sync.Mutex
			reqWriter := bufio.NewWriter(reqFile)
			closeDiagLog = func() {
				reqMu.Lock()
				defer reqMu.Unlock()
				if reqWriter != nil {
					_ = reqWriter.Flush()
					_ = reqFile.Close()
					reqWriter = nil
				}
			}
			defer closeDiagLog()
			cfg.DiagTrace = func(method, uri, userAgent string, status errkind.Status, outcome string, took time.Duration, detail string) {
				line, merr := json.Marshal(diagTraceEntry{
					TS:      time.Now().UTC().Format(time.RFC3339Nano),
					Method:  method,
					URI:     uri,
					UA:      userAgent,
					Status:  status,
					Outcome: outcome,
					TookMs:  took.Milliseconds(),
					Detail:  detail,
				})
				reqMu.Lock()
				defer reqMu.Unlock()
				if reqWriter == nil {
					return
				}
				if merr != nil {
					_, _ = fmt.Fprintf(reqWriter, "{\"err\":%q}\n", merr.Error())
					return
				}
				_, _ = reqWriter.Write(line)
				_ = reqWriter.WriteByte('\n')
			}
		}
	}
	res, err := run(ctx, spec, cfg)
	// TEMP-PHASE-A: flush egress trace and copy raw ZAP outputs before RunURL removes work.
	if diagDir != "" {
		closeDiagLog()
		for _, name := range []string{"zap-stdout.log", "zap-stderr.log", "zap.json"} {
			_ = copyDiagFile(filepath.Join(outDir, name), filepath.Join(diagDir, name))
		}
	}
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
		return f, HostBlocked(f, blocked, cutShort(fs, blocked.Reason))
	case res.Stopped != "":
		// SiegeKit's proxy stopped the run: the target kept failing (ADR
		// 0018). A run cut short (ADR 0067).
		return f, cutShort(stopped(f, report.StopTargetStopped, "stopped by SiegeKit: "+res.Stopped, readFindings), res.Stopped)
	case res.Stop != "":
		return f, cutShort(stopped(f, report.Stop(res.Stop), res.StopReason, readFindings), res.StopReason)
	case res.Status == sandbox.Failed:
		return fail("%s", lastLine(res.Stderr))
	case res.ExitCode != 0 && !slices.Contains(m.Run.FindingsExitCodes, res.ExitCode):
		return fail("tool exited with code %d: %s", res.ExitCode, lastLine(res.Stderr))
	case res.Stats.Requests == 0:
		// A tool that never reached the target found nothing because it
		// tested nothing (ADR 0009).
		return fail("the target answered no request from the tool")
	}
	fs, err := readFindings()
	if err != nil {
		return fail("%v", err)
	}
	f.Ran(len(fs))
	// The tool's findings SiegeKit can send again (ADR 0091).
	fs, hostBlocked := recheckFindings(ctx, m, opt, cfg, f, fs)
	if TestsOrigin(m) && !hostBlocked {
		// The forms ZAP flagged for no anti-CSRF token (ADR 0088).
		return f, org.run(ctx, opt, cfg, f, fs)
	}
	return f, fs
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

// withImport returns ZAP automation jobs with an "import" job for the
// recorded requests before the first spider job, so the attack scan that
// follows includes them.
func withImport(jobs []any) []any {
	imp := map[string]any{"type": "import", "parameters": map[string]any{"type": "har", "fileName": RecordedMount + "/" + recordedFile}}
	i := slices.IndexFunc(jobs, func(j any) bool { o, _ := j.(map[string]any); return o["type"] == "spider" })
	if i < 0 {
		i = len(jobs) // not allowed by the manifest check
	}
	return slices.Concat(jobs[:i:i], []any{imp}, jobs[i:])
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

// TEMP-PHASE-A: diagTraceEntry is one JSON line in egress-requests.log.
type diagTraceEntry struct {
	TS      string         `json:"ts"`
	Method  string         `json:"method"`
	URI     string         `json:"uri"`
	UA      string         `json:"ua"`
	Status  errkind.Status `json:"status"`
	Outcome string         `json:"outcome"`
	TookMs  int64          `json:"tookMs"`
	Detail  string         `json:"detail,omitempty"`
}

// TEMP-PHASE-A: copyDiagFile safely copies a tool output file into diagDir, refusing symlinks.
func copyDiagFile(src, dst string) error {
	in, err := openOutput(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600) // #nosec G304 G703 -- TEMP-PHASE-A CI diagnostic file; symlinks refused
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}
