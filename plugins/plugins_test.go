package plugins

import (
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
)

func TestBuiltin(t *testing.T) {
	ms, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"atheris", "bandit", "cargo-fuzz", "checkov", "ffuf", "gitleaks", "gitleaks-history", "go-fuzz", "gosec", "grype", "hashcat", "mobsf", "nuclei", "nuclei-default-login", "nuclei-intrusive", "opengrep", "opengrep-community", "osv-scanner", "schemathesis", "syft", "trivy", "zap", "zap-active"}
	if len(ms) != len(want) {
		t.Fatalf("got %d plugins, want %v", len(ms), want)
	}
	for i, m := range ms {
		if m.ID != want[i] {
			t.Errorf("plugin %d is %q, want %q", i, m.ID, want[i])
		}
		// Only zap runs ZAP's passive rules, so only its alerts can hold
		// forms for the Origin test (ADR 0088).
		if runner.TestsOrigin(m) != (m.ID == "zap") {
			t.Errorf("%s: TestsOrigin %v", m.ID, runner.TestsOrigin(m))
		}
		// Built-in plugins must be real pins, not test placeholders.
		for _, a := range m.Tool.Artifacts {
			if strings.Contains(a.SHA256, strings.Repeat("0", 16)) || strings.Contains(a.Ref, ".invalid") {
				t.Errorf("%s: placeholder artifact %s", m.ID, a.Ref)
			}
		}
		switch m.Mode {
		case "passive":
			wantTargets := []string{"repo"}
			if m.ID == "trivy" || m.ID == "gitleaks" {
				wantTargets = []string{"repo", "image"}
			}
			if m.ID == "mobsf" {
				wantTargets = []string{"mobile"}
			}
			if *m.Destructive || m.Network != "none" || !slices.Equal(m.Targets, wantTargets) {
				t.Errorf("%s: passive built-ins must be non-destructive, offline and scan %v", m.ID, wantTargets)
			}
			if m.Data != nil {
				if len(m.Data.AllowedHosts) == 0 {
					t.Errorf("%s: data.allowedHosts must list publisher hosts", m.ID)
				}
				for _, h := range m.Data.AllowedHosts {
					if strings.HasSuffix(h, ".invalid") || strings.HasSuffix(h, ".test") {
						t.Errorf("%s: placeholder allowedHost %q", m.ID, h)
					}
				}
			}
			// gosec 2.30.0 checks packages at the same time by default and
			// then, now and then, sees type errors that are not there and
			// skips those packages' taint rules with no error in its
			// report; one at a time it did not (measured on CI, ADR 0045).
			if m.Tool.Name == "gosec" {
				if i := slices.Index(m.Run.Args, "-concurrency"); i < 0 || i+1 >= len(m.Run.Args) || m.Run.Args[i+1] != "1" {
					t.Errorf("%s: gosec must run with -concurrency 1", m.ID)
				}
			}
			if m.ID == "checkov" {
				checkCheckov(t, m)
			}
			if m.ID == "trivy" {
				checkTrivy(t, m)
			}
			if m.Tool.Name == "gitleaks" {
				checkGitleaks(t, m)
			}
			if m.ID == "osv-scanner" {
				checkOSVScanner(t, m)
			}
			if m.ID == "syft" {
				checkSyft(t, m)
			}
			if m.ID == "grype" {
				checkGrype(t, m)
			}
			if m.ID == "opengrep" {
				checkOpengrep(t, m)
			}
			if m.ID == "opengrep-community" {
				checkOpengrepCommunity(t, m)
			}
			if m.ID == "mobsf" {
				checkMobSF(t, m)
			}
		case "active":
			// Attack scans never run on deployed targets (ADR 0023, 0025).
			if m.Network != "target-only" || !slices.Equal(m.Targets, []string{"url"}) || *m.Destructive != m.LocalOnly {
				t.Errorf("%s: active built-ins scan URLs through the egress proxy; destructive ones are local only", m.ID)
			}
			switch m.Tool.Name {
			case "zap":
				checkZAP(t, m)
			case "nuclei":
				checkNuclei(t, m)
			case "ffuf":
				checkFFUF(t, m)
			case "schemathesis":
				checkSchemathesis(t, m)
			default:
				t.Errorf("%s: no rules for active tool %s", m.ID, m.Tool.Name)
			}
		case "offline":
			if m.Family == "credential-audit" {
				if *m.Destructive || m.Network != "none" || m.OptIn || !slices.Equal(m.Targets, []string{"hashfile"}) {
					t.Errorf("%s: offline credential-audit built-in must be non-destructive, network none, non-opt-in, hashfile target", m.ID)
				}
				checkHashcat(t, m)
				break
			}
			if *m.Destructive || m.Network != "none" || !m.OptIn || m.Family != "fuzz" || !slices.Equal(m.Targets, []string{"repo"}) {
				t.Errorf("%s: offline fuzz built-ins must be opt-in, non-destructive, network none, repo target", m.ID)
			}
			checkFuzz(t, m)
		default:
			t.Errorf("%s: mode %s", m.ID, m.Mode)
		}
	}
}

func checkFuzz(t *testing.T, m *manifest.Manifest) {
	t.Helper()
	if m.Output.Format != "text" || m.Output.Parser != m.ID+"-text" {
		t.Errorf("%s: output = %+v, want text/%s-text", m.ID, m.Output, m.ID)
	}
	args := strings.Join(m.Run.Args, " ")
	switch m.ID {
	case "go-fuzz":
		if !m.Run.GoModules || !slices.Contains(m.Run.FindingsExitCodes, 1) {
			t.Errorf("%s: go-fuzz must set goModules and findingsExitCodes [1]", m.ID)
		}
		if !strings.Contains(args, "-fuzz=^{fuzztarget}$") || !strings.Contains(args, "-fuzztime={fuzztime}") {
			t.Errorf("%s: args %q missing fuzz flags", m.ID, args)
		}
	case "atheris":
		if m.Run.Env["ASAN_OPTIONS"] != "detect_leaks=0:symbolize=1" || m.Run.Env["PYTHONNOUSERSITE"] != "1" {
			t.Errorf("%s: env = %+v", m.ID, m.Run.Env)
		}
		if !strings.Contains(args, "-artifact_prefix={outdir}/crash-") || !strings.Contains(args, "-max_total_time={fuzzseconds}") {
			t.Errorf("%s: args %q missing libFuzzer flags", m.ID, args)
		}
	case "cargo-fuzz":
		if m.Run.Env["ASAN_OPTIONS"] != "detect_leaks=0:symbolize=1" || m.Run.Env["CARGO_NET_OFFLINE"] != "true" {
			t.Errorf("%s: env = %+v", m.ID, m.Run.Env)
		}
		if !strings.Contains(args, "-artifact_prefix={outdir}/crash-") || !strings.Contains(args, "-max_total_time={fuzzseconds}") {
			t.Errorf("%s: args %q missing libFuzzer flags", m.ID, args)
		}
	default:
		t.Errorf("unexpected offline fuzz plugin %s", m.ID)
	}
}

// checkNuclei holds the owner's M2.5 decisions (ADR 0025): pinned
// templates only, no update checks, no out-of-band callbacks, the relay as
// proxy, and on non-destructive plugins no intrusive, denial-of-service,
// fuzzing, brute-force or default-login templates. Default-login templates
// run only in nuclei-default-login: destructive, so local only, never
// retried, so each credential is sent once (ADR 0010, ADR 0031).
func checkNuclei(t *testing.T, m *manifest.Manifest) {
	t.Helper()
	args := strings.Join(m.Run.Args, " ")
	for _, want := range []string{"-duc", "-ni", "-pt http", "-t /siegekit/files/nuclei-templates/", "-proxy http://127.0.0.1:" + strconv.Itoa(sandbox.RelayPort), "-rl {ratelimit}", "-stats", "-sj"} {
		if !strings.Contains(args, want) {
			t.Errorf("%s: args lack %q", m.ID, want)
		}
	}
	if m.Output.StderrFile != "nuclei-stats.txt" {
		t.Errorf("%s: output.stderrFile = %q, want nuclei-stats.txt", m.ID, m.Output.StderrFile)
	}
	if m.Resources.MemoryMiB < 2256 {
		t.Errorf("%s: resources.memoryMiB = %d, want at least 2256 (1.5x 1.44 GB measured peak, ADR 0067)", m.ID, m.Resources.MemoryMiB)
	}
	excluded := ""
	for i, a := range m.Run.Args {
		if a == "-etags" && i+1 < len(m.Run.Args) {
			excluded = m.Run.Args[i+1]
		}
	}
	tags := strings.Split(excluded, ",")
	mustExclude := []string{"dos", "fuzz", "dast", "local", "bruteforce", "txt-service", "default-login"}
	if m.ID == "nuclei-default-login" {
		mustExclude = mustExclude[:6]
		if !*m.Destructive || !strings.Contains(args, "-tags default-login") || !strings.Contains(args, "-retries 0") || slices.Contains(tags, "default-login") {
			t.Errorf("%s: must be destructive and run only default-login templates, without retries", m.ID)
		}
		// The one fuzz-tagged template added back (owner decision
		// 2026-11-20); password-list guessing stays out (ADR 0010).
		if !strings.Contains(args, "-it /siegekit/files/nuclei-templates/nuclei-templates-10.5.2/http/default-logins/oracle/peoplesoft-default-login.yaml ") || strings.Contains(args, "wordpress-weak-credentials") || strings.Count(args, " -it ") != 1 {
			t.Errorf("%s: must add back only the PeopleSoft template", m.ID)
		}
	}
	for _, tag := range mustExclude {
		if !slices.Contains(tags, tag) {
			t.Errorf("%s: does not exclude %s templates", m.ID, tag)
		}
	}
	if !*m.Destructive && !slices.Contains(tags, "intrusive") {
		t.Errorf("%s: a non-destructive Nuclei plugin must exclude intrusive templates", m.ID)
	}
}

// checkFFUF holds the owner's M2.5 decisions (ADR 0025, 0027): the shipped
// SecLists list on local targets and SiegeKit's short list on deployed
// ones, through the relay, at SiegeKit's rate, with auto-calibration so an
// app that answers every path does not flood the report.
func checkFFUF(t *testing.T, m *manifest.Manifest) {
	t.Helper()
	args := strings.Join(m.Run.Args, " ")
	for _, want := range []string{"-w {wordlist}", "-x http://127.0.0.1:" + strconv.Itoa(sandbox.RelayPort), "-rate {ratelimit}", "-ac", "-noninteractive", "-of json", "-u {target-base}/FUZZ"} {
		if !strings.Contains(args, want) {
			t.Errorf("%s: args lack %q", m.ID, want)
		}
	}
	if w := m.Run.Wordlist; w == nil || w.Local != "seclists-common.txt" || w.Deployed != "deployed.txt" {
		t.Errorf("%s: wordlist %+v", m.ID, w)
	}
	if img, _ := runner.ImageFor(m); img != sandbox.RelayImage {
		t.Errorf("%s: runs in %s, not the pinned Alpine image", m.ID, img)
	}
}

// checkSchemathesis holds ADR 0025 item 4 and ADR 0028: local targets
// only, the spec SiegeKit found or was given, the target's origin (so the
// spec's base path applies), the relay as proxy, the rate limit, no
// shrinking and no --max-time, and exit code 1 (failures found) read as a
// result.
func checkSchemathesis(t *testing.T, m *manifest.Manifest) {
	t.Helper()
	args := strings.Join(m.Run.Args, " ")
	for _, want := range []string{"run {openapi} ", "--origin {target-origin}", "--proxy http://127.0.0.1:" + strconv.Itoa(sandbox.RelayPort), "--rate-limit {ratelimit}/s", "--report json", "--report-json-path {outdir}/" + m.Output.File, "--report-junit-path {outdir}/schemathesis-junit.xml"} {
		if !strings.Contains(args, want) {
			t.Errorf("%s: args lack %q", m.ID, want)
		}
	}
	if !m.LocalOnly || !*m.Destructive || !slices.Equal(m.Run.FindingsExitCodes, []int{1}) || m.Run.Env["SCHEMATHESIS_COVERAGE"] != "false" {
		t.Errorf("%s: must be local only and destructive, read exit code 1 as findings and write no coverage report", m.ID)
	}
	// With --max-time, Schemathesis 4.33.4 sent one failing request again
	// until the time ran out: 6,173 times in 40 seconds, against 6
	// requests in all without it (measured 2026-11-20, ADR 0028). Shrinking
	// also repeats failing requests, and SiegeKit reports no examples.
	if slices.Contains(m.Run.Args, "--max-time") || !slices.Contains(m.Run.Args, "--no-shrink") {
		t.Errorf("%s: must use --no-shrink and not --max-time", m.ID)
	}
}

func checkZAP(t *testing.T, m *manifest.Manifest) {
	t.Helper()
	// ZAP must use the relay's port as its outbound proxy.
	if !slices.Contains(m.Run.Args, "network.connection.httpProxy.port="+strconv.Itoa(sandbox.RelayPort)) {
		t.Errorf("%s: outbound proxy port is not the relay's", m.ID)
	}
	// ZAP 2.17 keeps only the first few instances of a "systemic" alert
	// type per host and drops the rest with exit 0; which paths are kept
	// depends on thread timing (measured 2026-11-21, ADR 0043). SiegeKit
	// reports every instance, so the limit must be off.
	if !slices.Contains(m.Run.Args, "alert.systemicLimit=0") {
		t.Errorf("%s: ZAP must report every alert instance (alert.systemicLimit=0)", m.ID)
	}
	// Leading hypothesis (ZAP 2.17.0's insights add-on source, not measured):
	// on a HIGH insight (heap at 95%, disk full, database full) with no view
	// it calls Control.exit, which discards the session (every alert) and ends
	// with exit code 2. Gate run 50448064277 lost findings with no cause named
	// in the job log (PR #156).
	if !slices.Contains(m.Run.Args, "insights.exitAuto=false") {
		t.Errorf("%s: ZAP must disable insights auto-exit so a HIGH insight cannot discard findings (insights.exitAuto=false)", m.ID)
	}
	// zap.sh sizes the Java heap from the host's memory on cgroup v2
	// hosts, not from the container limit, so the container is
	// killed (exit 137, seen in CI 2026-11-19). The heap must be
	// set and leave room for /tmp and the JVM's own memory.
	heap := 0
	for _, a := range m.Run.Args {
		if v, ok := strings.CutPrefix(a, "-Xmx"); ok {
			heap, _ = strconv.Atoi(strings.TrimSuffix(v, "m"))
		}
	}
	// ZAP's spider fills in and submits forms, POST forms included,
	// unless told not to (found by the security review of M2.4a,
	// reproduced 2026-11-19). A plugin that runs on deployed targets
	// must not submit forms.
	if !*m.Destructive {
		jobs, _ := m.Run.Config["jobs"].([]any)
		for _, j := range jobs {
			job, _ := j.(map[string]any)
			if job["type"] != "spider" {
				continue
			}
			p, _ := job["parameters"].(map[string]any)
			if p["processForm"] != false || p["postForm"] != false {
				t.Errorf("%s: a non-destructive spider must set processForm and postForm to false", m.ID)
			}
		}
	}
	if heap <= 0 || heap > m.Resources.MemoryMiB/2 {
		t.Errorf("%s: Java heap %d MiB must be set and at most half of %d MiB", m.ID, heap, m.Resources.MemoryMiB)
	}
	if m.ID == "zap-active" && heap < 1536 {
		t.Errorf("%s: Java heap %d MiB must be at least 1536 MiB", m.ID, heap)
	}
	if m.Output.StdoutFile != "zap-out.txt" {
		t.Errorf("%s: output.stdoutFile = %q, want zap-out.txt", m.ID, m.Output.StdoutFile)
	}
	if !slices.Equal(m.Run.FindingsExitCodes, []int{2}) {
		t.Errorf("%s: findingsExitCodes = %v, want [2] for ZAP -autorun warning exit code when failOnWarning is false", m.ID, m.Run.FindingsExitCodes)
	}
	// ADR 0067 / ADR 0102: never cap passive alerts per rule, and write
	// zap-stats.json via traditional-json-plus with statistics and afstate.
	jobs, _ := m.Run.Config["jobs"].([]any)
	hasStats := false
	for _, j := range jobs {
		job, _ := j.(map[string]any)
		p, _ := job["parameters"].(map[string]any)
		if _, capped := p["maxAlertsPerRule"]; capped {
			t.Errorf("%s: job %v must not set maxAlertsPerRule", m.ID, job["type"])
		}
		if job["type"] == "report" && p["template"] == "traditional-json-plus" && p["reportDir"] == "/out" && p["reportFile"] == "zap-stats" {
			secs, _ := job["sections"].([]any)
			var got []string
			for _, s := range secs {
				if str, ok := s.(string); ok {
					got = append(got, str)
				}
			}
			confs, _ := job["confidences"].([]any)
			var gotConf []string
			for _, c := range confs {
				if str, ok := c.(string); ok {
					gotConf = append(gotConf, str)
				}
			}
			if slices.Contains(got, "statistics") && slices.Contains(got, "afstate") && slices.Equal(gotConf, []string{"falsepositive"}) {
				hasStats = true
			}
		}
	}
	if !hasStats {
		t.Errorf("%s: missing traditional-json-plus report job for zap-stats with sections [statistics, afstate] and confidences [falsepositive]", m.ID)
	}
}

// checkCheckov holds ADR 0067 / ADR 0102: Checkov writes both SARIF and JSON
// companion reports into {outdir} so parsing_errors are reported as gaps.
func checkCheckov(t *testing.T, m *manifest.Manifest) {
	t.Helper()
	args := strings.Join(m.Run.Args, " ")
	for _, want := range []string{"--output sarif", "--output json", "--output-file-path {outdir}"} {
		if !strings.Contains(args, want) {
			t.Errorf("%s: args lack %q", m.ID, want)
		}
	}
}

// checkTrivy holds ADR 0067 / ADR 0102: Trivy logs lockfile parse errors only
// at DEBUG level, captured to trivy-log.txt.
func checkTrivy(t *testing.T, m *manifest.Manifest) {
	t.Helper()
	if slices.Contains(m.Run.Args, "--quiet") {
		t.Errorf("%s: must not pass --quiet", m.ID)
	}
	for _, want := range []string{"--debug", "--no-progress"} {
		if !slices.Contains(m.Run.Args, want) {
			t.Errorf("%s: args lack %q", m.ID, want)
		}
	}
	if m.Output.StderrFile != "trivy-log.txt" {
		t.Errorf("%s: output.stderrFile = %q, want trivy-log.txt", m.ID, m.Output.StderrFile)
	}
	wantHosts := []string{"ghcr.io", "mirror.gcr.io", "pkg-containers.githubusercontent.com"}
	if !slices.Equal(m.Data.AllowedHosts, wantHosts) {
		t.Errorf("%s: data.allowedHosts = %v, want %v", m.ID, m.Data.AllowedHosts, wantHosts)
	}
}

// checkGitleaks holds ADR 0067 / ADR 0102 and threat model T9: scan archives
// up to depth 2, log at debug level (never trace, which logs raw secrets), and
// capture stderr to gitleaks-log.txt.
func checkGitleaks(t *testing.T, m *manifest.Manifest) {
	t.Helper()
	args := strings.Join(m.Run.Args, " ")
	for _, want := range []string{"--max-archive-depth 2", "--no-color", "-l debug", "--redact"} {
		if !strings.Contains(args, want) {
			t.Errorf("%s: args lack %q", m.ID, want)
		}
	}
	if slices.Contains(m.Run.Args, "trace") {
		t.Errorf("%s: must never use trace log level (logs unredacted secrets, T9)", m.ID)
	}
	if m.Output.StderrFile != "gitleaks-log.txt" {
		t.Errorf("%s: output.stderrFile = %q, want gitleaks-log.txt", m.ID, m.Output.StderrFile)
	}
}

// checkOSVScanner holds ADR 0098: recursive offline scanning without network
// resolution or Go call analysis, disabling extractors whose databases are not
// downloaded, and allowing lockfile-less repositories to exit 0.
func checkOSVScanner(t *testing.T, m *manifest.Manifest) {
	t.Helper()
	args := strings.Join(m.Run.Args, " ")
	for _, want := range []string{
		"--recursive",
		"--no-resolve",
		"--offline",
		"--local-db-path {data}",
		"--no-call-analysis=all",
		"--allow-no-lockfiles",
		"--x-disable-plugins directory",
		"--x-disable-plugins sbom",
		"--x-disable-plugins cpp/conanlock",
		"--x-disable-plugins os/apk",
		"--x-disable-plugins os/dpkg",
	} {
		if !strings.Contains(args, want) {
			t.Errorf("%s: args lack %q", m.ID, want)
		}
	}
	wantHosts := []string{"osv-vulnerabilities.storage.googleapis.com"}
	if !slices.Equal(m.Data.AllowedHosts, wantHosts) {
		t.Errorf("%s: data.allowedHosts = %v, want %v", m.ID, m.Data.AllowedHosts, wantHosts)
	}
}

// checkSyft holds ADR 0099: offline CycloneDX JSON SBOM generation with update
// checks disabled.
func checkSyft(t *testing.T, m *manifest.Manifest) {
	t.Helper()
	if m.Run.Env["SYFT_CHECK_FOR_APP_UPDATE"] != "false" {
		t.Errorf("%s: SYFT_CHECK_FOR_APP_UPDATE must be false", m.ID)
	}
	if m.RepoIgnores != nil {
		t.Errorf("%s: must not declare repoIgnores without run.inRepoRoot", m.ID)
	}
	args := strings.Join(m.Run.Args, " ")
	for _, want := range []string{"scan", "dir:{target}", "cyclonedx-json={outdir}/sbom.cdx.json"} {
		if !strings.Contains(args, want) {
			t.Errorf("%s: args lack %q", m.ID, want)
		}
	}
}

// checkGrype holds ADR 0099 and ADR 0014: offline vulnerability scanning with
// DB age validation disabled, auto-update disabled, and 3072 MiB memory so
// /tmp gets 1536 MiB during DB updates.
func checkGrype(t *testing.T, m *manifest.Manifest) {
	t.Helper()
	for k, want := range map[string]string{
		"GRYPE_CHECK_FOR_APP_UPDATE": "false",
		"GRYPE_DB_AUTO_UPDATE":       "false",
		"GRYPE_DB_CACHE_DIR":         "/data/grype",
		"GRYPE_DB_VALIDATE_AGE":      "false",
	} {
		if m.Run.Env[k] != want {
			t.Errorf("%s: env %s = %q, want %q", m.ID, k, m.Run.Env[k], want)
		}
	}
	if m.Resources.MemoryMiB < 3072 {
		t.Errorf("%s: memoryMiB = %d, want >= 3072 for DB unpack /tmp headroom", m.ID, m.Resources.MemoryMiB)
	}
	if m.RepoIgnores != nil {
		t.Errorf("%s: must not declare repoIgnores without run.inRepoRoot", m.ID)
	}
	args := strings.Join(m.Run.Args, " ")
	for _, want := range []string{"dir:{target}", "--by-cve", "-o json", "--file {outdir}/grype.json"} {
		if !strings.Contains(args, want) {
			t.Errorf("%s: args lack %q", m.ID, want)
		}
	}
	wantHosts := []string{"grype.anchore.io"}
	if !slices.Equal(m.Data.AllowedHosts, wantHosts) {
		t.Errorf("%s: data.allowedHosts = %v, want %v", m.ID, m.Data.AllowedHosts, wantHosts)
	}
}

// checkOpengrep holds ADR 0100 and ADR 0033 Decision 4: pinned static binary
// inside Alpine, SiegeKit's own Apache-2.0 rules + mobsfscan pure-LGPL Semgrep
// rules, inRepoRoot with --no-git-ignore, SARIF suppressions (no marker double
// counting), and version checks disabled.
func checkOpengrep(t *testing.T, m *manifest.Manifest) {
	t.Helper()
	if img, _ := runner.ImageFor(m); img != sandbox.RelayImage {
		t.Errorf("%s: runs in %s, not the pinned Alpine image", m.ID, img)
	}
	if !m.Run.InRepoRoot {
		t.Errorf("%s: must set run.inRepoRoot", m.ID)
	}
	if m.RepoIgnores == nil || !slices.Equal(m.RepoIgnores.Files, []string{".semgrepignore"}) || m.RepoIgnores.Marker != "" {
		t.Errorf("%s: repoIgnores = %+v, want [.semgrepignore] and empty marker", m.ID, m.RepoIgnores)
	}
	for k, want := range map[string]string{
		"SEMGREP_ENABLE_VERSION_CHECK":  "0",
		"OPENGREP_ENABLE_VERSION_CHECK": "0",
	} {
		if m.Run.Env[k] != want {
			t.Errorf("%s: env %s = %q, want %q", m.ID, k, m.Run.Env[k], want)
		}
	}
	var amd64Bin, arm64Bin, mobsf bool
	for _, a := range m.Tool.Artifacts {
		switch {
		case a.Kind == "binary" && a.Platform == "linux/amd64" && a.File == "opengrep" && a.Mount == "/siegekit/files/opengrep":
			amd64Bin = true
		case a.Kind == "binary" && a.Platform == "linux/arm64" && a.File == "opengrep" && a.Mount == "/siegekit/files/opengrep":
			arm64Bin = true
		case a.Kind == "archive" && a.Platform == "any" && a.Mount == "/siegekit/files/mobsfscan":
			mobsf = true
		}
	}
	if !amd64Bin || !arm64Bin || !mobsf {
		t.Errorf("%s: missing expected artifacts (amd64=%v arm64=%v mobsf=%v)", m.ID, amd64Bin, arm64Bin, mobsf)
	}
	args := strings.Join(m.Run.Args, " ")
	for _, want := range []string{
		"/siegekit/files/opengrep/opengrep scan",
		"--disable-version-check",
		"--no-git-ignore",
		"--no-rewrite-rule-ids",
		"--config /siegekit/input/siegekit.yaml",
		"--config /siegekit/files/mobsfscan/mobsfscan-1.2.0/mobsfscan/rules/semgrep",
		"--sarif-output={outdir}/opengrep.sarif",
	} {
		if !strings.Contains(args, want) {
			t.Errorf("%s: args lack %q", m.ID, want)
		}
	}
}

// checkOpengrepCommunity holds ADR 0101: opt-in manifest with Commons Clause
// license metadata, pinned static Opengrep binary shared with opengrep, pinned
// opengrep-rules archive, and explicit OSS rule directories (no Pro apex/elixir
// or yaml/semgrep meta-rules).
func checkOpengrepCommunity(t *testing.T, m *manifest.Manifest) {
	t.Helper()
	if !m.OptIn {
		t.Errorf("%s: must set optIn=true", m.ID)
	}
	if !strings.Contains(m.Tool.License, "Commons-Clause") {
		t.Errorf("%s: license %q must note Commons Clause", m.ID, m.Tool.License)
	}
	if img, _ := runner.ImageFor(m); img != sandbox.RelayImage {
		t.Errorf("%s: runs in %s, not the pinned Alpine image", m.ID, img)
	}
	if !m.Run.InRepoRoot {
		t.Errorf("%s: must set run.inRepoRoot", m.ID)
	}
	if m.RepoIgnores == nil || !slices.Equal(m.RepoIgnores.Files, []string{".semgrepignore"}) || m.RepoIgnores.Marker != "" {
		t.Errorf("%s: repoIgnores = %+v, want [.semgrepignore] and empty marker", m.ID, m.RepoIgnores)
	}
	for k, want := range map[string]string{
		"SEMGREP_ENABLE_VERSION_CHECK":  "0",
		"OPENGREP_ENABLE_VERSION_CHECK": "0",
	} {
		if m.Run.Env[k] != want {
			t.Errorf("%s: env %s = %q, want %q", m.ID, k, m.Run.Env[k], want)
		}
	}
	for _, wantExt := range []string{"*.gradle", "*.conf"} {
		if !slices.Contains(m.AppliesTo, wantExt) {
			t.Errorf("%s: appliesTo missing %q", m.ID, wantExt)
		}
	}
	for _, badExt := range []string{"*.cc", "*.cpp", "*.cxx", "*.hpp", "*.hh", "*.dart", "*.json", "*.tf", "*.bicep", "*.yaml", "*.yml", "Dockerfile", "Dockerfile.*"} {
		if slices.Contains(m.AppliesTo, badExt) {
			t.Errorf("%s: appliesTo must not claim unsupported or IaC pattern %q", m.ID, badExt)
		}
	}
	var amd64Bin, arm64Bin bool
	var rulesSHA string
	for _, a := range m.Tool.Artifacts {
		switch {
		case a.Kind == "binary" && a.Platform == "linux/amd64" && a.File == "opengrep" && a.Mount == "/siegekit/files/opengrep":
			amd64Bin = true
		case a.Kind == "binary" && a.Platform == "linux/arm64" && a.File == "opengrep" && a.Mount == "/siegekit/files/opengrep":
			arm64Bin = true
		case a.Kind == "archive" && a.Platform == "any" && a.Mount == "/siegekit/files/opengrep-rules":
			if i := strings.LastIndex(a.Ref, "/"); i >= 0 {
				rulesSHA = strings.TrimSuffix(a.Ref[i+1:], ".tar.gz")
			}
		}
	}
	if !amd64Bin || !arm64Bin || len(rulesSHA) != 40 {
		t.Errorf("%s: missing expected artifacts (amd64=%v arm64=%v rulesSHA=%q)", m.ID, amd64Bin, arm64Bin, rulesSHA)
	}
	rulePrefix := "siegekit.files.opengrep-rules.opengrep-rules-" + rulesSHA + "."
	dirPrefix := "/siegekit/files/opengrep-rules/opengrep-rules-" + rulesSHA + "/"
	args := strings.Join(m.Run.Args, " ")
	for _, want := range []string{
		"/siegekit/files/opengrep/opengrep scan",
		"--disable-version-check",
		"--no-git-ignore",
		"--exclude-rule " + rulePrefix + "ruby.rails.security.brakeman.check-rails-secret-yaml",
		"--exclude-rule " + rulePrefix + "ruby.rails.security.brakeman.check-rails-session-secret-handling",
		"--exclude-rule " + rulePrefix + "ruby.rails.security.brakeman.check-secrets",
		"--exclude-rule " + rulePrefix + "python.flask.security.audit.avoid_hardcoded_config_SECRET_KEY",
		"--exclude-rule " + rulePrefix + "swift.lang.storage.swift-user-defaults",
		"--exclude-rule " + rulePrefix + "rust.lang.security.reqwest-set-sensitive",
		"--exclude-rule " + rulePrefix + "python.pyramid.audit.pyramid-authtkt-cookie-httponly-unsafe-default",
		"--exclude-rule " + rulePrefix + "python.pyramid.audit.pyramid-authtkt-cookie-httponly-unsafe-value",
		"--exclude-rule " + rulePrefix + "python.pyramid.audit.pyramid-authtkt-cookie-secure-unsafe-default",
		"--exclude-rule " + rulePrefix + "python.pyramid.audit.pyramid-authtkt-cookie-secure-unsafe-value",
		"--exclude-rule " + rulePrefix + "python.pyramid.audit.pyramid-authtkt-cookie-samesite",
		"--exclude-rule " + rulePrefix + "python.pymongo.security.mongo-client-bad-auth",
		"--exclude-rule " + rulePrefix + "javascript.node-crypto.security.create-de-cipher-no-iv",
		"--exclude-rule " + rulePrefix + "javascript.node-crypto.security.gcm-no-tag-length",
		"--exclude-rule " + rulePrefix + "javascript.node-crypto.security.aead-no-final",
		"--exclude-rule " + rulePrefix + "javascript.jwt-simple.security.jwt-simple-noverify",
		"--exclude-rule " + rulePrefix + "python.django.security.audit.unvalidated-password",
		"--exclude-rule " + rulePrefix + "javascript.lang.security.detect-insecure-websocket",
		"--exclude-rule " + rulePrefix + "html.best-practice.robots-denied",
		dirPrefix + "generic/nginx",
		dirPrefix + "php",
		dirPrefix + "c",
		"--sarif-output={outdir}/opengrep-community.sarif",
	} {
		if !strings.Contains(args, want) {
			t.Errorf("%s: args lack %q", m.ID, want)
		}
	}
	for i := 0; i < len(m.Run.Args)-1; i++ {
		if m.Run.Args[i] == "--exclude-rule" && !strings.HasPrefix(m.Run.Args[i+1], rulePrefix) {
			t.Errorf("%s: --exclude-rule %q must start with %q", m.ID, m.Run.Args[i+1], rulePrefix)
		}
		if m.Run.Args[i] == "--config" && !strings.HasPrefix(m.Run.Args[i+1], dirPrefix) {
			t.Errorf("%s: --config %q must start with %q", m.ID, m.Run.Args[i+1], dirPrefix)
		}
	}
	for _, bad := range []string{"--no-rewrite-rule-ids", "/apex", "/elixir", "/yaml/", "/generic/secrets", "/generic/hugo", "/ai", "/dockerfile", "/generic/bicep", "/generic/ci", "/generic/dockerfile", "/json", "/terraform", "jwt-python-hardcoded-secret", "ruby-jwt-hardcoded-secret", "jwt-scala-hardcode", "scala-jwt-hardcoded-secret"} {
		if strings.Contains(args, bad) {
			t.Errorf("%s: args must not include %q", m.ID, bad)
		}
	}
	if slices.Contains(m.Run.Args, dirPrefix+"generic") {
		t.Errorf("%s: must list non-secret generic/ subdirs instead of generic/ root (T9)", m.ID)
	}
}

func checkMobSF(t *testing.T, m *manifest.Manifest) {
	t.Helper()
	if m.Output.Format != "json" || m.Output.Parser != "mobsf-json" || m.Output.File != "mobsf.json" {
		t.Errorf("%s: output = %+v, want json/mobsf-json/mobsf.json", m.ID, m.Output)
	}
	if m.Resources.MemoryMiB < 2048 || m.Run.Env["PYTHONNOUSERSITE"] != "1" {
		t.Errorf("%s: resources=%+v env=%+v", m.ID, m.Resources, m.Run.Env)
	}
}

func checkHashcat(t *testing.T, m *manifest.Manifest) {
	t.Helper()
	if m.Output.Format != "json" || m.Output.Parser != "hashcat-json" || m.Output.File != "hashcat.json" {
		t.Errorf("%s: output = %+v, want json/hashcat-json/hashcat.json", m.ID, m.Output)
	}
	if m.Resources.MemoryMiB < 2048 || m.Run.Env["OPENCL_VENDOR_PATH"] == "" || m.Run.Env["POCL_CACHE_DIR"] == "" || m.Run.Env["PYTHONNOUSERSITE"] != "1" {
		t.Errorf("%s: resources=%+v env=%+v", m.ID, m.Resources, m.Run.Env)
	}
}

func TestLoadRefusesBrokenManifests(t *testing.T) {
	good, err := files.ReadFile("gitleaks/plugin.json")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		fsys fstest.MapFS
		want string
	}{
		"invalid":         {fstest.MapFS{"x/plugin.json": {Data: []byte(`{}`)}}, "x/plugin.json"},
		"wrong directory": {fstest.MapFS{"other/plugin.json": {Data: good}}, `does not match directory "other"`},
		"unreadable":      {fstest.MapFS{"gitleaks/plugin.json": {Mode: fs.ModeDir}}, "gitleaks/plugin.json"},
	} {
		if _, err := load(tc.fsys); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
	ms, err := load(fstest.MapFS{"gitleaks/plugin.json": {Data: good}})
	if err != nil || len(ms) != 1 || ms[0].ID != "gitleaks" {
		t.Errorf("good manifest: %v %v", ms, err)
	}
}
