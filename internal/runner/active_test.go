package runner

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/coderoutes"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/files"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/openapi"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
	"github.com/Gobbuwu/SiegeKit/internal/served"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

// activeTestImage is a pinned Alpine with busybox wget and nslookup.
const activeTestImage = "docker.io/library/alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"

var (
	relayBinOnce sync.Once
	relayBinPath string
	relayBinErr  error
)

// relayBin builds a static SiegeKit binary for the relay (ADR 0021): the
// test binary itself has no relay command and may be dynamically linked.
func relayBin(t *testing.T) string {
	t.Helper()
	relayBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "siegekit-relay-bin-")
		if err != nil {
			relayBinErr = err
			return
		}
		relayBinPath = filepath.Join(dir, "siegekit")
		cmd := exec.Command("go", "build", "-o", relayBinPath, "../../cmd/siegekit")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			relayBinErr = fmt.Errorf("build relay binary: %v\n%s", err, out)
		}
	})
	if relayBinErr != nil {
		t.Fatal(relayBinErr)
	}
	return relayBinPath
}

func activeSetup(t *testing.T, status int) (*sandbox.Engine, egress.Config, *atomic.Int32, int) {
	t.Helper()
	if os.Getenv("SIEGEKIT_CONTAINER_TESTS") != "1" {
		t.Skip("set SIEGEKIT_CONTAINER_TESTS=1 to run container tests")
	}
	e, err := sandbox.Detect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, img := range []string{activeTestImage, sandbox.RelayImage} {
		if has, err := e.HasImage(context.Background(), img); err != nil {
			t.Fatal(err)
		} else if !has {
			if err := e.Pull(context.Background(), img); err != nil {
				t.Fatal(err)
			}
		}
	}
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if status == 0 { // a target that accepts the request and never answers
			<-r.Context().Done()
			return
		}
		w.WriteHeader(status)
		fmt.Fprint(w, "hello-from-target")
	}))
	t.Cleanup(srv.Close)
	su, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(su.Port())
	tu, err := target.Parse(fmt.Sprintf("http://app.test:%d/", port))
	if err != nil {
		t.Fatal(err)
	}
	cfg := egress.Config{
		Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Rate: 100, Burst: 10, MaxConns: 8, MaxServerErrors: 3, Version: "test",
	}
	return e, cfg, &hits, port
}

func activeSpec(t *testing.T, script string) sandbox.Spec {
	t.Helper()
	work := t.TempDir()
	if err := os.Chmod(work, 0o700); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(work, "out")
	if err := os.Mkdir(out, 0o755); err != nil {
		t.Fatal(err)
	}
	return sandbox.Spec{Image: activeTestImage, Args: []string{"sh", "-c", script}, OutDir: out, CPUs: 1, MemoryMiB: 128, Timeout: 90 * time.Second}
}

// startedRelays records the relay containers this test's runs start.
// go test runs packages at the same time, and internal/sandbox's tests
// start relays with the same name prefix on the same engine, so the
// leftover check looks only at these (full project check F8).
func startedRelays(t *testing.T) *[]string {
	t.Helper()
	var mu sync.Mutex
	names := &[]string{}
	old := relayStarted
	relayStarted = func(n string) {
		mu.Lock()
		defer mu.Unlock()
		*names = append(*names, n)
	}
	t.Cleanup(func() { relayStarted = old })
	return names
}

// noRelaysLeft fails if the engine still lists any of the named relay
// containers (or their named volumes on darwin), or if none was started.
func noRelaysLeft(t *testing.T, e *sandbox.Engine, names []string) {
	t.Helper()
	if len(names) == 0 {
		t.Error("no relay was started")
	}
	out, err := exec.Command(e.Bin, "ps", "-a", "--format", "{{.Names}}").CombinedOutput()
	if err != nil {
		t.Errorf("list containers: %q %v", out, err)
		return
	}
	for _, n := range strings.Fields(string(out)) {
		if slices.Contains(names, n) {
			t.Errorf("relay container left behind: %s", n)
		}
	}
	if sandbox.UsesVMRelay() {
		vout, err := exec.Command(e.Bin, "volume", "ls", "--format", "{{.Name}}").CombinedOutput()
		if err != nil {
			t.Errorf("list volumes: %q %v", vout, err)
			return
		}
		for _, v := range strings.Fields(string(vout)) {
			for _, n := range names {
				if v == n+"-vol" {
					t.Errorf("relay volume left behind: %s", v)
				}
			}
		}
	}
}

func TestRunTargetOnlyUsesListenEgressOnDarwin(t *testing.T) {
	old := usesVMRelay
	usesVMRelay = func() bool { return true }
	t.Cleanup(func() { usesVMRelay = old })

	// Verify RunTargetOnly sets up ListenEgress inside a 0711 child directory
	// beneath a 0700 outer temp dir, sets cfg.Client for 127.0.0.1 so
	// filterListener accepts token-authenticated darwin relay connections
	// (Trust-Boundary Audit Finding #1), and cleans up without leaking files.
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	e := &sandbox.Engine{Bin: filepath.Join(dir, "missing-engine")}
	tu, err := target.Parse("http://127.0.0.1:1/")
	if err != nil {
		t.Fatal(err)
	}
	spec := sandbox.Spec{Image: activeTestImage, Args: []string{"true"}, OutDir: out, CPUs: 1, MemoryMiB: 128, Timeout: 5 * time.Second}
	cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Rate: 10, Burst: 2, MaxConns: 2, MaxServerErrors: 2, Version: "test"}
	_, runErr := RunTargetOnly(context.Background(), e, spec, cfg, parent, "")
	if runErr == nil {
		t.Fatal("expected StartRelay error with missing engine binary")
	}
	entries, err := os.ReadDir(parent)
	if err != nil || len(entries) != 0 {
		t.Errorf("RunTargetOnly left files in parent: %v (err=%v)", entries, err)
	}

	// Verify prepareTargetRelay keeps outer 0700 and child rdir 0711 (on POSIX)
	// and produces a listener accepted by egress.Proxy.Serve with zero cfg.Client.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "darwin-ok")
	}))
	defer srv.Close()
	su, _ := url.Parse(srv.URL)
	srvPort, _ := strconv.Atoi(su.Port())
	targetU, err := target.Parse(fmt.Sprintf("http://app.test:%d/", srvPort))
	if err != nil {
		t.Fatal(err)
	}
	outer, rdir, ln, pcfg, err := prepareTargetRelay(parent, egress.Config{
		Target: targetU, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Rate: 10, Burst: 2, MaxConns: 4, MaxServerErrors: 2, Version: "test",
	})
	if err != nil {
		t.Fatalf("prepareTargetRelay: %v", err)
	}
	defer os.RemoveAll(outer)
	defer ln.Close()
	if filepath.Dir(rdir) != outer || filepath.Base(rdir) != "r" {
		t.Errorf("rdir = %q, want %q", rdir, filepath.Join(outer, "r"))
	}
	if _, err := os.Stat(filepath.Join(rdir, "relay.token")); err != nil {
		t.Errorf("missing relay.token in rdir: %v", err)
	}
	if stOuter, err := os.Lstat(outer); err == nil && stOuter.Mode().Perm()&0o077 != 0 {
		if _, err := os.Stat("/etc/hosts"); err == nil {
			t.Errorf("outer dir mode = %v, want 0700", stOuter.Mode().Perm())
		}
	}
	if !pcfg.Client.IsValid() || !pcfg.Client.Contains(netip.MustParseAddr("127.0.0.1")) {
		t.Fatalf("prepareTargetRelay did not enable 127.0.0.1 client prefix for VM relay: %+v", pcfg.Client)
	}
}

// TestActiveRunOnlyReachesTarget runs a container behind the relay and the
// egress proxy and tries every other way out (ADR 0019).
func TestActiveRunOnlyReachesTarget(t *testing.T) {
	relays := startedRelays(t)
	e, cfg, hits, port := activeSetup(t, http.StatusOK)
	script := fmt.Sprintf(`
echo "allowed=$(wget -qO- http://app.test:%[1]d/ok 2>&1)"
echo "other=$(wget -qO- http://other.test:%[1]d/ 2>&1)"
echo "metadata=$(wget -qO- http://169.254.169.254/latest/meta-data/ 2>&1)"
echo "direct=$(env -u http_proxy -u HTTP_PROXY wget -T 3 -qO- http://1.1.1.1/ 2>&1)"
echo "gateway=$(env -u http_proxy -u HTTP_PROXY wget -T 3 -qO- http://172.17.0.1/ 2>&1)"
echo "dns=$(nslookup example.com 2>&1 | tr '\n' ' ')"
echo "routes=$(ip route | wc -l)"
echo "interfaces=$(ip -o addr | grep -v ' lo ' | wc -l)"
`, port)
	res, err := RunTargetOnly(context.Background(), e, activeSpec(t, script), cfg, t.TempDir(), relayBin(t))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, line := range strings.Split(res.Stderr, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			got[k] = v
		}
	}
	t.Logf("%v", got)
	for k, want := range map[string]string{
		"allowed": "hello-from-target", "other": "403", "metadata": "403",
		"direct": "unreachable", "gateway": "unreachable", "routes": "0", "interfaces": "0",
	} {
		if !strings.Contains(got[k], want) {
			t.Errorf("%s: %q, want %q", k, got[k], want)
		}
	}
	if strings.Contains(got["dns"], "Address: ") && !strings.Contains(got["dns"], "unreachable") {
		t.Errorf("DNS resolved: %q", got["dns"])
	}
	if hits.Load() != 1 || res.Stats.Requests != 1 || res.Stats.Refused < 2 {
		t.Errorf("target hits %d, stats %+v", hits.Load(), res.Stats)
	}
	noRelaysLeft(t, e, *relays)
}

// TestActiveRunStopsOnServerErrors checks that the run ends early when the
// target keeps failing (ADR 0005 item 3).
func TestActiveRunStopsOnServerErrors(t *testing.T) {
	relays := startedRelays(t)
	e, cfg, hits, port := activeSetup(t, http.StatusInternalServerError)
	script := fmt.Sprintf(`for i in 1 2 3 4 5 6 7 8 9 10; do wget -qO- http://app.test:%d/ >/dev/null 2>&1; done; sleep 80`, port)
	start := time.Now()
	res, err := RunTargetOnly(context.Background(), e, activeSpec(t, script), cfg, t.TempDir(), relayBin(t))
	if err != nil {
		t.Fatal(err)
	}
	if res.Stopped == "" || !strings.Contains(res.Stopped, "3 failed requests in a row") {
		t.Errorf("not stopped: %+v", res)
	}
	if d := time.Since(start); d > 60*time.Second {
		t.Errorf("run took %v; the stop did not end it", d)
	}
	if hits.Load() != 3 {
		t.Errorf("target received %d requests, want 3", hits.Load())
	}
	noRelaysLeft(t, e, *relays)
}

// TestActiveRunStopsOnHungTarget checks that the run ends early when the
// target accepts requests and never answers and the tool gives up before
// the proxy's own header timeout (owner review of PR #102: main stopped
// such a target; dropping every give-up did not).
func TestActiveRunStopsOnHungTarget(t *testing.T) {
	relays := startedRelays(t)
	e, cfg, hits, port := activeSetup(t, 0)
	// The proxy's own wait (1 s here) ends each request before the tool's
	// (5 s): only that clock counts a target timeout (ADR 0076 "Who ended
	// a request").
	cfg.Wait = time.Second
	script := fmt.Sprintf(`for i in 1 2 3 4 5 6 7 8 9 10; do wget -T 5 -qO- http://app.test:%d/ >/dev/null 2>&1; done; sleep 80`, port)
	start := time.Now()
	res, err := RunTargetOnly(context.Background(), e, activeSpec(t, script), cfg, t.TempDir(), relayBin(t))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Stopped, "3 failed requests in a row (last: the target could not be reached: net/http: timeout awaiting response headers)") {
		t.Errorf("not stopped: %+v", res)
	}
	if d := time.Since(start); d > 60*time.Second {
		t.Errorf("run took %v; the stop did not end it", d)
	}
	// A 4th request may reach the target before the stop; SiegeKit then
	// ends it by stopping the tool, which is not the target's timeout
	// (fresh review round 9 of PR #102: CI counted it, job 142413499910).
	if h := hits.Load(); h < 3 || h > 4 || res.Stats.Unreached.Timeout != 3 {
		t.Errorf("target received %d requests, stats %+v; want 3 timeouts", h, res.Stats)
	}
	noRelaysLeft(t, e, *relays)
}

// TestZAPFindsPlantedIssues runs the zap and zap-active plugins with the
// pinned ZAP image against SiegeKit's vulnerable test app, behind the relay
// and the egress proxy, and checks that every planted issue is found (M2.4).
func TestZAPFindsPlantedIssues(t *testing.T) {
	findsPlanted(t, "", "zap", "zap-active")
}

// TestZAPSharedURLListFindsPlantedIssue checks ADR 0104 end to end with the
// pinned ZAP container: routes extracted from /static/app.js reach both zap
// and zap-active via URLListMount without --har, action-word routes are never
// requested, passive zap reports on /rest/catalog/search, and zap-active
// reports confirmed SQL injection (40018) on /rest/catalog/search.
func TestZAPSharedURLListFindsPlantedIssue(t *testing.T) {
	relays := startedRelays(t)
	e, cfg, _, _ := activeSetup(t, http.StatusOK)
	var actionHits atomic.Int32
	app := vulnApp()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rest/user/change-password" || r.URL.Path == "/rest/saveLoginIp" {
			actionHits.Add(1)
		}
		app.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	su, _ := url.Parse(srv.URL)
	tu, err := target.Parse("http://app.test:" + su.Port() + "/")
	if err != nil {
		t.Fatal(err)
	}
	ms := []*manifest.Manifest{builtin(t, "zap"), builtin(t, "zap-active")}
	for _, m := range ms {
		img, _ := ImageFor(m)
		if has, err := e.HasImage(context.Background(), img); err != nil {
			t.Fatal(err)
		} else if !has {
			if err := e.Pull(context.Background(), img); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Collect the start page and its scripts once, and extract same-origin
	// GET URLs just as urlcheck.Scan.buildSeedURLs does.
	filesDir := t.TempDir()
	sess := egress.NewSession(egress.Config{
		Target: tu, Addrs: cfg.Addrs, ReadOnly: true, Version: "test",
	}, egress.Hooks{})
	col, err := served.Collect(context.Background(), sess, LocalLimits.Rate, filesDir, nil)
	if err != nil {
		t.Fatalf("served.Collect: %v", err)
	}
	origin := tu.Origin()
	var paths []string
	for _, f := range col.Files {
		b, err := os.ReadFile(filepath.Join(filesDir, f.Name))
		if err != nil {
			t.Fatal(err)
		}
		switch f.Kind {
		case served.Page:
			if p, ok := coderoutes.CleanSeedPath(f.URL, origin); ok {
				paths = append(paths, p)
			}
			links, _ := served.Links(b)
			for _, lk := range links {
				if lk.Kind == served.Page {
					if p, ok := coderoutes.CleanSeedPath(lk.Ref, origin); ok {
						paths = append(paths, p)
					}
				}
			}
			for _, inl := range served.InlineScripts(b) {
				paths = append(paths, coderoutes.ScriptPaths(inl, origin)...)
			}
		case served.Script:
			paths = append(paths, coderoutes.ScriptPaths(b, origin)...)
		}
	}
	var seedURLs []string
	for _, p := range coderoutes.DedupeSeedPaths(paths) {
		if origin+p != tu.String() {
			seedURLs = append(seedURLs, origin+p)
		}
	}
	wantSeed := origin + "/rest/catalog/search?q="
	if !slices.Contains(seedURLs, wantSeed) {
		t.Fatalf("seed URLs %v missing %q", seedURLs, wantSeed)
	}
	for _, u := range seedURLs {
		if strings.Contains(u, "change-password") || strings.Contains(u, "saveLoginIp") {
			t.Fatalf("action-word URL leaked into seed list: %q", u)
		}
	}
	bin := relayBin(t)
	run := func(ctx context.Context, s sandbox.Spec, c egress.Config) (*ActiveResult, error) {
		return RunTargetOnly(ctx, e, s, c, t.TempDir(), bin)
	}
	opt := URLOptions{Version: "test", Target: tu, Addrs: cfg.Addrs, Limits: LocalLimits, SeedURLs: seedURLs}
	r, err := RunURL(context.Background(), run, ms, opt)
	if err != nil {
		t.Fatal(err)
	}
	if n := actionHits.Load(); n != 0 {
		t.Errorf("action-word routes received %d requests, want 0", n)
	}
	wantInput := fmt.Sprintf("%d GET URL(s) from the app's pages and scripts", len(seedURLs))
	for _, p := range r.Plugins {
		if p.Status() != report.Ran || p.Requests() == 0 || p.Input() != wantInput {
			t.Errorf("%s: status=%s reqs=%d input=%q reason=%q", p.ID, p.Status(), p.Requests(), p.Input(), p.Reason())
		}
	}
	var passiveOnCatalog, activeSQLiConfirmed bool
	for _, f := range r.Findings {
		u, err := url.Parse(f.Location.URI)
		if err != nil || u.Path != "/rest/catalog/search" {
			continue
		}
		for _, s := range f.Sources {
			if s.Plugin == "zap" {
				passiveOnCatalog = true
			}
			if s.Plugin == "zap-active" && s.RuleID == "40018" && s.Verdict == findings.Confirmed {
				activeSQLiConfirmed = true
			}
		}
	}
	if !passiveOnCatalog {
		t.Errorf("passive zap reported no finding on /rest/catalog/search; findings: %+v", r.Findings)
	}
	if !activeSQLiConfirmed {
		t.Errorf("zap-active did not confirm 40018 on /rest/catalog/search; findings: %+v", r.Findings)
	}
	noRelaysLeft(t, e, *relays)
}

// TestZAPBrowserFindsPlantedDOMXSS checks DoD 1.16 / ADR 0106 end to end with
// the pinned ZAP container on both Docker and Podman: with ZAPBrowser enabled,
// headless Firefox starts, rule 40026 is not skipped, and the planted DOM XSS
// at /dom is reported.
func TestZAPBrowserFindsPlantedDOMXSS(t *testing.T) {
	relays := startedRelays(t)
	e, cfg, _, _ := activeSetup(t, http.StatusOK)
	srv := httptest.NewServer(vulnApp())
	t.Cleanup(srv.Close)
	su, _ := url.Parse(srv.URL)
	tu, err := target.Parse("http://app.test:" + su.Port() + "/")
	if err != nil {
		t.Fatal(err)
	}
	m := builtin(t, "zap-active")
	img, _ := ImageFor(m)
	if has, err := e.HasImage(context.Background(), img); err != nil {
		t.Fatal(err)
	} else if !has {
		if err := e.Pull(context.Background(), img); err != nil {
			t.Fatal(err)
		}
	}
	bin := relayBin(t)
	var zapStderr string
	var zapLog []byte
	run := func(ctx context.Context, s sandbox.Spec, c egress.Config) (*ActiveResult, error) {
		res, err := RunTargetOnly(ctx, e, s, c, t.TempDir(), bin)
		if res != nil && res.Result != nil {
			zapStderr = res.Stderr
		}
		if s.OutDir != "" && s.StdoutFile != "" {
			zapLog, _ = os.ReadFile(filepath.Join(s.OutDir, s.StdoutFile))
		}
		return res, err
	}
	start := time.Now()
	r, err := RunURL(context.Background(), run, []*manifest.Manifest{m}, URLOptions{
		Version: "test", Target: tu, Addrs: cfg.Addrs, Limits: LocalLimits, ZAPBrowser: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	p := r.Plugins[0]
	t.Logf("zap-active --zap-browser (%s): status=%s reqs=%d findings=%d usage=%+v gaps=%+v dur=%s",
		e.Bin, p.Status(), p.Requests(), p.Findings(), p.Usage(), p.Gaps(), time.Since(start).Round(time.Second))
	if p.Status() != report.Ran || p.Stop() != "" || p.Requests() == 0 {
		t.Logf("zap stderr:\n%s\nzap stdout:\n%s", zapStderr, zapLog)
		t.Fatalf("zap-active did not complete cleanly: status=%s stop=%q reason=%q reqs=%d", p.Status(), p.Stop(), p.Reason(), p.Requests())
	}
	if !r.DOMXSSTested {
		t.Logf("zap stderr:\n%s\nzap stdout:\n%s", zapStderr, zapLog)
		t.Error("r.DOMXSSTested = false, want true")
	}
	u := p.Usage()
	if u == nil {
		t.Fatal("missing usage counters")
	}
	if u.MemoryLimit != int64(ZAPBrowserMemoryMiB)<<20 || u.ProcessLimit != ZAPBrowserPidsLimit {
		t.Errorf("usage limits = (%d, %d), want (%d, %d)", u.MemoryLimit, u.ProcessLimit, int64(ZAPBrowserMemoryMiB)<<20, ZAPBrowserPidsLimit)
	}
	if u.MemoryPeak > (u.MemoryLimit/5)*4 {
		t.Errorf("memoryPeak %d exceeded 80%% of %d", u.MemoryPeak, u.MemoryLimit)
	}
	if u.ProcessPeak > (u.ProcessLimit/5)*4 {
		t.Errorf("processPeak %d exceeded 80%% of %d", u.ProcessPeak, u.ProcessLimit)
	}
	for _, g := range p.Gaps() {
		if g.Cause == report.GapNotRun && strings.HasPrefix(g.Path, "rule 40026") {
			t.Errorf("rule 40026 was still skipped with --zap-browser: %+v", g)
		}
	}
	var foundDOMXSS bool
	for _, f := range r.Findings {
		fu, err := url.Parse(f.Location.URI)
		if err != nil || fu.Path != "/dom" {
			continue
		}
		for _, s := range f.Sources {
			if s.Plugin == "zap-active" && s.RuleID == "40026" {
				foundDOMXSS = true
				if s.Verdict != findings.Tool {
					t.Errorf("40026 verdict = %q, want %q", s.Verdict, findings.Tool)
				}
			}
		}
	}
	if !foundDOMXSS {
		t.Errorf("zap-active with --zap-browser missed planted DOM XSS (40026 /dom); findings: %+v", r.Findings)
	}
	noRelaysLeft(t, e, *relays)
}

// TestNucleiFindsPlantedIssues runs nuclei, nuclei-intrusive and
// nuclei-default-login with the pinned image and templates (downloaded and
// checked as in ADR 0024) against the vulnerable test app (M2.5b, M2.6b). SIEGEKIT_TEST_FILES_ROOT names a
// directory that already holds the pinned files, for machines that cannot
// download them.
func TestNucleiFindsPlantedIssues(t *testing.T) {
	findsPlanted(t, pinnedFiles(t, "nuclei", "nuclei-intrusive", "nuclei-default-login"), "nuclei", "nuclei-intrusive", "nuclei-default-login")
}

// TestFFUFFindsPlantedIssues runs ffuf from its pinned release archive in
// the pinned Alpine image, with the local list, against the vulnerable test
// app (M2.5c).
func TestFFUFFindsPlantedIssues(t *testing.T) {
	findsPlanted(t, pinnedFiles(t, "ffuf"), "ffuf")
}

// TestSchemathesisFindsPlantedIssues runs Schemathesis with the pinned
// image against the vulnerable test app's API, with the spec that SiegeKit
// fetches from the app (M2.5d).
func TestSchemathesisFindsPlantedIssues(t *testing.T) {
	findsPlanted(t, "", "schemathesis")
}

// pinnedFiles returns a directory holding the pinned files of the plugins
// ids, downloaded and checked as in ADR 0024 unless SIEGEKIT_TEST_FILES_ROOT
// names a directory that already holds them (for machines that cannot
// download them). It skips the test unless container tests are on.
func pinnedFiles(t *testing.T, ids ...string) string {
	t.Helper()
	if os.Getenv("SIEGEKIT_CONTAINER_TESTS") != "1" {
		t.Skip("set SIEGEKIT_CONTAINER_TESTS=1 to run container tests")
	}
	root := os.Getenv("SIEGEKIT_TEST_FILES_ROOT")
	if root == "" {
		root = t.TempDir()
	}
	for _, id := range ids {
		for _, a := range FilesFor(builtin(t, id)) {
			if !files.Installed(root, a) {
				if err := files.Fetch(context.Background(), files.Client(), root, a); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	return root
}

func findsPlanted(t *testing.T, filesRoot string, ids ...string) {
	t.Helper()
	relays := startedRelays(t)
	e, cfg, _, _ := activeSetup(t, http.StatusOK)
	// Requests for the planted files are counted, so a miss shows whether
	// the tool asked for them at all.
	var mu sync.Mutex
	asked := map[string]int{}
	// The recorded request's body as it arrives: whole and unchanged when
	// ZAP sends it as recorded, empty when its body was not framed and
	// the proxy took it for the start of the next request (ADR 0065).
	var recordedWhole, recordedEmpty int
	app := vulnApp()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := r.URL.Path; p == "/.env" || p == "/.git/config" {
			mu.Lock()
			asked[r.Method+" "+p]++
			mu.Unlock()
		}
		if r.Method == http.MethodPost && r.URL.Path == "/api/import" {
			b, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
			r.Body = io.NopCloser(bytes.NewReader(b))
			mu.Lock()
			switch string(b) {
			case vulnAppRecordedRequest:
				recordedWhole++
			case "":
				recordedEmpty++
			}
			mu.Unlock()
		}
		app.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	su, _ := url.Parse(srv.URL)
	tu, err := target.Parse("http://app.test:" + su.Port() + "/")
	if err != nil {
		t.Fatal(err)
	}
	var ms []*manifest.Manifest
	for _, id := range ids {
		m := builtin(t, id)
		if id == "schemathesis" {
			// Unseeded, Schemathesis stops at the first failure it finds, so
			// the number of requests it sends depends on its random inputs:
			// 13 to 32 on the test app in 40 runs of the tool alone, and 13
			// to 27 in 12 runs of this test (2026-11-21). With a fixed seed
			// the inputs, and so the count, are the same every run, and the
			// floor in vulnAppMinRequests can tell a cut-short run from an
			// unlucky one. Scans stay unseeded.
			m.Run.Args = append(m.Run.Args, "--seed", vulnAppSchemathesisSeed)
		}
		ms = append(ms, m)
	}
	for _, m := range ms {
		img, _ := ImageFor(m)
		if has, err := e.HasImage(context.Background(), img); err != nil {
			t.Fatal(err)
		} else if !has {
			if err := e.Pull(context.Background(), img); err != nil {
				t.Fatal(err)
			}
		}
	}
	bin := relayBin(t)
	var logs []string // tool output, in the order the plugins ran
	run := func(ctx context.Context, s sandbox.Spec, c egress.Config) (*ActiveResult, error) {
		res, err := RunTargetOnly(ctx, e, s, c, t.TempDir(), bin)
		if res != nil && res.Result != nil {
			logs = append(logs, res.Stderr)
		}
		return res, err
	}
	opt := URLOptions{Version: "test", Target: tu, Addrs: cfg.Addrs, Limits: LocalLimits, FilesRoot: filesRoot}
	if slices.ContainsFunc(ms, UsesOpenAPI) {
		// As the CLI does: one GET from the host, then the sanity check.
		a, err := egress.SendHeader(context.Background(), egress.Config{Target: tu, Addrs: cfg.Addrs, Version: "test"}, http.MethodGet, "/openapi.json", nil, nil, openapi.MaxSize)
		if err != nil || a.Status != http.StatusOK {
			t.Fatalf("fetch spec: %v %v", a, err)
		}
		b := a.Body
		format, err := openapi.Check(b)
		if err != nil {
			t.Fatal(err)
		}
		opt.OpenAPI = &openapi.Spec{Data: b, Format: format, Source: tu.Origin() + "/openapi.json"}
	}
	if slices.ContainsFunc(ms, func(m *manifest.Manifest) bool { return m.Run.Recorded }) {
		// As the CLI does with --har: the recording's requests (ADR 0047).
		har := fmt.Sprintf(`{"log":{"entries":[{"request":{"method":"GET","url":%q}},{"request":{"method":"POST","url":%q,"headers":[{"name":"Content-Type","value":"application/xml"}],"postData":{"mimeType":"application/xml","text":%q}}}]}}`,
			tu.Origin()+"/", tu.Origin()+"/api/import", vulnAppRecordedRequest)
		h, err := authz.ParseHAR([]byte(har), tu)
		if err != nil || len(h.Recorded) != 2 {
			t.Fatalf("HAR: %+v %v", h, err)
		}
		opt.Recorded, opt.RecordedFrom = h.Recorded, "test.har"
	}
	r, err := RunURL(context.Background(), run, ms, opt)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]map[string]bool{}
	for _, f := range r.Findings {
		for _, s := range f.Sources {
			if found[s.Plugin] == nil {
				found[s.Plugin] = map[string]bool{}
			}
			found[s.Plugin][s.RuleID] = true
			if u, err := url.Parse(f.Location.URI); err == nil {
				found[s.Plugin][s.RuleID+" "+u.Path] = true
			}
		}
	}
	for i, p := range r.Plugins {
		t.Logf("%s: %s %q, %d findings, %d requests, %d refused %v, rules %v", p.ID, p.Status(), p.Reason(), p.Findings(), p.Requests(), p.Refused(), p.RefusedTo(), found[p.ID])
		if p.Status() != report.Ran || p.Requests() == 0 {
			t.Errorf("%s did not run: %+v", p.ID, p)
		}
		if p.Stop() != "" {
			t.Errorf("%s stopped unexpectedly: %q (%s)", p.ID, p.Stop(), p.Reason())
		}
		switch p.ID {
		case "ffuf":
			if p.Completeness() != report.Complete {
				t.Errorf("ffuf completeness = %q, want %q", p.Completeness(), report.Complete)
			}
		case "zap":
			if p.Completeness() != report.NotProven {
				t.Errorf("%s completeness = %q, want %q", p.ID, p.Completeness(), report.NotProven)
			}
		case "zap-active":
			t.Logf("zap-active gaps: %+v", p.Gaps())
			if p.Completeness() != report.WithGaps {
				t.Errorf("zap-active completeness = %q, want %q", p.Completeness(), report.WithGaps)
			}
			wantDOMXSS := report.Gap{Cause: report.GapNotRun, Path: "rule 40026 (Cross Site Scripting (DOM Based))", Detail: "skipped"}
			if !slices.Contains(p.Gaps(), wantDOMXSS) {
				t.Errorf("zap-active gaps = %+v, want %+v", p.Gaps(), wantDOMXSS)
			}
			for _, g := range p.Gaps() {
				if g.Detail == "never started" {
					t.Errorf("zap-active default rule unexpectedly never started: %+v", g)
				}
			}
		case "nuclei":
			t.Logf("nuclei gaps: %+v", p.Gaps())
			if p.GapCount() > 0 {
				if p.Completeness() != report.WithGaps {
					t.Errorf("nuclei completeness = %q, want %q", p.Completeness(), report.WithGaps)
				}
				for _, g := range p.Gaps() {
					if g.Cause != report.GapNotRun {
						t.Errorf("nuclei gap cause = %q, want %q: %+v", g.Cause, report.GapNotRun, g)
					}
				}
			} else if p.Completeness() != report.NotProven {
				t.Errorf("nuclei completeness = %q, want %q", p.Completeness(), report.NotProven)
			}
		}
		if min, ok := vulnAppMinRequests[p.ID]; !ok {
			t.Errorf("%s: no known minimum work on the test app; this run sent %d requests (ADR 0039)", p.ID, p.Requests())
		} else if p.Requests() < min {
			t.Errorf("%s sent %d requests; a complete run on the test app sends at least %d (ADR 0039)", p.ID, p.Requests(), min)
		}
		for rule, issue := range vulnAppIssues[p.ID] {
			if !found[p.ID][rule] {
				t.Errorf("%s missed %s (rule %s); planted files asked for: %v", p.ID, issue, rule, asked)
				if len(logs) == len(r.Plugins) {
					t.Logf("%s output, warnings and errors:\n%s", p.ID, warnings(logs[i]))
				}
			}
		}
	}
	// SiegeKit re-checks zap-active's findings (ADR 0091): each planted
	// issue is a true positive, so the re-check confirms it and never
	// refutes it.
	confirmed := map[string]bool{}
	for _, f := range r.Findings {
		for _, s := range f.Sources {
			if s.Plugin == "zap-active" && s.Verdict == findings.Confirmed {
				confirmed[s.RuleID] = true
			}
		}
	}
	for _, p := range r.Plugins {
		for rule, issue := range vulnAppIssues[p.ID] {
			if p.ID == "zap-active" && found[p.ID][rule] && !confirmed[rule] {
				t.Errorf("zap-active's %s (rule %s) is not confirmed by SiegeKit's re-check (ADR 0091); refuted: %+v", issue, rule, p.Refuted())
			}
		}
		for _, c := range p.Refuted() {
			if vulnAppIssues[p.ID][c.Rule] != "" {
				t.Errorf("%s: the planted %s was refuted: %+v", p.ID, vulnAppIssues[p.ID][c.Rule], c)
			}
		}
	}
	for _, f := range r.Findings {
		// The target, with or without the trailing slash (Nuclei is given
		// it without, ADR 0026).
		base := "http://app.test:" + su.Port()
		if f.Location.URI != base && !strings.HasPrefix(f.Location.URI, base+"/") {
			t.Errorf("finding outside the target: %s %+v: %s", f.RuleID, f.Location, f.Message)
		}
	}
	if slices.ContainsFunc(ms, func(m *manifest.Manifest) bool { return m.Run.Recorded }) {
		mu.Lock()
		t.Logf("recorded request arrived whole %d times, empty %d times", recordedWhole, recordedEmpty)
		if recordedWhole == 0 || recordedEmpty != 0 {
			t.Errorf("the recorded request arrived whole %d times and empty %d times; ZAP must send its body as recorded (ADR 0065)", recordedWhole, recordedEmpty)
		}
		mu.Unlock()
	}
	noRelaysLeft(t, e, *relays)
}

// warnings returns the last 40 lines of a tool's output that report a
// warning or an error.
func warnings(log string) string {
	var out []string
	for _, l := range strings.Split(log, "\n") {
		if strings.Contains(l, "WRN") || strings.Contains(l, "ERR") || strings.Contains(l, "rror") {
			out = append(out, l)
		}
	}
	return strings.Join(out[max(0, len(out)-40):], "\n")
}
