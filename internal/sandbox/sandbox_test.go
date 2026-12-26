package sandbox

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/relay"
	"github.com/Gobbuwu/SiegeKit/internal/waiterbin"
)

// testImage is Alpine 3.20 pinned by digest (multi-architecture index).
const testImage = "docker.io/library/alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"

func spec(t *testing.T, args ...string) Spec {
	t.Helper()
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "app.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	return Spec{
		Image: testImage, Args: args, TargetDir: target, OutDir: t.TempDir(),
		Network: "none", CPUs: 1, MemoryMiB: 128, Timeout: 60 * time.Second,
	}
}

func TestEngineArgsHardening(t *testing.T) {
	s := spec(t, "true")
	args, err := s.EngineArgs("siegekit-test", 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--network none", "--cap-drop ALL", "--security-opt no-new-privileges", "--read-only",
		"--user 1000:1000", "--pids-limit 256", "--memory 128m", "--memory-swap 128m",
		",target=/target,readonly", "--rm",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %s", want, joined)
		}
	}
	for _, banned := range []string{"--privileged", "docker.sock", "--network host", "--cap-add", "--entrypoint"} {
		if strings.Contains(joined, banned) {
			t.Errorf("must not contain %q", banned)
		}
	}
	if args[len(args)-2] != testImage || args[len(args)-1] != "true" {
		t.Errorf("image and args must come last: %v", args[len(args)-2:])
	}
}

// run.inRepoRoot (ADR 0068): the target is the working directory, still
// mounted read-only; without it the working directory is /tmp.
func TestEngineArgsWorkdir(t *testing.T) {
	s := spec(t, "scan")
	args, err := s.EngineArgs("n", 1000, 1000)
	if err != nil || !strings.Contains(strings.Join(args, " "), "--workdir /tmp ") {
		t.Fatalf("default: %v %v", args, err)
	}
	s.InTarget = true
	args, err = s.EngineArgs("n", 1000, 1000)
	joined := strings.Join(args, " ")
	if err != nil || !strings.Contains(joined, "--workdir /target ") || !strings.Contains(joined, ",target=/target,readonly") || strings.Contains(joined, "--workdir /tmp") {
		t.Fatalf("in target: %s %v", joined, err)
	}
	s.TargetDir = ""
	if _, err := s.EngineArgs("n", 1000, 1000); err == nil {
		t.Error("working directory in the target without a target")
	}
	s2 := spec(t, "fuzz")
	s2.TargetDir = ""
	s2.ScratchDir = t.TempDir()
	s2.InScratchRepo = true
	args, err = s2.EngineArgs("n", 1000, 1000)
	joined = strings.Join(args, " ")
	if err != nil || !strings.Contains(joined, "--workdir /siegekit/scratch/repo ") || strings.Contains(joined, "--workdir /tmp") {
		t.Fatalf("in scratch repo: %s %v", joined, err)
	}
}

func TestEngineArgsData(t *testing.T) {
	s := spec(t, "scan")
	s.DataDir, s.DataMount = t.TempDir(), "/tmp/tool/db"
	args, err := s.EngineArgs("n", 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "target=/tmp/tool/db,readonly") || !strings.Contains(joined, "--network none") || !strings.Contains(joined, "/tmp:rw,nosuid,nodev,noexec,mode=1777,size=256m") {
		t.Errorf("scan data must be read-only, offline, with sticky writable /tmp: %s", joined)
	}

	u := spec(t, "update")
	u.TargetDir, u.Network = "", "egress"
	u.DataDir, u.DataMount, u.DataWritable = t.TempDir(), "/tmp/tool/db", true
	args, err = u.EngineArgs("n", 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(args, " ")
	if strings.Contains(joined, "--network") || strings.Contains(joined, "/tmp/tool/db,readonly") || strings.Contains(joined, "target=/target") {
		t.Errorf("update run: %s", joined)
	}
	u.TmpMiB = 64
	args, _ = u.EngineArgs("n", 1000, 1000)
	joined = strings.Join(args, " ")
	for _, want := range []string{"--cap-drop ALL", "--read-only", "--user 1000:1000", "target=/tmp/tool/db", "/tmp:rw,nosuid,nodev,noexec,mode=1777,size=64m"} {
		if !strings.Contains(joined, want) {
			t.Errorf("update run missing %q: %s", want, joined)
		}
	}
}

func TestEngineArgsNeverRoot(t *testing.T) {
	s := spec(t, "true")
	args, err := s.EngineArgs("n", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.Index(args, "--user")
	if i < 0 || args[i+1] != "65532:65532" {
		t.Fatalf("root caller must map to non-root user, got %v", args)
	}
}

func TestSpecRejections(t *testing.T) {
	cases := map[string]func(s *Spec){
		"unpinned image":   func(s *Spec) { s.Image = "alpine:3.20" },
		"network":          func(s *Spec) { s.Network = "target-only" },
		"no args":          func(s *Spec) { s.Args = nil },
		"relative target":  func(s *Spec) { s.TargetDir = "relative/dir" },
		"unclean target":   func(s *Spec) { s.TargetDir = s.TargetDir + "/../x" },
		"comma injection":  func(s *Spec) { s.TargetDir = s.TargetDir + ",readonly=false" },
		"missing out dir":  func(s *Spec) { s.OutDir = "" },
		"zero timeout":     func(s *Spec) { s.Timeout = 0 },
		"tmp above memory": func(s *Spec) { s.TmpMiB = s.MemoryMiB + 1 },
		"negative tmp":     func(s *Spec) { s.TmpMiB = -1 },
		"stdout path":      func(s *Spec) { s.StdoutFile = "../x.json" },
		"stdout dot file":  func(s *Spec) { s.StdoutFile = ".x" },
		"stderr path":      func(s *Spec) { s.StderrFile = "a/x.txt" },
		"stderr = stdout":  func(s *Spec) { s.StdoutFile, s.StderrFile = "x.txt", "x.txt" },
		"target not a dir": func(s *Spec) { s.TargetDir = filepath.Join(s.TargetDir, "app.txt") },
		"egress with target": func(s *Spec) {
			s.Network, s.DataDir, s.DataMount, s.DataWritable = "egress", s.OutDir, "/tmp/db", true
		},
		"egress without data": func(s *Spec) { s.TargetDir, s.Network = "", "egress" },
		"writable data with target": func(s *Spec) {
			s.DataDir, s.DataMount, s.DataWritable = s.OutDir, "/tmp/db", true
		},
		"data mount on target":   func(s *Spec) { s.DataDir, s.DataMount = s.OutDir, "/target" },
		"data mount traversal":   func(s *Spec) { s.DataDir, s.DataMount = s.OutDir, "/tmp/../etc" },
		"data mount in workdir":  func(s *Spec) { s.DataDir, s.DataMount = s.OutDir, "/tmp/work/x" },
		"data mount comma":       func(s *Spec) { s.DataDir, s.DataMount = s.OutDir, "/tmp/db,readonly=false" },
		"data dir without mount": func(s *Spec) { s.DataDir = s.OutDir },
		"data dir comma": func(s *Spec) {
			s.DataDir, s.DataMount = s.TargetDir+",readonly=false", "/tmp/db"
		},
		"exec tmp with target": func(s *Spec) { s.ExecTmp = true },
		"exec tmp with writable data": func(s *Spec) {
			s.TargetDir, s.DataDir, s.DataMount, s.DataWritable, s.ExecTmp = "", s.OutDir, "/tmp/db", true, true
		},
		"exec tmp with egress": func(s *Spec) {
			s.TargetDir, s.Network, s.DataDir, s.DataMount, s.DataWritable, s.ExecTmp = "", "egress", s.OutDir, "/tmp/db", true, true
		},
		"exec tmp with scratch": func(s *Spec) {
			s.TargetDir, s.ScratchDir, s.ExecTmp = "", s.OutDir, true
		},
		"scratch repo without scratch dir": func(s *Spec) {
			s.TargetDir, s.InScratchRepo = "", true
		},
		"scratch repo with inTarget": func(s *Spec) {
			s.ScratchDir, s.InScratchRepo, s.InTarget = s.OutDir, true, true
		},
		"scratch repo with egress": func(s *Spec) {
			s.TargetDir, s.Network, s.DataDir, s.DataMount, s.DataWritable, s.ScratchDir, s.InScratchRepo = "", "egress", s.OutDir, "/tmp/db", true, s.OutDir, true
		},
		"negative shm":     func(s *Spec) { s.ShmMiB = -1 },
		"shm above memory": func(s *Spec) { s.ShmMiB = s.MemoryMiB + 1 },
		"tmp plus shm above memory": func(s *Spec) {
			s.MemoryMiB, s.TmpMiB, s.ShmMiB = 4096, 3000, 2000
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s := spec(t, "true")
			mutate(&s)
			if _, err := s.EngineArgs("n", 1000, 1000); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
	t.Run("non-empty out dir", func(t *testing.T) {
		s := spec(t, "true")
		os.WriteFile(filepath.Join(s.OutDir, "x"), nil, 0o644)
		if _, err := s.EngineArgs("n", 1000, 1000); err == nil {
			t.Fatal("expected rejection")
		}
	})
}

func TestRunRefusesSharedParent(t *testing.T) {
	shared := t.TempDir()
	if err := os.Chmod(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(shared, "out")
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	s := spec(t, "true")
	s.OutDir = out
	e := &Engine{Bin: "/bin/false"}
	if _, err := e.Run(context.Background(), s); err == nil || !strings.Contains(err.Error(), "accessible only by its owner") {
		t.Fatalf("expected refusal, got %v", err)
	}
}

func TestTailBuffer(t *testing.T) {
	var b tailBuffer
	b.Write([]byte(strings.Repeat("a", tailMax)))
	b.Write([]byte("END"))
	if s := b.String(); len(s) != tailMax || !strings.HasSuffix(s, "END") {
		t.Fatalf("len %d", len(s))
	}
}

// Container tests need a working engine. CI enables them on Linux with
// SIEGEKIT_CONTAINER_TESTS=1.
func engine(t *testing.T) *Engine {
	t.Helper()
	if os.Getenv("SIEGEKIT_CONTAINER_TESTS") != "1" {
		t.Skip("set SIEGEKIT_CONTAINER_TESTS=1 to run container tests")
	}
	e, err := Detect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Runs never pull (ADR 0016), so the test image is pulled explicitly,
	// once: a pull asks the registry even when the image is present, and
	// registries rate-limit those requests.
	if ok, err := e.HasImage(context.Background(), testImage); err != nil {
		t.Fatal(err)
	} else if !ok {
		if err := e.Pull(context.Background(), testImage); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func TestHasImageAndPull(t *testing.T) {
	e := engine(t)
	ctx := context.Background()
	if ok, err := e.HasImage(ctx, testImage); !ok || err != nil {
		t.Fatalf("pulled image not found: %v %v", ok, err)
	}
	absent := "docker.io/library/alpine@sha256:" + strings.Repeat("0", 64)
	if ok, err := e.HasImage(ctx, absent); ok || err != nil {
		t.Errorf("absent image: %v %v", ok, err)
	}
	// Not repeated (ADR 0081): the engine's own words say not found.
	if err := e.Pull(ctx, absent); err == nil || strings.Contains(err.Error(), "attempt") {
		t.Errorf("pulling a digest that does not exist: %v", err)
	}
	for _, bad := range []string{"alpine:3.20", "docker.io/library/alpine:latest"} {
		if _, err := e.HasImage(ctx, bad); err == nil {
			t.Errorf("HasImage accepted unpinned %q", bad)
		}
		if err := e.Pull(ctx, bad); err == nil {
			t.Errorf("Pull accepted unpinned %q", bad)
		}
	}
}

// TestPullRetriesRealEngine: a registry that drops every connection is
// tried 4 times by the real engine's pull, whatever the engine prints
// (ADR 0081).
func TestPullRetriesRealEngine(t *testing.T) {
	e := engine(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	old := pullWaits
	pullWaits = []time.Duration{10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond}
	t.Cleanup(func() { pullWaits = old })
	err = e.Pull(context.Background(), ln.Addr().String()+"/x/y@sha256:"+zeros)
	if err == nil || !strings.Contains(err.Error(), "(attempt 4 of 4)") {
		t.Errorf("err %v, want 4 attempts", err)
	}
	t.Log(err)
}

func run(t *testing.T, e *Engine, s Spec) *Result {
	t.Helper()
	r, err := e.Run(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestContainerIsolation(t *testing.T) {
	e := engine(t)
	t.Setenv("SIEGEKIT_TEST_SECRET", "do-not-leak")
	script := `
set -u
echo "uid=$(id -u)"
grep CapEff /proc/self/status
cat /target/app.txt && echo " target-readable"
(echo x > /target/new.txt) 2>/dev/null && echo "TARGET-WRITABLE" || echo "target-readonly"
(echo x > /etc/x) 2>/dev/null && echo "ROOTFS-WRITABLE" || echo "rootfs-readonly"
echo result > /out/result.txt && echo "out-writable"
(wget -q -T 3 -O- http://1.1.1.1 >/dev/null 2>&1) && echo "NETWORK-OPEN" || echo "network-blocked"
env | grep -q SIEGEKIT_TEST_SECRET && echo "ENV-LEAKED" || echo "env-clean"
`
	s := spec(t, "sh", "-c", script)
	r := run(t, e, s)
	if r.Status != Completed || r.ExitCode != 0 {
		t.Fatalf("status %s exit %d: %s", r.Status, r.ExitCode, r.Stderr)
	}
	out := r.Stderr
	t.Logf("container output:\n%s", out)
	for _, want := range []string{"CapEff:\t0000000000000000", "hello target-readable", "target-readonly", "rootfs-readonly", "out-writable", "network-blocked", "env-clean"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in output:\n%s", want, out)
		}
	}
	if strings.Contains(out, "uid=0\n") {
		t.Errorf("tool ran as root:\n%s", out)
	}
	if b, err := os.ReadFile(filepath.Join(s.OutDir, "result.txt")); err != nil || string(b) != "result\n" {
		t.Errorf("output file: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(s.TargetDir, "new.txt")); err == nil {
		t.Error("tool wrote into the target directory")
	}
}

func TestContainerTimeoutKillsContainer(t *testing.T) {
	e := engine(t)
	// 299 marks this test's container: other packages' tests run containers
	// of the same image, with the same name prefix, at the same time.
	s := spec(t, "sleep", "299")
	s.Timeout = 3 * time.Second
	start := time.Now()
	r := run(t, e, s)
	if r.Status != TimedOut {
		t.Fatalf("status %s, want timed-out", r.Status)
	}
	if time.Since(start) > 45*time.Second {
		t.Fatalf("timeout took %v", time.Since(start))
	}
	out, err := exec.Command(e.Bin, "ps", "--all", "--no-trunc", "--filter", "name=siegekit-", "--filter", "ancestor="+testImage, "--format", "{{.Names}} {{.Command}}").Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "sleep 299") {
		t.Fatalf("container left behind: %s", out)
	}
}

func TestContainerOutputLimit(t *testing.T) {
	e := engine(t)
	s := spec(t, "sh", "-c", "head -c 2000000 /dev/zero > /out/big")
	s.OutputLimit = 1 << 20
	r := run(t, e, s)
	if r.Status != Failed || !strings.Contains(r.Stderr, "output exceeded") {
		t.Fatalf("status %s: %s", r.Status, r.Stderr)
	}
}

func TestCappedWriter(t *testing.T) {
	var b strings.Builder
	c := &cappedWriter{w: &b, left: 5}
	for _, p := range []string{"abc", "defg", "hij"} {
		if n, err := c.Write([]byte(p)); n != len(p) || err != nil {
			t.Fatalf("write %q: %d %v", p, n, err)
		}
	}
	if b.String() != "abcde" {
		t.Fatalf("got %q", b.String())
	}
}

// TestContainerStdoutFile: the tool's standard output goes to its own file
// and not into Stderr, and counts against the output limit (ADR 0040).
func TestContainerStdoutFile(t *testing.T) {
	e := engine(t)
	s := spec(t, "sh", "-c", "echo out-line; echo err-line >&2")
	s.StdoutFile = "stdout.json"
	r := run(t, e, s)
	b, err := os.ReadFile(filepath.Join(s.OutDir, "stdout.json"))
	if err != nil || string(b) != "out-line\n" || r.Status != Completed {
		t.Fatalf("status %s, file %q %v", r.Status, b, err)
	}
	if strings.Contains(r.Stderr, "out-line") || !strings.Contains(r.Stderr, "err-line") {
		t.Fatalf("stderr %q", r.Stderr)
	}
	s = spec(t, "sh", "-c", "head -c 2000000 /dev/zero")
	s.StdoutFile, s.OutputLimit = "stdout.json", 1<<20
	if r = run(t, e, s); r.Status != Failed || !strings.Contains(r.Stderr, "output exceeded") {
		t.Fatalf("status %s: %s", r.Status, r.Stderr)
	}
}

// TestContainerStderrFile: the tool's standard error goes in full to its
// own file, Stderr keeps it too, and it counts against the output limit
// (ADR 0066).
func TestContainerStderrFile(t *testing.T) {
	e := engine(t)
	s := spec(t, "sh", "-c", "echo out-line; echo err-line >&2")
	s.StdoutFile, s.StderrFile = "stdout.json", "log.txt"
	r := run(t, e, s)
	b, err := os.ReadFile(filepath.Join(s.OutDir, "log.txt"))
	if err != nil || string(b) != "err-line\n" || r.Status != Completed || !strings.Contains(r.Stderr, "err-line") || strings.Contains(r.Stderr, "out-line") {
		t.Fatalf("status %s, file %q %v, stderr %q", r.Status, b, err, r.Stderr)
	}
	s = spec(t, "sh", "-c", "head -c 2000000 /dev/zero >&2")
	s.StderrFile, s.OutputLimit = "log.txt", 1<<20
	if r = run(t, e, s); r.Status != Failed || !strings.Contains(r.Stderr, "output exceeded") {
		t.Fatalf("status %s: %.200s", r.Status, r.Stderr)
	}
}

// TestContainerTimeoutStopsWrites: when a run times out, its container is
// stopped before Run returns, so nothing writes to its scratch folder any
// more and the folder can be deleted. The tool ignores SIGTERM, as a shell
// as PID 1 does (gosec's entrypoint is bash). On rootless Podman a timed-out
// gosec left a folder whose cleanup said "Directory not empty" (CI run
// 45340299829, 2026-11-24).
func TestContainerTimeoutStopsWrites(t *testing.T) {
	e := engine(t)
	s := spec(t, "sh", "-c", "i=0; while :; do mkdir -p "+ScratchMount+"/d/$i; i=$((i+1)); done")
	s.ScratchDir = t.TempDir()
	s.Timeout = 3 * time.Second
	// With rootless Podman the folders belong to a user of Podman's
	// namespace, which the test's own user cannot delete; a container
	// deletes them, as runner.removeScratch does. Registered after
	// t.TempDir, so it runs before the folder is removed.
	t.Cleanup(func() {
		c := spec(t, "rm", "-rf", ScratchMount+"/d")
		c.ScratchDir = s.ScratchDir
		if r, err := e.Run(context.Background(), c); err != nil || r.Status != Completed || r.ExitCode != 0 {
			t.Errorf("cleanup container: %v %+v", err, r)
		}
	})
	start := time.Now()
	r := run(t, e, s)
	if r.Status != TimedOut {
		t.Fatalf("status %s: %s", r.Status, r.Stderr)
	}
	returned := time.Since(start)
	count := func() int {
		entries, err := os.ReadDir(filepath.Join(s.ScratchDir, "d"))
		if err != nil {
			t.Fatal(err)
		}
		return len(entries)
	}
	n := count()
	time.Sleep(3 * time.Second)
	if m := count(); m != n || n == 0 {
		t.Fatalf("Run returned after %v, then the container wrote on: %d entries, %d three seconds later", returned, n, m)
	}
	t.Logf("Run returned after %v with %d entries written", returned, n)
}

func TestContainerToolExitCodeIsNotEngineFailure(t *testing.T) {
	e := engine(t)
	r := run(t, e, spec(t, "sh", "-c", "exit 1"))
	if r.Status != Completed || r.ExitCode != 1 {
		t.Fatalf("got %s %d", r.Status, r.ExitCode)
	}
	r = run(t, e, spec(t, "/no/such/binary"))
	if r.Status != Failed {
		t.Fatalf("missing binary should be an engine failure, got %s %d", r.Status, r.ExitCode)
	}
}

func TestEngineArgsEnv(t *testing.T) {
	s := spec(t, "scan")
	s.Env = map[string]string{"B_VAR": "two words", "A_VAR": "line1\nline2"}
	args, err := s.EngineArgs("n", 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, "|")
	if !strings.Contains(joined, "--env|A_VAR=line1\nline2|--env|B_VAR=two words") {
		t.Errorf("env not passed in sorted order as separate arguments: %q", joined)
	}
	if args[len(args)-2] != testImage {
		t.Errorf("image must come after the environment: %v", args)
	}
	for _, bad := range []map[string]string{
		{"LD_PRELOAD": "/x.so"}, {"DYLD_INSERT_LIBRARIES": "x"}, {"HTTPS_PROXY": "http://x"}, {"no_proxy": "*"},
		{"PATH": "/x"}, {"HOME": "/"}, {"SSL_CERT_FILE": "/x"}, {"SIEGEKIT_X": "1"}, {"A=B": "c"}, {"": "x"},
		{"OK": "nul\x00"}, {"OK": strings.Repeat("x", 16<<10+1)},
		{"REQUESTS_CA_BUNDLE": "/x"}, {"CURL_CA_BUNDLE": "/x"}, {"NODE_EXTRA_CA_CERTS": "/x"},
	} {
		s.Env = bad
		if _, err := s.EngineArgs("n", 1000, 1000); err == nil {
			t.Errorf("accepted env %.40q", bad)
		}
	}
	many := map[string]string{}
	for i := range 17 {
		many[fmt.Sprintf("V%d", i)] = "x"
	}
	if CheckEnv(many) == nil {
		t.Error("accepted 17 variables")
	}
	// The same error on every run: Go ranges over a map in a different
	// order each time.
	for range 200 {
		if err := CheckEnv(map[string]string{"PATH": "x", "LD_PRELOAD": "y"}); err == nil || err.Error() != "environment variable LD_PRELOAD is not allowed" {
			t.Fatalf("CheckEnv: %v", err)
		}
	}
}

// target-only runs (ADR 0018, ADR 0019): only through a SiegeKit relay, on
// Linux, with the proxy and CA settings set by SiegeKit.
func TestTargetOnlySpec(t *testing.T) {
	old := goos
	t.Cleanup(func() { goos = old })
	goos = "linux"
	const relay = "siegekit-relay-0123456789abcdef"
	good := func(t *testing.T) Spec {
		s := spec(t, "true")
		s.Network, s.Relay = "target-only", relay
		s.CAFile = filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(s.CAFile, []byte("cert"), 0o644); err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := good(t)
	args, err := s.EngineArgs("n", 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, "|")
	for _, want := range []string{
		"--network|container:" + relay,
		"--env|HTTP_PROXY=http://127.0.0.1:8080", "--env|HTTPS_PROXY=http://127.0.0.1:8080",
		"--env|http_proxy=http://127.0.0.1:8080", "--env|https_proxy=http://127.0.0.1:8080",
		"--env|NO_PROXY=", "--env|no_proxy=",
		"type=bind,source=" + s.CAFile + ",target=/siegekit/ca.pem,readonly",
		"--env|SSL_CERT_FILE=/siegekit/ca.pem", "--env|NODE_EXTRA_CA_CERTS=/siegekit/ca.pem",
		"--cap-drop|ALL", "--read-only",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %v", want, args)
		}
	}
	if strings.Contains(joined, "--network|none") || strings.Count(joined, "--network|") != 1 {
		t.Errorf("exactly one network flag expected: %v", args)
	}

	link := filepath.Join(t.TempDir(), "link.pem")
	if err := os.Symlink(s.CAFile, link); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(s *Spec){
		"unsupported OS":     func(*Spec) { goos = "windows" },
		"no relay":           func(s *Spec) { s.Relay = "" },
		"foreign container":  func(s *Spec) { s.Relay = "my-database" },
		"relay injection":    func(s *Spec) { s.Relay = relay + " --privileged" },
		"writable data":      func(s *Spec) { s.DataDir, s.DataMount, s.DataWritable = s.OutDir, "/tmp/db", true },
		"relative CA":        func(s *Spec) { s.CAFile = "ca.pem" },
		"CA comma":           func(s *Spec) { s.CAFile += ",readonly=false" },
		"CA symlink":         func(s *Spec) { s.CAFile = link },
		"CA missing":         func(s *Spec) { s.CAFile += ".missing" },
		"relay without mode": func(s *Spec) { s.Network = "none" },
		"CA without mode":    func(s *Spec) { s.Network, s.Relay = "none", "" },
	} {
		t.Run(name, func(t *testing.T) {
			goos = "linux"
			s := good(t)
			mutate(&s)
			if _, err := s.EngineArgs("n", 1000, 1000); err == nil {
				t.Error("accepted")
			}
		})
	}
	goos = "linux"
	s = good(t)
	s.CAFile = "" // an http target needs no CA
	if args, err := s.EngineArgs("n", 1000, 1000); err != nil || strings.Contains(strings.Join(args, " "), "ca.pem") {
		t.Errorf("http target: %v %v", args, err)
	}

	// On darwin, target-only uses --network none (not container:<relay>) and
	// preserves proxy environment variables and CA mount (ADR 0119).
	goos = "darwin"
	ds := good(t)
	dargs, err := ds.EngineArgs("n", 1000, 1000)
	if err != nil {
		t.Fatalf("darwin target-only EngineArgs: %v", err)
	}
	djoined := strings.Join(dargs, "|")
	for _, want := range []string{
		"--network|none",
		"--env|HTTP_PROXY=http://127.0.0.1:8080", "--env|HTTPS_PROXY=http://127.0.0.1:8080",
		"--env|http_proxy=http://127.0.0.1:8080", "--env|https_proxy=http://127.0.0.1:8080",
		"--env|NO_PROXY=", "--env|no_proxy=",
		"type=bind,source=" + ds.CAFile + ",target=/siegekit/ca.pem,readonly",
	} {
		if !strings.Contains(djoined, want) {
			t.Errorf("darwin missing %q in %v", want, dargs)
		}
	}
	if strings.Contains(djoined, "--network|container:") || strings.Count(djoined, "--network|") != 1 {
		t.Errorf("darwin target-only must use --network none only: %v", dargs)
	}
}

func TestStartRelayRefusals(t *testing.T) {
	old := goos
	t.Cleanup(func() { goos = old })
	e := &Engine{Bin: "/nonexistent/docker"}
	bin, _ := os.Executable()
	goos = "windows"
	if _, err := e.StartRelay(context.Background(), t.TempDir(), bin); err == nil || !strings.Contains(err.Error(), "only on Linux and macOS (ADR 0119)") {
		t.Errorf("windows: %v", err)
	}
	goos = "darwin"
	if _, err := e.StartRelay(context.Background(), t.TempDir()+",readonly=false", ""); err == nil {
		t.Error("darwin accepted an injected mount path")
	}
	if _, err := e.StartRelay(context.Background(), t.TempDir(), ""); err == nil {
		t.Error("darwin accepted missing relay.port")
	}
	badPortDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(badPortDir, darwinPortFile), []byte("0\n"), 0o444)
	_ = os.WriteFile(filepath.Join(badPortDir, darwinTokenFile), []byte(strings.Repeat("a", 64)+"\n"), 0o444)
	if _, err := e.StartRelay(context.Background(), badPortDir, ""); err == nil {
		t.Error("darwin accepted port 0")
	}
	missingTokDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(missingTokDir, darwinPortFile), []byte("12345\n"), 0o444)
	if _, err := e.StartRelay(context.Background(), missingTokDir, ""); err == nil {
		t.Error("darwin accepted missing relay.token")
	}
	goos = "linux"
	if _, err := e.StartRelay(context.Background(), t.TempDir()+",readonly=false", bin); err == nil {
		t.Error("accepted an injected mount path")
	}
	// Not an executable: refused before any container starts.
	notExe := filepath.Join(t.TempDir(), "x")
	if err := os.WriteFile(notExe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := e.StartRelay(context.Background(), t.TempDir(), notExe); err == nil || !strings.Contains(err.Error(), "not a Linux executable") {
		t.Errorf("script accepted as relay: %v", err)
	}
}

func TestDarwinListenEgressAndRelayLifecycle(t *testing.T) {
	old := goos
	t.Cleanup(func() { goos = old })
	goos = "darwin"

	// ListenEgress refuses relative or non-existent dirs.
	if _, err := ListenEgress("relative"); err == nil {
		t.Error("ListenEgress accepted relative path")
	}
	if _, err := ListenEgress(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("ListenEgress accepted missing dir")
	}

	dir := t.TempDir()
	ln, err := ListenEgress(dir)
	if err != nil {
		t.Fatalf("ListenEgress: %v", err)
	}
	defer ln.Close()

	tokBytes, err := os.ReadFile(filepath.Join(dir, darwinTokenFile))
	if err != nil {
		t.Fatalf("read relay.token: %v", err)
	}
	tok := strings.TrimSpace(string(tokBytes))
	if err := relay.ValidateTokenHex(tok); err != nil {
		t.Fatalf("invalid relay.token: %v", err)
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(filepath.Join(dir, darwinTokenFile)); err != nil || st.Mode().Perm() != 0o444 {
			t.Errorf("relay.token mode = %v (%v), want 0444", st, err)
		}
	}
	portBytes, err := os.ReadFile(filepath.Join(dir, darwinPortFile))
	if err != nil {
		t.Fatalf("read relay.port: %v", err)
	}
	_, wantPort, err := net.SplitHostPort(ln.Addr().String())
	if err != nil || strings.TrimSpace(string(portBytes)) != wantPort {
		t.Fatalf("relay.port = %q, want %q (%v)", portBytes, wantPort, err)
	}
	certBytes, err := os.ReadFile(filepath.Join(dir, darwinCertFile))
	if err != nil {
		t.Fatalf("read relay.crt: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certBytes) {
		t.Fatalf("invalid relay.crt PEM")
	}

	// Token listener accepts valid pinned TLS + token and rejects wrong token / plaintext.
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	tlsCfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
	bad, err := tls.Dial("tcp", ln.Addr().String(), tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(bad, strings.Repeat("0", 64)+"\n")
	_ = bad.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := bad.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Errorf("bad token not closed: n=%d err=%v", n, err)
	}
	_ = bad.Close()

	good, err := tls.Dial("tcp", ln.Addr().String(), tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	_ = good.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(good, tok+"\nhello")
	_ = good.CloseWrite()
	got, err := io.ReadAll(good)
	_ = good.Close()
	if err != nil || string(got) != "hello" {
		t.Fatalf("good token echo = %q (%v), want hello", got, err)
	}

	if runtime.GOOS == "windows" {
		return
	}

	// Fake engine verifies volume creation, container run flags, waiterbin copy,
	// logs wait, and StopRelay container+volume cleanup.
	scriptDir := t.TempDir()
	logFile := filepath.Join(scriptDir, "calls.log")
	volRmMode := filepath.Join(scriptDir, "vol_mode")
	bin := filepath.Join(scriptDir, "engine")
	script := `#!/bin/sh
echo "$*" >> "` + logFile + `"
case "$1" in
  volume)
    if [ "$2" = "rm" ] && [ -f "` + volRmMode + `" ]; then
      mode=$(cat "` + volRmMode + `")
      if [ "$mode" = "missing" ]; then
        echo "Error response from daemon: get $3: no such volume" >&2
        exit 1
      elif [ "$mode" = "fail" ]; then
        echo "Error: volume permission error" >&2
        exit 1
      fi
    fi
    exit 0
    ;;
  run)
    exit 0
    ;;
  logs)
    echo "listening on /var/tmp/egress.sock"
    exit 0
    ;;
  rm)
    exit 0
    ;;
  ps)
    exit 0
    ;;
esac
exit 0
`
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	e := &Engine{Bin: bin, Podman: true}
	name, err := e.StartRelay(context.Background(), dir, "")
	if err != nil {
		t.Fatalf("darwin StartRelay: %v", err)
	}
	if !reRelay.MatchString(name) {
		t.Fatalf("unexpected relay name %q", name)
	}
	wantWaiter, err := waiterbin.Binary(runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	gotWaiter, err := os.ReadFile(filepath.Join(dir, darwinWaiterFile))
	if err != nil || !slices.Equal(gotWaiter, wantWaiter) {
		t.Errorf("written waiter binary mismatch (%d vs %d, err=%v)", len(gotWaiter), len(wantWaiter), err)
	}
	if err := e.StopRelay(name); err != nil {
		t.Fatalf("darwin StopRelay: %v", err)
	}
	// Missing volume on StopRelay is ignored cleanly.
	_ = os.WriteFile(volRmMode, []byte("missing"), 0o600)
	if err := e.StopRelay(name); err != nil {
		t.Fatalf("darwin StopRelay with no such volume: %v", err)
	}
	// Real volume removal failure is surfaced.
	_ = os.WriteFile(volRmMode, []byte("fail"), 0o600)
	if err := e.StopRelay(name); err == nil || !strings.Contains(err.Error(), "volume") {
		t.Fatalf("darwin StopRelay volume error = %v, want error", err)
	}

	callsBytes, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	calls := string(callsBytes)
	vol := name + "-vol"
	for _, want := range []string{
		"volume create " + vol,
		"run -d --rm --name " + name + " --pull never",
		"--read-only --read-only-tmpfs=false",
		"type=bind,source=" + dir + ",target=" + darwinTokenMount + ",readonly",
		"type=volume,source=" + vol + ",target=/var/tmp",
		"--entrypoint " + darwinTokenMount + "/" + darwinWaiterFile,
		RelayImage + " --relay-bridge=" + darwinBridgeSocket + "," + wantPort + "," + darwinTokenMount + "/" + darwinTokenFile + "," + darwinTokenMount + "/" + darwinCertFile,
		"logs " + name,
		"rm --force " + name,
		"volume rm " + vol,
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("engine calls missing %q:\n%s", want, calls)
		}
	}
	if strings.Contains(calls, "--network none") {
		t.Errorf("darwin relay container itself must reach VM host bridge (no --network none):\n%s", calls)
	}
}

// The relay runs SiegeKit's own binary in a minimal image, so the binary must
// be statically linked (ADR 0021).
func TestCheckStatic(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("ELF checks need a Linux build")
	}
	dir := t.TempDir()
	build := func(name, cgo string) string {
		t.Helper()
		out := filepath.Join(dir, name)
		cmd := exec.Command("go", "build", "-o", out, "../../cmd/siegekit")
		cmd.Env = append(os.Environ(), "CGO_ENABLED="+cgo)
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build (CGO_ENABLED=%s): %v\n%s", cgo, err, b)
		}
		return out
	}
	if err := CheckStatic(build("static", "0")); err != nil {
		t.Errorf("static build refused: %v", err)
	}
	if _, err := exec.LookPath("gcc"); err == nil {
		if err := CheckStatic(build("dynamic", "1")); err == nil || !strings.Contains(err.Error(), "CGO_ENABLED=0") {
			t.Errorf("dynamic build accepted: %v", err)
		}
	}
	if err := CheckStatic(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing file accepted")
	}
}

func TestConfigFile(t *testing.T) {
	s := spec(t, "true")
	s.ConfigFile = filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(s.ConfigFile, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	args, err := s.EngineArgs("n", 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(args, "|"), "type=bind,source="+s.ConfigFile+",target=/siegekit/config.json,readonly") {
		t.Errorf("config mount missing: %v", args)
	}
	toml := s
	toml.ConfigFile = filepath.Join(t.TempDir(), "gitleaks-config.toml")
	if err := os.WriteFile(toml.ConfigFile, []byte("title = \"x\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	args, err = toml.EngineArgs("n", 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(args, "|"), "type=bind,source="+toml.ConfigFile+",target=/siegekit/config.toml,readonly") {
		t.Errorf("TOML config mount missing: %v", args)
	}
	link := filepath.Join(t.TempDir(), "link.json")
	if err := os.Symlink(s.ConfigFile, link); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]string{
		"relative":  "config.json",
		"unclean":   filepath.Dir(s.ConfigFile) + "/../x/config.json",
		"injection": s.ConfigFile + ",readonly=false",
		"symlink":   link,
		"missing":   filepath.Join(t.TempDir(), "none.json"),
		"directory": t.TempDir(),
	} {
		bad := s
		bad.ConfigFile = p
		if _, err := bad.EngineArgs("n", 1000, 1000); err == nil {
			t.Errorf("%s: config file %q accepted", name, p)
		}
	}
}

func TestCopyExecutable(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, []byte("binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "dst")
	if err := copyExecutable(src, dst); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(dst); err != nil || string(b) != "binary" {
		t.Errorf("copy: %q %v", b, err)
	}
	if st, err := os.Stat(dst); err != nil || st.Mode().Perm() != 0o755 {
		t.Errorf("mode: %v %v", st.Mode(), err)
	}
	// An existing destination is never overwritten.
	if err := copyExecutable(src, dst); err == nil {
		t.Error("overwrote an existing file")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(src, link); err != nil {
		t.Fatal(err)
	}
	if err := copyExecutable(link, filepath.Join(dir, "d2")); err == nil {
		t.Error("followed a symlinked source")
	}
	if err := copyExecutable(dir, filepath.Join(dir, "d3")); err == nil {
		t.Error("copied a directory")
	}
	if err := copyExecutable(filepath.Join(dir, "missing"), filepath.Join(dir, "d4")); err == nil {
		t.Error("copied a missing file")
	}
}

// TestRelayStartStop starts the relay with a static SiegeKit build and
// checks that StopRelay removes it. The relay's traffic is tested in the
// runner's active tests.
func TestRelayStartStop(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the relay runs only on Linux")
	}
	e := engine(t)
	if ok, err := e.HasImage(context.Background(), RelayImage); err != nil {
		t.Fatal(err)
	} else if !ok {
		if err := e.Pull(context.Background(), RelayImage); err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(t.TempDir(), "siegekit")
	build := exec.Command("go", "build", "-o", bin, "../../cmd/siegekit")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o711); err != nil { // the relay's user must reach its binary
		t.Fatal(err)
	}
	name, err := e.StartRelay(context.Background(), dir, bin)
	if err != nil {
		t.Fatal(err)
	}
	running := func() string {
		out, err := exec.Command(e.Bin, "ps", "--all", "--filter", "name="+name, "--format", "{{.Names}}").Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	if running() != name {
		t.Fatalf("relay %s not running", name)
	}
	// A relay left running after the run, with the proxy closed and its
	// socket gone, has no way out: a tool joined to it reaches nothing
	// (threat model T21, ADR 0076; the owner's review of PR #102 asked
	// for a test, not a reading of the code). Here no proxy ever listened.
	script := fmt.Sprintf(`
echo "relay=$(wget -T 3 -qO- http://app.test/ 2>&1 | tr '\n' ' ')"
echo "direct=$(env -u http_proxy -u HTTP_PROXY wget -T 3 -qO- http://1.1.1.1/ 2>&1 | tr '\n' ' ')"
echo "gateway=$(env -u http_proxy -u HTTP_PROXY wget -T 3 -qO- http://172.17.0.1/ 2>&1 | tr '\n' ' ')"
echo "dns=$(nslookup example.com 2>&1 | tr '\n' ' ')"
echo "routes=$(ip route | wc -l)"
echo "interfaces=$(ip -o addr | grep -v ' lo ' | wc -l)"
echo "port=%d"
`, RelayPort)
	s := spec(t, "sh", "-c", script)
	s.Network, s.Relay = "target-only", name
	r := run(t, e, s)
	got := map[string]string{}
	for _, line := range strings.Split(r.Stderr, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			got[k] = v
		}
	}
	t.Logf("from a tool joined to the relay: %v", got)
	if got["port"] == "" || got["relay"] == "" || strings.Contains(got["relay"], "<") {
		t.Errorf("relay: %q, want a failed request", got["relay"])
	}
	for k, want := range map[string]string{"routes": "0", "interfaces": "0"} {
		if strings.TrimSpace(got[k]) != want {
			t.Errorf("%s: %q, want %q", k, got[k], want)
		}
	}
	for _, k := range []string{"direct", "gateway"} {
		if !strings.Contains(got[k], "unreachable") && !strings.Contains(got[k], "timed out") {
			t.Errorf("%s: %q, want unreachable", k, got[k])
		}
	}
	if strings.Contains(got["dns"], "Address: ") && !strings.Contains(got["dns"], "unreachable") {
		t.Errorf("DNS resolved: %q", got["dns"])
	}
	e.StopRelay("not-a-relay") // ignored
	if running() != name {
		t.Fatal("StopRelay acted on a name that is not a relay's")
	}
	e.StopRelay(name)
	if got := running(); got != "" {
		t.Errorf("relay left behind: %s", got)
	}
	// The relay directory holds a fresh copy for each run.
	if _, err := e.StartRelay(context.Background(), dir, bin); err == nil || !strings.Contains(err.Error(), "copy relay binary") {
		t.Errorf("second start in the same directory: %v", err)
	}
}

func TestFileMounts(t *testing.T) {
	s := spec(t, "true")
	a, b := t.TempDir(), t.TempDir()
	s.Files = []FileMount{{Host: a, Mount: "/siegekit/files/tool"}, {Host: b, Mount: "/siegekit/files/list"}}
	args, err := s.EngineArgs("n", 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, "|")
	for _, want := range []string{
		"type=bind,source=" + a + ",target=/siegekit/files/tool,readonly",
		"type=bind,source=" + b + ",target=/siegekit/files/list,readonly",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("mount %q missing: %v", want, args)
		}
	}
	for name, f := range map[string][]FileMount{
		"same mount":    {{Host: a, Mount: "/siegekit/files/x"}, {Host: b, Mount: "/siegekit/files/x"}},
		"outside files": {{Host: a, Mount: "/tmp/x"}},
		"files itself":  {{Host: a, Mount: "/siegekit/files"}},
		"nested":        {{Host: a, Mount: "/siegekit/files/x/y"}},
		"traversal":     {{Host: a, Mount: "/siegekit/files/.."}},
		"mount comma":   {{Host: a, Mount: "/siegekit/files/x,readonly=false"}},
		"host comma":    {{Host: a + ",readonly=false", Mount: "/siegekit/files/x"}},
		"host relative": {{Host: "files", Mount: "/siegekit/files/x"}},
		"host missing":  {{Host: filepath.Join(a, "none"), Mount: "/siegekit/files/x"}},
		"host unclean":  {{Host: a + "/../x", Mount: "/siegekit/files/x"}},
	} {
		bad := s
		bad.Files = f
		if _, err := bad.EngineArgs("n", 1000, 1000); err == nil {
			t.Errorf("%s: %+v accepted", name, f)
		}
	}
}

// TestContainerFileMount checks that a pinned file runs and reads in the
// container as its non-root user, and cannot be changed (ADR 0024). Fetch
// leaves the unpacked directory at mode 0755, as here.
func TestContainerFileMount(t *testing.T) {
	e := engine(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tool"), []byte("#!/bin/sh\necho tool-ran\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "words.txt"), []byte("admin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	script := `
/siegekit/files/tool/tool
cat /siegekit/files/tool/words.txt
(echo x > /siegekit/files/tool/words.txt) 2>/dev/null && echo "FILE-WRITABLE" || echo "file-readonly"
(echo x > /siegekit/files/tool/new) 2>/dev/null && echo "DIR-WRITABLE" || echo "dir-readonly"
`
	s := spec(t, "sh", "-c", script)
	s.Files = []FileMount{{Host: dir, Mount: "/siegekit/files/tool"}}
	r := run(t, e, s)
	if r.Status != Completed || r.ExitCode != 0 {
		t.Fatalf("status %s exit %d: %s", r.Status, r.ExitCode, r.Stderr)
	}
	for _, want := range []string{"tool-ran", "admin", "file-readonly", "dir-readonly"} {
		if !strings.Contains(r.Stderr, want) {
			t.Errorf("missing %q in output:\n%s", want, r.Stderr)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "words.txt")); string(b) != "admin\n" {
		t.Errorf("file changed: %q", b)
	}
}

func TestParseInfo(t *testing.T) {
	for _, c := range []struct {
		engine, out string
		want        Info
	}{
		{"podman", "5.7.0\tv2\ttrue", Info{Engine: "podman", Version: "5.7.0", Rootless: true, Cgroup: "v2"}},
		{"podman", "4.9.3\tv1\tfalse", Info{Engine: "podman", Version: "4.9.3", Cgroup: "v1"}},
		{"docker", "29.10.0\t1\tname=seccomp,profile=builtin,", Info{Engine: "docker", Version: "29.10.0", Cgroup: "v1"}},
		{"docker", "29.4.2\t2\tname=seccomp,profile=builtin,name=rootless,name=cgroupns,", Info{Engine: "docker", Version: "29.4.2", Rootless: true, Cgroup: "v2"}},
		{"docker", "29.4.2\t\tname=rootlessish,", Info{Engine: "docker", Version: "29.4.2"}},
	} {
		got, err := parseInfo(c.engine, c.out)
		if err != nil || got != c.want {
			t.Errorf("parseInfo(%q, %q) = %+v, %v; want %+v", c.engine, c.out, got, err, c.want)
		}
	}
	for _, bad := range []string{"", "5.7.0", "5.7.0\tv2", "\tv2\ttrue", "5.7.0\tv2\ttrue\nx", strings.Repeat("9", 65) + "\tv2\ttrue"} {
		if _, err := parseInfo("podman", bad); err == nil {
			t.Errorf("parseInfo(%q) accepted", bad)
		}
	}
}

// TestDescribe checks Describe against the engine that runs the container
// tests. CI sets SIEGEKIT_EXPECT_ENGINE, so a change of engine on GitHub's
// runners fails here instead of going unnoticed (ADR 0038).
func TestDescribe(t *testing.T) {
	e := engine(t)
	i, err := e.Describe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("engine: %+v", i)
	if i.Version == "" || (i.Engine != "docker" && i.Engine != "podman") || (runtime.GOOS == "linux" && i.Cgroup == "") {
		t.Errorf("Describe = %+v", i)
	}
	if want := os.Getenv("SIEGEKIT_EXPECT_ENGINE"); want != "" {
		got := i.Engine + " rootful"
		if i.Rootless {
			got = i.Engine + " rootless"
		}
		if got != want {
			t.Errorf("engine is %q, expected %q", got, want)
		}
	}
}

// TestSameSandboxOnEveryEngine checks what a tool may write and run, and
// that the answer does not depend on the engine (ADR 0039). Docker adds
// noexec to --tmpfs and Podman does not; with --read-only, Podman also
// mounts writable /run and /var/tmp. CI runs this on both engines.
func TestSameSandboxOnEveryEngine(t *testing.T) {
	e := engine(t)
	script := `
probe() { if (eval "$2") >/dev/null 2>&1; then echo "$1=yes"; else echo "$1=no"; fi; }
probe write-root 'echo x > /x'
probe write-etc 'echo x > /etc/x'
probe write-run 'echo x > /run/x'
probe write-var-tmp 'echo x > /var/tmp/x'
probe write-target 'echo x > /target/x'
probe write-out 'echo x > /out/x'
probe write-tmp 'echo x > /tmp/x'
probe exec-tmp 'cp /bin/busybox /tmp/busybox && chmod +x /tmp/busybox && /tmp/busybox true'
probe write-dev-shm 'echo x > /dev/shm/x'
probe exec-dev-shm 'cp /bin/busybox /dev/shm/busybox && chmod +x /dev/shm/busybox && /dev/shm/busybox true'
grep -E ' /(tmp|run|var/tmp|dev/shm) ' /proc/mounts | sed 's/^/mount: /'
`
	r := run(t, e, spec(t, "sh", "-c", script))
	if r.Status != Completed || r.ExitCode != 0 {
		t.Fatalf("status %s exit %d: %s", r.Status, r.ExitCode, r.Stderr)
	}
	t.Logf("container output (%s):\n%s", e.Bin, r.Stderr)
	want := []string{
		"write-root=no", "write-etc=no", "write-run=no", "write-var-tmp=no", "write-target=no",
		"write-out=yes", "write-tmp=yes", "exec-tmp=no", "write-dev-shm=yes", "exec-dev-shm=no",
	}
	for _, w := range want {
		if !strings.Contains(r.Stderr, w+"\n") {
			t.Errorf("want %s; container output:\n%s", w, r.Stderr)
		}
	}
}

func TestSameOnEveryEngineArgs(t *testing.T) {
	args := []string{"run", "--read-only", "--tmpfs", "/tmp:rw"}
	if got := (&Engine{}).sameOnEveryEngine(slices.Clone(args)); !slices.Equal(got, args) {
		t.Errorf("Docker args changed: %v", got)
	}
	got := (&Engine{Podman: true}).sameOnEveryEngine(slices.Clone(args))
	if want := []string{"run", "--read-only", "--read-only-tmpfs=false", "--tmpfs", "/tmp:rw"}; !slices.Equal(got, want) {
		t.Errorf("Podman args = %v, want %v", got, want)
	}
	s := spec(t, "true")
	a, err := s.EngineArgs("n", 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(a, func(x string) bool { return strings.HasPrefix(x, "/tmp:") && strings.Contains(x, ",noexec,") }) {
		t.Errorf("/tmp is not mounted noexec: %v", a)
	}
	if !slices.ContainsFunc(a, func(x string) bool { return x == "/dev/shm:rw,nosuid,nodev,noexec,mode=1777,size=64m" }) {
		t.Errorf("/dev/shm default mount changed: %v", a)
	}
}

func TestEngineArgsExecTmpAndShm(t *testing.T) {
	s := spec(t, "true")
	s.TargetDir = ""
	s.ExecTmp = true
	s.MemoryMiB = 4096
	s.TmpMiB = 1024
	s.ShmMiB = 512
	s.PidsLimit = 1024
	a, err := s.EngineArgs("n", 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(a, " ")
	for _, want := range []string{
		"--tmpfs /tmp:rw,nosuid,nodev,exec,mode=1777,size=1024m",
		"--tmpfs /dev/shm:rw,nosuid,nodev,noexec,mode=1777,size=512m",
		"--pids-limit 1024",
		"--memory 4096m",
		"--memory-swap 4096m",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %s", want, joined)
		}
	}
	if strings.Contains(joined, "/tmp:rw,nosuid,nodev,noexec") {
		t.Errorf("ExecTmp should not mount /tmp noexec: %s", joined)
	}
}

// TestExecTmpOnEveryEngine checks that opt-in ExecTmp allows running binaries
// from /tmp on both Docker and Podman while keeping /dev/shm noexec (ADR 0106).
func TestExecTmpOnEveryEngine(t *testing.T) {
	e := engine(t)
	script := `
probe() { if (eval "$2") >/dev/null 2>&1; then echo "$1=yes"; else echo "$1=no"; fi; }
probe exec-tmp 'cp /bin/busybox /tmp/busybox && chmod +x /tmp/busybox && /tmp/busybox true'
probe exec-dev-shm 'cp /bin/busybox /dev/shm/busybox && chmod +x /dev/shm/busybox && /dev/shm/busybox true'
`
	s := spec(t, "sh", "-c", script)
	s.TargetDir = ""
	s.ExecTmp = true
	s.TmpMiB = 32
	s.ShmMiB = 32
	r := run(t, e, s)
	if r.Status != Completed || r.ExitCode != 0 {
		t.Fatalf("status %s exit %d: %s", r.Status, r.ExitCode, r.Stderr)
	}
	for _, w := range []string{"exec-tmp=yes", "exec-dev-shm=no"} {
		if !strings.Contains(r.Stderr, w+"\n") {
			t.Errorf("want %s; container output:\n%s", w, r.Stderr)
		}
	}
}

func TestDetectEngineEnv(t *testing.T) {
	t.Setenv(EngineEnv, "lxc")
	// Only a missing engine is ErrNoEngine: a wrong setting or an engine
	// that does not answer (TestEngineCommandTimeout) is said as itself.
	if _, err := Detect(context.Background()); err == nil || !strings.Contains(err.Error(), "must be") || errors.Is(err, ErrNoEngine) {
		t.Errorf("Detect with %s=lxc: %v", EngineEnv, err)
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv(EngineEnv, "podman")
	if _, err := Detect(context.Background()); errors.Is(err, ErrNoEngine) || !strings.Contains(err.Error(), "SIEGEKIT_ENGINE=podman, but podman is not installed") {
		t.Errorf("Detect with no podman: %v", err)
	}
	t.Setenv(EngineEnv, "")
	if _, err := Detect(context.Background()); !errors.Is(err, ErrNoEngine) {
		t.Errorf("Detect with no engine: %v", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	// A "docker" on PATH that is really Podman is detected as Podman.
	fake := filepath.Join(dir, "docker")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\necho 'podman version 5.7.0'\n"), 0o755); err != nil { // #nosec G306 -- a test script that must be executable
		t.Fatal(err)
	}
	t.Setenv(EngineEnv, "docker")
	e, err := Detect(context.Background())
	if err != nil || e.Bin != fake || !e.Podman {
		t.Errorf("Detect = %+v, %v", e, err)
	}
}

func TestEgressSpec(t *testing.T) {
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := Spec{
		Image: testImage, Args: []string{"mod", "download"}, OutDir: t.TempDir(), Network: "egress",
		DataDir: t.TempDir(), DataMount: "/data/gomod", DataWritable: true, InputDir: t.TempDir(), Entrypoint: "go",
		CPUs: 1, MemoryMiB: 128, Timeout: time.Minute,
		Egress: Egress{CAFile: ca, Proxy: "http://proxy.example:3128"},
	}
	args, err := s.EngineArgs("n", 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--env HTTPS_PROXY=http://proxy.example:3128", "--env HTTP_PROXY=http://proxy.example:3128",
		"--env https_proxy=http://proxy.example:3128", "--env http_proxy=http://proxy.example:3128",
		"source=" + ca + ",target=" + CAMount + ",readonly", "--env SSL_CERT_FILE=" + CAMount,
		",target=" + InputMount + ",readonly", "--entrypoint go " + testImage + " mod download",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %s", want, joined)
		}
	}
	if strings.Contains(joined, "--network") {
		t.Errorf("egress uses the engine's default network: %s", joined)
	}
}

func TestAllowedHostsSpec(t *testing.T) {
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	prev := goos
	goos = "linux"
	t.Cleanup(func() { goos = prev })

	s := Spec{
		Image: testImage, Args: []string{"db", "update"}, OutDir: t.TempDir(), Network: "egress",
		DataDir: t.TempDir(), DataMount: "/data/grype", DataWritable: true,
		AllowedHosts: []string{"grype.anchore.io"},
		CPUs:         1, MemoryMiB: 128, Timeout: time.Minute,
		Egress: Egress{CAFile: ca, Proxy: "http://corp.example:3128"},
	}
	args, err := s.EngineArgs("n", 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--network none",
		"--env HTTP_PROXY=http://127.0.0.1:8080",
		"--env HTTPS_PROXY=http://127.0.0.1:8080",
		"--env http_proxy=http://127.0.0.1:8080",
		"--env https_proxy=http://127.0.0.1:8080",
		"--env NO_PROXY=",
		"--env no_proxy=",
		"source=" + ca + ",target=" + CAMount + ",readonly",
		"--env SSL_CERT_FILE=" + CAMount,
		"--env REQUESTS_CA_BUNDLE=" + CAMount,
		"--env CURL_CA_BUNDLE=" + CAMount,
		"--env NODE_EXTRA_CA_CERTS=" + CAMount,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("linux AllowedHosts missing %q in %s", want, joined)
		}
	}
	if strings.Contains(joined, "corp.example:3128") {
		t.Errorf("container env must not expose upstream proxy directly: %s", joined)
	}

	// On darwin, AllowedHosts also uses --network none behind the VM relay (ADR 0119).
	goos = "darwin"
	dargs, err := s.EngineArgs("n", 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	djoined := strings.Join(dargs, " ")
	for _, want := range []string{
		"--network none",
		"--env HTTP_PROXY=http://127.0.0.1:8080",
		"--env HTTPS_PROXY=http://127.0.0.1:8080",
		"--env NO_PROXY=",
		"--env SSL_CERT_FILE=" + CAMount,
	} {
		if !strings.Contains(djoined, want) {
			t.Errorf("darwin AllowedHosts missing %q in %s", want, djoined)
		}
	}
	if strings.Contains(djoined, "corp.example:3128") {
		t.Errorf("darwin AllowedHosts must not expose upstream proxy directly: %s", djoined)
	}
	goos = "linux"

	// Validation rejections.
	for name, mutate := range map[string]func(*Spec){
		"allowedHosts on none": func(x *Spec) { x.Network = "none"; x.DataWritable = false; x.Egress = Egress{} },
		"allowedHosts on target-only": func(x *Spec) {
			x.Network = "target-only"
			x.Relay = "siegekit-relay-0123456789abcdef"
			x.DataWritable = false
			x.Egress = Egress{}
		},
		"invalid host":   func(x *Spec) { x.AllowedHosts = []string{"*.anchore.io"} },
		"duplicate host": func(x *Spec) { x.AllowedHosts = []string{"grype.anchore.io", "grype.anchore.io"} },
		"too many hosts": func(x *Spec) {
			x.AllowedHosts = make([]string, 17)
			for i := range x.AllowedHosts {
				x.AllowedHosts[i] = string(rune('a'+i)) + ".example.com"
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := s
			bad.AllowedHosts = append([]string(nil), s.AllowedHosts...)
			mutate(&bad)
			if _, err := bad.EngineArgs("n", 1000, 1000); err == nil {
				t.Errorf("%s: expected rejection", name)
			}
		})
	}
}

func TestContainerUpdateAllowlist(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("update allowlist proxy runs on Linux and macOS only (ADR 0107, ADR 0119)")
	}
	e := engine(t)
	if runtime.GOOS == "darwin" {
		if ok, err := e.HasImage(context.Background(), RelayImage); err != nil {
			t.Fatal(err)
		} else if !ok {
			if err := e.Pull(context.Background(), RelayImage); err != nil {
				t.Fatal(err)
			}
		}
	}
	srv, _, caFile := makeTestTLSServer(t, "allowed.example", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "db-ok")
	}))
	prevLookup, prevDial := allowlistLookup, allowlistDial
	allowlistLookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	allowlistDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "93.184.216.34:443" {
			return nil, errors.New("unexpected addr: " + addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	t.Cleanup(func() { allowlistLookup, allowlistDial = prevLookup, prevDial })

	parent, err := MkdirTemp("", "sk-allowlist-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(parent) })
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	caBytes, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	caFile = filepath.Join(parent, "ca.pem")
	if err := os.WriteFile(caFile, caBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(parent, "out")
	dataDir := filepath.Join(parent, "data")
	if err := os.Mkdir(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Build a static Linux Go probe so the container exercises Go's real
	// HTTPS_PROXY + SSL_CERT_FILE + TLS SNI behavior (matching Trivy,
	// OSV-Scanner and Grype) inside a --network none container.
	probeSrc := `package main
import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)
func main() {
	if c, err := net.DialTimeout("tcp", "1.1.1.1:443", 2*time.Second); err == nil {
		_ = c.Close()
		fmt.Fprintln(os.Stderr, "DIRECT_NET_REACHABLE")
		os.Exit(11)
	}
	resp, err := http.Get("https://allowed.example/db")
	if err != nil {
		fmt.Fprintf(os.Stderr, "ALLOWED_FAILED: %v\n", err)
		os.Exit(12)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(b) != "db-ok" {
		fmt.Fprintf(os.Stderr, "ALLOWED_BAD: %d %q\n", resp.StatusCode, b)
		os.Exit(13)
	}
	if err := os.WriteFile("/data/db/ok.txt", b, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "WRITE_FAILED: %v\n", err)
		os.Exit(14)
	}
	if r, err := http.Get("https://blocked.example/db"); err == nil {
		_ = r.Body.Close()
		fmt.Fprintln(os.Stderr, "BLOCKED_HOST_REACHABLE")
		os.Exit(15)
	}
	if r, err := http.Get("http://allowed.example/db"); err == nil {
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			fmt.Fprintf(os.Stderr, "PLAIN_HTTP_STATUS: %d\n", r.StatusCode)
			os.Exit(16)
		}
	}
	// SNI mismatch probe: CONNECT allowed.example:443 then send SNI evil.example.
	c, err := net.DialTimeout("tcp", "127.0.0.1:8080", 3*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "RELAY_DIAL: %v\n", err)
		os.Exit(17)
	}
	defer c.Close()
	_, _ = io.WriteString(c, "CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n")
	if r, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect}); err != nil || r.StatusCode != 200 {
		fmt.Fprintf(os.Stderr, "CONNECT_SETUP: %v %v\n", r, err)
		os.Exit(18)
	}
	if err := tls.Client(c, &tls.Config{ServerName: "evil.example", InsecureSkipVerify: true}).Handshake(); err == nil {
		fmt.Fprintln(os.Stderr, "SNI_MISMATCH_REACHABLE")
		os.Exit(19)
	}
}
`
	probeDir := filepath.Join(parent, "probe")
	if err := os.Mkdir(probeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module probe\ngo 1.24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(probeSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	probeBin := filepath.Join(probeDir, "probe")
	build := exec.Command("go", "build", "-o", probeBin, ".")
	build.Dir = srcDir
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build probe: %v\n%s", err, out)
	}
	if err := os.Chmod(probeBin, 0o755); err != nil {
		t.Fatal(err)
	}
	s := Spec{
		Image: testImage, Entrypoint: "sh", Args: []string{"-c", "/siegekit/files/probe/probe"},
		OutDir: outDir, Network: "egress", Egress: Egress{CAFile: caFile},
		AllowedHosts: []string{"allowed.example"},
		Files:        []FileMount{{Host: probeDir, Mount: FilesMount + "/probe"}},
		DataDir:      dataDir, DataMount: "/data/db", DataWritable: true,
		CPUs: 1, MemoryMiB: 128, Timeout: 60 * time.Second,
	}
	res, err := e.Run(context.Background(), s)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Status != Completed || res.ExitCode != 0 {
		t.Fatalf("status=%s exit=%d stderr=%q", res.Status, res.ExitCode, res.Stderr)
	}
	if b, err := os.ReadFile(filepath.Join(dataDir, "ok.txt")); err != nil || string(b) != "db-ok" {
		t.Fatalf("downloaded file = %q (%v), want db-ok", b, err)
	}
	for _, want := range []string{"SiegeKit update egress proxy refused:", "CONNECT blocked.example:443", "GET http://allowed.example", "SNI evil.example"} {
		if !strings.Contains(res.Stderr, want) {
			t.Errorf("expected %q in stderr, got %q", want, res.Stderr)
		}
	}
}

func TestScratchSpec(t *testing.T) {
	s := spec(t, "scan")
	s.ScratchDir = t.TempDir()
	args, err := s.EngineArgs("n", 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "source="+s.ScratchDir+",target="+ScratchMount+" ") || strings.Contains(joined, ScratchMount+",readonly") {
		t.Errorf("scratch must be mounted read-write: %s", joined)
	}
}

func TestEgressRejections(t *testing.T) {
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(s *Spec){
		"proxy on a scan":      func(s *Spec) { s.Egress.Proxy = "http://p:1" },
		"CA file on a scan":    func(s *Spec) { s.Egress.CAFile = ca },
		"scratch with network": func(s *Spec) { s.TargetDir, s.Network, s.ScratchDir = "", "egress", s.OutDir },
		"entrypoint path":      func(s *Spec) { s.Entrypoint = "/bin/sh" },
		"entrypoint option":    func(s *Spec) { s.Entrypoint = "--privileged" },
		"input comma":          func(s *Spec) { s.InputDir = s.TargetDir + ",readonly=false" },
		"scratch not a dir":    func(s *Spec) { s.ScratchDir = filepath.Join(s.TargetDir, "app.txt") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s := spec(t, "true")
			s.DataDir, s.DataMount = t.TempDir(), "/data/gomod"
			mutate(&s)
			if s.Network == "egress" {
				s.DataWritable = true
			}
			if _, err := s.EngineArgs("n", 1000, 1000); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
	t.Run("egress CA file missing", func(t *testing.T) {
		s := Spec{Image: testImage, Args: []string{"x"}, OutDir: t.TempDir(), Network: "egress", DataDir: t.TempDir(), DataMount: "/data/x",
			DataWritable: true, CPUs: 1, MemoryMiB: 128, Timeout: time.Minute, Egress: Egress{CAFile: "/nonexistent/ca.pem"}}
		if _, err := s.EngineArgs("n", 1000, 1000); err == nil {
			t.Fatal("expected rejection")
		}
	})
}

func TestCheckProxy(t *testing.T) {
	for _, ok := range []string{"http://proxy:3128", "https://proxy.example.com:8443", "http://10.0.0.1:3128/", "http://host.docker.internal:3128", "http://[::1]:3128"} {
		if err := CheckProxy(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "proxy:3128", "socks5://p:1", "http://user:pw@p:1", "http://user@p:1", "http://p:1/path", "http://p:1?x=1", "http://p:1#f", "http://", "http://p:1\n"} {
		if err := CheckProxy(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if err := CheckProxy("http://user:secret@p:1"); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("the error must not repeat the password: %v", err)
	}
}

func TestCheckEnvGoProxy(t *testing.T) {
	for _, v := range []string{"off", GoProxy} {
		if err := CheckEnv(map[string]string{"GOPROXY": v, "GONOPROXY": "corp.example"}); err != nil {
			t.Errorf("GOPROXY=%s: %v", v, err)
		}
	}
	for _, env := range []map[string]string{
		{"GOPROXY": "https://evil.example"}, {"GOPROXY": GoProxy + ",direct"}, {"HTTPS_PROXY": "http://p:1"}, {"ALL_PROXY": "x"}, {"NO_PROXY": "x"},
	} {
		if err := CheckEnv(env); err == nil {
			t.Errorf("%v accepted", env)
		}
	}
}

func TestPullLimitHint(t *testing.T) {
	// Engine output seen on 2026-11-24 in the development sandbox.
	hub := `Error response from daemon: unknown: failed to resolve reference "docker.io/library/registry:2": unexpected status from HEAD request to https://registry-1.docker.io/v2/library/registry/manifests/2: 429 Too Many Requests`
	limited := func(img, out string) string {
		if _, final, limit := pullAnswer(img, out); limit && final {
			return pullLimitHint(img)
		}
		return ""
	}
	if h := limited("docker.io/aquasec/trivy@sha256:x", hub); !strings.Contains(h, "docker login") || !strings.Contains(h, "mirror.gcr.io") {
		t.Errorf("Docker Hub hint: %q", h)
	}
	if h := limited("docker.io/x/y@sha256:x", "toomanyrequests: You have reached your unauthenticated pull rate limit."); h == "" {
		t.Error("toomanyrequests not recognised")
	}
	if h := limited("ghcr.io/x/y@sha256:x", hub); h == "" || strings.Contains(h, "docker login") {
		t.Errorf("other registry: %q", h)
	}
	if h := limited("docker.io/x/y@sha256:x", "manifest unknown"); h != "" {
		t.Errorf("unrelated error: %q", h)
	}
	// Podman's retry warning for a 429 before a final EOF: the answer is
	// the EOF (second fresh review of PR #112).
	if h := limited("docker.io/x/y@sha256:x", "time=\"t\" level=warning msg=\"Failed, retrying in 1s ... (1/3). Error: toomanyrequests: m\"\nError: initializing source docker://h/x/y: pinging container registry h: Get \"https://h/v2/\": EOF"); h != "" {
		t.Errorf("warning taken as the answer: %q", h)
	}
}

// TestLastLineHidesURLQueries: no URL query reaches an engine error.
func TestLastLineHidesURLQueries(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`Get "https://h/b?se=1&sig=S": EOF`, `Get "https://h/b?(query not shown)": EOF`},
		{`Get http://h/b?sig=S: EOF`, `Get http://h/b?(query not shown) EOF`},
		{`Get HTTPS://h/b?sig=S`, `Get HTTPS://h/b?(query not shown)`},
		{`{"url":"https://h/b?sig=S#f"}`, `{"url":"https://h/b?(query not shown)"}`},
		{`Get "https://h/b?sig=` + strings.Repeat("S", 400) + `"`, `Get "https://h/b?(query not shown)"`},
	} {
		if got := lastLine(c.in, nil); got != c.want || strings.Contains(got, "sig=") {
			t.Errorf("lastLine(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// Engine output measured on 2026-12-02 (ADR 0081): Docker 29.9.3 and
// Podman 4.9.3 (development sandbox, amd64, rootful) pulling an absent
// digest, an absent repository and from a local registry that drops the
// connection or answers 500, 429, 401 or 403; the gosec EOF is from CI (gate
// run 46758733494) and the token timeout from gate run 46807226647.
var (
	pullTransient = []string{
		`Error response from daemon: failed to copy: httpReadSeeker: failed open: failed to do request: Get "https://ghcr.io/v2/securego/gosec/blobs/sha256:c012d78a862fe59ae6789c91f982ea68a882c9c44bbde97013914458dcdd9c4c": EOF`,
		`Error response from daemon: failed to resolve reference "docker.io/bkimminich/juice-shop@sha256:9bbaecc41791f00b002bc65931cc5ff355fbdb941fa72b06558c18dace43197b": failed to authorize: failed to fetch oauth token: Post "https://auth.docker.io/token": net/http: TLS handshake timeout`,
		`Error response from daemon: unknown: failed to resolve reference "127.0.0.1:5102/x/y@sha256:` + zeros + `": unexpected status from HEAD request to http://127.0.0.1:5102/v2/x/y/manifests/sha256:` + zeros + `: 500 Internal Server Error`,
		`Error: initializing source docker://127.0.0.1:5201/x/y@sha256:` + zeros + `: pinging container registry 127.0.0.1:5201: Get "http://127.0.0.1:5201/v2/": EOF`,
		`Error: initializing source docker://127.0.0.1:5202/x/y@sha256:` + zeros + `: pinging container registry 127.0.0.1:5202: received unexpected HTTP status: 500 Internal Server Error`,
		`Error response from daemon: failed to resolve reference "127.0.0.1:5101/x/y@sha256:` + zeros + `": failed to do request: Head "https://127.0.0.1:5101/v2/x/y/manifests/sha256:` + zeros + `": EOF`,
		// Docker's 403: only the registry's own message (here "m").
		`Error response from daemon: error from registry: m`,
		// A warning before the error does not decide it (fresh review of
		// PR #112: a root-owned config.json after "sudo docker login").
		"WARNING: Error loading config file: /home/u/.docker/config.json: open /home/u/.docker/config.json: permission denied\n" +
			`Error response from daemon: failed to copy: httpReadSeeker: failed open: failed to do request: Get "https://ghcr.io/v2/securego/gosec/blobs/sha256:c012d78a862fe59ae6789c91f982ea68a882c9c44bbde97013914458dcdd9c4c": EOF`,
	}
	pullFinalOut = []string{
		`Error response from daemon: failed to resolve reference "docker.io/library/alpine@sha256:` + zeros + `": docker.io/library/alpine@sha256:` + zeros + `: not found`,
		`Error response from daemon: pull access denied for gobbuwu-no-such-repo-x1/none, repository does not exist or may require 'docker login'`,
		`Error response from daemon: unknown: failed to resolve reference "127.0.0.1:5103/x/y@sha256:` + zeros + `": unexpected status from HEAD request to http://127.0.0.1:5103/v2/x/y/manifests/sha256:` + zeros + `: 429 Too Many Requests`,
		`Error response from daemon: unknown: failed to resolve reference "127.0.0.1:5104/x/y@sha256:` + zeros + `": unexpected status from HEAD request to http://127.0.0.1:5104/v2/x/y/manifests/sha256:` + zeros + `: 401 Unauthorized`,
		`Error: initializing source docker://alpine@sha256:` + zeros + `: reading manifest sha256:` + zeros + ` in docker.io/library/alpine: manifest unknown`,
		`Error: initializing source docker://gobbuwu-no-such-repo-x1/none@sha256:` + zeros + `: reading manifest sha256:` + zeros + ` in docker.io/gobbuwu-no-such-repo-x1/none: requested access to the resource is denied`,
		`Error: initializing source docker://127.0.0.1:5204/x/y@sha256:` + zeros + `: reading manifest sha256:` + zeros + ` in 127.0.0.1:5204/x/y: unauthorized: m`,
		`Error: initializing source docker://127.0.0.1:5312/x/y@sha256:` + zeros + `: pinging container registry 127.0.0.1:5312: denied: m`,
		// Podman's own retry warning for a 429; its final error line was
		// not seen (Podman 4.9 kept retrying for over 200 s).
		`time="2026-12-02T06:29:36Z" level=warning msg="Failed, retrying in 1s ... (1/3). Error: initializing source docker://127.0.0.1:5203/x/y@sha256:` + zeros + `: pinging container registry 127.0.0.1:5203: toomanyrequests: m"`,
		// Not measured: a full disk ends the pull with the system's error,
		// whose text is this.
		"write /var/lib/docker/tmp/x: " + syscall.ENOSPC.Error(),
	}
)

const zeros = "0000000000000000000000000000000000000000000000000000000000000000"

func TestPullFinal(t *testing.T) {
	img := "docker.io/library/alpine@sha256:" + zeros
	pullFinal := func(img, o string) bool {
		_, final, _ := pullAnswer(img, o)
		return final
	}
	for _, o := range pullTransient {
		if pullFinal(img, o) {
			t.Errorf("transient taken as final: %s", o)
		}
	}
	for _, o := range pullFinalOut {
		if !pullFinal(img, o) || !pullFinal(img, strings.ToUpper(o)) {
			t.Errorf("final taken as transient: %s", o)
		}
	}
	// A repository named like a final word does not make a transient
	// error final.
	named := "ghcr.io/x/denied-not-found@sha256:" + zeros
	if pullFinal(named, `Error response from daemon: Get "https://ghcr.io/v2/x/denied-not-found/blobs/sha256:`+zeros+`": EOF`) {
		t.Error("the image's own name matched")
	}
}

// TestPullHidesSignedURL: a blob download's signed URL in the engine's
// error is shown without its query (seen 2026-12-02, GHCR blob redirect).
func TestPullHidesSignedURL(t *testing.T) {
	out := `Error response from daemon: failed to copy: httpReadSeeker: failed open: failed to do request: Get "https://pkg-containers.githubusercontent.com/ghcrblobs17/blobs/sha256:1a0b?se=2026-12-02T07%3A50%3A00Z&sig=SECRETSIG%3D&ske=2026-12-02": EOF`
	e, _ := fakePuller(t, out, out, out, out)
	err := e.Pull(context.Background(), testImage)
	if err == nil || strings.Contains(err.Error(), "SECRETSIG") || strings.Contains(err.Error(), "se=") ||
		!strings.Contains(err.Error(), `https://pkg-containers.githubusercontent.com/ghcrblobs17/blobs/sha256:1a0b?(query not shown)": EOF (attempt 4 of 4)`) {
		t.Errorf("err %v", err)
	}
}

// fakePuller is an engine whose pulls print the given answers in turn and
// fail, except an empty answer, which succeeds. It counts its calls.
// fakePuller is a fake engine whose pull number N prints answers[N-1] on
// stderr and fails, or succeeds when that answer is empty or past the end.
func fakePuller(t *testing.T, answers ...string) (*Engine, func() int) {
	t.Helper()
	dir := t.TempDir()
	steps := make([]string, 0, len(answers)+1)
	for i, a := range answers {
		f := filepath.Join(dir, fmt.Sprint(i+1))
		if err := os.WriteFile(f, []byte(a), 0o600); err != nil {
			t.Fatal(err)
		}
		steps = append(steps, "[ -s "+f+" ] || exit 0\ncat "+f+" >&2\nexit 1")
	}
	return scriptEngine(t, append(steps, "exit 0")...)
}

// scriptEngine is a fake engine whose pull number N runs the shell steps
// steps[N-1], the last repeated, with ADR 0081's waits cut to 1 ms; calls
// counts its pulls. Uses O_APPEND rather than O_TRUNC so a killed child race
// on shell redirection never truncates the pull counter back to 1.
func scriptEngine(t *testing.T, steps ...string) (*Engine, func() int) {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\nprintf 'x\\n' >> " + dir + "/n\nn=$(wc -l < " + dir + "/n)\n"
	for i, s := range steps {
		script += fmt.Sprintf("if [ \"$n\" -eq %d ] || [ \"$n\" -gt %d -a %d -eq %d ]; then\n%s\nfi\n", i+1, len(steps), i+1, len(steps), s)
	}
	bin := filepath.Join(dir, "engine")
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	old := pullWaits
	pullWaits = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	t.Cleanup(func() { pullWaits = old })
	return &Engine{Bin: bin}, func() int {
		b, _ := os.ReadFile(filepath.Join(dir, "n"))
		return strings.Count(string(b), "x")
	}
}

func TestPullRetries(t *testing.T) {
	eof := pullTransient[0]
	for _, c := range []struct {
		name    string
		answers []string
		calls   int
		want    string // "" for success
	}{
		{"once", []string{eof, ""}, 2, ""},
		{"three times", []string{eof, pullTransient[1], pullTransient[4], ""}, 4, ""},
		{"always", []string{eof, eof, eof, eof, ""}, 4, "EOF (attempt 4 of 4)"},
		{"not found", []string{pullFinalOut[0], ""}, 1, ": not found"},
		{"rate limit", []string{pullFinalOut[2], ""}, 1, "docker login"},
		{"final after transient", []string{eof, pullFinalOut[4], ""}, 2, "manifest unknown (attempt 2 of 4)"},
		{"no output", []string{"\n", ""}, 2, ""},
		{"limit warning then EOF", []string{"level=warning msg=\"Failed, retrying in 1s ... toomanyrequests: m\"\n" + pullTransient[3], pullTransient[3], pullTransient[3], pullTransient[3]}, 4, `5201/v2/": EOF (attempt 4 of 4)`},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, calls := fakePuller(t, c.answers...)
			err := e.Pull(context.Background(), testImage)
			if n := calls(); n != c.calls {
				t.Errorf("%d pulls, want %d", n, c.calls)
			}
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Errorf("err %v, want %q", err, c.want)
			}
			if err != nil && strings.Contains(err.Error(), "limits downloads") != strings.Contains(c.want, "docker login") {
				t.Errorf("pull-limit hint wrong: %v", err)
			}
		})
	}
}

// TestPullStops: a pull the person stopped, during a wait, before it
// starts or during a pull, ends at once and is not repeated.
func TestPullStops(t *testing.T) {
	e, calls := fakePuller(t, pullTransient[0], "")
	pullWaits = []time.Duration{time.Hour}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	if err := e.Pull(ctx, testImage); !errors.Is(err, context.Canceled) {
		t.Errorf("err %v", err)
	}
	if took := time.Since(start); took > 5*time.Second || calls() != 1 {
		t.Errorf("took %s, %d pulls", took, calls())
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if err := e.Pull(ctx, testImage); !errors.Is(err, context.Canceled) || calls() != 1 {
		t.Errorf("err %v, %d more pulls", err, calls()-1)
	}
	// During a pull: the engine is stopped and not started again.
	dir := t.TempDir()
	bin := filepath.Join(dir, "engine")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho x >> "+dir+"/calls\nexec sleep 60\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)
	start = time.Now()
	if err := (&Engine{Bin: bin}).Pull(ctx, testImage); !errors.Is(err, context.Canceled) {
		t.Errorf("err %v", err)
	}
	n, _ := os.ReadFile(filepath.Join(dir, "calls"))
	if took := time.Since(start); took > 10*time.Second || strings.Count(string(n), "x") != 1 {
		t.Errorf("took %s, %d pulls", took, strings.Count(string(n), "x"))
	}
}

// TestEngineCommandsShareEnv: every engine command is built by
// Engine.command, so all get
// minimalEnv. When "rm" and "ps" alone saw the caller's XDG_DATA_HOME,
// rootless Podman looked for a timed-out container in another store and
// it kept running (measurement run 45347080293).
func TestEngineCommandsShareEnv(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "sandbox.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name == "command" {
			continue
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if x, ok := sel.X.(*ast.Ident); ok && x.Name == "exec" && strings.HasPrefix(sel.Sel.Name, "Command") {
					t.Errorf("%s: %s builds an engine command itself; use Engine.command", fset.Position(sel.Pos()), fn.Name.Name)
				}
			}
			return true
		})
	}
	for _, k := range []string{"XDG_DATA_HOME", "XDG_CONFIG_HOME", "CONTAINERS_REGISTRIES_CONF"} {
		t.Setenv(k, "/x")
		if !slices.Contains(minimalEnv(), k+"=/x") {
			t.Errorf("%s is not passed to the engine", k)
		}
	}
	t.Setenv("GITHUB_TOKEN", "secret")
	if slices.ContainsFunc(minimalEnv(), func(v string) bool { return strings.HasPrefix(v, "GITHUB_TOKEN=") }) {
		t.Error("the engine got an unrelated variable")
	}
}

// TestEngineCommandTimeout checks that an engine that stops answering ends
// a metadata command at MetaLimit with a typed timeout, even when a child
// it started still holds its output, and that the scan's own cancel is not
// reported as the engine's timeout (error-handling audit 2026-11-29, ADR
// 0076).
func TestEngineCommandTimeout(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "engine")
	// The child sleep keeps stdout and stderr open after the shell is killed.
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nsleep 60\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	old := MetaLimit
	MetaLimit = 200 * time.Millisecond
	t.Cleanup(func() { MetaLimit = old })
	e := &Engine{Bin: bin}
	img := "docker.io/library/alpine@sha256:" + strings.Repeat("a", 64)
	start := time.Now()
	_, err := e.HasImage(context.Background(), img)
	if took := time.Since(start); took > MetaLimit+waitDelay+2*time.Second {
		t.Errorf("took %s", took)
	}
	if !errors.Is(err, errkind.ErrTimeout) || !strings.Contains(err.Error(), "the engine did not answer within 200ms") {
		t.Errorf("err %v, want the engine's timeout", err)
	}

	// Commands bounded together by MetaLimit are typed too (fresh review,
	// PR #102: Describe and forceRemove said "context deadline exceeded").
	if _, err := e.Describe(context.Background()); !errors.Is(err, errkind.ErrTimeout) {
		t.Errorf("Describe: err %v, want the engine's timeout", err)
	}
	if err := e.forceRemove("siegekit-" + strings.Repeat("a", 16)); !errors.Is(err, errkind.ErrTimeout) {
		t.Errorf("forceRemove: err %v, want the engine's timeout", err)
	}
	// Detecting Podman is bounded too, and its failure is said (fresh
	// review round 3, PR #102: no WaitDelay, and a failure read as Docker).
	start = time.Now()
	if _, err := e.isPodman(context.Background()); !errors.Is(err, errkind.ErrTimeout) || time.Since(start) > MetaLimit+waitDelay+2*time.Second {
		t.Errorf("isPodman: err %v after %s, want the engine's timeout", err, time.Since(start))
	}
	t.Setenv("PATH", filepath.Dir(bin)+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv(EngineEnv, "")
	if err := os.Rename(bin, filepath.Join(filepath.Dir(bin), "podman")); err != nil {
		t.Fatal(err)
	}
	if _, err := Detect(context.Background()); !errors.Is(err, errkind.ErrTimeout) || errors.Is(err, ErrNoEngine) {
		t.Errorf("Detect: err %v, want the engine's timeout", err)
	}
	// An interrupt ends detection at once, not at the limit (owner review
	// of PR #102: a signal to SiegeKit alone waited 27 s).
	MetaLimit = time.Minute
	ictx, interrupt := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, interrupt)
	start = time.Now()
	if _, err := Detect(ictx); err == nil || errors.Is(err, errkind.ErrTimeout) || time.Since(start) > waitDelay+2*time.Second {
		t.Errorf("Detect interrupted: err %v after %s, want an error before the limit", err, time.Since(start))
	}
	MetaLimit = 200 * time.Millisecond
	if err := os.Rename(filepath.Join(filepath.Dir(bin), "podman"), bin); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	MetaLimit = time.Minute
	if _, err := e.HasImage(ctx, img); err == nil || errors.Is(err, errkind.ErrTimeout) {
		t.Errorf("caller's deadline: err %v, want an error that is not the engine's timeout", err)
	}
}

// TestLeftKeepsEveryFailedRemoval checks that the engine keeps every
// container it could not remove (forceRemove, the only "rm" it sends), for
// the command to say at its one exit, and nothing it removed (fresh review
// round 4, PR #102; ADR 0076 item 7).
func TestLeftKeepsEveryFailedRemoval(t *testing.T) {
	dir := t.TempDir()
	listed := filepath.Join(dir, "listed")
	bin := filepath.Join(dir, "engine")
	// "ps" lists the container while the file listed exists.
	script := "#!/bin/sh\nif [ \"$1\" = ps ] && [ -e " + listed + " ]; then\n  for a in \"$@\"; do case \"$a\" in name=*) printf '/%s\\n' \"${a#name=}\";; esac; done\nfi\nexit 0\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if RelayStartLimit != 60*time.Second {
		t.Fatalf("RelayStartLimit = %s, want 60s", RelayStartLimit)
	}
	oldMeta, oldRelay := MetaLimit, RelayStartLimit
	MetaLimit, RelayStartLimit = 300*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { MetaLimit, RelayStartLimit = oldMeta, oldRelay })
	e := &Engine{Bin: bin}
	if err := e.forceRemove("siegekit-" + strings.Repeat("a", 16)); err != nil || e.Left() != nil {
		t.Fatalf("removed: err %v, left %v", err, e.Left())
	}
	if err := os.WriteFile(listed, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	relay := "siegekit-relay-" + strings.Repeat("b", 16)
	errTool := e.forceRemove("siegekit-" + strings.Repeat("c", 16))
	errRelay := e.StopRelay(relay)
	left := e.Left()
	if errTool == nil || errRelay == nil || !errors.Is(left, errTool) || !errors.Is(left, errRelay) || !strings.Contains(left.Error(), relay) {
		t.Errorf("tool %v, relay %v, left %v", errTool, errRelay, left)
	}

	// On darwin, StopRelay must not wrap a failing forceRemove with nil volume error.
	oldGOOS := goos
	goos = "darwin"
	defer func() { goos = oldGOOS }()
	eDarwin := &Engine{Bin: bin}
	relayDarwin := "siegekit-relay-" + strings.Repeat("d", 16)
	errRelayDarwin := eDarwin.StopRelay(relayDarwin)
	if !errors.Is(eDarwin.Left(), errRelayDarwin) {
		t.Errorf("darwin StopRelay left %v does not wrap %v", eDarwin.Left(), errRelayDarwin)
	}

	// forceRemove is the only place that removes a container, so Left
	// sees every failed removal.
	src, err := os.ReadFile("sandbox.go")
	if err != nil {
		t.Fatal(err)
	}
	f, err := parser.ParseFile(token.NewFileSet(), "sandbox.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Name.Name == "forceRemove" {
			continue
		}
		ast.Inspect(fd, func(n ast.Node) bool {
			if l, ok := n.(*ast.BasicLit); ok && l.Kind == token.STRING && l.Value == `"rm"` {
				t.Errorf("%s sends rm; only forceRemove may, so Left keeps its failure", fd.Name.Name)
			}
			return true
		})
	}
}

// TestRelayHalfStartRemoved checks that a relay start the engine does not
// answer is ended at its limit, that the container it may have created is
// removed with a limit of its own (so the two add up to at most two
// limits, ADR 0076 item 2), and that a removal that fails is kept for the
// command to say. The owner's review of PR #102 asked for a test of what
// the ADR had from the code.
func TestRelayHalfStartRemoved(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the relay runs only on Linux")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "engine")
	// The child sleep keeps the output open after the shell is killed.
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho \"$1\" >> "+dir+"/calls\nsleep 60\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	static := filepath.Join(dir, "siegekit")
	build := exec.Command("go", "build", "-o", static, "../../cmd/siegekit")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	if RelayStartLimit != 60*time.Second {
		t.Fatalf("RelayStartLimit = %s, want 60s", RelayStartLimit)
	}
	oldMeta, oldRelay := MetaLimit, RelayStartLimit
	MetaLimit, RelayStartLimit = 300*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { MetaLimit, RelayStartLimit = oldMeta, oldRelay })
	e := &Engine{Bin: bin}
	rdir := filepath.Join(dir, "relay")
	if err := os.Mkdir(rdir, 0o711); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err := e.StartRelay(context.Background(), rdir, static)
	if took := time.Since(start); took > 2*(MetaLimit+waitDelay)+2*time.Second {
		t.Errorf("took %s, want at most two limits", took)
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	if got := strings.Fields(string(calls)); !slices.Equal(got, []string{"run", "rm"}) {
		t.Errorf("engine calls %q, want run then rm", got)
	}
	if !errors.Is(err, errkind.ErrTimeout) || !strings.Contains(err.Error(), "start relay") || !strings.Contains(err.Error(), "could not remove container siegekit-relay-") {
		t.Errorf("err %v", err)
	}
	if left := e.Left(); left == nil || !strings.Contains(left.Error(), "siegekit-relay-") {
		t.Errorf("left %v, want the relay", left)
	}
}

func TestTailBufferConcurrent(t *testing.T) {
	var tb tailBuffer
	var wg sync.WaitGroup
	chunk := strings.Repeat("a", 1024)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				_, _ = tb.Write([]byte(chunk))
				_ = tb.String()
			}
		}()
	}
	wg.Wait()
	if n := len(tb.String()); n != tailMax {
		t.Fatalf("len = %d, want %d", n, tailMax)
	}
}

func TestEngineHungBreakerState(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "engine")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexec sleep 60\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	old := MetaLimit
	t.Cleanup(func() { MetaLimit = old })

	e := &Engine{Bin: bin}
	img := "docker.io/library/alpine@sha256:" + strings.Repeat("a", 64)
	if got := e.Hung(); got != "" {
		t.Fatalf("fresh engine Hung() = %q, want empty", got)
	}
	// Caller's own deadline or cancel must not trip the engine breaker.
	MetaLimit = time.Minute
	cctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := e.HasImage(cctx, img); err == nil {
		t.Fatal("expected caller deadline error")
	}
	if got := e.Hung(); got != "" {
		t.Fatalf("caller deadline tripped Hung() = %q", got)
	}

	// MetaLimit engine timeout trips Hung().
	MetaLimit = 200 * time.Millisecond
	if _, err := e.HasImage(context.Background(), img); !errors.Is(err, errkind.ErrTimeout) {
		t.Fatalf("HasImage err = %v, want ErrTimeout", err)
	}
	if got := e.Hung(); !strings.Contains(got, "the engine did not answer within 200ms") {
		t.Fatalf("Hung() = %q, want engine timeout message", got)
	}
}

func TestListedMatchesLeadingSlashDockerAndPodman(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "engine")
	outFile := filepath.Join(dir, "ps-out")
	script := "#!/bin/sh\ncat " + outFile + "\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	e := &Engine{Bin: bin}
	for _, tc := range []struct {
		name, psOut string
		want        bool
	}{
		{"docker leading slash", "/siegekit-abc\n", true},
		{"podman no slash", "siegekit-abc\n", true},
		{"prefix superstring does not match", "/siegekit-abcdef\n", false},
		{"empty output", "\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(outFile, []byte(tc.psOut), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := e.listed(context.Background(), "siegekit-abc")
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("listed = %v, want %v (psOut=%q)", got, tc.want, tc.psOut)
			}
		})
	}
}

func TestCheckImageRef(t *testing.T) {
	for _, valid := range []string{
		"alpine:3.18",
		"localhost:5000/my-app:v1.2.3",
		testImage,
		"1234567890abcdef",
	} {
		if err := CheckImageRef(valid); err != nil {
			t.Errorf("CheckImageRef(%q) = %v, want nil", valid, err)
		}
	}
	for _, bad := range []string{
		"",
		"-o=/etc/passwd",
		"--help",
		"alpine 3.18",
		"alpine:3.18\n-bad",
		strings.Repeat("a", 257),
		"/leading/slash",
	} {
		if err := CheckImageRef(bad); err == nil {
			t.Errorf("CheckImageRef(%q) = nil, want error", bad)
		}
	}
}

func TestSaveImagePrivateParent(t *testing.T) {
	outer := t.TempDir()
	if err := os.Chmod(outer, 0o755); err != nil {
		t.Fatal(err)
	}
	saveDir, err := MkdirTemp(outer, "siegekit-imgsave-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(saveDir) })

	bin := filepath.Join(t.TempDir(), "engine")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nprintf 'tarbytes'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	e := &Engine{Bin: bin}
	dst := filepath.Join(saveDir, "target.tar")
	if err := e.SaveImage(context.Background(), "alpine:3.18", dst); err != nil {
		t.Fatalf("SaveImage into 0700 dir inside 0755 outer failed: %v", err)
	}
	st, err := os.Stat(dst)
	if err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("saved tar stat=%v err=%v", st, err)
	}

	if err := e.SaveImage(context.Background(), "alpine:3.18", filepath.Join(outer, "bad.tar")); err == nil {
		t.Error("SaveImage into 0755 parent succeeded, want error")
	}
}
