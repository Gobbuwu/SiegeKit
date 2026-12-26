package sandbox

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/waiter"
)

// The waiter's counters decide whether a run was cut short (ADR 0067). The
// cases are the ones measured for the design: a child killed for memory
// while the tool exits 0, and processes refused in the last moment.

func TestContainerWaiterCounters(t *testing.T) {
	e := engine(t)
	s := spec(t, "sh", "-c", "echo out > /out/r.txt; sleep 1")
	r := run(t, e, s)
	if r.Status != Completed || r.ExitCode != 0 || r.Stop != "" {
		t.Fatalf("status %s exit %d stop %q: %s", r.Status, r.ExitCode, r.Stop, r.Stderr)
	}
	u := r.Usage
	if u == nil || u.Samples == 0 || u.MemoryPeak <= 0 || u.ProcessesPeak <= 0 || len(u.Errors) > 0 {
		t.Fatalf("usage %+v", u)
	}
	if u.Cgroup != "v1" && u.Cgroup != "v2" {
		t.Errorf("cgroup %q", u.Cgroup)
	}
	t.Logf("usage: %+v", *u)
	if _, err := os.Lstat(filepath.Join(s.OutDir, StatusFile)); err == nil {
		t.Error("status file left in the output directory")
	}
	if b, err := os.ReadFile(filepath.Join(s.OutDir, "r.txt")); err != nil || string(b) != "out\n" {
		t.Errorf("tool output: %q %v", b, err)
	}
}

func TestContainerMemoryKillIsAStop(t *testing.T) {
	e := engine(t)
	// The child is killed; the tool goes on and exits 0, as the tools
	// measured for ADR 0067 did.
	s := spec(t, "sh", "-c", "echo partial > /out/r.txt; head -c 300m /dev/zero | tail > /dev/null; exit 0")
	s.MemoryMiB = 64
	s.TmpMiB = 16
	r := run(t, e, s)
	t.Logf("status %s exit %d stop %q usage %+v", r.Status, r.ExitCode, r.Stop, r.Usage)
	// Counters, or exit 137 when the waiter itself was killed (ADR 0067).
	switch r.Stop {
	case StopMemoryKill:
		if r.Usage == nil || r.Usage.MemoryKills < 1 {
			t.Fatalf("usage %+v", r.Usage)
		}
	case StopKilled:
		if r.ExitCode != 137 {
			t.Fatalf("killed with exit %d", r.ExitCode)
		}
	default:
		t.Fatalf("stop %q, want memory-kill or killed: %s", r.Stop, r.Stderr)
	}
	if r.Status != Failed || !strings.HasSuffix(strings.TrimSpace(r.Stderr), r.StopReason) {
		t.Errorf("status %s; the last line must be the reason: %q", r.Status, r.Stderr)
	}
	if b, err := os.ReadFile(filepath.Join(s.OutDir, "r.txt")); err != nil || string(b) != "partial\n" {
		t.Errorf("output written before the stop must be kept: %q %v", b, err)
	}
}

func TestContainerProcessLimitIsAStop(t *testing.T) {
	e := engine(t)
	s := spec(t, "sh", "-c", `for i in $(seq 1 40); do sleep 30 & done 2>/dev/null; exit 0`)
	s.PidsLimit = 20
	r := run(t, e, s)
	if r.Stop != StopProcessLimit || r.Status != Failed || r.Usage == nil || r.Usage.ProcessesRefused < 1 {
		t.Fatalf("status %s stop %q usage %+v: %s", r.Status, r.Stop, r.Usage, r.Stderr)
	}
	if !strings.Contains(r.StopReason, "limit of 20 processes") {
		t.Errorf("reason %q", r.StopReason)
	}
}

func TestContainerToolCannotReplaceCounters(t *testing.T) {
	e := engine(t)
	// The waiter creates the status file before the tool starts and
	// writes it after the tool exits, so a tool's own contents are replaced.
	s := spec(t, "sh", "-c", `echo '{"version":1,"exit":0,"memoryKills":0,"processesRefused":0,"memoryPeak":12345,"processesPeak":1,"samples":1}' > /out/`+StatusFile+`; sleep 1`)
	r := run(t, e, s)
	if r.Status != Completed || r.Stop != "" || r.Usage == nil || r.Usage.MemoryPeak == 12345 {
		t.Fatalf("status %s stop %q usage %+v: %s", r.Status, r.Stop, r.Usage, r.Stderr)
	}
}

func TestContainerSpecEntrypointUnderWaiter(t *testing.T) {
	e := engine(t)
	s := spec(t, "-c", "echo via-entrypoint $0")
	s.Entrypoint = "sh"
	r := run(t, e, s)
	if r.Status != Completed || r.Stop != "" || !strings.Contains(r.Stderr, "via-entrypoint sh") {
		t.Fatalf("status %s stop %q: %s", r.Status, r.Stop, r.Stderr)
	}
}

func TestWithWaiter(t *testing.T) {
	s := spec(t, "-x", "y")
	s.Entrypoint = "go"
	args, err := s.EngineArgs("n", 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	got, err := withWaiter(args, s, []string{"/bin/tool", "sub"}, dir, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(strings.Join(got, " "), "--entrypoint"); n != 1 {
		t.Fatalf("%d --entrypoint flags: %q", n, got)
	}
	i := slices.Index(got, s.Image)
	want := []string{s.Image, OutMount + "/" + StatusFile, "/bin/tool", "sub", "-x", "y"}
	if i < 0 || !slices.Equal(got[i:], want) {
		t.Fatalf("after the image: %q, want %q", got[i:], want)
	}
	if !slices.Contains(got[:i], "type=bind,source="+dir+",target="+WaiterMount+",readonly") || got[i-1] != WaiterMount+"/"+waiterFile || got[i-2] != "--entrypoint" {
		t.Fatalf("waiter mount or entrypoint missing: %q", got[:i])
	}
	// Engine options other than the entrypoint are kept in order.
	var before []string
	for j := 0; j < len(args)-len(s.Args)-1; j++ {
		if args[j] == "--entrypoint" {
			j++
			continue
		}
		before = append(before, args[j])
	}
	if !slices.Equal(got[:len(before)], before) {
		t.Fatalf("options changed:\n%q\n%q", got[:len(before)], before)
	}
	if _, err := withWaiter(args, s, nil, "relative", "", ""); err == nil {
		t.Error("want a refusal of a relative waiter directory")
	}
	// A writable plugin data update (no custom entrypoint) passes --open-data
	// so the waiter opens subdirectories created by the tool inside the userns.
	u := spec(t, "update")
	u.TargetDir, u.Network = "", "egress"
	u.DataDir, u.DataMount, u.DataWritable = t.TempDir(), "/data/osv", true
	uargs, err := u.EngineArgs("n", 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	ugot, err := withWaiter(uargs, u, []string{"/osv-scanner"}, dir, "", "")
	if err != nil {
		t.Fatal(err)
	}
	ui := slices.Index(ugot, u.Image)
	uwant := []string{u.Image, "--open-data=/data/osv", OutMount + "/" + StatusFile, "/osv-scanner", "update"}
	if ui < 0 || !slices.Equal(ugot[ui:], uwant) {
		t.Fatalf("update after image: %q, want %q", ugot[ui:], uwant)
	}
	// With relayDir set (restricted data update on Linux), withWaiter mounts
	// relayDir read-only at /run/siegekit and passes --relay before --open-data.
	rdir := t.TempDir()
	rgot, err := withWaiter(uargs, u, []string{"/osv-scanner"}, dir, rdir, "")
	if err != nil {
		t.Fatal(err)
	}
	ri := slices.Index(rgot, u.Image)
	rwant := []string{u.Image, "--relay=127.0.0.1:8080," + relayMount + "/" + RelaySocket, "--open-data=/data/osv", OutMount + "/" + StatusFile, "/osv-scanner", "update"}
	if ri < 0 || !slices.Equal(rgot[ri:], rwant) {
		t.Fatalf("update with relay after image: %q, want %q", rgot[ri:], rwant)
	}
	if !slices.Contains(rgot[:ri], "type=bind,source="+rdir+",target="+relayMount+",readonly") {
		t.Fatalf("relay mount missing: %q", rgot[:ri])
	}
	if _, err := withWaiter(uargs, u, []string{"/osv-scanner"}, dir, "relative", ""); err == nil {
		t.Error("want a refusal of a relative relay directory")
	}
	// With relayVol set (darwin target-only or AllowedHosts), withWaiter mounts
	// the named volume read-only at /siegekit/relay and passes --relay to egress.sock.
	const testVol = "siegekit-relay-0123456789abcdef-vol"
	vgot, err := withWaiter(uargs, u, []string{"/osv-scanner"}, dir, "", testVol)
	if err != nil {
		t.Fatal(err)
	}
	vi := slices.Index(vgot, u.Image)
	vwant := []string{u.Image, "--relay=127.0.0.1:8080," + darwinRelayVolMount + "/" + darwinRelaySock, "--open-data=/data/osv", OutMount + "/" + StatusFile, "/osv-scanner", "update"}
	if vi < 0 || !slices.Equal(vgot[vi:], vwant) {
		t.Fatalf("darwin relay volume after image: %q, want %q", vgot[vi:], vwant)
	}
	if !slices.Contains(vgot[:vi], "type=volume,source="+testVol+",target="+darwinRelayVolMount+",readonly") {
		t.Fatalf("darwin relay volume mount missing: %q", vgot[:vi])
	}
	if _, err := withWaiter(uargs, u, []string{"/osv-scanner"}, dir, "", "bad-vol,readonly=false"); err == nil {
		t.Error("want a refusal of a malformed relay volume name")
	}
	// Custom entrypoint (e.g. go mod download) does not pass --open-data.
	u.Entrypoint = "go"
	uargs2, err := u.EngineArgs("n", 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	ugot2, err := withWaiter(uargs2, u, []string{"go"}, dir, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(ugot2, "--open-data=/data/osv") {
		t.Fatalf("custom entrypoint must not pass --open-data: %q", ugot2)
	}
	// OpenDataOnly runs only the waiter's openDataTree pass with no tool binary.
	o := spec(t)
	o.Args, o.TargetDir, o.Network = nil, "", "none"
	o.DataDir, o.DataMount, o.DataWritable, o.OpenDataOnly = t.TempDir(), "/data/osv", true, true
	oargs, err := o.EngineArgs("n", 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	ogot, err := withWaiter(oargs, o, nil, dir, "", "")
	if err != nil {
		t.Fatal(err)
	}
	oi := slices.Index(ogot, o.Image)
	owant := []string{o.Image, "--open-data-only=/data/osv", OutMount + "/" + StatusFile}
	if oi < 0 || !slices.Equal(ogot[oi:], owant) {
		t.Fatalf("open-data-only after image: %q, want %q", ogot[oi:], owant)
	}
}

func TestOpenDataOnlyValidation(t *testing.T) {
	base := func(t *testing.T) Spec {
		t.Helper()
		s := spec(t)
		s.Args, s.TargetDir, s.Network = nil, "", "none"
		s.DataDir, s.DataMount, s.DataWritable, s.OpenDataOnly = t.TempDir(), "/data/osv", true, true
		return s
	}
	valid := base(t)
	if _, err := valid.EngineArgs("n", 1000, 1000); err != nil {
		t.Fatalf("valid OpenDataOnly rejected: %v", err)
	}
	for name, mutate := range map[string]func(*Spec){
		"non-empty args": func(s *Spec) { s.Args = []string{"sh"} },
		"network egress": func(s *Spec) { s.Network = "egress" },
		"target mounted": func(s *Spec) { s.TargetDir = t.TempDir() },
		"data read-only": func(s *Spec) { s.DataWritable = false },
		"empty data dir": func(s *Spec) { s.DataDir, s.DataMount = "", "" },
		"custom entry":   func(s *Spec) { s.Entrypoint = "sh" },
	} {
		t.Run(name, func(t *testing.T) {
			s := base(t)
			mutate(&s)
			if _, err := s.EngineArgs("n", 1000, 1000); err == nil {
				t.Errorf("%s: accepted invalid OpenDataOnly spec", name)
			}
		})
	}
}

func TestApplyWaiterStatusOpenDataError(t *testing.T) {
	s := spec(t, "update")
	res := &Result{Status: Completed, ExitCode: 0}
	applyWaiterStatus(res, s, &waiter.Status{
		Version:       waiter.StatusVersion,
		Exit:          0,
		OpenDataError: "chmod osv-scalibr: permission denied",
	}, nil)
	if res.Status != Failed || res.ExitCode != 1 || res.Stop != "" {
		t.Fatalf("got status=%s exit=%d stop=%q, want failed/1/empty", res.Status, res.ExitCode, res.Stop)
	}
	if !strings.Contains(res.Stderr, "open data directory: chmod osv-scalibr: permission denied") {
		t.Errorf("stderr = %q", res.Stderr)
	}

	// When a stop and OpenDataError both occur, StopReason stays the last line.
	res2 := &Result{Status: Completed, ExitCode: 0}
	applyWaiterStatus(res2, s, &waiter.Status{
		Version:       waiter.StatusVersion,
		Exit:          0,
		MemoryKills:   1,
		OpenDataError: "chmod osv-scalibr: permission denied",
	}, nil)
	if res2.Status != Failed || res2.Stop != StopMemoryKill {
		t.Fatalf("got status=%s stop=%q, want failed/memory-kill", res2.Status, res2.Stop)
	}
	if !strings.Contains(res2.Stderr, "open data directory: chmod osv-scalibr: permission denied") {
		t.Errorf("stderr missing openDataError: %q", res2.Stderr)
	}
	if !strings.HasSuffix(strings.TrimSpace(res2.Stderr), res2.StopReason) {
		t.Errorf("StopReason must remain last line of Stderr:\nstderr=%q\nstopReason=%q", res2.Stderr, res2.StopReason)
	}
}

func TestContainerOpenDataOnly(t *testing.T) {
	e := engine(t)
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(parent, "data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// First container uses explicit Entrypoint so --open-data does not run,
	// leaving a 0750 subdir and 0600 file owned by the container UID.
	mk := spec(t, "-c", "mkdir -p /data/osv/sub && chmod 0750 /data/osv/sub && echo ok > /data/osv/sub/db && chmod 0600 /data/osv/sub/db")
	mk.Entrypoint = "sh"
	mk.TargetDir = ""
	mk.DataDir, mk.DataMount, mk.DataWritable = dataDir, "/data/osv", true
	if r := run(t, e, mk); r.Status != Completed || r.ExitCode != 0 {
		t.Fatalf("setup container: %s exit %d: %s", r.Status, r.ExitCode, r.Stderr)
	}
	// Second container runs only the waiter's open-data pass.
	open := spec(t)
	open.Args, open.TargetDir, open.Network = nil, "", "none"
	open.DataDir, open.DataMount, open.DataWritable, open.OpenDataOnly = dataDir, "/data/osv", true, true
	r := run(t, e, open)
	if r.Status != Completed || r.ExitCode != 0 || r.Stop != "" {
		t.Fatalf("open-data-only: %s exit %d stop %q: %s", r.Status, r.ExitCode, r.Stop, r.Stderr)
	}
	if st, err := os.Stat(filepath.Join(dataDir, "sub")); err != nil || st.Mode().Perm() != 0o777 {
		t.Errorf("subdir mode = %v (%v), want 0777", st, err)
	}
	if st, err := os.Stat(filepath.Join(dataDir, "sub", "db")); err != nil || st.Mode().Perm() != 0o644 {
		t.Errorf("file mode = %v (%v), want 0644", st, err)
	}
}
