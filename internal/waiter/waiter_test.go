package waiter

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Gobbuwu/SiegeKit/internal/relay"
)

func TestMain(m *testing.M) {
	if len(os.Args) >= 2 && os.Args[1] == ShimArg {
		os.Exit(Main(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func TestParseStatus(t *testing.T) {
	good := `{"version":1,"exit":0,"cgroup":"v2","memoryKills":1,"processesRefused":0,"memoryPeak":10,"processesPeak":3,"samples":2,"openDataError":"chmod denied"}`
	st, err := ParseStatus([]byte(good))
	if err != nil || st.MemoryKills != 1 || st.Cgroup != "v2" || st.OpenDataError != "chmod denied" {
		t.Fatalf("%+v %v", st, err)
	}
	for name, bad := range map[string]string{
		"empty":          ``,
		"other version":  `{"version":2,"exit":0}`,
		"unknown field":  `{"version":1,"exit":0,"oomKilled":false}`,
		"negative":       `{"version":1,"exit":0,"memoryKills":-1}`,
		"exit range":     `{"version":1,"exit":300}`,
		"too large":      `{"version":1,"exit":0,"errors":["` + strings.Repeat("x", MaxStatusSize) + `"]}`,
		"big open error": `{"version":1,"exit":1,"openDataError":"` + strings.Repeat("x", 3000) + `"}`,
		"two values":     good + good,
	} {
		if _, err := ParseStatus([]byte(bad)); err == nil {
			t.Errorf("%s: accepted %.80q", name, bad)
		}
	}
}

func TestStatValue(t *testing.T) {
	p := filepath.Join(t.TempDir(), "memory.events")
	if err := os.WriteFile(p, []byte("low 0\nhigh 0\nmax 4\noom 2\noom_kill 1\noom_group_kill 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, err := statValue(p, "oom_kill"); err != nil || v != 1 {
		t.Fatalf("oom_kill %d %v", v, err)
	}
	if _, err := statValue(p, "anon"); err == nil {
		t.Fatal("a missing key must be an error, never 0")
	}
}

func TestOpenDataTree(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(root, "osv-scalibr")
	if err := os.Mkdir(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(sub, "npm.zip")
	if err := os.WriteFile(db, []byte("zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(db, 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(sub, "link")); err != nil {
		t.Fatal(err)
	}
	outDir := t.TempDir()
	outDirFile := filepath.Join(outDir, "nested-secret")
	if err := os.WriteFile(outDirFile, []byte("secret2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outDir, filepath.Join(sub, "dirlink")); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(sub, "locked")
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	lockedFile := filepath.Join(locked, "data.bin")
	if err := os.WriteFile(lockedFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(locked, 0o755)
	if err := openDataTree(root); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(root); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("root mode changed: %v %v", st, err)
	}
	if st, err := os.Stat(sub); err != nil || st.Mode().Perm() != 0o777 {
		t.Errorf("subdir mode = %v (%v), want 0777", st, err)
	}
	if st, err := os.Stat(db); err != nil || st.Mode().Perm() != 0o644 {
		t.Errorf("file mode = %v (%v), want 0644", st, err)
	}
	if st, err := os.Stat(locked); err != nil || st.Mode().Perm() != 0o777 {
		t.Errorf("locked subdir mode = %v (%v), want 0777", st, err)
	}
	if st, err := os.Stat(lockedFile); err != nil || st.Mode().Perm() != 0o644 {
		t.Errorf("locked file mode = %v (%v), want 0644", st, err)
	}
	if st, err := os.Stat(outside); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("symlink target mode changed: %v %v", st, err)
	}
	if st, err := os.Stat(outDirFile); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("dir-symlink target file mode changed: %v %v", st, err)
	}
}

func TestClipOpenDataErrorUTF8RoundTrip(t *testing.T) {
	cases := map[string]string{
		"2-byte rune at boundary": strings.Repeat("a", maxOpenDataError-1) + "é" + "tail",
		"3-byte rune at boundary": strings.Repeat("a", maxOpenDataError-2) + "☃" + "tail",
		"4-byte rune at boundary": strings.Repeat("a", maxOpenDataError-1) + "𝄞" + "tail",
		"invalid utf8 near limit": strings.Repeat("a", maxOpenDataError-4) + "\xff\xfe\xfd\xfc\xfb",
		"all invalid utf8":        strings.Repeat("\xff", maxOpenDataError+10),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			clipped := clipOpenDataError(errors.New(raw))
			if !utf8.ValidString(clipped) {
				t.Fatalf("clipped string is not valid UTF-8")
			}
			if len(clipped) > maxOpenDataError {
				t.Fatalf("len(clipped) = %d > %d", len(clipped), maxOpenDataError)
			}
			b, err := json.Marshal(Status{Version: StatusVersion, Exit: 1, OpenDataError: clipped})
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			st, err := ParseStatus(b)
			if err != nil {
				t.Fatalf("ParseStatus rejected waiter's own status: %v", err)
			}
			if st.OpenDataError != clipped {
				t.Errorf("round-trip mismatch: len %d vs %d", len(st.OpenDataError), len(clipped))
			}
		})
	}
}

func TestMainOpenDataOnly(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "osv-scalibr")
	if err := os.Mkdir(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	statusPath := filepath.Join(t.TempDir(), "status.json")
	if code := Main([]string{"--open-data-only=" + root, statusPath}); code != 0 {
		t.Fatalf("Main valid = %d, want 0", code)
	}
	b, err := os.ReadFile(statusPath)
	if err != nil {
		t.Fatal(err)
	}
	st, err := ParseStatus(b)
	if err != nil || st.Exit != 0 || st.OpenDataError != "" {
		t.Fatalf("valid status = %+v (%v)", st, err)
	}
	if info, err := os.Stat(sub); err != nil || info.Mode().Perm() != 0o777 {
		t.Errorf("subdir mode = %v (%v), want 0777", info, err)
	}

	missing := filepath.Join(t.TempDir(), "does-not-exist")
	statusFail := filepath.Join(t.TempDir(), "status-fail.json")
	if code := Main([]string{"--open-data-only=" + missing, statusFail}); code != 1 {
		t.Fatalf("Main missing dir = %d, want 1", code)
	}
	bf, err := os.ReadFile(statusFail)
	if err != nil {
		t.Fatal(err)
	}
	stf, err := ParseStatus(bf)
	if err != nil || stf.Exit != 1 || stf.OpenDataError == "" {
		t.Fatalf("failure status = %+v (%v)", stf, err)
	}

	for _, bad := range [][]string{
		{"--open-data-only=", filepath.Join(t.TempDir(), "s1")},
		{"--open-data-only=" + root},
		{"--open-data-only=" + root, ""},
		{"--open-data-only=" + root, filepath.Join(t.TempDir(), "s2"), "extra"},
	} {
		if code := Main(bad); code != 127 {
			t.Errorf("Main(%q) = %d, want 127", bad, code)
		}
	}
}

func TestWaiterRelayLoopbackToUnixSocket(t *testing.T) {
	// Use a short directory under os.TempDir so the Unix socket path stays well
	// under UNIX_PATH_MAX on macOS and Linux runners.
	dir, err := os.MkdirTemp("", "sk-waiter-relay-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "proxy.sock")
	ul, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ul.Close()
	go func() {
		for {
			c, err := ul.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	addr, stop, err := startRelay("127.0.0.1:0," + sock)
	if err != nil {
		t.Fatalf("startRelay: %v", err)
	}
	defer stop()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial relay %s: %v", addr, err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "ping" {
		t.Fatalf("echo = %q (%v), want ping", got, err)
	}

	for _, bad := range []string{
		"",
		"127.0.0.1:8080",
		"0.0.0.0:8080," + sock,
		"localhost:8080," + sock,
		"127.0.0.1:8080,",
		"127.0.0.1:notaport," + sock,
	} {
		if _, _, err := startRelay(bad); err == nil {
			t.Errorf("startRelay(%q) succeeded, want error", bad)
		}
	}
	if code := Main([]string{"--relay=0.0.0.0:8080," + sock, filepath.Join(t.TempDir(), "s"), "true"}); code != 127 {
		t.Errorf("Main bad --relay = %d, want 127", code)
	}
}

// FuzzStatus feeds hostile status files to the parser: the tool can write
// the file, so it is untrusted (threat model T30).
func FuzzStatus(f *testing.F) {
	f.Add([]byte(`{"version":1,"exit":0,"cgroup":"v2","memoryKills":0,"processesRefused":0,"memoryPeak":1,"processesPeak":1,"samples":1}`))
	f.Add([]byte(`{"version":1,"exit":137,"errors":["pids.events: open: no such file"]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		st, err := ParseStatus(b)
		if err == nil && (st.Version != StatusVersion || st.Exit < 0 || st.Exit > 255 || st.MemoryKills < 0 || len(st.Errors) > 32 || len(st.OpenDataError) > maxOpenDataError) {
			t.Fatalf("accepted out-of-range status %+v", st)
		}
	})
}

func TestMainExecAndReap(t *testing.T) {
	prevProcs := runtime.GOMAXPROCS(0)
	t.Cleanup(func() { runtime.GOMAXPROCS(prevProcs) })
	tmp := t.TempDir()

	// Usage and O_EXCL status-creation failures return 127.
	for _, args := range [][]string{
		nil,
		{"only-one"},
		{"", "/bin/sh"},
		{filepath.Join(tmp, "s"), ""},
	} {
		if code := Main(args); code != 127 {
			t.Errorf("Main(%q) = %d, want 127", args, code)
		}
	}
	existing := filepath.Join(tmp, "existing.json")
	if err := os.WriteFile(existing, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := Main([]string{existing, "/bin/sh", "-c", "exit 0"}); code != 127 {
		t.Errorf("Main on existing status = %d, want 127", code)
	}
	if code := Main([]string{"--open-data-only=" + tmp, existing}); code != 127 {
		t.Errorf("Main --open-data-only on existing status = %d, want 127", code)
	}

	// Clean exit 0 with --relay and --open-data opens permissions and writes status.
	sockDir, err := os.MkdirTemp("", "sk-main-relay-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "p.sock")
	dataRoot := filepath.Join(tmp, "data")
	dataSub := filepath.Join(dataRoot, "sub")
	if err := os.MkdirAll(dataSub, 0o750); err != nil {
		t.Fatal(err)
	}
	s0 := filepath.Join(tmp, "s0.json")
	code := Main([]string{"--relay=127.0.0.1:0," + sock, "--open-data=" + dataRoot, s0, "/bin/sh", "-c", "exit 0"})
	if code != 0 {
		t.Fatalf("Main exit 0 = %d, want 0", code)
	}
	b0, err := os.ReadFile(s0)
	if err != nil {
		t.Fatal(err)
	}
	st0, err := ParseStatus(b0)
	if err != nil || st0.Exit != 0 || st0.Signal != "" {
		t.Fatalf("status0 = %+v (%v)", st0, err)
	}
	if info, err := os.Stat(dataSub); err != nil || info.Mode().Perm() != 0o777 {
		t.Errorf("dataSub mode = %v (%v), want 0777", info, err)
	}

	// Missing open-data dir records OpenDataError without masking tool exit 0.
	sOpenErr := filepath.Join(tmp, "sopen.json")
	if code := Main([]string{"--open-data=" + filepath.Join(tmp, "missing"), sOpenErr, "/bin/sh", "-c", "exit 0"}); code != 0 {
		t.Fatalf("Main missing open-data = %d, want 0", code)
	}
	if bOpen, err := os.ReadFile(sOpenErr); err != nil {
		t.Fatal(err)
	} else if stOpen, err := ParseStatus(bOpen); err != nil || stOpen.OpenDataError == "" {
		t.Fatalf("expected OpenDataError, got %+v (%v)", stOpen, err)
	}

	// Non-zero exit code is propagated.
	s7 := filepath.Join(tmp, "s7.json")
	if code := Main([]string{s7, "/bin/sh", "-c", "exit 7"}); code != 7 {
		t.Fatalf("Main exit 7 = %d, want 7", code)
	}
	if b7, err := os.ReadFile(s7); err != nil {
		t.Fatal(err)
	} else if st7, err := ParseStatus(b7); err != nil || st7.Exit != 7 {
		t.Fatalf("status7 = %+v (%v)", st7, err)
	}

	// Signal termination reports 128+sig and signal name.
	sSig := filepath.Join(tmp, "ssig.json")
	if code := Main([]string{sSig, "/bin/sh", "-c", "kill -KILL $$"}); code != 137 {
		t.Fatalf("Main SIGKILL = %d, want 137", code)
	}
	if bSig, err := os.ReadFile(sSig); err != nil {
		t.Fatal(err)
	} else if stSig, err := ParseStatus(bSig); err != nil || stSig.Exit != 137 || stSig.Signal != "SIGKILL" {
		t.Fatalf("statusSig = %+v (%v)", stSig, err)
	}

	// Missing binary on PATH returns 127 from shim via Main.
	sMiss := filepath.Join(tmp, "smiss.json")
	if code := Main([]string{sMiss, "siegekit-missing-command-xyz"}); code != 127 {
		t.Fatalf("Main missing cmd = %d, want 127", code)
	}

	// Direct shim edge paths: empty argv (127), missing binary (127), non-executable path (126).
	if code := shim(nil); code != 127 {
		t.Errorf("shim(nil) = %d, want 127", code)
	}
	if code := shim([]string{"siegekit-missing-command-xyz"}); code != 127 {
		t.Errorf("shim(missing) = %d, want 127", code)
	}
	nonExec := filepath.Join(tmp, "plain.txt")
	if err := os.WriteFile(nonExec, []byte("not-exec"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := shim([]string{nonExec}); code != 126 {
		t.Errorf("shim(nonExec) = %d, want 126", code)
	}
}

func TestCgroupSampleFinalAndHelpers(t *testing.T) {
	// Exercise host cgroup lookup safely without asserting container runtime presence.
	_ = findCgroup()
	_, _ = selfCgroup()

	// v2 sample + final on synthetic cgroup directory.
	v2Dir := t.TempDir()
	for name, body := range map[string]string{
		"cgroup.procs":  fmt.Sprintf("1\n %d \n", os.Getpid()),
		"memory.stat":   "anon 8192\nfile 4096\n",
		"pids.current":  "4\n",
		"pids.peak":     "7\n",
		"pids.events":   "max 2\n",
		"memory.events": "low 0\noom_kill 1\n",
	} {
		if err := os.WriteFile(filepath.Join(v2Dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cg2 := checkOwn(cgroup{version: "v2", memory: v2Dir, pids: v2Dir})
	if cg2.err != nil {
		t.Fatalf("checkOwn v2: %v", cg2.err)
	}
	var st2 Status
	stop2 := make(chan struct{})
	close(stop2)
	cg2.sample(&st2, stop2)
	cg2.final(&st2)
	if st2.Samples != 1 || st2.MemoryPeak != 8192 || st2.ProcessesPeak != 7 || st2.ProcessesRefused != 2 || st2.MemoryKills != 1 || len(st2.Errors) != 0 {
		t.Fatalf("unexpected v2 status: %+v", st2)
	}

	// checkOwn rejects missing cgroup.procs or one without os.Getpid().
	if res := checkOwn(cgroup{memory: t.TempDir(), pids: t.TempDir()}); res.err == nil {
		t.Fatal("checkOwn missing cgroup.procs succeeded, want error")
	}
	otherDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(otherDir, "cgroup.procs"), []byte("99999999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := checkOwn(cgroup{memory: otherDir, pids: otherDir}); res.err == nil {
		t.Fatal("checkOwn foreign PID succeeded, want error")
	}

	// v1 sample + final on synthetic cgroup directory.
	v1Dir := t.TempDir()
	for name, body := range map[string]string{
		"memory.stat":        "total_rss 16384\n",
		"pids.current":       "3\n",
		"pids.events":        "max 1\n",
		"memory.oom_control": "oom_kill 5\n",
	} {
		if err := os.WriteFile(filepath.Join(v1Dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var st1 Status
	stop1 := make(chan struct{})
	go func() {
		time.Sleep(10 * time.Millisecond)
		close(stop1)
	}()
	cg1 := cgroup{version: "v1", memory: v1Dir, pids: v1Dir}
	cg1.sample(&st1, stop1)
	cg1.final(&st1)
	if st1.Samples == 0 || st1.MemoryPeak != 16384 || st1.ProcessesPeak != 3 || st1.ProcessesRefused != 1 || st1.MemoryKills != 5 || len(st1.Errors) != 0 {
		t.Fatalf("unexpected v1 status: %+v", st1)
	}

	// Missing counters in v2 and v1 record distinct Errors entries.
	empty := t.TempDir()
	var stEmpty2, stEmpty1 Status
	cgroup{version: "v2", memory: empty, pids: empty}.final(&stEmpty2)
	if len(stEmpty2.Errors) != 3 {
		t.Errorf("v2 missing Errors = %v, want 3 entries", stEmpty2.Errors)
	}
	cgroup{version: "v1", memory: empty, pids: empty}.final(&stEmpty1)
	if len(stEmpty1.Errors) != 3 {
		t.Errorf("v1 missing Errors = %v, want 3 entries", stEmpty1.Errors)
	}

	// readInt and writeStatus error paths.
	if _, err := readInt(filepath.Join(empty, "missing")); err == nil {
		t.Error("readInt missing succeeded, want error")
	}
	badInt := filepath.Join(empty, "bad")
	_ = os.WriteFile(badInt, []byte("notanint"), 0o600)
	if _, err := readInt(badInt); err == nil {
		t.Error("readInt non-int succeeded, want error")
	}
	f, err := os.CreateTemp(empty, "closed-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if err := writeStatus(f, Status{Version: StatusVersion}); err == nil {
		t.Error("writeStatus on closed file succeeded, want error")
	}

	// unix signal helper mapping.
	for sig, want := range map[syscall.Signal]string{
		syscall.SIGKILL:    "SIGKILL",
		syscall.SIGTERM:    "SIGTERM",
		syscall.SIGSEGV:    "SIGSEGV",
		syscall.SIGABRT:    "SIGABRT",
		syscall.SIGINT:     "SIGINT",
		syscall.Signal(99): "signal 99",
	} {
		if got := unix(sig); got != want {
			t.Errorf("unix(%v) = %q, want %q", sig, got, want)
		}
	}
}

func TestRelayBridge(t *testing.T) {
	const tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	tmp := t.TempDir()
	tokPath := filepath.Join(tmp, "relay.token")
	if err := os.WriteFile(tokPath, []byte(tok+"\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	badTokPath := filepath.Join(tmp, "bad.token")
	if err := os.WriteFile(badTokPath, []byte("not-hex\n"), 0o444); err != nil {
		t.Fatal(err)
	}

	sockDir, err := os.MkdirTemp("", "sk-bridge-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "egress.sock")

	// Reject malformed CLI flags and invalid bridge arguments.
	for _, args := range [][]string{
		{"--relay-bridge="},
		{"--relay-bridge=" + sock + ",8080"},
		{"--relay-bridge=" + sock + ",8080," + tokPath, "extra"},
	} {
		if code := Main(args); code != 127 {
			t.Errorf("Main(%q) = %d, want 127", args, code)
		}
	}
	for _, spec := range []string{
		sock + ",0," + tokPath,
		sock + ",65536," + tokPath,
		sock + ",abc," + tokPath,
		"," + "8080," + tokPath,
		sock + ",8080," + filepath.Join(tmp, "missing.token"),
		sock + ",8080," + badTokPath,
	} {
		var out, errb bytes.Buffer
		if code := runRelayBridge(context.Background(), spec, &out, &errb, bridgeAddrs); code == 0 {
			t.Errorf("runRelayBridge(%q) = 0, want non-zero", spec)
		}
	}

	// Existing regular file at sock must be refused, not unlinked.
	regular := filepath.Join(sockDir, "not-a-sock")
	if err := os.WriteFile(regular, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	var regOut, regErr bytes.Buffer
	if code := runRelayBridge(context.Background(), regular+",8080,"+tokPath, &regOut, &regErr, bridgeAddrs); code == 0 {
		t.Fatal("expected refusal when non-socket file exists at socket path")
	}

	// Verify candidate host address list.
	wantAddrs := []string{"host.docker.internal:4242", "host.lima.internal:4242", "host.containers.internal:4242"}
	if got := bridgeAddrs("4242"); strings.Join(got, ",") != strings.Join(wantAddrs, ",") {
		t.Errorf("bridgeAddrs = %v, want %v", got, wantAddrs)
	}

	// Create a stale socket on disk to verify stale-socket cleanup.
	staleLn, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	// Closing a Go unix listener removes the file on Linux unless unlinked is disabled;
	// simulate a leftover socket via SetUnlinkOnClose(false).
	if ul, ok := staleLn.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	_ = staleLn.Close()

	// Start upstream token-authenticated TCP echo server.
	rawTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tl, err := relay.NewTokenListener(rawTCP, tok, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tl.Close()
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	_, portStr, err := net.SplitHostPort(rawTCP.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	pr, pw := io.Pipe()
	var errb bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		done <- runRelayBridge(ctx, sock+","+portStr+","+tokPath, pw, &errb, func(p string) []string {
			return []string{"127.0.0.1:" + p}
		})
		_ = pw.Close()
	}()

	line, err := bufio.NewReader(pr).ReadString('\n')
	go io.Copy(io.Discard, pr)
	if err != nil || line != "listening on "+sock+"\n" {
		cancel()
		t.Fatalf("readiness line = %q (%v), stderr=%q", line, err, errb.String())
	}

	if st, err := os.Stat(sock); err != nil || st.Mode().Perm() != 0o666 {
		t.Errorf("socket mode = %v (%v), want 0666", st, err)
	}

	c, err := net.Dial("unix", sock)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, "bridge-ok"); err != nil {
		cancel()
		t.Fatal(err)
	}
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	got, err := io.ReadAll(c)
	_ = c.Close()
	if err != nil || string(got) != "bridge-ok" {
		cancel()
		t.Fatalf("echo = %q (%v), want bridge-ok", got, err)
	}

	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("runRelayBridge exit = %d, want 0 (stderr=%q)", code, errb.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runRelayBridge did not stop on cancel")
	}
	if _, err := os.Lstat(sock); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("socket not removed after exit: %v", err)
	}

	// Missing cert file in 4-argument form must fail cleanly.
	var certErrOut, certErrBuf bytes.Buffer
	if code := runRelayBridge(context.Background(), sock+","+portStr+","+tokPath+","+filepath.Join(tmp, "missing.crt"), &certErrOut, &certErrBuf, bridgeAddrs); code == 0 {
		t.Error("runRelayBridge accepted missing cert file")
	}

	// Status file replaced by untrusted child must be detected and removed.
	replaced := filepath.Join(tmp, "replaced.json")
	_ = Main([]string{replaced, "/bin/sh", "-c", `rm -f "$1" && echo '{"version":1,"exit":0,"memoryKills":0,"processesRefused":0,"memoryPeak":999,"processesPeak":1,"samples":1}' > "$1"`, "sh", replaced})
	if _, err := os.Lstat(replaced); err == nil {
		t.Errorf("waiter left forged status file %q on disk after replacement", replaced)
	}
}
