// Package waiter is the program SiegeKit starts as the first process of
// every tool container (ADR 0067, decision 2). It runs the tool, reaps every
// process, samples the container's program memory and process count, and,
// after the tool exits, reads the kernel's counters of refused processes and
// memory kills from the container's own cgroup. It writes them to a status
// file that SiegeKit reads after the container stops.
//
// Only a process inside the container sees every refused process and memory
// kill: polling from the host every 2 s caught 0 of 18 events, and the
// engine's inspect missed a memory kill on Podman 4.9.3 and never reports
// refused processes (measured, ADR 0067).
//
// The waiter is built on its own (cmd/siegekit-waiter) as a static Linux
// program and embedded in SiegeKit (internal/waiterbin), so it runs in any
// image on any host, macOS included.
package waiter

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/Gobbuwu/SiegeKit/internal/relay"
)

// StatusVersion is the version of the status file's format.
const StatusVersion = 1

// MaxStatusSize is the largest status file SiegeKit reads.
const MaxStatusSize = 64 << 10

// Status is what the waiter writes after the tool exits.
type Status struct {
	Version int `json:"version"`
	// Exit is the tool's exit code, or 128 plus the signal that ended it.
	Exit int `json:"exit"`
	// Signal names the signal that ended the tool, if one did.
	Signal string `json:"signal,omitempty"`
	// Cgroup is "v1" or "v2".
	Cgroup string `json:"cgroup,omitempty"`
	// MemoryKills counts processes the kernel killed for memory in the
	// container (v2 memory.events oom_kill, v1 memory.oom_control oom_kill).
	MemoryKills int64 `json:"memoryKills"`
	// ProcessesRefused counts process creations refused at the process
	// limit (pids.events max).
	ProcessesRefused int64 `json:"processesRefused"`
	// MemoryPeak is the highest program memory sampled, in bytes: anon in
	// memory.stat (v2), total_rss (v1). File cache is left out: the
	// kernel's own peak counts it (ADR 0067, Context 5).
	MemoryPeak int64 `json:"memoryPeak"`
	// ProcessesPeak is the highest process count seen (sampled, and
	// pids.peak where the kernel has it).
	ProcessesPeak int64 `json:"processesPeak"`
	// Samples counts memory samples taken.
	Samples int `json:"samples"`
	// Errors lists counters that could not be read. Any error means the
	// counters cannot prove the run was not cut short.
	Errors []string `json:"errors,omitempty"`
	// OpenDataError records a failure opening permissions in a writable
	// plugin data directory (ADR 0098). Kept separate from Errors so it is
	// not misreported as StopCountersUnread.
	OpenDataError string `json:"openDataError,omitempty"`
}

// Command-line protocol: waiter STATUS-FILE PROGRAM [ARG...]. The waiter
// re-runs itself with ShimArg first to start the tool (see shim).
const ShimArg = "--siegekit-shim"

// SampleEvery is how often memory and processes are sampled.
const SampleEvery = 200 * time.Millisecond

// oomScore is the tool's OOM score: the highest, so the kernel kills the
// tool before the waiter. Rootless Podman gives every container process 500;
// without raising the tool's, the waiter was killed in 6 of 7 runs where a
// child ran out of memory (ADR 0067). Raising needs no privilege.
const oomScore = "1000"

// forwarded are the signals passed on to the tool.
var forwarded = []os.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGUSR1, syscall.SIGUSR2}

// Main runs the waiter and returns its exit code.
func Main(args []string) int {
	if len(args) >= 1 && args[0] == ShimArg {
		return shim(args[1:])
	}
	if len(args) >= 1 && strings.HasPrefix(args[0], "--open-data-only=") {
		dir := strings.TrimPrefix(args[0], "--open-data-only=")
		if dir == "" || len(args) != 2 || args[1] == "" {
			fmt.Fprintln(os.Stderr, "siegekit-waiter: usage: siegekit-waiter --open-data-only=DIR STATUS-FILE")
			return 127
		}
		return runOpenDataOnly(dir, args[1])
	}
	if len(args) >= 1 && strings.HasPrefix(args[0], "--relay-bridge=") {
		spec := strings.TrimPrefix(args[0], "--relay-bridge=")
		if spec == "" || len(args) != 1 {
			fmt.Fprintln(os.Stderr, "siegekit-waiter: usage: siegekit-waiter --relay-bridge=SOCKET,PORT,TOKEN-FILE")
			return 127
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()
		return runRelayBridge(ctx, spec, os.Stdout, os.Stderr, bridgeAddrs)
	}
	var relaySpec string
	if len(args) >= 1 && strings.HasPrefix(args[0], "--relay=") {
		relaySpec = strings.TrimPrefix(args[0], "--relay=")
		args = args[1:]
	}
	var openData string
	if len(args) >= 1 && strings.HasPrefix(args[0], "--open-data=") {
		openData = strings.TrimPrefix(args[0], "--open-data=")
		args = args[1:]
	}
	if len(args) < 2 || args[0] == "" || args[1] == "" {
		fmt.Fprintln(os.Stderr, "siegekit-waiter: usage: siegekit-waiter [--relay=127.0.0.1:PORT,SOCKET] [--open-data=DIR] STATUS-FILE PROGRAM [ARG...]")
		return 127
	}
	statusPath, argv := args[0], args[1:]
	// The waiter's threads count against the container's process limit;
	// one processor keeps them few. The tool is not affected: GOMAXPROCS
	// is not set in its environment.
	runtime.GOMAXPROCS(1)
	var stopRelay func()
	if relaySpec != "" {
		var err error
		_, stopRelay, err = startRelay(relaySpec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "siegekit-waiter: %v\n", err)
			return 127
		}
		defer stopRelay()
	}
	cg := findCgroup()
	st := Status{Version: StatusVersion, Cgroup: cg.version}
	if cg.err != nil {
		st.Errors = append(st.Errors, cg.err.Error())
	}
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "siegekit-waiter: %v\n", err)
		return 127
	}
	// The status file is created before the tool starts, so the tool can
	// never put one there first; it is written through this handle at the end.
	out, err := os.OpenFile(statusPath, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644) // #nosec G302 G304 -- SiegeKit reads it as another user; the path is SiegeKit's own
	if err != nil {
		fmt.Fprintf(os.Stderr, "siegekit-waiter: create status file: %v\n", err)
		return 127
	}
	defer out.Close()
	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, forwarded...)
	// The shim raises its own OOM score, then becomes the tool, so every
	// process the tool starts inherits the score with no window in between.
	proc, err := os.StartProcess(self, append([]string{self, ShimArg}, argv...), &os.ProcAttr{
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
		Env:   os.Environ(),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "siegekit-waiter: start %s: %v\n", argv[0], err)
		return 127
	}
	go func() {
		for s := range sigs {
			_ = proc.Signal(s) // the tool may have exited already
		}
	}()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	if cg.err == nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cg.sample(&st, stop)
		}()
	}
	st.Exit, st.Signal = reap(proc.Pid)
	if os.Getpid() == 1 {
		// Inside the container PID namespace, terminate any orphan tool
		// process before finalizing the status file (PID 1 is exempt).
		_ = syscall.Kill(-1, syscall.SIGKILL)
		for {
			var ws syscall.WaitStatus
			if _, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil); err != nil {
				break
			}
		}
	}
	if stopRelay != nil {
		stopRelay()
	}
	close(stop)
	wg.Wait()
	if cg.err == nil {
		cg.final(&st)
	}
	if openData != "" {
		if err := openDataTree(openData); err != nil {
			st.OpenDataError = clipOpenDataError(err)
		}
	}
	// Guard against statusPath unlink+replace by an untrusted child process:
	// verify the open inode still matches statusPath before finalizing.
	stOpen, errOpen := out.Stat()
	stPath, errPath := os.Lstat(statusPath)
	if errOpen != nil || errPath != nil || !os.SameFile(stOpen, stPath) {
		_ = os.Remove(statusPath)
		fmt.Fprintln(os.Stderr, "siegekit-waiter: status file was replaced")
		return 127
	}
	if err := writeStatus(out, st); err != nil {
		// SiegeKit treats a missing status as counters not read.
		fmt.Fprintf(os.Stderr, "siegekit-waiter: write status: %v\n", err)
	}
	return st.Exit
}

const maxOpenDataError = 2048

// startRelay parses "127.0.0.1:PORT,SOCKET", opens the loopback TCP listener
// before the tool starts, and forwards accepted connections to the Unix socket
// using internal/relay until the returned stop function is called (ADR 0107).
func startRelay(spec string) (string, func(), error) {
	listenAddr, sockPath, ok := strings.Cut(spec, ",")
	if !ok || sockPath == "" {
		return "", nil, fmt.Errorf("relay %q must be 127.0.0.1:PORT,SOCKET", spec)
	}
	host, portStr, err := net.SplitHostPort(listenAddr)
	if err != nil || host != "127.0.0.1" {
		return "", nil, fmt.Errorf("relay listen address %q must be 127.0.0.1:PORT", listenAddr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return "", nil, fmt.Errorf("relay port %q is invalid", portStr)
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return "", nil, fmt.Errorf("relay listen %s: %w", listenAddr, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = relay.Serve(ctx, ln, sockPath)
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			_ = ln.Close()
			<-done
		})
	}
	return ln.Addr().String(), stop, nil
}

func bridgeAddrs(port string) []string {
	return []string{
		"host.docker.internal:" + port,
		"host.lima.internal:" + port,
		"host.containers.internal:" + port,
	}
}

func readNoFollowBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0) // #nosec G304 -- SiegeKit's own mounted relay file; links refused
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func runRelayBridge(ctx context.Context, spec string, stdout, stderr io.Writer, addrsFn func(string) []string) int {
	parts := strings.Split(spec, ",")
	if (len(parts) != 3 && len(parts) != 4) || parts[0] == "" || parts[1] == "" || parts[2] == "" || (len(parts) == 4 && parts[3] == "") {
		fmt.Fprintf(stderr, "siegekit-waiter: relay-bridge %q must be SOCKET,PORT,TOKEN-FILE[,CERT-FILE]\n", spec)
		return 127
	}
	sockPath, portStr, tokenPath := parts[0], parts[1], parts[2]
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		fmt.Fprintf(stderr, "siegekit-waiter: relay-bridge port %q is invalid\n", portStr)
		return 127
	}
	tokenBytes, rerr := readNoFollowBounded(tokenPath, 1024)
	if rerr != nil {
		fmt.Fprintf(stderr, "siegekit-waiter: read relay token: %v\n", rerr)
		return 127
	}
	tokenHex := strings.TrimSpace(string(tokenBytes))
	if err := relay.ValidateTokenHex(tokenHex); err != nil {
		fmt.Fprintf(stderr, "siegekit-waiter: %v\n", err)
		return 127
	}
	var caPEM []byte
	if len(parts) == 4 {
		var cerr error
		caPEM, cerr = readNoFollowBounded(parts[3], 64<<10)
		if cerr != nil {
			fmt.Fprintf(stderr, "siegekit-waiter: read relay cert: %v\n", cerr)
			return 127
		}
	}
	if st, err := os.Lstat(sockPath); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			fmt.Fprintf(stderr, "siegekit-waiter: %s exists and is not a socket\n", sockPath)
			return 127
		}
		if err := os.Remove(sockPath); err != nil {
			fmt.Fprintf(stderr, "siegekit-waiter: remove stale socket %s: %v\n", sockPath, err)
			return 127
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stderr, "siegekit-waiter: stat %s: %v\n", sockPath, err)
		return 127
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		fmt.Fprintf(stderr, "siegekit-waiter: listen %s: %v\n", sockPath, err)
		return 1
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()
	if err := os.Chmod(sockPath, 0o666); err != nil { // #nosec G302 -- tool container user connects; volume is per-run
		fmt.Fprintf(stderr, "siegekit-waiter: chmod %s: %v\n", sockPath, err)
		return 1
	}
	fmt.Fprintln(stdout, "listening on", sockPath)
	if err := relay.ServeUnixToTCP(ctx, ln, addrsFn(portStr), tokenHex, caPEM); err != nil {
		fmt.Fprintf(stderr, "siegekit-waiter: relay bridge: %v\n", err)
		return 1
	}
	return 0
}

func clipOpenDataError(err error) string {
	msg := strings.ToValidUTF8(err.Error(), "\uFFFD")
	if len(msg) <= maxOpenDataError {
		return msg
	}
	i := maxOpenDataError
	for i > 0 && !utf8.RuneStart(msg[i]) {
		i--
	}
	return msg[:i]
}

// runOpenDataOnly opens permissions inside dir without spawning a tool binary,
// used to recover leftover subuid trees left by interrupted updates (ADR 0098).
func runOpenDataOnly(dir, statusPath string) int {
	runtime.GOMAXPROCS(1)
	out, err := os.OpenFile(statusPath, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644) // #nosec G302 G304 -- SiegeKit reads it as another user; the path is SiegeKit's own
	if err != nil {
		fmt.Fprintf(os.Stderr, "siegekit-waiter: create status file: %v\n", err)
		return 127
	}
	defer out.Close()
	st := Status{Version: StatusVersion}
	if err := openDataTree(dir); err != nil {
		st.Exit = 1
		st.OpenDataError = clipOpenDataError(err)
	}
	if err := writeStatus(out, st); err != nil {
		fmt.Fprintf(os.Stderr, "siegekit-waiter: write status: %v\n", err)
	}
	return st.Exit
}

// openDataTree opens subdirectories and regular files created inside a
// writable plugin data mount (skipping the mountpoint itself and symlinks) so
// the host user and read-only scan containers can read and replace them even
// under a rootless engine's user-namespace UID mapping (ADR 0098). The host
// data root is private (0700) and scan containers mount data read-only.
// Using os.OpenRoot ensures chmod cannot escape root via a symlink (gosec G122).
func openDataTree(root string) error {
	r, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer r.Close()
	return fs.WalkDir(r.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == "." || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			return r.Chmod(p, 0o777) // #nosec G302 -- inside 0700 host data root; mounted read-only in scans; lets host UID measure and replace subuid trees
		}
		if d.Type().IsRegular() {
			return r.Chmod(p, 0o644) // #nosec G302 -- readable by read-only scan containers
		}
		return nil
	})
}

// reap waits for every child (as the container's first process the waiter
// adopts orphans) until pid exits, and returns pid's exit code and signal.
func reap(pid int) (int, string) {
	for {
		var ws syscall.WaitStatus
		got, err := syscall.Wait4(-1, &ws, 0, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			// ECHILD: the tool is gone and was reaped elsewhere; cannot happen
			// as the only waiter, so it is reported as an engine-level failure.
			return 127, ""
		}
		if got != pid {
			continue
		}
		switch {
		case ws.Exited():
			return ws.ExitStatus(), ""
		case ws.Signaled():
			return 128 + int(ws.Signal()), unix(ws.Signal())
		}
	}
}

// unix names a signal as the kernel does, such as "SIGKILL".
func unix(s syscall.Signal) string {
	switch s {
	case syscall.SIGKILL:
		return "SIGKILL"
	case syscall.SIGTERM:
		return "SIGTERM"
	case syscall.SIGSEGV:
		return "SIGSEGV"
	case syscall.SIGABRT:
		return "SIGABRT"
	case syscall.SIGINT:
		return "SIGINT"
	}
	return "signal " + strconv.Itoa(int(s))
}

// shim raises its own OOM score and replaces itself with the tool, looked up
// on the container's PATH as the engine would.
func shim(argv []string) int {
	if len(argv) == 0 {
		return 127
	}
	if err := os.WriteFile("/proc/self/oom_score_adj", []byte(oomScore), 0); err != nil {
		// Not fatal: the counters still show kills; the waiter may be the
		// one killed, which SiegeKit reports as exit 137.
		fmt.Fprintf(os.Stderr, "siegekit-waiter: raise OOM score: %v\n", err)
	}
	bin := argv[0]
	if !strings.Contains(bin, "/") {
		p, err := exec.LookPath(bin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "siegekit-waiter: %s: not found on PATH\n", bin)
			return 127
		}
		bin = p
	}
	err := syscall.Exec(bin, argv, os.Environ()) // #nosec G204 -- runs the tool SiegeKit named, inside its sandbox, by design
	fmt.Fprintf(os.Stderr, "siegekit-waiter: run %s: %v\n", argv[0], err)
	if errors.Is(err, syscall.ENOENT) {
		return 127
	}
	return 126
}

// writeStatus replaces the status file's contents with st, whatever the
// tool wrote to it.
func writeStatus(f *os.File, st Status) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	if _, err := f.WriteAt(b, 0); err != nil {
		return err
	}
	return f.Sync()
}

// ParseStatus reads a status file's contents.
func ParseStatus(b []byte) (Status, error) {
	var st Status
	if len(b) > MaxStatusSize {
		return st, errors.New("status file too large")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return st, fmt.Errorf("status file: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return st, errors.New("status file: data after the status")
	}
	if st.Version != StatusVersion {
		return st, fmt.Errorf("status file version %d, want %d", st.Version, StatusVersion)
	}
	if st.MemoryKills < 0 || st.ProcessesRefused < 0 || st.MemoryPeak < 0 || st.ProcessesPeak < 0 || st.Exit < 0 || st.Exit > 255 || len(st.Errors) > 32 || len(st.OpenDataError) > maxOpenDataError {
		return st, errors.New("status file: value out of range")
	}
	return st, nil
}

// cgroup is the container's own cgroup, as the waiter sees it.
type cgroup struct {
	version string
	memory  string // directory with memory.stat
	pids    string // directory with pids.current and pids.events
	err     error
}

// findCgroup finds the waiter's own cgroup and checks it is the one the
// counters are read from: its cgroup.procs must list the waiter, so a host
// or parent cgroup is never read by mistake.
func findCgroup() cgroup {
	if _, err := os.Stat(cgroupRoot + "/cgroup.controllers"); err == nil {
		rel, err := selfCgroup()
		if err != nil {
			return cgroup{version: "v2", err: err}
		}
		d := filepath.Join(cgroupRoot, rel)
		if d != cgroupRoot && !strings.HasPrefix(d, cgroupRoot+"/") {
			return cgroup{version: "v2", err: fmt.Errorf("own cgroup %q is outside %s", rel, cgroupRoot)}
		}
		return checkOwn(cgroup{version: "v2", memory: d, pids: d})
	}
	return checkOwn(cgroup{version: "v1", memory: cgroupRoot + "/memory", pids: cgroupRoot + "/pids"})
}

// cgroupRoot holds every file the waiter reads its counters from.
const cgroupRoot = "/sys/fs/cgroup"

// selfCgroup returns the waiter's cgroup v2 path from /proc/self/cgroup.
func selfCgroup() (string, error) {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", err
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.SplitN(l, ":", 3)
		if len(f) == 3 && f[0] == "0" && f[1] == "" {
			return f[2], nil
		}
	}
	return "", errors.New("own cgroup not found in /proc/self/cgroup")
}

func checkOwn(c cgroup) cgroup {
	self := strconv.Itoa(os.Getpid())
	for _, d := range []string{c.memory, c.pids} {
		b, err := os.ReadFile(filepath.Join(d, "cgroup.procs")) // #nosec G304 -- d is under cgroupRoot (findCgroup)
		if err != nil {
			c.err = fmt.Errorf("read %s: %w", filepath.Join(d, "cgroup.procs"), err)
			return c
		}
		if !containsLine(string(b), self) {
			c.err = fmt.Errorf("%s does not hold the waiter (pid %s), so it is not the container's own cgroup", d, self)
			return c
		}
	}
	return c
}

func containsLine(s, want string) bool {
	for _, l := range strings.Split(s, "\n") {
		if strings.TrimSpace(l) == want {
			return true
		}
	}
	return false
}

// sample records program memory and processes until stop is closed.
func (c cgroup) sample(st *Status, stop <-chan struct{}) {
	t := time.NewTicker(SampleEvery)
	defer t.Stop()
	memKey := "anon"
	if c.version == "v1" {
		memKey = "total_rss"
	}
	for {
		if v, err := statValue(filepath.Join(c.memory, "memory.stat"), memKey); err == nil {
			st.MemoryPeak = max(st.MemoryPeak, v)
			st.Samples++
		}
		if v, err := readInt(filepath.Join(c.pids, "pids.current")); err == nil {
			st.ProcessesPeak = max(st.ProcessesPeak, v)
		}
		select {
		case <-stop:
			return
		case <-t.C:
		}
	}
}

// final reads the event counters after the tool exited. Each counter that
// cannot be read is an error in the status.
func (c cgroup) final(st *Status) {
	fail := func(what string, err error) { st.Errors = append(st.Errors, what+": "+err.Error()) }
	if st.Samples == 0 {
		fail("memory.stat", errors.New("no sample read"))
	}
	if v, err := readInt(filepath.Join(c.pids, "pids.peak")); err == nil {
		st.ProcessesPeak = max(st.ProcessesPeak, v)
	}
	if v, err := statValue(filepath.Join(c.pids, "pids.events"), "max"); err == nil {
		st.ProcessesRefused = v
	} else {
		fail("pids.events", err)
	}
	if c.version == "v2" {
		if v, err := statValue(filepath.Join(c.memory, "memory.events"), "oom_kill"); err == nil {
			st.MemoryKills = v
		} else {
			fail("memory.events", err)
		}
		return
	}
	if v, err := statValue(filepath.Join(c.memory, "memory.oom_control"), "oom_kill"); err == nil {
		st.MemoryKills = v
	} else {
		fail("memory.oom_control", err)
	}
}

// statValue reads the value of key from a "key value" per line file.
func statValue(path, key string) (int64, error) {
	f, err := os.Open(path) // #nosec G304 -- cgroup files under cgroupRoot (findCgroup)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		k, v, ok := strings.Cut(s.Text(), " ")
		if ok && k == key {
			return strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		}
	}
	if err := s.Err(); err != nil {
		return 0, err
	}
	return 0, fmt.Errorf("no %q line", key)
}

// readInt reads a file holding one number.
func readInt(path string) (int64, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- cgroup files under cgroupRoot (findCgroup)
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
}
