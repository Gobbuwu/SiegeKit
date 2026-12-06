package sandbox

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/errkind"
)

// TestOpenPTY: the child sees a terminal on stdout and stderr with the
// window size Podman needs to draw its bars (ADR 0086).
func TestOpenPTY(t *testing.T) {
	ptm, pts, err := openPTY()
	if err != nil {
		t.Fatal(err)
	}
	defer ptm.Close()
	cmd := exec.Command("sh", "-c", "test -t 1 && test -t 2 && stty size <&2")
	cmd.Stdout, cmd.Stderr = pts, pts
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pts.Close()
	p := newProgress()
	done := make(chan struct{})
	go func() { defer close(done); p.readFrom(ptm) }()
	err = cmd.Wait()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		ptm.Close()
		<-done
	}
	if out := strings.TrimSpace(text(p)); err != nil || out != "40 160" {
		t.Errorf("err %v, output %q, want a terminal of 40 rows and 160 columns", err, out)
	}
}

// text is the output a progress kept, failing on a read error.
func text(p *progress) string {
	out, err := p.output()
	if err != nil {
		panic(err)
	}
	return out
}

// moves feeds chunks to a new progress and returns how many of them
// showed progress.
func moves(chunks ...string) (int, *progress) {
	p := newProgress()
	n := 0
	for _, c := range chunks {
		p.write([]byte(c))
		select {
		case <-p.moved:
			n++
		default:
		}
	}
	return n, p
}

// TestProgressRule uses output recorded from Docker 29.9.3 and Podman
// 4.9.3 on a pty (ADR 0086, measure/ in the project files).
func TestProgressRule(t *testing.T) {
	docker := func(mb string) string {
		return "\x1b[3A\x1b[2K\reade3cb68710: Downloading [======================>                            ]  " + mb + "/150MB\r\x1b[3B"
	}
	podman := func(mib, speed string) string {
		return "\x1b[1A\x1b[JCopying blob 25f1d6b1951a done   | \r\nCopying blob eade3cb68710 [=======>------------------------------] " + mib + " / 143.1MiB | " + speed + "\r\n"
	}
	for _, c := range []struct {
		name   string
		chunks []string
		want   int
	}{
		{"docker bytes move", []string{docker("67.11MB"), docker("68.16MB"), docker("69.21MB")}, 3},
		{"docker redraw of the same bytes", []string{docker("67.11MB"), docker("67.11MB")}, 1},
		{"podman bytes move", []string{podman("28.6MiB", "3.7 MiB/s"), podman("29.1MiB", "3.7 MiB/s")}, 2},
		{"podman stalled redraw, speed decays", []string{podman("28.6MiB", "3.7 MiB/s"), podman("28.6MiB", "3.7 MiB/s"), podman("28.6MiB", "1.2 MiB/s"), podman("28.6MiB", "0 B/s")}, 1},
		// Docker 29's extraction with the containerd store shows only a
		// timer while it writes the layer: progress, not a stall.
		{"extraction timer ticks", []string{"\x1b[2K\r25f1d6b1951a: Extracting 1 s\r", "\x1b[2K\r25f1d6b1951a: Extracting 2 s\r", "\x1b[2K\r25f1d6b1951a: Extracting 12 s\r"}, 3},
		{"new state", []string{"e19ca0ab7d07: Pulling fs layer\n", "e19ca0ab7d07: Download complete\n", "e19ca0ab7d07: Pull complete\n"}, 3},
		{"line split across reads", []string{"e19ca0ab7d07: Down", "loading 1MB/2MB\r", "e19ca0ab7d07: Downloading 1MB/2MB\r"}, 1},
		{"blank and control-only lines", []string{"\r\n\x1b[2K\r\n   \n"}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			if n, _ := moves(c.chunks...); n != c.want {
				t.Errorf("%d chunks showed progress, want %d", n, c.want)
			}
		})
	}
}

// TestProgressSeenFor: a line shown again after seenFor is progress (a
// layer that starts again from 0, fresh review of PR #124: Docker resumed
// with a Range the registry ignored); one redrawn sooner is not.
func TestProgressSeenFor(t *testing.T) {
	p := newProgress()
	clock := time.Unix(0, 0)
	p.now = func() time.Time { return clock }
	moved := func(line string) bool {
		p.write([]byte(line + "\r\n"))
		select {
		case <-p.moved:
			return true
		default:
			return false
		}
	}
	bar := "Copying blob x [==>  ] 3.0MiB / 30.0MiB | 1.0 MiB/s"
	if !moved(bar) {
		t.Fatal("first line not progress")
	}
	// Redrawn every 0.15 s for a minute: a stall, never progress.
	for range 400 {
		clock = clock.Add(150 * time.Millisecond)
		if moved(bar) {
			t.Fatalf("a redraw after %s counted as progress", clock.Sub(time.Unix(0, 0)))
		}
	}
	// Not shown for longer than seenFor, then shown again: progress.
	clock = clock.Add(seenFor + time.Second)
	if !moved(bar) {
		t.Error("a line shown again after seenFor did not count")
	}
}

// TestProgressReadError: a read error other than the output's end is kept;
// the end of the output (EIO on Linux, EOF on macOS) is not an error.
func TestProgressReadError(t *testing.T) {
	ptm, pts, err := openPTY()
	if err != nil {
		t.Fatal(err)
	}
	pts.Close()
	p := newProgress()
	p.readFrom(ptm)
	ptm.Close()
	if _, err := p.output(); err != nil {
		t.Errorf("the end of the output kept as an error: %v", err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	r.Close()
	p = newProgress()
	p.readFrom(r) // reading a closed file: os.ErrClosed, the pull's own Close
	if _, err := p.output(); err != nil {
		t.Errorf("the pull's own Close kept as an error: %v", err)
	}
	f, err := os.Open(t.TempDir()) // reading a directory fails otherwise
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p = newProgress()
	p.readFrom(f)
	if _, err := p.output(); err == nil {
		t.Error("a real read error was dropped")
	}
}

// TestProgressOutput: the text kept for the error line has no control
// sequences, so an engine (or a registry's message in its error) cannot
// write escape sequences to the person's terminal, and the last line is
// the engine's error even after bars.
func TestProgressOutput(t *testing.T) {
	_, p := moves("\x1b]0;title\x07\x1b[2K\rblob x [==>  ] 1MiB / 2MiB\r\n",
		"\x1b[31mError: initializing source docker://h/x/y: reading manifest in h/x/y: manifest unknown\x1b[0m\r\n")
	out := text(p)
	if strings.ContainsRune(out, 0x1b) || strings.Contains(out, "title") {
		t.Errorf("control sequences kept: %q", out)
	}
	line, final, _ := pullAnswer("h/x/y@sha256:"+zeros, out)
	if !final || !strings.HasSuffix(line, "manifest unknown") {
		t.Errorf("line %q final %v", line, final)
	}
	// A line with no end is still read, and an endless one is bounded.
	_, p = moves(strings.Repeat("a", lineMax+10))
	if text(p) == "" || len(p.partial) != 0 {
		t.Errorf("an endless line was not taken: %d bytes waiting", len(p.partial))
	}
	p = newProgress()
	p.write([]byte("no line end"))
	p.end()
	if strings.TrimSpace(text(p)) != "no line end" {
		t.Errorf("last line lost: %q", text(p))
	}
}

// stallEngine is scriptEngine with pullStall set to stall.
func stallEngine(t *testing.T, stall time.Duration, attempts ...string) (*Engine, func() int) {
	t.Helper()
	old := pullStall
	pullStall = stall
	t.Cleanup(func() { pullStall = old })
	return scriptEngine(t, attempts...)
}

// TestPullStall: a pull is ended when its output stops moving for
// pullStall, never while it moves however long it takes, and a stall is
// repeated like a dropped connection (ADR 0086).
func TestPullStall(t *testing.T) {
	const stall = 400 * time.Millisecond
	// 30 steps of 100 ms: 3 s in all, 7.5 times the stall limit.
	slow := `i=0; while [ $i -lt 30 ]; do i=$((i+1)); printf 'layer: Downloading %dMB/30MB\r' $i; sleep 0.1; done; echo; exit 0`
	silent := `echo 'layer: Downloading 3MB/30MB'; exec sleep 60`
	redraw := `while :; do printf 'Copying blob x [==>  ] 3.0MiB / 30.0MiB | 1.0 MiB/s\r\n'; sleep 0.05; done`
	for _, c := range []struct {
		name     string
		attempts []string
		calls    int
		stalled  bool
		want     string // "" for success
	}{
		{"slow but moving", []string{slow}, 1, false, ""},
		{"silent stall, every attempt", []string{silent}, 4, true, "stalled: no download progress for 400ms; the engine last showed: layer: Downloading 3MB/30MB (attempt 4 of 4)"},
		{"redrawn stall", []string{redraw}, 4, true, "Copying blob x [==>  ] 3.0MiB / 30.0MiB | 1.0 MiB/s (attempt 4 of 4)"},
		{"stall, then a good pull", []string{silent, "exit 0"}, 2, false, ""},
		{"stall with no output", []string{"exec sleep 60"}, 4, true, "the engine last showed: nothing (attempt 4 of 4)"},
		{"error after progress is still final", []string{"echo 'layer: Downloading 3MB/30MB'; echo 'Error: reading manifest sha256:1 in h/x/y: manifest unknown' >&2; exit 125"}, 1, false, "manifest unknown"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, calls := stallEngine(t, stall, c.attempts...)
			start := time.Now()
			err := e.Pull(context.Background(), testImage)
			took := time.Since(start)
			if n := calls(); n != c.calls {
				t.Errorf("%d pulls, want %d", n, c.calls)
			}
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Errorf("err %v, want %q", err, c.want)
			}
			if c.stalled != errors.Is(err, errkind.ErrTimeout) {
				t.Errorf("err %v: typed timeout %v, want %v", err, !c.stalled, c.stalled)
			}
			if c.stalled && !strings.Contains(fmt.Sprint(err), testImage+" stalled: no download progress for 400ms") {
				t.Errorf("err %v does not say which image stalled and for how long", err)
			}
			// Each stalled attempt ends at most a second after its stall.
			if limit := time.Duration(c.calls)*(stall+time.Second) + 3*time.Second; c.stalled && took > limit {
				t.Errorf("took %s, want at most %s", took, limit)
			}
		})
	}
}

// TestPullWithoutTerminal: where no terminal can be opened, the pull still
// runs, quietly and with no progress limit, as before ADR 0086.
func TestPullWithoutTerminal(t *testing.T) {
	e, calls := stallEngine(t, 200*time.Millisecond, `echo "$@" > "$(dirname "$0")/args"; sleep 1`)
	openTerminal = func() (*os.File, *os.File, error) { return nil, nil, errors.New("no ptys left") }
	t.Cleanup(func() { openTerminal = openPTY })
	if err := e.Pull(context.Background(), testImage); err != nil || calls() != 1 {
		t.Errorf("err %v, %d pulls", err, calls())
	}
	args, _ := os.ReadFile(filepath.Join(filepath.Dir(e.Bin), "args"))
	if strings.TrimSpace(string(args)) != "pull --quiet "+testImage {
		t.Errorf("engine args %q", args)
	}
}

// TestPullChildHoldsTerminal: an engine that leaves a child holding the
// terminal does not hold the pull past waitDelay.
func TestPullChildHoldsTerminal(t *testing.T) {
	e, _ := stallEngine(t, time.Minute, "sleep 60 & exit 0")
	start := time.Now()
	if err := e.Pull(context.Background(), testImage); err != nil {
		t.Errorf("err %v", err)
	}
	if took := time.Since(start); took > waitDelay+3*time.Second {
		t.Errorf("took %s", took)
	}
}

// TestPullStallRealEngine pulls through a local registry whose blob
// downloads are slow or stall, on the engine CI runs (ADR 0086): a slow
// download that keeps moving is never ended, and a stalled one is ended
// and repeated. It shows that the engine prints progress on the terminal
// SiegeKit gives it (rootless Podman and rootful Docker, amd64 and arm64
// in CI). It is skipped on rootless Docker, whose daemon cannot reach the
// host's 127.0.0.1.
func TestPullStallRealEngine(t *testing.T) {
	e := engine(t)
	if info, err := e.Describe(context.Background()); err == nil && info.Rootless && info.Engine == "docker" {
		t.Skip("a rootless Docker daemon cannot reach the host's 127.0.0.1, where the test registry listens")
	}
	reg := newSlowRegistry(t)
	conf := filepath.Join(t.TempDir(), "registries.conf")
	if err := os.WriteFile(conf, []byte("[[registry]]\nlocation = \""+reg.host+"\"\ninsecure = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONTAINERS_REGISTRIES_CONF", conf) // Podman: plain HTTP to this test registry only; Docker allows 127.0.0.0/8
	oldStall := pullStall
	// 10 s: on CI's rootless Podman (amd64, under the parallel package
	// tests' load) a 5 s limit once ended the slow pull below.
	pullStall = 10 * time.Second
	t.Cleanup(func() { pullStall = oldStall })
	img := reg.host + "/siegekit/stall-test@" + reg.digest
	rmi := func() {
		c := e.command(context.Background(), MetaLimit, "rmi", "--force", img)
		defer c.cancel()
		_ = c.Run()
	}
	rmi()
	t.Cleanup(rmi)

	// 3 MB at 150 kB/s: about 20 s, twice the stall limit. One attempt
	// only, so an ended pull shows what the engine showed last.
	reg.rate.Store(150_000)
	start := time.Now()
	if out, err := e.pullOnce(context.Background(), img); err != nil {
		t.Fatalf("a slow pull that kept moving was ended after %s: %v\nengine output:\n%s", time.Since(start), err, out)
	}
	took := time.Since(start)
	if took < pullStall {
		t.Fatalf("pull took %s, shorter than the stall limit: the test shows nothing", took)
	}
	t.Logf("slow pull: %s", took)
	rmi()

	// The first download stalls after 1 MB; the next one is served.
	reg.rate.Store(0)
	reg.stallFirst.Store(true)
	reg.blobGets.Store(0)
	start = time.Now()
	if err := e.Pull(context.Background(), img); err != nil {
		t.Fatalf("a stall was not repeated: %v", err)
	}
	if n := reg.blobGets.Load(); n != 2 {
		t.Errorf("%d layer downloads, want 2 (a stall, then a good one)", n)
	}
	if took := time.Since(start); took < pullStall || took > pullStall+30*time.Second {
		t.Errorf("stalled pull took %s, want just over %s", took, pullStall)
	}
	if ok, err := e.HasImage(context.Background(), img); !ok || err != nil {
		t.Errorf("image not there after the repeat: %v %v", ok, err)
	}
}

type slowRegistry struct {
	host, digest string
	rate         atomic.Int64 // bytes per second for blobs, 0: full speed
	stallFirst   atomic.Bool  // the first blob download stalls after 1 MB
	blobGets     atomic.Int64 // layer downloads started
}

// newSlowRegistry serves one OCI image (one 3 MB layer of random bytes)
// over plain HTTP on 127.0.0.1.
func newSlowRegistry(t *testing.T) *slowRegistry {
	t.Helper()
	data := make([]byte, 3_000_000)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	if err := tw.WriteHeader(&tar.Header{Name: "data", Mode: 0o644, Size: int64(len(data)), ModTime: time.Unix(0, 0)}); err != nil {
		t.Fatal(err)
	}
	tw.Write(data)
	tw.Close()
	var layer bytes.Buffer
	gz := gzip.NewWriter(&layer)
	gz.Write(tarBuf.Bytes())
	gz.Close()
	sum := func(b []byte) string { s := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(s[:]) }
	config, _ := json.Marshal(map[string]any{
		"architecture": runtime.GOARCH, "os": "linux",
		"config": map[string]any{}, "rootfs": map[string]any{"type": "layers", "diff_ids": []string{sum(tarBuf.Bytes())}},
	})
	manifest, _ := json.Marshal(map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": sum(config), "size": len(config)},
		"layers": []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": sum(layer.Bytes()), "size": layer.Len()}},
	})
	blobs := map[string][]byte{sum(config): config, sum(layer.Bytes()): layer.Bytes()}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &slowRegistry{host: ln.Addr().String(), digest: sum(manifest)}
	stop := make(chan struct{})
	layerDigest := sum(layer.Bytes())
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/", func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
		p := req.URL.Path
		var body []byte
		switch {
		case p == "/v2/":
			return
		case strings.HasSuffix(p, "/manifests/"+r.digest):
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			body = manifest
		case strings.Contains(p, "/blobs/"):
			d := p[strings.LastIndex(p, "/")+1:]
			if body = blobs[d]; body == nil {
				http.NotFound(w, req)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
		default:
			http.NotFound(w, req)
			return
		}
		d := sum(body)
		w.Header().Set("Docker-Content-Digest", d)
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		if req.Method == http.MethodHead {
			return
		}
		if d != layerDigest {
			w.Write(body)
			return
		}
		stall := r.blobGets.Add(1) == 1 && r.stallFirst.Load()
		rate := r.rate.Load()
		for sent := 0; sent < len(body); {
			n := min(32<<10, len(body)-sent)
			if stall && sent >= 1_000_000 {
				select { // the connection stays open and sends nothing
				case <-req.Context().Done():
				case <-stop:
				}
				return
			}
			if _, err := w.Write(body[sent : sent+n]); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			sent += n
			if rate > 0 {
				time.Sleep(time.Duration(int64(n) * int64(time.Second) / rate))
			}
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	t.Cleanup(func() { close(stop); srv.Close() })
	return r
}
