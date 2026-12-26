package deps

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
	"github.com/Gobbuwu/SiegeKit/plugins"
)

type eng struct {
	have   map[string]bool
	pulled int
}

func (e *eng) HasImage(_ context.Context, image string) (bool, error) { return e.have[image], nil }
func (e *eng) Pull(_ context.Context, image string) error {
	e.pulled++
	e.have[image] = true
	return nil
}

type noRun struct{ t *testing.T }

func (n noRun) Run(context.Context, sandbox.Spec) (*sandbox.Result, error) {
	n.t.Error("nothing should run")
	return nil, errors.New("no")
}

type badSizer struct{}

func (badSizer) DownloadSize(context.Context, string, string) (int64, error) {
	return 0, errors.New("offline")
}

func trivy(t *testing.T) []*manifest.Manifest {
	all, err := plugins.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range all {
		if m.ID == "trivy" {
			return []*manifest.Manifest{m}
		}
	}
	t.Fatal("no trivy")
	return nil
}

func TestPlanAndInstall(t *testing.T) {
	oldVMRelay := usesVMRelay
	usesVMRelay = func() bool { return false }
	t.Cleanup(func() { usesVMRelay = oldVMRelay })
	LookPath = func(string) (string, error) { return "", errors.New("none") }
	t.Cleanup(func() { LookPath = defaultLookPath })
	ms := trivy(t)
	root := t.TempDir()
	e := &eng{have: map[string]bool{}}
	ds, err := Plan(context.Background(), e, ms, Roots{Data: root})
	if err != nil || len(ds) != 2 || ds[0].Kind != Image || ds[1].Kind != Data || ds[0].Installed || ds[1].Installed {
		t.Fatalf("plan %+v %v", ds, err)
	}
	AddSizes(context.Background(), badSizer{}, ds)
	if ds[0].Size != -1 {
		t.Errorf("unknown size should stay -1, got %d", ds[0].Size)
	}
	var out bytes.Buffer
	Describe(&out, ds)
	if !strings.Contains(out.String(), "1. trivy 0.76.2 container image (size not known in advance)") {
		t.Errorf("describe: %s", out.String())
	}
	// Data was chosen but its image was not: nothing is downloaded and the
	// reason names the image.
	un, _, err := Install(context.Background(), e, noRun{t}, ds, ds[1:], Roots{Data: root}, func(d Dep) report.Unavailable { return report.Skip(report.CauseDeclined, "declined "+d.Name()) }, &out)
	if err != nil || un["trivy"].Status() != report.Skipped || un["trivy"].Reason() != "declined trivy 0.76.2 container image" || un["trivy"].Cause() != report.CauseDeclined || e.pulled != 0 {
		t.Errorf("install %+v %v pulled %d", un, err, e.pulled)
	}
	// Data counts as installed only with its stamp.
	os.Mkdir(filepath.Join(root, "trivy"), 0o700)
	if dataInstalled(root, "trivy") {
		t.Error("data without stamp counted as installed")
	}
	os.WriteFile(filepath.Join(root, "trivy.updated"), []byte("x"), 0o600)
	if !dataInstalled(root, "trivy") || dataInstalled("", "trivy") {
		t.Error("dataInstalled")
	}
}

func TestParseAnswer(t *testing.T) {
	ms := trivy(t)
	missing := []Dep{{Kind: Image, Plugin: ms[0]}, {Kind: Data, Plugin: ms[0]}}
	for a, want := range map[string]int{"a": 2, "YES": 2, "": 0, "n": 0, "none": 0, "2": 1, "1, 2": 2, "1 1": 1} {
		got, ok := parseAnswer(a, missing)
		if !ok || len(got) != want {
			t.Errorf("%q: %d %v, want %d", a, len(got), ok, want)
		}
	}
	for _, a := range []string{"3", "0", "-1", "x", "1,x"} {
		if _, ok := parseAnswer(a, missing); ok {
			t.Errorf("%q accepted", a)
		}
	}
	var out bytes.Buffer
	if got := Ask(strings.NewReader("x\n2"), &out, missing); len(got) != 1 || got[0].Kind != Data {
		t.Errorf("ask: %+v %s", got, out.String())
	}
}

func TestHumanSize(t *testing.T) {
	for n, want := range map[int64]string{1: "1 KiB", 42 << 20: "42 MiB", 3 << 29: "1.5 GiB"} {
		if got := humanSize(n); got != want {
			t.Errorf("%d: %q, want %q", n, got, want)
		}
	}
}

func TestEngineHelp(t *testing.T) {
	if !strings.Contains(EngineHelp("darwin"), "Docker Desktop") || !strings.Contains(EngineHelp("linux"), "docs.docker.com/engine/install") {
		t.Error("help text")
	}
}

type pullFail struct {
	eng
	err error
}

func (e *pullFail) Pull(context.Context, string) error {
	e.pulled++
	return e.err
}

type hasErr struct{ eng }

func (hasErr) HasImage(context.Context, string) (bool, error) {
	return false, errors.New("daemon down")
}

type sizer int64

func (s sizer) DownloadSize(context.Context, string, string) (int64, error) { return int64(s), nil }

// dataRun is an update container: it writes data when ok, fails otherwise.
type dataRun struct{ ok bool }

func (d dataRun) Run(_ context.Context, s sandbox.Spec) (*sandbox.Result, error) {
	if !d.ok {
		return &sandbox.Result{Status: sandbox.Completed, ExitCode: 1, Stderr: "no network"}, nil
	}
	if err := os.WriteFile(filepath.Join(s.DataDir, "db"), []byte("x"), 0o600); err != nil {
		return nil, err
	}
	return &sandbox.Result{Status: sandbox.Completed}, nil
}

func builtins(t *testing.T, ids ...string) []*manifest.Manifest {
	t.Helper()
	all, err := plugins.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	var out []*manifest.Manifest
	for _, id := range ids {
		for _, m := range all {
			if m.ID == id {
				out = append(out, m)
			}
		}
	}
	if len(out) != len(ids) {
		t.Fatalf("found %d of %v", len(out), ids)
	}
	return out
}

func TestPlanSharedImageAndHostTool(t *testing.T) {
	LookPath = func(name string) (string, error) { return "/usr/bin/" + name, nil }
	t.Cleanup(func() { LookPath = defaultLookPath })
	ms := builtins(t, "gitleaks", "gitleaks-history", "checkov")
	e := &eng{have: map[string]bool{}}
	img, _ := runner.ImageFor(ms[2])
	e.have[img] = true // checkov installed
	ds, err := Plan(context.Background(), e, ms, Roots{})
	if err != nil || len(ds) != 2 {
		t.Fatalf("plan %+v %v", ds, err)
	}
	if ds[0].NeededBy() != "gitleaks, gitleaks-history" || ds[0].HostPath != "/usr/bin/gitleaks" {
		t.Errorf("shared image %+v needed by %q", ds[0], ds[0].NeededBy())
	}
	if !ds[1].Installed || ds[1].HostPath != "" {
		t.Errorf("installed image %+v", ds[1])
	}
	AddSizes(context.Background(), sizer(24<<20), ds)
	if ds[0].Size != 24<<20 || ds[1].Size != -1 {
		t.Errorf("sizes %d %d", ds[0].Size, ds[1].Size)
	}
	var out bytes.Buffer
	Describe(&out, ds)
	for _, want := range []string{
		"Already installed (not downloaded again): checkov",
		"1. gitleaks 8.30.1 container image (24 MiB download), needed by: gitleaks, gitleaks-history",
		"gitleaks was found on your system at /usr/bin/gitleaks, but SiegeKit uses its own sandboxed, pinned copy.",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("describe lacks %q:\n%s", want, out.String())
		}
	}
	// Nothing missing: only the installed line.
	out.Reset()
	Describe(&out, ds[1:])
	if strings.Contains(out.String(), "Missing") {
		t.Errorf("describe: %s", out.String())
	}
	if _, err := Plan(context.Background(), &hasErr{}, ms, Roots{}); err == nil {
		t.Error("engine error not returned")
	}
}

func TestInstallPullsAndUpdates(t *testing.T) {
	oldVMRelay := usesVMRelay
	usesVMRelay = func() bool { return false }
	t.Cleanup(func() { usesVMRelay = oldVMRelay })
	LookPath = func(string) (string, error) { return "", errors.New("none") }
	t.Cleanup(func() { LookPath = defaultLookPath })
	ms := builtins(t, "trivy", "gitleaks")
	root := filepath.Join(t.TempDir(), "data")
	e := &eng{have: map[string]bool{}}
	ds, err := Plan(context.Background(), e, ms, Roots{Data: root})
	if err != nil || len(ds) != 3 {
		t.Fatalf("plan %+v %v", ds, err)
	}
	var out bytes.Buffer
	never := func(Dep) report.Unavailable { t.Error("everything was chosen"); return report.Unavailable{} }

	// Everything chosen, data update fails: trivy fails, gitleaks is fine.
	un, _, err := Install(context.Background(), e, dataRun{ok: false}, ds, ds, Roots{Data: root}, never, &out)
	if err != nil || e.pulled != 2 || len(un) != 1 || un["trivy"].Status() != report.Failed || un["trivy"].Cause() != report.CauseMissingDependency || !strings.Contains(un["trivy"].Reason(), "could not download data") {
		t.Fatalf("install %+v %v pulled %d", un, err, e.pulled)
	}
	if !strings.Contains(out.String(), "Downloading trivy 0.76.2 container image...") || !strings.Contains(out.String(), "Downloading tool data") {
		t.Errorf("output: %s", out.String())
	}

	// Images now installed; the data update succeeds.
	ds, _ = Plan(context.Background(), e, ms, Roots{Data: root})
	un, _, err = Install(context.Background(), e, dataRun{ok: true}, ds, ds, Roots{Data: root}, never, &out)
	if err != nil || len(un) != 0 || !dataInstalled(root, "trivy") {
		t.Errorf("install %+v %v, data installed %v", un, err, dataInstalled(root, "trivy"))
	}

	// Data chosen but no data directory known.
	empty := &eng{have: map[string]bool{}}
	ds, _ = Plan(context.Background(), empty, ms[:1], Roots{})
	if _, _, err := Install(context.Background(), empty, dataRun{ok: true}, ds, ds, Roots{}, never, &out); err == nil {
		t.Error("no error without a data directory")
	}
}

func TestInstallPullFailure(t *testing.T) {
	oldVMRelay := usesVMRelay
	usesVMRelay = func() bool { return false }
	t.Cleanup(func() { usesVMRelay = oldVMRelay })
	LookPath = func(string) (string, error) { return "", errors.New("none") }
	t.Cleanup(func() { LookPath = defaultLookPath })
	ms := builtins(t, "trivy", "gitleaks", "gitleaks-history")
	e := &pullFail{eng: eng{have: map[string]bool{}}, err: errors.New("registry unreachable")}
	ds, err := Plan(context.Background(), e, ms, Roots{Data: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	un, _, err := Install(context.Background(), e, noRun{t}, ds, ds, Roots{Data: t.TempDir()}, func(Dep) report.Unavailable { return report.Unavailable{} }, &out)
	if err != nil {
		t.Fatal(err)
	}
	// Every user of a failed image fails; trivy's data is not attempted.
	for _, id := range []string{"trivy", "gitleaks", "gitleaks-history"} {
		if un[id].Status() != report.Failed || !strings.Contains(un[id].Reason(), "registry unreachable") {
			t.Errorf("%s: %+v", id, un[id])
		}
	}
	if strings.Contains(out.String(), "tool data") {
		t.Errorf("data downloaded without its image: %s", out.String())
	}

	// A cancelled run returns the context error, not a per-plugin failure.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := Install(ctx, e, noRun{t}, ds, ds, Roots{Data: t.TempDir()}, func(Dep) report.Unavailable { return report.Unavailable{} }, &out); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

type stallFirst struct {
	eng
	pulls []string
}

func (e *stallFirst) Pull(_ context.Context, image string) error {
	e.pulls = append(e.pulls, image)
	if len(e.pulls) == 1 {
		return fmt.Errorf("download failed: %s stalled (attempt 4 of 4): %w", image, errkind.ErrTimeout)
	}
	return errors.New("registry unreachable")
}

// TestInstallStopsAfterStall: once a download's last attempt from a
// registry stalled, that registry's other images are not tried and say why;
// another failure does not stop the rest (ADR 0086).
func TestInstallStopsAfterStall(t *testing.T) {
	oldVMRelay := usesVMRelay
	usesVMRelay = func() bool { return false }
	t.Cleanup(func() { usesVMRelay = oldVMRelay })
	LookPath = func(string) (string, error) { return "", errors.New("none") }
	t.Cleanup(func() { LookPath = defaultLookPath })
	ms := builtins(t, "trivy", "gitleaks", "gosec", "bandit")
	e := &stallFirst{eng: eng{have: map[string]bool{}}}
	ds, err := Plan(context.Background(), e, ms, Roots{Data: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	un, _, err := Install(context.Background(), e, noRun{t}, ds, ds, Roots{Data: t.TempDir()}, func(Dep) report.Unavailable { return report.Unavailable{} }, &out)
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := strings.Cut(e.pulls[0], "/")
	for _, p := range e.pulls[1:] {
		if host, _, _ := strings.Cut(p, "/"); host == first {
			t.Errorf("%s pulled after a stall on %s", p, first)
		}
	}
	var skipped, otherHost int
	for _, d := range ds {
		if d.Kind != Image {
			continue
		}
		host, _, _ := strings.Cut(d.Image, "/")
		for _, m := range d.users() {
			r := un[m.ID].Reason()
			switch {
			case d.Image == e.pulls[0]:
				if !strings.Contains(r, "stalled") {
					t.Errorf("%s: %q", m.ID, r)
				}
			case host == first:
				skipped++
				if un[m.ID].Status() != report.Failed || !strings.Contains(r, "not downloaded, because the download of") || !strings.Contains(r, "from "+first+" stalled") {
					t.Errorf("%s: %q", m.ID, r)
				}
			default:
				otherHost++
				if !strings.Contains(r, "registry unreachable") {
					t.Errorf("%s: %q", m.ID, r)
				}
			}
		}
	}
	if skipped == 0 || otherHost == 0 {
		t.Errorf("test shows nothing: %d skipped on %s, %d on another registry (pulls %v)", skipped, first, otherHost, e.pulls)
	}
}

func TestNoEngine(t *testing.T) {
	ms := builtins(t, "trivy", "gitleaks")
	un := NoEngine(ms, "no engine")
	if len(un) != 2 || un["trivy"].Status() != report.Skipped || un["gitleaks"].Reason() != "no engine" || un["gitleaks"].Cause() != report.CauseMissingDependency {
		t.Errorf("%+v", un)
	}
}

// fileTool returns a plugin with an image and the given pinned files.
func fileTool(id string, as ...manifest.Artifact) *manifest.Manifest {
	arts := []manifest.Artifact{{Platform: "any", Kind: "oci-image", Ref: "docker.io/library/alpine@sha256:" + strings.Repeat("a", 64), SHA256: strings.Repeat("a", 64)}}
	return &manifest.Manifest{ID: id, Tool: &manifest.Tool{Name: "tool", Version: "1.0.0", Artifacts: append(arts, as...)}}
}

func TestFiles(t *testing.T) {
	LookPath = func(string) (string, error) { return "", errors.New("none") }
	t.Cleanup(func() { LookPath = defaultLookPath; FetchFile = defaultFetchFile })
	shared := manifest.Artifact{Platform: "any", Kind: "archive", Ref: "https://github.com/o/r/releases/download/v1/list.tar.gz", SHA256: strings.Repeat("1", 64), Size: 3 << 20, Mount: "/siegekit/files/list"}
	own := manifest.Artifact{Platform: "linux/" + runtime.GOARCH, Kind: "binary", Ref: "https://github.com/o/r/releases/download/v1/tool", SHA256: strings.Repeat("2", 64), Size: 2048, Mount: "/siegekit/files/tool"}
	other := manifest.Artifact{Platform: "darwin/arm64", Kind: "binary", Ref: "https://github.com/o/r/releases/download/v1/tool-mac", SHA256: strings.Repeat("3", 64), Size: 2048, Mount: "/siegekit/files/tool"}
	p1, p2 := fileTool("p1", shared, own, other), fileTool("p2", shared)
	e := &eng{have: map[string]bool{}}
	e.have["docker.io/library/alpine@sha256:"+strings.Repeat("a", 64)] = true
	root := t.TempDir()
	ds, err := Plan(context.Background(), e, []*manifest.Manifest{p1, p2}, Roots{Files: root})
	if err != nil {
		t.Fatal(err)
	}
	// One image (shared), the shared list once, the linux binary; never the
	// file for another platform.
	if len(ds) != 3 || ds[1].Kind != File || ds[1].NeededBy() != "p1, p2" || ds[2].Artifact.SHA256 != own.SHA256 || ds[1].Size != 3<<20 {
		t.Fatalf("plan %+v", ds)
	}
	var out bytes.Buffer
	Describe(&out, ds)
	for _, want := range []string{"1. tool 1.0.0 file list.tar.gz (3 MiB download), needed by: p1, p2", "2. tool 1.0.0 file tool (2 KiB download), needed by: p1"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("describe lacks %q:\n%s", want, out.String())
		}
	}
	// Two files of one plugin are two choices.
	missing := Missing(ds)
	if got, ok := parseAnswer("1,2,2", missing); !ok || len(got) != 2 {
		t.Errorf("answer: %d %v", len(got), ok)
	}

	// The shared list is declined and the binary fails: p1 keeps the first
	// reason, p2 is skipped.
	var fetched []string
	FetchFile = func(_ context.Context, r string, a manifest.Artifact) error {
		fetched = append(fetched, path.Base(a.Ref))
		if r != root {
			t.Errorf("root %q", r)
		}
		if path.Base(a.Ref) == "tool" {
			return errors.New("SHA-256 mismatch")
		}
		return nil
	}
	un, _, err := Install(context.Background(), e, noRun{t}, ds, missing[1:], Roots{Files: root}, func(d Dep) report.Unavailable { return report.Skip(report.CauseDeclined, "declined "+d.Name()) }, &out)
	if err != nil || len(fetched) != 1 || fetched[0] != "tool" {
		t.Fatalf("install %v fetched %v", err, fetched)
	}
	if un["p1"].Reason() != "declined tool 1.0.0 file list.tar.gz" || un["p2"].Status() != report.Skipped {
		t.Errorf("unavailable %+v", un)
	}
	// All chosen, the binary fails: only p1 fails, with the reason.
	un, _, err = Install(context.Background(), e, noRun{t}, ds, missing, Roots{Files: root}, nil, &out)
	if err != nil || un["p1"].Status() != report.Failed || !strings.Contains(un["p1"].Reason(), "could not install tool 1.0.0 file tool: SHA-256 mismatch") {
		t.Errorf("install %+v %v", un, err)
	}
	if _, ok := un["p2"]; ok {
		t.Errorf("p2 marked: %+v", un)
	}
	// No directory for files.
	if _, _, err := Install(context.Background(), e, noRun{t}, ds, missing, Roots{}, nil, &out); err == nil {
		t.Error("no error without a files directory")
	}
	// A cancelled download is the context error.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := Install(ctx, e, noRun{t}, ds, missing, Roots{Files: root}, nil, &out); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
	// Installed only with the unpacked directory and its marker.
	os.Mkdir(filepath.Join(root, own.SHA256), 0o755)
	os.WriteFile(filepath.Join(root, own.SHA256+".ok"), nil, 0o600)
	ds, _ = Plan(context.Background(), e, []*manifest.Manifest{p1, p2}, Roots{Files: root})
	if !ds[2].Installed || ds[1].Installed {
		t.Errorf("installed: %+v", ds)
	}
	if ds, _ = Plan(context.Background(), e, []*manifest.Manifest{p1}, Roots{}); ds[2].Installed {
		t.Error("installed without a files directory")
	}
}

// goExec answers the Go module containers: the presence check with
// present, the download with exit code dl.
type goExec struct {
	present bool
	dl      int
	specs   []sandbox.Spec
}

func (g *goExec) Run(_ context.Context, s sandbox.Spec) (*sandbox.Result, error) {
	g.specs = append(g.specs, s)
	code := g.dl
	if s.Network == "none" && !g.present {
		code = 1
	} else if s.Network == "none" {
		code = 0
	}
	return &sandbox.Result{Status: sandbox.Completed, ExitCode: code, Stderr: "go: not found\n"}, nil
}

func gosecPlugin(t *testing.T) *manifest.Manifest {
	all, err := plugins.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range all {
		if m.ID == "gosec" {
			return m
		}
	}
	t.Fatal("no gosec")
	return nil
}

func TestGoModules(t *testing.T) {
	LookPath = func(string) (string, error) { return "", errors.New("none") }
	t.Cleanup(func() { LookPath = defaultLookPath })
	m := gosecPlugin(t)
	image, _ := runner.ImageFor(m)
	target := t.TempDir()
	os.WriteFile(filepath.Join(target, "go.mod"), []byte("module x\nrequire (\n\texample.com/a v1.0.0\n\texample.com/b v1.0.0\n)\n"), 0o644)
	ctx := context.Background()
	plan := func(e *eng, g *goExec, roots Roots) []Dep {
		t.Helper()
		ds, err := Plan(ctx, e, []*manifest.Manifest{m}, roots)
		if err == nil {
			ds, err = PlanGo(ctx, g, ds, []*manifest.Manifest{m}, roots)
		}
		if err != nil {
			t.Fatal(err)
		}
		return ds
	}

	// No target (siegekit update, URL scans) or no go.mod: nothing added.
	if ds := plan(&eng{have: map[string]bool{image: true}}, &goExec{}, Roots{Data: t.TempDir()}); len(ds) != 1 {
		t.Errorf("no target: %+v", ds)
	}
	if ds := plan(&eng{have: map[string]bool{image: true}}, &goExec{}, Roots{Data: t.TempDir(), Target: t.TempDir()}); len(ds) != 1 {
		t.Errorf("no go.mod: %+v", ds)
	}

	// Image missing: no check can run, the modules are offered with it.
	g := &goExec{present: true}
	data := t.TempDir()
	os.MkdirAll(filepath.Join(data, "gomod"), 0o755)
	ds := plan(&eng{have: map[string]bool{}}, g, Roots{Data: data, Target: target})
	if len(ds) != 2 || ds[1].Kind != GoModules || ds[1].Installed || len(g.specs) != 0 {
		t.Fatalf("image missing: %+v, %d runs", ds, len(g.specs))
	}
	var out bytes.Buffer
	Describe(&out, ds)
	if !strings.Contains(out.String(), "2. Go modules for gosec: 2 modules named in your go.mod files, from proxy.golang.org, which sees their names and versions (size not known in advance), needed by: gosec") {
		t.Errorf("describe: %s", out.String())
	}

	// Image present and every module in the cache: installed, no question.
	g = &goExec{present: true}
	ds = plan(&eng{have: map[string]bool{image: true}}, g, Roots{Data: data, Target: target})
	if len(ds) != 2 || !ds[1].Installed || len(g.specs) != 1 || g.specs[0].Network != "none" {
		t.Fatalf("present: %+v, %d runs", ds, len(g.specs))
	}
	out.Reset()
	Describe(&out, ds)
	if !strings.Contains(out.String(), "Go modules for gosec (in SiegeKit's module cache)") {
		t.Errorf("describe installed: %s", out.String())
	}

	// Missing modules. Declined: gosec still runs, with a note.
	g = &goExec{}
	roots := Roots{Data: data, Target: target, Egress: sandbox.Egress{Proxy: "http://p:1"}}
	ds = plan(&eng{have: map[string]bool{image: true}}, g, roots)
	if ds[1].Installed {
		t.Fatal("counted as installed")
	}
	declined := func(d Dep) report.Unavailable { return report.Skip(report.CauseDeclined, "you declined "+d.Name()) }
	un, notes, err := Install(ctx, &eng{have: map[string]bool{image: true}}, g, ds, nil, roots, declined, &out)
	if err != nil || len(un) != 0 || !strings.HasPrefix(notes["gosec"], "The Go module download was not done: you declined Go modules for gosec") {
		t.Errorf("declined: %v %v %v", un, notes, err)
	}
	// Chosen: downloaded through the person's proxy.
	g.specs = nil
	un, notes, err = Install(ctx, &eng{have: map[string]bool{image: true}}, g, ds, ds[1:], roots, declined, &out)
	if err != nil || len(un) != 0 || len(notes) != 0 || len(g.specs) != 1 || g.specs[0].Network != "egress" || g.specs[0].Egress != roots.Egress {
		t.Errorf("chosen: %v %v %v %+v", un, notes, err, g.specs)
	}
	// The download fails: gosec runs, and the note says why.
	g = &goExec{dl: 1}
	un, notes, err = Install(ctx, &eng{have: map[string]bool{image: true}}, g, ds, ds[1:], roots, declined, &out)
	if err != nil || len(un) != 0 || !strings.Contains(notes["gosec"], "The Go module download did not complete: go mod download failed in 1 of 1 module folders: . (go: not found)") {
		t.Errorf("failed: %v %v %v", un, notes, err)
	}
	// The image was declined: gosec is skipped for that, and no module
	// is downloaded.
	ds = plan(&eng{have: map[string]bool{}}, g, roots)
	g.specs = nil
	un, notes, err = Install(ctx, &eng{have: map[string]bool{}}, g, ds, ds[1:], roots, declined, &out)
	if err != nil || un["gosec"].Status() != report.Skipped || len(notes) != 0 || len(g.specs) != 0 {
		t.Errorf("image declined: %v %v %v %d", un, notes, err, len(g.specs))
	}
	// Engine already hung: Go module download is skipped without launching a container.
	ds = plan(&eng{have: map[string]bool{image: true}}, g, roots)
	hg := &hungGoExec{goExec: &goExec{}, why: "the engine did not answer within 30s"}
	un, notes, err = Install(ctx, &eng{have: map[string]bool{image: true}}, hg, ds, ds[1:], roots, declined, &out)
	if err != nil || len(un) != 0 || len(hg.specs) != 0 || !strings.Contains(notes["gosec"], "an earlier container command timed out waiting for the engine") {
		t.Errorf("hung engine: un=%v notes=%v err=%v specs=%d", un, notes, err, len(hg.specs))
	}
}

type hungGoExec struct {
	*goExec
	why string
}

func (h *hungGoExec) Hung() string { return h.why }

// timeoutSizer times out on every image and counts the calls.
type timeoutSizer struct{ calls int }

func (s *timeoutSizer) DownloadSize(context.Context, string, string) (int64, error) {
	s.calls++
	return 0, fmt.Errorf("get manifest: %w", context.DeadlineExceeded)
}

// TestAddSizesStopsAfterATimeout checks that a stalled registry costs one
// request's time limit, not one per image (ADR 0076).
func TestAddSizesStopsAfterATimeout(t *testing.T) {
	ds := []Dep{{Kind: Image, Image: "a"}, {Kind: Image, Image: "b"}, {Kind: Image, Image: "c"}}
	for i := range ds {
		ds[i].Size = -1
	}
	s := &timeoutSizer{}
	AddSizes(context.Background(), s, ds)
	if s.calls != 1 {
		t.Errorf("asked %d times after a timeout, want 1", s.calls)
	}
	for _, d := range ds {
		if d.Size != -1 {
			t.Errorf("%s: size %d, want -1 (unknown)", d.Image, d.Size)
		}
	}
}

func TestPlanDistinguishesBinaryFileNames(t *testing.T) {
	LookPath = func(string) (string, error) { return "", errors.New("none") }
	t.Cleanup(func() { LookPath = defaultLookPath })
	sha := strings.Repeat("a", 64)
	img := sandbox.RelayImage
	mk := func(id, file string) *manifest.Manifest {
		f := false
		return &manifest.Manifest{
			ID: id, Family: "sast", Mode: "passive", Destructive: &f, Targets: []string{"repo"}, Network: "none",
			Tool: &manifest.Tool{
				Name: "tool", Version: "1.0.0", License: "MIT", Homepage: "https://example.com",
				Artifacts: []manifest.Artifact{
					{Platform: "any", Kind: "oci-image", Ref: img, SHA256: strings.TrimPrefix(img[strings.Index(img, "@sha256:"):], "@sha256:")},
					{Platform: "any", Kind: "binary", Ref: "https://github.com/org/repo/releases/download/v1/tool_bin", SHA256: sha, Size: 10, Mount: "/siegekit/files/tool", File: file},
				},
			},
		}
	}
	e := &eng{have: map[string]bool{img: true}}
	ds, err := Plan(context.Background(), e, []*manifest.Manifest{mk("p1", "bin-a"), mk("p2", "bin-b"), mk("p3", "bin-a")}, Roots{Files: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	var fileDeps []Dep
	for _, d := range ds {
		if d.Kind == File {
			fileDeps = append(fileDeps, d)
		}
	}
	if len(fileDeps) != 2 {
		t.Fatalf("got %d file deps, want 2 (bin-a shared by p1/p3, bin-b for p2): %+v", len(fileDeps), fileDeps)
	}
	if fileDeps[0].key() == fileDeps[1].key() {
		t.Fatalf("distinct File names collided on key %q", fileDeps[0].key())
	}
}

func TestPlanIncludesRelayImageForAllowedHostsOnDarwin(t *testing.T) {
	oldLook := LookPath
	LookPath = func(string) (string, error) { return "", errors.New("none") }
	t.Cleanup(func() { LookPath = oldLook })

	oldVMRelay := usesVMRelay
	t.Cleanup(func() { usesVMRelay = oldVMRelay })

	sha := strings.TrimPrefix(sandbox.RelayImage[strings.Index(sandbox.RelayImage, "@sha256:"):], "@sha256:")
	f := false
	upd := &manifest.Manifest{
		ID: "trivy", Family: "sca", Mode: "passive", Destructive: &f, Targets: []string{"repo"}, Network: "none",
		Data: &manifest.Data{Mount: "/var/db", AllowedHosts: []string{"example.com"}},
		Tool: &manifest.Tool{
			Name: "trivy", Version: "1.0.0", License: "Apache-2.0", Homepage: "https://example.com",
			Artifacts: []manifest.Artifact{
				{Platform: "any", Kind: "oci-image", Ref: sandbox.RelayImage, SHA256: sha},
			},
		},
	}
	e := &eng{have: map[string]bool{sandbox.RelayImage: false}}

	usesVMRelay = func() bool { return false }
	linuxDeps, err := Plan(context.Background(), e, []*manifest.Manifest{upd}, Roots{Data: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(linuxDeps, func(d Dep) bool { return d.Plugin.ID == RelayID }) {
		t.Fatalf("linux Plan unexpectedly included RelayID for AllowedHosts-only plugin")
	}

	usesVMRelay = func() bool { return true }
	emptyDataDir := t.TempDir()
	darwinDeps, err := Plan(context.Background(), e, []*manifest.Manifest{upd}, Roots{Data: emptyDataDir})
	if err != nil {
		t.Fatal(err)
	}
	idx := slices.IndexFunc(darwinDeps, func(d Dep) bool { return d.Kind == Image && d.Plugin.ID == RelayID })
	if idx < 0 {
		t.Fatalf("darwin Plan missing RelayID dep for missing data: %+v", darwinDeps)
	}
	if darwinDeps[idx].Image != sandbox.RelayImage || !slices.Contains(darwinDeps[idx].Users, upd) {
		t.Fatalf("darwin RelayID dep = %+v, want RelayImage with user %q", darwinDeps[idx], upd.ID)
	}
	if name := darwinDeps[idx].Name(); !strings.Contains(name, "database updates") {
		t.Errorf("data-only RelayID Name() = %q, want database updates wording", name)
	}

	// When data is already installed and Update is false (normal offline scan),
	// darwin does NOT pull or require RelayImage.
	installedData := t.TempDir()
	if err := os.MkdirAll(filepath.Join(installedData, "trivy"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(installedData, "trivy.updated"), []byte("2026-12-26T00:00:00Z"), 0o644); err != nil {
		t.Fatal(err)
	}
	offlineDeps, err := Plan(context.Background(), e, []*manifest.Manifest{upd}, Roots{Data: installedData})
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(offlineDeps, func(d Dep) bool { return d.Plugin.ID == RelayID }) {
		t.Fatalf("darwin offline scan with installed data unexpectedly included RelayID: %+v", offlineDeps)
	}

	// Explicit update (Roots.Update == true) re-includes RelayImage on darwin.
	updateDeps, err := Plan(context.Background(), e, []*manifest.Manifest{upd}, Roots{Data: installedData, Update: true})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(updateDeps, func(d Dep) bool { return d.Plugin.ID == RelayID }) {
		t.Fatalf("darwin explicit update missing RelayID dep: %+v", updateDeps)
	}

	// Declining all missing images preserves the plugin's own image reason in un[upd.ID].
	un, _, err := Install(context.Background(), e, noRun{t}, darwinDeps, nil, Roots{Data: emptyDataDir}, func(d Dep) report.Unavailable {
		return report.Skip(report.CauseDeclined, "declined "+d.Name())
	}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if got := un["trivy"].Reason(); !strings.Contains(got, "trivy 1.0.0 container image") {
		t.Fatalf("un[trivy].Reason() = %q, want trivy image reason preserved ahead of RelayImage", got)
	}

	// If upd's own image pull already failed, Install skips pulling RelayImage.
	pf := &pullFail{eng: eng{have: map[string]bool{}}, err: errors.New("registry unreachable")}
	if _, _, err := Install(context.Background(), pf, noRun{t}, darwinDeps, darwinDeps, Roots{Data: emptyDataDir}, func(Dep) report.Unavailable {
		return report.Unavailable{}
	}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if pf.pulled != 1 {
		t.Fatalf("pulled %d images after upd pull failure, want 1 (RelayImage skipped)", pf.pulled)
	}
}
