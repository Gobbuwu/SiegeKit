package urlcheck

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/aiendpoint"
	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/backend"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/graphql"
	"github.com/Gobbuwu/SiegeKit/internal/login"
	"github.com/Gobbuwu/SiegeKit/internal/mailcatcher"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/ratelimit"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
	"github.com/Gobbuwu/SiegeKit/internal/served"
	"github.com/Gobbuwu/SiegeKit/internal/setuppage"
	"github.com/Gobbuwu/SiegeKit/internal/target"
	"github.com/Gobbuwu/SiegeKit/internal/websocket"
	"github.com/Gobbuwu/SiegeKit/plugins"
)

// The module's tests run the checks through Scan, as the CLI does, with a
// fake for every function that reaches a network, a tool or the person.
// A fake a test did not set fails the test when called.

const site = "http://localhost:3000/"

func mustURL(t *testing.T, s string) *target.URL {
	t.Helper()
	u, err := target.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

type fakeResolver map[string]string

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	a, ok := f[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return []netip.Addr{netip.MustParseAddr(a)}, nil
}

// newScan returns a scan of ids against site with the CLI's defaults for
// a local Linux run. in and d fill in or replace them.
func newScan(t *testing.T, in Inputs, d Deps, ids ...string) *Scan {
	t.Helper()
	if in.Target == nil {
		in.Target = mustURL(t, site)
	}
	if in.Addrs == nil {
		in.Addrs = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	}
	if in.Mode == "" {
		in.Mode = target.Local
	}
	if in.HostOS == "" {
		in.HostOS = "linux"
	}
	if in.Version == "" {
		in.Version = "0.0.0-dev"
	}
	if in.Limits == (runner.Limits{}) {
		in.Limits = runner.LocalLimits
	}
	if in.AuditLog == "" {
		in.AuditLog = filepath.Join(t.TempDir(), "audit.log")
	}
	unexpected := func(name string) { t.Helper(); t.Errorf("unexpected call of %s", name) }
	if d.Resolver == nil {
		d.Resolver = fakeResolver{"localhost": "127.0.0.1"}
	}
	if d.LoginCheck == nil {
		d.LoginCheck = func(context.Context, *egress.Session, *login.Login, int, string) (login.Result, error) {
			unexpected("LoginCheck")
			return login.Result{}, nil
		}
	}
	if d.SprayCheck == nil {
		d.SprayCheck = func(context.Context, *egress.Session, *login.Login, int, login.Result) (login.Result, error) {
			unexpected("SprayCheck")
			return login.Result{}, nil
		}
	}
	if d.RateLimitCheck == nil {
		d.RateLimitCheck = func(context.Context, *egress.Session, *ratelimit.Endpoint, int) (ratelimit.Result, error) {
			unexpected("RateLimitCheck")
			return ratelimit.Result{}, nil
		}
	}
	if d.OpenCatcher == nil {
		d.OpenCatcher = func(context.Context, target.Resolver, *target.URL, string) (*mailcatcher.Catcher, error) {
			unexpected("OpenCatcher")
			return nil, nil
		}
	}
	if d.Collect == nil {
		d.Collect = func(context.Context, *egress.Session, float64, string, []string) (served.Result, error) {
			unexpected("Collect")
			return served.Result{}, nil
		}
	}
	if d.SpecSend == nil {
		d.SpecSend = func(context.Context, egress.Config, string, string, http.Header, []byte, int64) (*egress.Answer, error) {
			return &egress.Answer{Status: 404, Body: []byte("not found")}, nil
		}
	}
	if d.Send == nil {
		d.Send = fakeSend
	}
	if d.BackendCheck == nil {
		d.BackendCheck = func(context.Context, *egress.Session, *backend.Backend, backend.Kind, string, []string, int) (backend.Result, error) {
			unexpected("BackendCheck")
			return backend.Result{}, nil
		}
	}
	if d.KeyCheck == nil {
		d.KeyCheck = func(context.Context, *egress.Session, string) error {
			unexpected("KeyCheck")
			return nil
		}
	}
	if d.StorageWrite == nil {
		d.StorageWrite = func(context.Context, *egress.Session, backend.StorageKind, string, []backend.Location, int) (backend.StorageResult, error) {
			unexpected("StorageWrite")
			return backend.StorageResult{}, nil
		}
	}
	if d.AuthzCheck == nil {
		d.AuthzCheck = func(context.Context, *egress.Session, []authz.Request, authz.Accounts, float64) (authz.Result, error) {
			unexpected("AuthzCheck")
			return authz.Result{}, nil
		}
	}
	if d.WriteCheck == nil {
		d.WriteCheck = func(context.Context, *egress.Session, []authz.Write, authz.Accounts, string, float64, target.Mode) (authz.WriteResult, error) {
			unexpected("WriteCheck")
			return authz.WriteResult{}, nil
		}
	}
	if d.ConfirmStorage == nil {
		d.ConfirmStorage = func(StorageAsk, io.Writer) (string, string, string) {
			unexpected("ConfirmStorage")
			return "", "", "not asked"
		}
	}
	if d.SetupCheck == nil {
		d.SetupCheck = func(context.Context, *egress.Session, []string, http.Header, float64) (setuppage.Result, error) {
			unexpected("SetupCheck")
			return setuppage.Result{}, nil
		}
	}
	if d.GraphQLCheck == nil {
		d.GraphQLCheck = func(context.Context, *egress.Session, graphql.Options) (graphql.Result, error) {
			unexpected("GraphQLCheck")
			return graphql.Result{}, nil
		}
	}
	if d.WebSocketCheck == nil {
		d.WebSocketCheck = func(context.Context, *egress.Session, websocket.Options) (websocket.Result, error) {
			unexpected("WebSocketCheck")
			return websocket.Result{}, nil
		}
	}
	if d.AICheck == nil {
		d.AICheck = func(context.Context, *egress.Session, *aiendpoint.Endpoint, aiendpoint.Options) (aiendpoint.Result, error) {
			unexpected("AICheck")
			return aiendpoint.Result{}, nil
		}
	}
	return New(in, d, func(id string) bool { return slices.Contains(ids, id) })
}

// failPath is a path whose request fakeSend makes come to o.
func failPath(o errkind.Outcome) string { return "/fail/" + strconv.Itoa(int(o)) }

// fakeSend is the checks' session transport in these tests: a failPath
// comes to its outcome, and any other request is answered 200.
func fakeSend(_ context.Context, _ egress.Config, _, path string, _ http.Header, _ []byte, _ int64) (*egress.Answer, error) {
	n, err := strconv.Atoi(strings.TrimPrefix(path, "/fail/"))
	if err != nil {
		return &egress.Answer{Status: 200}, nil
	}
	switch errkind.Outcome(n) {
	case errkind.ServerError:
		return &egress.Answer{Status: 502}, nil
	case errkind.TryAgain:
		return &egress.Answer{Status: 429}, nil
	case errkind.TooLarge:
		return &egress.Answer{Status: 200}, fmt.Errorf("%w 1 bytes", egress.ErrTooLarge)
	case errkind.Timeout:
		return nil, fmt.Errorf("dial: %w", context.DeadlineExceeded)
	case errkind.Refused:
		return nil, fmt.Errorf("dial: %w", syscall.ECONNREFUSED)
	case errkind.Reset:
		return nil, fmt.Errorf("read: %w", syscall.ECONNRESET)
	case errkind.ToolGaveUp:
		return nil, context.Canceled
	case errkind.NotSent:
		return nil, fmt.Errorf("refused: %w", errkind.ErrNotSent)
	}
	return nil, io.ErrUnexpectedEOF // errkind.NoAnswer
}

// sendOn stands in for a check's requests on sess: n the target answers,
// then one coming to each of fail.
func sendOn(sess *egress.Session, n int, fail ...errkind.Outcome) {
	for range n {
		sess.Send(context.Background(), http.MethodGet, "/", nil, nil, 1) // #nosec G104 -- counted by the session
	}
	for _, o := range fail {
		ctx, cancel := context.WithCancel(context.Background())
		if o == errkind.ToolGaveUp {
			cancel()
		}
		sess.Send(ctx, http.MethodGet, failPath(o), nil, nil, 1) // #nosec G104 -- counted by the session
		cancel()
	}
}

// The fake transport comes to each outcome it is asked for, so a test that
// counts a check's failures through it counts the outcome it names.
func TestFakeSend(t *testing.T) {
	for o := errkind.Outcome(0); o < errkind.NumOutcomes; o++ {
		sess := egress.NewSession(egress.Config{}, egress.Hooks{Send: fakeSend})
		if o == errkind.Answered {
			sendOn(sess, 1)
		} else {
			sendOn(sess, 0, o)
		}
		var want errkind.Tally
		want[o] = 1
		if got := sess.Tally(); got != want {
			t.Errorf("outcome %d: tally %v", o, got)
		}
	}
}

// outcome is what a scan returned.
type outcome struct {
	ids []string // results in run order
	by  map[string]report.PluginResult
	fs  []findings.Finding
	out string
	err error
}

func (o outcome) get(t *testing.T, id string) report.PluginResult {
	t.Helper()
	r, ok := o.by[id]
	if !ok {
		t.Fatalf("no result for %s in %v", id, o.ids)
	}
	return r
}

// run prepares, plans and runs s as the CLI does, with no tool missing,
// and checks that the run left no temporary files.
func run(t *testing.T, s *Scan) outcome {
	t.Helper()
	return runCtx(t.Context(), t, s)
}

func runCtx(ctx context.Context, t *testing.T, s *Scan) outcome {
	t.Helper()
	s.Prepare(ctx, nil)
	var b bytes.Buffer
	s.Plan(&b)
	rs, fs, err := s.Run(ctx, &b)
	// The served files' private copy is gone when Run returns.
	if s.col != nil && s.col.work != "" {
		if _, err := os.Stat(s.col.work); !os.IsNotExist(err) {
			t.Errorf("%s left behind (%v)", s.col.work, err)
		}
	}
	o := outcome{by: map[string]report.PluginResult{}, fs: fs, out: b.String(), err: err}
	for _, r := range rs {
		o.ids = append(o.ids, r.ID)
		o.by[r.ID] = r
	}
	return o
}

// hostPage is a start page that answers like a host's block page once
// blocked is set (ADR 0071).
type hostPage struct {
	url     *target.URL
	blocked atomic.Bool
	fetches atomic.Int32
}

// watchHost gives s a watch on a host page and points s at it.
func watchHost(t *testing.T, s *Scan) *hostPage {
	t.Helper()
	h := &hostPage{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		h.fetches.Add(1)
		if h.blocked.Load() {
			w.WriteHeader(http.StatusForbidden)
			w.Write(bytes.Repeat([]byte("c"), 25000))
			return
		}
		w.Write([]byte("the app"))
	}))
	t.Cleanup(srv.Close)
	h.url = mustURL(t, "http://localhost:"+strconv.Itoa(srv.Listener.Addr().(*net.TCPAddr).Port)+"/")
	cfg := s.config()
	cfg.Target, cfg.Addrs = h.url, []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	s.Watch = egress.NewWatch(cfg)
	return h
}

// gitleaks gives s the Gitleaks plugin, its pinned files marked present,
// and an executor that writes leaks as its report and records the files
// it was given.
func gitleaks(t *testing.T, s *Scan, leaks string) *[]string {
	t.Helper()
	return gitleaksStops(t, s, leaks, &sandbox.Result{Status: sandbox.Completed})
}

// gitleaksStops is gitleaks with the run's result given, a stop included.
func gitleaksStops(t *testing.T, s *Scan, leaks string, res *sandbox.Result) *[]string {
	t.Helper()
	all, err := plugins.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(all, func(m *manifest.Manifest) bool { return m.ID == servedTool })
	if i < 0 {
		t.Fatal("no gitleaks plugin")
	}
	s.Gitleaks = all[i]
	s.FilesRoot = t.TempDir()
	var scanned []string
	s.Executor = execFunc(func(_ context.Context, sp sandbox.Spec) (*sandbox.Result, error) {
		es, _ := os.ReadDir(sp.TargetDir)
		for _, e := range es {
			scanned = append(scanned, e.Name())
		}
		if err := os.WriteFile(filepath.Join(sp.OutDir, "gitleaks-log.txt"), nil, 0o644); err != nil {
			return res, err
		}
		return res, os.WriteFile(filepath.Join(sp.OutDir, "gitleaks.sarif"), []byte(leaks), 0o644)
	})
	return &scanned
}

type execFunc func(context.Context, sandbox.Spec) (*sandbox.Result, error)

func (f execFunc) Run(ctx context.Context, s sandbox.Spec) (*sandbox.Result, error) { return f(ctx, s) }

// noLeaks is an empty Gitleaks report.
const noLeaks = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks"}},"results":[]}]}`

// collected writes files with the given bodies and returns res.
func collect(res served.Result, bodies map[string]string, calls *[]egress.Config) func(context.Context, *egress.Session, float64, string, []string) (served.Result, error) {
	return func(_ context.Context, sess *egress.Session, _ float64, dir string, _ []string) (served.Result, error) {
		cfg := sess.Config()
		if calls != nil {
			*calls = append(*calls, cfg)
		}
		for _, f := range res.Files {
			body, ok := bodies[f.Name]
			if !ok {
				body = "x"
			}
			if err := os.WriteFile(filepath.Join(dir, f.Name), []byte(body), 0o644); err != nil {
				return served.Result{}, err
			}
		}
		sendOn(sess, len(res.Files)) // one GET per file
		return res, nil
	}
}
