package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/ratelimit"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/served"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

// hostPage is the start page the run's watch fetches (ADR 0071): 200,
// or a 25,000-byte 403 block page once blocked is set.
type hostPage struct {
	blocked atomic.Bool
	fetches atomic.Int32
	cfg     egress.Config
	url     *target.URL // the host page's own address
}

func useHostPage(t *testing.T, f *fakeActive) *hostPage {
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
	u, err := target.Parse("http://localhost:" + strconv.Itoa(srv.Listener.Addr().(*net.TCPAddr).Port) + "/")
	if err != nil {
		t.Fatal(err)
	}
	h.url = u
	f.watch = func(c egress.Config) *egress.Watch {
		h.cfg = c
		c.Target, c.Addrs = u, []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		return egress.NewWatch(c)
	}
	return h
}

func readRun(t *testing.T) report.Run {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("siegekit-report", "report.json"))
	var r report.Run
	if err != nil || json.Unmarshal(b, &r) != nil {
		t.Fatalf("report: %v", err)
	}
	return r
}

func pluginByID(r report.Run, id string) report.PluginResult {
	for _, p := range r.Plugins {
		if p.ID == id {
			return p
		}
	}
	return report.PluginResult{}
}

// TestScanURLHostBlocked checks that the scan gives one watch, built with
// the extra headers, to SiegeKit's own checks and the tools (ADR 0071): a
// block that begins while the start page and its files are fetched stops
// served-secrets, public-maps and ZAP, and a block that begins during the
// spec probe stops the plugins that need the spec and rate-limit after
// them. Each watch variant is tested in internal/urlcheck.
func TestScanURLHostBlocked(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = old })

	// The block begins while the start page's files are fetched.
	f := useActive(t)
	useData(t)
	h := useHostPage(t, f)
	t.Setenv("SIEGEKIT_EXTRA_HEADERS", "X-Bypass: secret-value")
	oldCollect := servedCollect
	servedCollect = func(ctx context.Context, sess *egress.Session, rate float64, dir string, named []string) (served.Result, error) {
		cfg := sess.Config()
		if cfg.Watch == nil {
			t.Error("the fetch of the start page and its files is not watched")
		}
		h.blocked.Store(true)
		return oldCollect(ctx, sess, rate, dir, named) // the fake's files
	}
	t.Cleanup(func() { servedCollect = oldCollect })
	var out, errb bytes.Buffer
	code := run([]string{"scan", "--no-save", "--only", "served-secrets,public-maps,zap", "http://localhost:3000/"}, &out, &errb)
	r := readRun(t)
	for _, id := range []string{"served-secrets", "public-maps", "zap"} {
		p := pluginByID(r, id)
		if p.Status() != report.Failed || p.Stop() != report.StopHostBlocked || !strings.Contains(p.Reason(), "stopped by SiegeKit: the host stopped serving the app") {
			t.Errorf("%s: %+v", id, p)
		}
	}
	if code != report.ExitIncomplete || len(f.specs) != 0 || h.cfg.Header.Get("X-Bypass") != "secret-value" {
		t.Errorf("exit %d, %d tool runs, watch headers %v\n%s%s", code, len(f.specs), h.cfg.Header, out.String(), errb.String())
	}
	// Before the fetch, after it, before public-maps' spec probe, before ZAP.
	if n := h.fetches.Load(); n != 4 {
		t.Errorf("%d start-page fetches", n)
	}

	// The block begins during the spec probe: the plugins that need the
	// spec fail with the stop, and rate-limit, which runs next, sends
	// nothing.
	f = useActive(t)
	useData(t)
	h = useHostPage(t, f)
	calls := useRateLimit(t, ratelimit.Result{}, nil)
	oldSend := specSend
	specSend = func(ctx context.Context, cfg egress.Config, method, p string, hd http.Header, body []byte, max int64) (*egress.Answer, error) {
		if cfg.Watch == nil {
			t.Error("the spec probe is not watched")
		}
		h.blocked.Store(true)
		return oldSend(ctx, cfg, method, p, hd, body, max)
	}
	f.served = map[string]string{} // no spec
	out.Reset()
	errb.Reset()
	code = run(append([]string{"scan", "--no-save", "--only", "schemathesis,rate-limit", "--authorized-host", "localhost"}, append(rateArgs, "http://localhost:3000/")...), &out, &errb)
	r = readRun(t)
	if p := pluginByID(r, "schemathesis"); p.Status() != report.Failed || p.Stop() != report.StopHostBlocked || !strings.Contains(p.Reason(), "stopped by SiegeKit: the host stopped serving the app during this check") {
		t.Errorf("schemathesis: %+v", p)
	}
	if p := pluginByID(r, ratelimit.ID); p.Status() != report.Failed || p.Stop() != report.StopHostBlocked || p.Requests() != 0 || !strings.Contains(p.Reason(), "before this check: the start page answered 403") {
		t.Errorf("rate-limit: %+v", p)
	}
	if code != report.ExitIncomplete || len(*calls) != 0 || len(f.specs) != 0 {
		t.Errorf("exit %d, %d rate-limit runs, %d tool runs\n%s%s", code, len(*calls), len(f.specs), out.String(), errb.String())
	}
	specSend = oldSend

}
