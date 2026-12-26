package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/target"

	"github.com/Gobbuwu/SiegeKit/internal/errkind"
)

type upstream struct {
	srv  *httptest.Server
	hits atomic.Int32
	last atomic.Value // *http.Request
}

func newUpstream(t *testing.T, tlsOn bool, status func() int) *upstream {
	t.Helper()
	u := &upstream{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.hits.Add(1)
		u.last.Store(r.Clone(r.Context()))
		code := http.StatusOK
		if status != nil {
			code = status()
		}
		w.WriteHeader(code)
		fmt.Fprint(w, "hello from target")
	})
	if tlsOn {
		u.srv = httptest.NewTLSServer(h)
	} else {
		u.srv = httptest.NewServer(h)
	}
	t.Cleanup(u.srv.Close)
	return u
}

func (u *upstream) port() int {
	su, _ := url.Parse(u.srv.URL)
	p, _ := strconv.Atoi(su.Port())
	return p
}

// start runs a proxy for scheme://host:<upstream port> pinned to 127.0.0.1.
func start(t *testing.T, u *upstream, scheme, host string, edit func(*Config)) (*Proxy, *http.Client, string) {
	t.Helper()
	tu, err := target.Parse(fmt.Sprintf("%s://%s:%d/", scheme, host, u.port()))
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Client: netip.MustParsePrefix("127.0.0.0/8"), VerifyTLS: true,
		Rate: 1000, Burst: 100, MaxConns: 8, MaxServerErrors: 5, Version: "test",
	}
	if u.srv.TLS != nil {
		cfg.RootCAs = u.srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	}
	if edit != nil {
		edit(&cfg)
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go p.Serve(l)
	t.Cleanup(func() { p.Close() })
	pool := x509.NewCertPool()
	if pem := p.CACertPEM(); pem != nil && !pool.AppendCertsFromPEM(pem) {
		t.Fatal("bad CA PEM")
	}
	proxyURL, _ := url.Parse("http://" + l.Addr().String())
	c := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}
	return p, c, fmt.Sprintf("%s://%s:%d", scheme, host, u.port())
}

func get(t *testing.T, c *http.Client, rawURL string, edit func(*http.Request)) (errkind.Status, string, error) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, rawURL, nil)
	req.Header.Set("User-Agent", "tool/1.0")
	if edit != nil {
		edit(req)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return errkind.Status(resp.StatusCode), string(b), nil
}

func TestHTTPTarget(t *testing.T) {
	u := newUpstream(t, false, nil)
	p, c, origin := start(t, u, "http", "app.test", nil)

	code, body, err := get(t, c, origin+"/x?q=1", nil)
	if err != nil || code != 200 || body != "hello from target" {
		t.Fatalf("allowed request: %d %q %v", code, body, err)
	}
	r := u.last.Load().(*http.Request)
	if r.URL.RequestURI() != "/x?q=1" || r.Host != fmt.Sprintf("app.test:%d", u.port()) || r.Header.Get("User-Agent") != "tool/1.0 SiegeKit/test" {
		t.Errorf("upstream saw %s %s UA %q", r.Host, r.URL, r.Header.Get("User-Agent"))
	}
	if r.Header.Get("Proxy-Connection") != "" || r.Header.Get("X-Forwarded-For") != "" {
		t.Errorf("proxy headers leaked upstream: %v", r.Header)
	}

	for name, tc := range map[string]struct {
		url  string
		edit func(*http.Request)
	}{
		"other host":          {fmt.Sprintf("http://other.test:%d/", u.port()), nil},
		"subdomain":           {fmt.Sprintf("http://api.app.test:%d/", u.port()), nil},
		"other port":          {"http://app.test:1/", nil},
		"metadata address":    {"http://169.254.169.254/latest/meta-data/", nil},
		"loopback by address": {fmt.Sprintf("http://127.0.0.1:%d/", u.port()), nil},
		"https scheme":        {fmt.Sprintf("https://app.test:%d/", u.port()), nil},
		"other Host header":   {origin + "/", func(r *http.Request) { r.Host = "victim.test" }},
		"Host header port":    {origin + "/", func(r *http.Request) { r.Host = "app.test:1" }},
	} {
		before := u.hits.Load()
		code, _, err := get(t, c, tc.url, tc.edit)
		if err == nil && code != http.StatusForbidden {
			t.Errorf("%s: answered %d, want 403", name, code)
		}
		if u.hits.Load() != before {
			t.Errorf("%s: reached the target", name)
		}
	}
	s := p.Stats()
	if s.Requests != 1 || s.Refused < 7 {
		t.Errorf("stats %+v", s)
	}
	for _, want := range []string{
		fmt.Sprintf("GET http://other.test:%d", u.port()),
		"GET http://169.254.169.254",
		fmt.Sprintf("CONNECT app.test:%d", u.port()),
		"GET http://victim.test",
	} {
		if !slices.Contains(s.RefusedTo, want) {
			t.Errorf("RefusedTo %q lacks %q", s.RefusedTo, want)
		}
	}
}

// TestUnreachableTargetCountsNoRequest checks that a request counts only
// when the target answered: a plugin whose requests all failed is reported
// as having sent none.
func TestUnreachableTargetCountsNoRequest(t *testing.T) {
	u := newUpstream(t, false, nil)
	p, c, origin := start(t, u, "http", "app.test", nil)
	u.srv.Close()
	// The target gave no answer, so the tool gets none either.
	if code, _, err := get(t, c, origin+"/", nil); err == nil {
		t.Errorf("answered %d, want no answer", code)
	}
	// A closed port is a refused connection, not a 5xx answer.
	if s := p.Stats(); s.Requests != 0 || s.ServerErrors != 0 || s.Unreached != (Unreached{Refused: 1}) {
		t.Errorf("stats %+v", s)
	}
}

func TestRefusedToIsCapped(t *testing.T) {
	u := newUpstream(t, false, nil)
	p, c, _ := start(t, u, "http", "app.test", nil)
	for i := range MaxRefusedTo + 5 {
		get(t, c, fmt.Sprintf("http://h%d.test/", i), nil)
	}
	get(t, c, "http://h0.test/", nil)
	if s := p.Stats(); len(s.RefusedTo) != MaxRefusedTo || s.Refused != MaxRefusedTo+6 {
		t.Errorf("%d entries, %d refused", len(s.RefusedTo), s.Refused)
	}
}

func TestHTTPSTarget(t *testing.T) {
	// httptest's certificate is valid for example.com; the name never
	// resolves here, so success shows that the pinned address was used.
	u := newUpstream(t, true, nil)
	_, c, origin := start(t, u, "https", "example.com", nil)
	code, body, err := get(t, c, origin+"/secure", nil)
	if err != nil || code != 200 || body != "hello from target" {
		t.Fatalf("allowed request: %d %q %v", code, body, err)
	}
	r := u.last.Load().(*http.Request)
	if r.URL.Path != "/secure" || r.Header.Get("User-Agent") != "tool/1.0 SiegeKit/test" {
		t.Errorf("upstream saw %s UA %q", r.URL, r.Header.Get("User-Agent"))
	}
	// CONNECT to anything else is refused before any TLS.
	if _, _, err := get(t, c, fmt.Sprintf("https://www.example.com:%d/", u.port()), nil); err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Errorf("CONNECT to another host: %v", err)
	}
	if _, _, err := get(t, c, "https://example.com:1/", nil); err == nil {
		t.Error("CONNECT to another port succeeded")
	}
	// Plain http to the https origin is refused.
	if code, _, _ := get(t, c, fmt.Sprintf("http://example.com:%d/", u.port()), nil); code != http.StatusForbidden {
		t.Errorf("plain http to https target: %d", code)
	}
	// Inside the tunnel the Host header must still name the target.
	before := u.hits.Load()
	if code, _, _ := get(t, c, origin+"/", func(r *http.Request) { r.Host = "victim.test" }); code != http.StatusForbidden || u.hits.Load() != before {
		t.Errorf("other Host header inside the tunnel: %d", code)
	}
}

func TestUpstreamCertificate(t *testing.T) {
	u := newUpstream(t, true, nil)
	// Deployed mode with a certificate the proxy does not trust: refused.
	p, c, origin := start(t, u, "https", "example.com", func(c *Config) { c.RootCAs = x509.NewCertPool() })
	if code, _, err := get(t, c, origin+"/", nil); err == nil {
		t.Errorf("untrusted target certificate: answered %d, want no answer", code)
	}
	if s := p.Stats(); s.ServerErrors != 0 || s.Unreached != (Unreached{Other: 1}) {
		t.Errorf("stats %+v", s)
	}
	// Local mode accepts it (self-signed development servers).
	_, c, origin = start(t, u, "https", "example.com", func(c *Config) { c.RootCAs = x509.NewCertPool(); c.VerifyTLS = false })
	if code, _, err := get(t, c, origin+"/", nil); err != nil || code != 200 {
		t.Errorf("local mode: %d %v", code, err)
	}
}

func TestCertificateAuthorityOnlyCoversTarget(t *testing.T) {
	for _, host := range []string{"shop.example", "93.184.215.14", "2001:db8::1"} {
		raw := "https://" + host + "/"
		if strings.Contains(host, ":") {
			raw = "https://[" + host + "]/"
		}
		tu, _ := target.Parse(raw)
		ca, err := newAuthority(tu)
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AddCert(ca.cert)
		verify := func(other string) error {
			ou, _ := target.Parse(other)
			l, err := ca.leaf(ou)
			if err != nil {
				return err
			}
			c, _ := x509.ParseCertificate(l.Certificate[0])
			_, err = c.Verify(x509.VerifyOptions{Roots: pool, DNSName: ou.Host})
			return err
		}
		if err := verify(raw); err != nil {
			t.Errorf("%s: own certificate rejected: %v", host, err)
		}
		for _, other := range []string{"https://bank.example/", "https://api.shop.example/", "https://93.184.215.15/", "https://[2001:db8::2]/"} {
			if err := verify(other); err == nil {
				t.Errorf("CA for %s vouches for %s", host, other)
			}
		}
	}
}

func TestStopsAfterServerErrors(t *testing.T) {
	var code atomic.Int32
	code.Store(500)
	u := newUpstream(t, false, func() int { return int(code.Load()) })
	p, c, origin := start(t, u, "http", "app.test", func(c *Config) { c.MaxServerErrors = 3 })
	get(t, c, origin+"/", nil)
	get(t, c, origin+"/", nil)
	code.Store(200) // a success resets the count
	get(t, c, origin+"/", nil)
	code.Store(503)
	for range 3 {
		get(t, c, origin+"/", nil)
	}
	select {
	case <-p.Stopped():
	default:
		t.Fatalf("not stopped; stats %+v", p.Stats())
	}
	before := u.hits.Load()
	if code, body, _ := get(t, c, origin+"/", nil); code != http.StatusServiceUnavailable || !strings.Contains(body, "3 failed requests in a row") {
		t.Errorf("after stop: %d %q", code, body)
	}
	if u.hits.Load() != before {
		t.Error("request forwarded after stop")
	}
	if s := p.Stats(); s.Requests != 6 || s.ServerErrors != 5 {
		t.Errorf("stats %+v", s)
	}
}

// TestHungTargetStops checks that a target that accepts requests and never
// answers stops the tool by the proxy's own clock (Config.Wait), and that
// the tool gets no answer either, as from the target (ADR 0076 "Who ended
// a request").
func TestHungTargetStops(t *testing.T) {
	release := make(chan struct{})
	u := newUpstream(t, false, func() int { <-release; return 200 })
	defer close(release)
	p, c, origin := start(t, u, "http", "app.test", func(c *Config) { c.MaxServerErrors, c.Wait = 3, 200*time.Millisecond })
	c.Timeout = time.Second
	for range 3 {
		// The tool sees its own timeout, as from a target that never
		// answers: nuclei skips such a host only then.
		code, _, err := get(t, c, origin+"/", nil)
		var ue *url.Error
		if !errors.As(err, &ue) || !ue.Timeout() {
			t.Fatalf("the tool got %d, %v from a hung target, want its own timeout", code, err)
		}
	}
	select {
	case <-p.Stopped():
	case <-time.After(3 * time.Second):
		t.Fatalf("not stopped; stats %+v", p.Stats())
	}
	if s := p.Stats(); s.Unreached != (Unreached{Timeout: 3}) || s.ServerErrors != 0 || s.Requests != 0 {
		t.Errorf("stats %+v, want 3 timeouts", s)
	}
	if r := p.StopReason(); !strings.Contains(r, "3 failed requests in a row (last: the target could not be reached: net/http: timeout awaiting response headers)") {
		t.Errorf("stop reason %q", r)
	}
}

// TestWhoEndedARequest checks that only the proxy's own clock counts a
// target that did not answer in time: a request the tool ended, at any
// point and for any reason (its own timeout, a half-close, SiegeKit
// killing it or being interrupted, all of which close the tool's side), is
// never the target's failure. Fresh review round 9 of PR #102 found a
// healthy target stopped when the tool's clock included SiegeKit's own
// connection queue, and SiegeKit's own kills counted as timeouts.
func TestWhoEndedARequest(t *testing.T) {
	hang := func(t *testing.T) (*upstream, func()) {
		release := make(chan struct{})
		u := newUpstream(t, false, func() int { <-release; return 200 })
		return u, func() { close(release) }
	}
	slow := func(t *testing.T) *upstream {
		return newUpstream(t, false, func() int { time.Sleep(300 * time.Millisecond); return 200 })
	}
	// halfClose sends a GET through the proxy and closes the tool's
	// writing side, as some clients do once the request is sent.
	halfClose := func(t *testing.T, proxyAddr, origin string) {
		conn, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		fmt.Fprintf(conn, "GET %s/ HTTP/1.1\r\nHost: %s\r\n\r\n", origin, strings.TrimPrefix(origin, "http://"))
		_ = conn.(*net.TCPConn).CloseWrite()
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		_, _ = io.ReadAll(conn)
	}
	for _, tc := range []struct {
		name string
		run  func(t *testing.T) (*Proxy, int) // the proxy, and the requests the target got
		want Unreached
	}{
		{"tool times out waiting for the head", func(t *testing.T) (*Proxy, int) {
			u, done := hang(t)
			defer done()
			p, c, origin := start(t, u, "http", "app.test", func(c *Config) { c.MaxServerErrors, c.Wait = 3, 5*time.Second })
			impatient := *c
			impatient.Timeout = 100 * time.Millisecond
			for range 4 {
				get(t, &impatient, origin+"/", nil)
			}
			return p, int(u.hits.Load())
		}, Unreached{}},
		{"tool times out while queued behind SiegeKit's one connection", func(t *testing.T) (*Proxy, int) {
			u := slow(t)
			p, c, origin := start(t, u, "http", "app.test", func(c *Config) { c.MaxServerErrors, c.MaxConns = 3, 1 })
			impatient := *c
			impatient.Timeout = 500 * time.Millisecond
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() { get(t, &impatient, origin+"/", nil) })
			}
			wg.Wait()
			return p, int(u.hits.Load())
		}, Unreached{}},
		{"tool half-closes after sending", func(t *testing.T) (*Proxy, int) {
			u, done := hang(t)
			defer done()
			p, c, origin := start(t, u, "http", "app.test", func(c *Config) { c.MaxServerErrors, c.Wait = 3, 5*time.Second })
			proxyURL, _ := c.Transport.(*http.Transport).Proxy(nil)
			for range 4 {
				halfClose(t, proxyURL.Host, origin)
			}
			return p, int(u.hits.Load())
		}, Unreached{}},
		{"proxy dials a target that does not accept", func(t *testing.T) (*Proxy, int) {
			u := newUpstream(t, false, nil)
			p, c, origin := start(t, u, "http", "app.test", func(c *Config) {
				c.MaxServerErrors, c.Wait = 3, 200*time.Millisecond
				c.Dial = func(ctx context.Context, _, _ string) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }
			})
			c.Timeout = time.Second
			get(t, c, origin+"/", nil)
			return p, int(u.hits.Load())
		}, Unreached{Timeout: 1}},
		{"first pinned address drops packets, the next answers", func(t *testing.T) (*Proxy, int) {
			u := newUpstream(t, false, nil)
			p, c, origin := start(t, u, "http", "app.test", func(c *Config) {
				c.MaxServerErrors, c.Wait = 3, 200*time.Millisecond
				c.Addrs = []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.1")}
				c.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
					if strings.HasPrefix(addr, "127.0.0.2:") {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					return (&net.Dialer{}).DialContext(ctx, network, addr)
				}
			})
			if code, _, err := get(t, c, origin+"/", nil); err != nil || code != 200 {
				t.Errorf("got %d %v, want the second address's answer", code, err)
			}
			return p, int(u.hits.Load())
		}, Unreached{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, hits := tc.run(t)
			time.Sleep(100 * time.Millisecond) // the proxy sees each end shortly after the tool
			s := p.Stats()
			if s.Unreached != tc.want || s.ServerErrors != 0 {
				t.Errorf("stats %+v (target got %d requests), want unreached %+v", s, hits, tc.want)
			}
			if r := p.StopReason(); r != "" {
				t.Errorf("stopped: %s", r)
			}
		})
	}
}

// TestUnreachedStops checks that a target that stops answering still
// stops the tool: requests it does not answer count toward
// MaxServerErrors like 5xx answers (option S1, ADR 0076).
func TestUnreachedStops(t *testing.T) {
	u := newUpstream(t, false, nil)
	p, c, origin := start(t, u, "http", "app.test", func(c *Config) { c.MaxServerErrors = 3 })
	u.srv.Close()
	for range 3 {
		get(t, c, origin+"/", nil)
	}
	select {
	case <-p.Stopped():
	default:
		t.Fatalf("not stopped; stats %+v", p.Stats())
	}
	if s := p.Stats(); s.Unreached.Refused != 3 || s.ServerErrors != 0 {
		t.Errorf("stats %+v", s)
	}
}

func TestRateCap(t *testing.T) {
	u := newUpstream(t, false, nil)
	_, c, origin := start(t, u, "http", "app.test", func(c *Config) { c.Rate, c.Burst = 20, 1 })
	t0 := time.Now()
	for range 5 {
		if code, _, err := get(t, c, origin+"/", nil); err != nil || code != 200 {
			t.Fatal(code, err)
		}
	}
	// One token at the start, then one every 50 ms.
	if d := time.Since(t0); d < 190*time.Millisecond {
		t.Errorf("5 requests at 20/s took %v", d)
	}
}

func TestRefusesOtherClients(t *testing.T) {
	u := newUpstream(t, false, nil)
	p, c, origin := start(t, u, "http", "app.test", func(c *Config) { c.Client = netip.MustParsePrefix("10.0.0.0/8") })
	if _, _, err := get(t, c, origin+"/", nil); err == nil {
		t.Error("connection from outside the client network accepted")
	}
	if u.hits.Load() != 0 || p.Stats().Refused == 0 {
		t.Errorf("hits %d stats %+v", u.hits.Load(), p.Stats())
	}
}

func TestNewRefusesBadConfig(t *testing.T) {
	tu, _ := target.Parse("http://app.test/")
	ok := Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Client: netip.MustParsePrefix("127.0.0.0/8"), Rate: 1, Burst: 1, MaxConns: 1, MaxServerErrors: 1}
	for name, edit := range map[string]func(*Config){
		"metadata":  func(c *Config) { c.Addrs = []netip.Addr{netip.MustParseAddr("169.254.169.254")} },
		"no addrs":  func(c *Config) { c.Addrs = nil },
		"zero rate": func(c *Config) { c.Rate = 0 },
		"no target": func(c *Config) { c.Target = nil },
		"no errors": func(c *Config) { c.MaxServerErrors = 0 },
	} {
		c := ok
		edit(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := New(ok); err != nil {
		t.Errorf("valid config refused: %v", err)
	}
}

func TestSameOrigin(t *testing.T) {
	name, _ := target.Parse("https://Shop.Example/")
	v6, _ := target.Parse("http://[2001:db8::1]:8080/")
	pn := &Proxy{cfg: Config{Target: name}}
	p6 := &Proxy{cfg: Config{Target: v6}}
	for _, tc := range []struct {
		p    *Proxy
		in   string
		want bool
	}{
		{pn, "shop.example", true},
		{pn, "SHOP.example.:443", true},
		{pn, "shop.example:0443", false},
		{pn, "shop.example:80", false},
		{pn, "api.shop.example", false},
		{pn, "shop.example@evil.test", false},
		{pn, "", false},
		{p6, "[2001:db8::1]:8080", true},
		{p6, "[2001:db8:0::1]:8080", true},
		{p6, "[2001:db8::1]", false},
		{p6, "[2001:db8::2]:8080", false},
	} {
		if got := tc.p.sameOrigin(tc.in); got != tc.want {
			t.Errorf("sameOrigin(%q) = %v", tc.in, got)
		}
	}
}

func TestCloseEndsTunnels(t *testing.T) {
	u := newUpstream(t, true, nil)
	p, c, origin := start(t, u, "https", "example.com", nil)
	if code, _, err := get(t, c, origin+"/", nil); err != nil || code != 200 {
		t.Fatal(code, err)
	}
	p.Close()
	if _, _, err := get(t, c, origin+"/", nil); err == nil {
		t.Error("request succeeded after Close")
	}
	lateLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Serve(lateLn); !errors.Is(err, http.ErrServerClosed) {
		t.Errorf("Serve after Close = %v, want ErrServerClosed", err)
	}
	if _, err := net.Dial("tcp", lateLn.Addr().String()); err == nil {
		t.Error("lateLn remained open after Serve on closed Proxy")
	}
}

func TestReadOnly(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		u := newUpstream(t, scheme == "https", nil)
		host := "app.test"
		if scheme == "https" {
			host = "example.com" // httptest's certificate name
		}
		p, c, origin := start(t, u, scheme, host, func(c *Config) { c.ReadOnly = true })
		for _, m := range []string{http.MethodGet, http.MethodHead} {
			if code, _, err := get(t, c, origin+"/", func(r *http.Request) { r.Method = m }); err != nil || code != 200 {
				t.Errorf("%s %s: %d %v", scheme, m, code, err)
			}
		}
		for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodOptions, "PROPFIND"} {
			before := u.hits.Load()
			code, _, err := get(t, c, origin+"/", func(r *http.Request) { r.Method = m })
			if err != nil || code != http.StatusForbidden || u.hits.Load() != before {
				t.Errorf("%s %s: answered %d (%v), target hit %v", scheme, m, code, err, u.hits.Load() != before)
			}
		}
		s := p.Stats()
		if s.Requests != 2 || s.Refused != 6 {
			t.Errorf("%s stats %+v", scheme, s)
		}
		if len(s.RefusedTo) != 6 || !strings.HasPrefix(s.RefusedTo[0], "POST ") || !strings.HasSuffix(s.RefusedTo[0], " (only GET and HEAD)") {
			t.Errorf("%s RefusedTo %q", scheme, s.RefusedTo)
		}
	}
}

func TestReachable(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		u := newUpstream(t, scheme == "https", func() int { return http.StatusInternalServerError })
		host := "app.test"
		if scheme == "https" {
			host = "example.com" // httptest's certificate name
		}
		tu, err := target.Parse(fmt.Sprintf("%s://%s:%d/start", scheme, host, u.port()))
		if err != nil {
			t.Fatal(err)
		}
		cfg := Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, VerifyTLS: true, Version: "test"}
		if u.srv.TLS != nil {
			cfg.RootCAs = u.srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
		}
		// Any HTTP answer counts, even a server error.
		if err := Reachable(context.Background(), cfg); err != nil {
			t.Errorf("%s: %v", scheme, err)
		}
		r := u.last.Load().(*http.Request)
		if u.hits.Load() != 1 || r.Method != http.MethodGet || r.URL.Path != "/start" || r.Header.Get("User-Agent") != "SiegeKit/test" {
			t.Errorf("%s: %d hits, %s %s %q", scheme, u.hits.Load(), r.Method, r.URL, r.Header.Get("User-Agent"))
		}
		u.srv.Close()
		if err := Reachable(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "the target did not answer") {
			t.Errorf("%s closed: %v", scheme, err)
		}
	}
}

// TestConnectionLimit checks that MaxConns limits requests in flight to the
// target, and that idle connections the tool keeps open do not make new
// requests wait (ADR 0026).
func TestConnectionLimit(t *testing.T) {
	var inFlight, peak atomic.Int32
	u := newUpstream(t, false, func() int {
		n := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
		return http.StatusOK
	})
	_, c, base := start(t, u, "http", "app.test", func(c *Config) { c.MaxConns = 2 })
	client := func() *http.Client {
		return &http.Client{Timeout: 5 * time.Second, Transport: c.Transport.(*http.Transport).Clone()}
	}
	// Four tools' clients each leave an idle keep-alive connection open.
	for i := 0; i < 4; i++ {
		if code, _, err := get(t, client(), base+"/", nil); err != nil || code != http.StatusOK {
			t.Fatalf("client %d: %d %v", i, code, err)
		}
	}
	start := time.Now()
	if code, _, err := get(t, client(), base+"/", nil); err != nil || code != http.StatusOK {
		t.Fatalf("new client behind idle connections: %d %v", code, err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("new request waited %v behind idle connections", d)
	}
	// Many requests at once reach the target at most MaxConns at a time.
	peak.Store(0)
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if code, _, err := get(t, client(), base+"/", nil); err != nil || code != http.StatusOK {
				t.Errorf("concurrent request: %d %v", code, err)
			}
		}()
	}
	wg.Wait()
	if p := peak.Load(); p < 1 || p > 2 {
		t.Errorf("peak requests in flight at the target: %d, want at most 2", p)
	}
}

// get1 sends one GET as the spec fetch does.
func get1(cfg Config, path string, max int64) (errkind.Status, []byte, error) {
	a, err := SendHeader(context.Background(), cfg, http.MethodGet, path, nil, nil, max)
	if a == nil {
		return 0, nil, err
	}
	return a.Status, a.Body, err
}

func TestSendHeaderGet(t *testing.T) {
	u := newUpstream(t, false, func() int { return http.StatusNotFound })
	tu, err := target.Parse(fmt.Sprintf("http://app.test:%d/start/", u.port()))
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	status, b, err := get1(cfg, "/openapi.json", 100)
	if err != nil || status != http.StatusNotFound || string(b) != "hello from target" {
		t.Fatalf("%d %q %v", status, b, err)
	}
	// The path is on the origin, not under the target's path, and the
	// request goes to the pinned address with the target's host name.
	r := u.last.Load().(*http.Request)
	if r.URL.Path != "/openapi.json" || r.Host != fmt.Sprintf("app.test:%d", u.port()) || r.Header.Get("User-Agent") != "SiegeKit/test" {
		t.Errorf("%s %s %q", r.Host, r.URL, r.Header.Get("User-Agent"))
	}
	// A wrapped tool's User-Agent, sent again by SiegeKit's re-check, is
	// labelled as the proxy labels the tool's own (ADR 0091); a caller's
	// header cannot set it.
	agent := cfg
	agent.Agent = "msnbot/1.1"
	if _, err := SendHeader(context.Background(), agent, http.MethodGet, "/openapi.json", http.Header{"User-Agent": {"x"}}, nil, 100); err != nil {
		t.Fatal(err)
	}
	if r := u.last.Load().(*http.Request); r.Header.Get("User-Agent") != "msnbot/1.1 SiegeKit/test" {
		t.Errorf("agent: %q", r.Header.Get("User-Agent"))
	}
	if _, _, err := get1(cfg, "/openapi.json", 5); err == nil || !strings.Contains(err.Error(), "larger than 5 bytes") {
		t.Errorf("size limit: %v", err)
	}
	for _, p := range []string{"openapi.json", "//evil.test/x", ""} {
		if _, _, err := get1(cfg, p, 100); err == nil {
			t.Errorf("path %q accepted", p)
		}
	}
	if u.hits.Load() != 3 {
		t.Errorf("%d hits, want 3", u.hits.Load())
	}
}

func TestSendHeader(t *testing.T) {
	var got struct {
		method, ctype, body string
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.method, got.ctype, got.body = r.Method, r.Header.Get("Content-Type"), string(b)
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(http.StatusTooManyRequests)
		io.WriteString(w, "slow down")
	}))
	defer srv.Close()
	tu, err := target.Parse(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	a, err := SendHeader(context.Background(), cfg, http.MethodPost, "/login", http.Header{"Content-Type": {"application/json"}}, []byte(`{"a":1}`), 100)
	if err != nil || a.Status != http.StatusTooManyRequests || string(a.Body) != "slow down" || a.Header.Get("Retry-After") != "5" || a.Took <= 0 {
		t.Fatalf("%+v %v", a, err)
	}
	if got.method != http.MethodPost || got.ctype != "application/json" || got.body != `{"a":1}` {
		t.Errorf("sent %+v", got)
	}
	// Deployed targets are read-only: no POST leaves SiegeKit.
	got.method = ""
	cfg.ReadOnly = true
	if _, err := SendHeader(context.Background(), cfg, http.MethodPost, "/login", nil, nil, 100); err == nil || got.method != "" {
		t.Errorf("POST on a read-only target: %v, server saw %q", err, got.method)
	}
	if _, err := SendHeader(context.Background(), cfg, http.MethodGet, "/login", nil, nil, 100); err != nil || got.method != http.MethodGet {
		t.Errorf("GET on a read-only target: %v, server saw %q", err, got.method)
	}
}

// A tool that stops sending a request body partway (it gave up while
// sending) is not the target failing: not counted, no stop (fresh review,
// PR #102: the proxy counted it and stopped the run).
func TestToolBodyAbortIsNotCounted(t *testing.T) {
	u := newUpstream(t, false, nil)
	p, c, origin := start(t, u, "http", "app.test", func(c *Config) { c.MaxServerErrors = 2 })
	pu, err := c.Transport.(*http.Transport).Proxy(&http.Request{URL: &url.URL{Scheme: "http", Host: "x"}})
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		conn, err := net.Dial("tcp", pu.Host)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(conn, "POST %s/x HTTP/1.1\r\nHost: %s\r\nContent-Length: 1000\r\n\r\nabc", origin, strings.TrimPrefix(origin, "http://"))
		time.Sleep(200 * time.Millisecond)
		conn.Close()
		time.Sleep(200 * time.Millisecond)
	}
	select {
	case <-p.Stopped():
		t.Fatalf("stopped: %s", p.StopReason())
	default:
	}
	if s := p.Stats(); s.Unreached != (Unreached{}) || s.ServerErrors != 0 {
		t.Errorf("counted %+v", s)
	}
	// The proxy still serves the next request.
	if code, _, _ := get(t, c, origin+"/", nil); code != http.StatusOK {
		t.Errorf("after the aborted bodies: %d", code)
	}
}

// toolBody records only a failed read from the tool, not a read after the
// transport closed the body on its own failure.
func TestToolBodyReadAfterClose(t *testing.T) {
	closed := &toolBody{ReadCloser: io.NopCloser(iotest.ErrReader(http.ErrBodyReadAfterClose))}
	broken := &toolBody{ReadCloser: io.NopCloser(iotest.ErrReader(io.ErrUnexpectedEOF))}
	done := &toolBody{ReadCloser: io.NopCloser(strings.NewReader("x"))}
	for _, b := range []*toolBody{closed, broken, done} {
		_, _ = io.ReadAll(b)
	}
	if closed.failed() || !broken.failed() || done.failed() || (&toolBody{}).failed() {
		t.Errorf("failed: after close %v, broken %v, complete %v", closed.failed(), broken.failed(), done.failed())
	}
}

// The proxy counts every outcome in exactly one place, and only the
// target's failures move the stop (ADR 0076).
func TestRecordEveryOutcome(t *testing.T) {
	for o := errkind.Outcome(0); o < errkind.NumOutcomes; o++ {
		p := &Proxy{cfg: Config{MaxServerErrors: 2}, stop: make(chan struct{})}
		p.consecutive = 1
		p.record(o, "x")
		s := p.stats
		counted := s.Requests + s.Unreached.Timeout + s.Unreached.Refused + s.Unreached.Reset + s.Unreached.Other
		switch {
		case o == errkind.ToolGaveUp, o == errkind.NotSent:
			if counted != 0 || p.consecutive != 1 {
				t.Errorf("tool gave up or not sent: counted %+v, streak %d", s, p.consecutive)
			}
		case counted != 1 || (s.ServerErrors == 1) != (o == errkind.ServerError) || (s.Requests == 1) == o.Unanswered():
			t.Errorf("outcome %d: counted %+v", o, s)
		case o.TargetFailed() && (p.consecutive != 2 || p.StopReason() == ""), !o.TargetFailed() && p.consecutive != 0:
			t.Errorf("outcome %d: streak %d, stop %q", o, p.consecutive, p.StopReason())
		}
	}
}

// rawUpstream is a target that answers each connection with serve.
func rawUpstream(t *testing.T, serve func(net.Conn)) *upstream {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				// The request's head, up to its blank line.
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil || line == "\r\n" {
						break
					}
				}
				serve(c)
			}()
		}
	}()
	return &upstream{srv: &httptest.Server{URL: "http://" + l.Addr().String()}}
}

// TestForwardDecidesOnce checks that the proxy decides each request once,
// however it ends, through every hook of the reverse proxy (fresh review
// round 4, PR #102: a failed upgrade was counted as answered and as
// unanswered, and an answer that broke off as answered).
func TestForwardDecidesOnce(t *testing.T) {
	head := func(c net.Conn, s string) { fmt.Fprint(c, s) }
	big := strings.Repeat("x", 8<<20)
	for name, tc := range map[string]struct {
		target   func(t *testing.T) *upstream
		tool     func(t *testing.T, c *http.Client, origin string)
		want     Stats // Requests, ServerErrors and Unreached only
		gaveUp   bool  // the tool gave up: nothing counted
		streakUp bool
	}{
		"answered": {target: func(t *testing.T) *upstream { return newUpstream(t, false, nil) }, want: Stats{Requests: 1}},
		"5xx": {target: func(t *testing.T) *upstream {
			return newUpstream(t, false, func() int { return 500 })
		}, want: Stats{Requests: 1, ServerErrors: 1}, streakUp: true},
		"429": {target: func(t *testing.T) *upstream {
			return newUpstream(t, false, func() int { return 429 })
		}, want: Stats{Requests: 1}},
		"refused": {target: func(t *testing.T) *upstream {
			u := newUpstream(t, false, nil)
			u.srv.Close()
			return u
		}, want: Stats{Unreached: Unreached{Refused: 1}}, streakUp: true},
		"closed before an answer": {target: func(t *testing.T) *upstream {
			return rawUpstream(t, func(net.Conn) {})
		}, want: Stats{Unreached: Unreached{Other: 1}}, streakUp: true},
		"upgrade": {target: func(t *testing.T) *upstream {
			return rawUpstream(t, func(c net.Conn) {
				head(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
				io.Copy(c, c) // echo until the tool closes
			})
		}, tool: upgrade, want: Stats{Requests: 1}},
		"failed upgrade": {target: func(t *testing.T) *upstream {
			return rawUpstream(t, func(c net.Conn) {
				head(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: foo\r\nConnection: Upgrade\r\n\r\n")
			})
		}, tool: upgrade, want: Stats{Unreached: Unreached{Other: 1}}, streakUp: true},
		// ReverseProxy refuses these 101s with a 502 (fresh review round
		// 6, PR #102): the target's answer failing, not an answer.
		"101 to a plain GET": {target: func(t *testing.T) *upstream {
			return rawUpstream(t, func(c net.Conn) {
				head(c, "HTTP/1.1 101 Switching Protocols\r\n\r\n")
			})
		}, want: Stats{Unreached: Unreached{Other: 1}}, streakUp: true},
		"upgrade to a protocol not ASCII": {target: func(t *testing.T) *upstream {
			return rawUpstream(t, func(c net.Conn) {
				head(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: web\u017fsocket\r\nConnection: Upgrade\r\n\r\n")
			})
		}, tool: upgrade, want: Stats{Unreached: Unreached{Other: 1}}, streakUp: true},
		"upgrade token not ASCII": {target: func(t *testing.T) *upstream {
			return rawUpstream(t, func(c net.Conn) {
				head(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\u00a0\r\n\r\n")
			})
		}, tool: upgrade, want: Stats{Unreached: Unreached{Other: 1}}, streakUp: true},
		"answer broke off": {target: func(t *testing.T) *upstream {
			return rawUpstream(t, func(c net.Conn) {
				head(c, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nonly ten b")
			})
		}, want: Stats{Unreached: Unreached{Other: 1}}, streakUp: true},
		// A reset after the head reaches the target body's Read as a
		// *net.OpError (fresh review round 8: a type assertion there passed
		// every other test). The pause lets the head arrive first; a reset
		// before it is a Reset too.
		"answer reset mid-body": {target: func(t *testing.T) *upstream {
			return rawUpstream(t, func(c net.Conn) {
				head(c, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nonly ten b")
				time.Sleep(100 * time.Millisecond)
				_ = c.(*net.TCPConn).SetLinger(0)
			})
		}, want: Stats{Unreached: Unreached{Reset: 1}}, streakUp: true},
		"answer stalled, tool gave up": {target: func(t *testing.T) *upstream {
			return rawUpstream(t, func(c net.Conn) {
				head(c, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nonly ten b")
				time.Sleep(5 * time.Second)
			})
		}, tool: impatient, want: Stats{Requests: 1}}, // the target answered; the tool left first (ADR 0076 gaps)
		// The tool gave up while the target had its request and sent no
		// answer head, before the proxy's own wait ran out: the tool's
		// (TestWhoEndedARequest; the proxy's wait counts a hung target).
		"tool gave up waiting for the answer head": {target: func(t *testing.T) *upstream {
			return rawUpstream(t, func(c net.Conn) {
				time.Sleep(2 * time.Second)
				head(c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
			})
		}, tool: impatient, gaveUp: true},
		"the tool's malformed upgrade": {target: func(t *testing.T) *upstream { return newUpstream(t, false, nil) }, tool: func(t *testing.T, c *http.Client, origin string) {
			req, _ := http.NewRequest(http.MethodGet, origin+"/ws", nil)
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "w\u00e9bsocket") // ReverseProxy refuses it before trying the target
			if resp, err := c.Do(req); err == nil {
				resp.Body.Close()
			}
			time.Sleep(200 * time.Millisecond)
		}, gaveUp: true},
		"tool stopped reading": {target: func(t *testing.T) *upstream {
			return rawUpstream(t, func(c net.Conn) {
				head(c, fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(big), big))
			})
		}, tool: func(t *testing.T, c *http.Client, origin string) {
			resp, err := c.Get(origin + "/")
			if err != nil {
				t.Fatal(err)
			}
			io.ReadFull(resp.Body, make([]byte, 10))
			resp.Body.Close()
		}, want: Stats{Requests: 1}},
	} {
		t.Run(name, func(t *testing.T) {
			p, c, origin := start(t, tc.target(t), "http", "app.test", func(c *Config) { c.MaxServerErrors = 100 })
			if tc.tool == nil {
				get(t, c, origin+"/", nil)
			} else {
				tc.tool(t, c, origin)
			}
			counted := func(s Stats) int {
				return s.Requests + s.Unreached.Timeout + s.Unreached.Refused + s.Unreached.Reset + s.Unreached.Other
			}
			deadline := time.Now().Add(3 * time.Second)
			for counted(p.Stats()) == 0 && !tc.gaveUp && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(300 * time.Millisecond) // a second decision would land by now
			s := p.Stats()
			got := Stats{Requests: s.Requests, ServerErrors: s.ServerErrors, Unreached: s.Unreached}
			if got.Requests != tc.want.Requests || got.ServerErrors != tc.want.ServerErrors || got.Unreached != tc.want.Unreached {
				t.Errorf("counted %+v, want %+v", got, tc.want)
			}
			p.mu.Lock()
			streak := p.consecutive
			p.mu.Unlock()
			if (streak == 1) != tc.streakUp || streak > 1 {
				t.Errorf("streak %d, want up %v", streak, tc.streakUp)
			}
		})
	}
}

// upgrade asks for a WebSocket upgrade, writes on the connection if it
// gets one, and closes it.
func upgrade(t *testing.T, c *http.Client, origin string) {
	req, _ := http.NewRequest(http.MethodGet, origin+"/ws", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	resp, err := c.Do(req)
	if err != nil {
		return
	}
	if rw, ok := resp.Body.(io.ReadWriteCloser); ok && errkind.Status(resp.StatusCode) == http.StatusSwitchingProtocols {
		fmt.Fprint(rw, "ping")
		io.ReadFull(rw, make([]byte, 4))
	}
	resp.Body.Close()
}

// impatient is a tool that gives up after 300 ms.
func impatient(t *testing.T, c *http.Client, origin string) {
	quick := *c
	quick.Timeout = 300 * time.Millisecond
	if resp, err := quick.Get(origin + "/"); err == nil {
		io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	time.Sleep(500 * time.Millisecond) // the proxy sees the tool's side end
}

// TestToolClientDoesNotResend checks that a request the target did not
// answer reaches the target once and is counted once. The proxy closes the
// tool's connection with no answer then (TestHungTargetStops), and Go's
// HTTP client, as in ffuf and nuclei, sends a GET again when a connection
// it reused closes before any answer (net/http transport.go,
// shouldRetryRequest), so the tool's connections are never reused (fresh
// review round 10 of PR #102: the target got the request twice and the
// proxy counted 2 timeouts for 1 tool request).
func TestToolClientDoesNotResend(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		for _, fail := range []string{"hangs", "closes"} {
			t.Run(scheme+" "+fail, func(t *testing.T) {
				release := make(chan struct{})
				var hits atomic.Int32
				h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if hits.Add(1) == 1 {
						fmt.Fprint(w, "start page")
						return
					}
					if fail == "hangs" {
						<-release
						return
					}
					c, _, _ := http.NewResponseController(w).Hijack()
					c.Close()
				})
				u := &upstream{}
				if scheme == "https" {
					u.srv = httptest.NewTLSServer(h)
				} else {
					u.srv = httptest.NewServer(h)
				}
				defer u.srv.Close()
				defer close(release) // before the server's Close, which waits for its handlers
				p, c, origin := start(t, u, scheme, "example.com", func(c *Config) { c.MaxServerErrors, c.Wait = 5, 200*time.Millisecond })
				if code, _, err := get(t, c, origin+"/", nil); err != nil || code != 200 {
					t.Fatalf("start page: %d %v", code, err)
				}
				c.Timeout = time.Second
				begin := time.Now()
				code, _, err := get(t, c, origin+"/next", nil)
				if err == nil {
					t.Fatalf("the tool got an answer (%d)", code)
				}
				// Only the proxy's own timeout keeps the tool waiting for
				// its own; a closed connection is passed on at once.
				var ue *url.Error
				if held := errors.As(err, &ue) && ue.Timeout(); held != (fail == "hangs") {
					t.Errorf("tool's error %v after %v; want its own timeout only when the target hangs", err, time.Since(begin).Round(time.Millisecond))
				}
				time.Sleep(100 * time.Millisecond)
				s := p.Stats()
				// The proxy's own client sends a request once more on a
				// connection of its own that closed before an answer, as
				// for a target that closed an idle connection (same on
				// main): that is one tool request, counted once.
				want := int32(2)
				if fail == "closes" {
					want = 3
				}
				if n := hits.Load(); n != want || s.Unreached.Timeout+s.Unreached.Other+s.Unreached.Reset != 1 {
					t.Errorf("target got %d requests, stats %+v; want %d requests and 1 counted failure", n, s, want)
				}
			})
		}
	}
}

func TestConnectURLHostMismatchRefused(t *testing.T) {
	u := newUpstream(t, true, nil)
	p, _, _ := start(t, u, "https", "example.com", nil)
	rr := httptest.NewRecorder()
	req := &http.Request{
		Method: http.MethodConnect,
		Host:   fmt.Sprintf("example.com:%d", u.port()),
		URL:    &url.URL{Host: "evil.test:443"},
	}
	p.serveClient(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("CONNECT mismatched URL.Host status = %d, want 403", rr.Code)
	}
	if s := p.Stats(); s.Refused != 1 {
		t.Errorf("Refused = %d, want 1", s.Refused)
	}
}

func TestDirectCallsValidateConfig(t *testing.T) {
	tu, _ := target.Parse("http://app.test/")
	bad := map[string]Config{
		"nil target":    {Target: nil, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
		"empty addrs":   {Target: tu, Addrs: nil},
		"blocked v4":    {Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("169.254.169.254")}},
		"blocked v4in6": {Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("::ffff:169.254.169.254")}},
	}
	for name, cfg := range bad {
		if err := Reachable(context.Background(), cfg); err == nil {
			t.Errorf("Reachable(%s) succeeded", name)
		}
		if _, err := SendHeader(context.Background(), cfg, http.MethodGet, "/", nil, nil, 1024); !errors.Is(err, errkind.ErrNotSent) {
			t.Errorf("SendHeader(%s) = %v, want ErrNotSent", name, err)
		}
		if _, err := Upgrade(context.Background(), cfg, "/", nil, 1024); !errors.Is(err, errkind.ErrNotSent) {
			t.Errorf("Upgrade(%s) = %v, want ErrNotSent", name, err)
		}
	}
}

func TestUpgradeVerifyTLSAndWatchBlock(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<html><body>app home</body></html>")
			return
		}
		if r.URL.Path == "/blocked" {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "<html><body>blocked by host waf</body></html>")
			return
		}
		nonce := r.Header.Get("Sec-WebSocket-Key")
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+testAccept(nonce)+"\r\n\r\n")
	}))
	defer srv.Close()

	tu, err := target.Parse(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	ctx := context.Background()

	// VerifyTLS: true fails without trusted RootCAs and succeeds with them.
	untrusted := Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, VerifyTLS: true, Version: "test"}
	if _, err := Upgrade(ctx, untrusted, "/ws", nil, 1024); err == nil {
		t.Fatal("Upgrade with VerifyTLS=true and empty roots succeeded")
	}
	trusted := Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, VerifyTLS: true, RootCAs: roots, Version: "test"}
	up, err := Upgrade(ctx, trusted, "/ws", nil, 1024)
	if err != nil || up == nil || up.Conn == nil {
		t.Fatalf("Upgrade with VerifyTLS=true and trusted roots = (%+v, %v)", up, err)
	}
	_ = up.Conn.Close()

	// Watch block enforcement stops Upgrade before sending when already blocked.
	w := NewWatch(trusted)
	unit := w.Begin(ctx)
	unit.mu.Lock()
	unit.block = &Block{Reason: "host stopped serving"}
	unit.mu.Unlock()
	blockedCfg := trusted
	blockedCfg.Watch = unit
	if _, err := Upgrade(ctx, blockedCfg, "/ws", nil, 1024); !errors.Is(err, errkind.ErrNotSent) || !IsBlocked(err) {
		t.Fatalf("Upgrade on blocked watch = %v, want NotSent + BlockedError", err)
	}
}
