package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

// makeTestTLSServer starts a TLS server with a leaf certificate for host and
// returns the server, its trusted cert pool, and its CA PEM file path.
func makeTestTLSServer(t *testing.T, host string, handler http.Handler) (*httptest.Server, *x509.CertPool, string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}},
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, pool, caFile
}

func startAllowlistTestProxy(t *testing.T, cfg allowlistConfig) (*allowlistProxy, string) {
	t.Helper()
	ap, err := newAllowlistProxy(cfg)
	if err != nil {
		t.Fatalf("newAllowlistProxy: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = ap.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = ap.Close()
		<-done
	})
	return ap, "http://" + ln.Addr().String()
}

func TestAllowlistProxyAllowsMatchingHTTPS(t *testing.T) {
	payload := bytes.Repeat([]byte("db-chunk-"), 128*1024) // ~1.1 MiB stream
	srv, pool, _ := makeTestTLSServer(t, "allowed.example", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	var dials atomic.Int32
	ap, proxyAddr := startAllowlistTestProxy(t, allowlistConfig{
		hosts: []string{"allowed.example"},
		lookupIP: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
		dialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			if addr != "93.184.216.34:443" {
				return nil, errors.New("unexpected dial addr: " + addr)
			}
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})
	pu, _ := url.Parse(proxyAddr)
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pu),
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		},
	}
	resp, err := client.Get("https://allowed.example/db")
	if err != nil {
		t.Fatalf("allowed HTTPS GET failed: %v", err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("body len=%d err=%v, want %d", len(got), err, len(payload))
	}
	if dials.Load() != 1 || len(ap.RefusedTo()) != 0 {
		t.Fatalf("dials=%d refused=%v", dials.Load(), ap.RefusedTo())
	}
}

func TestAllowlistProxyRefusesUnlistedNon443AndPlainHTTP(t *testing.T) {
	var dials atomic.Int32
	ap, proxyAddr := startAllowlistTestProxy(t, allowlistConfig{
		hosts: []string{"allowed.example"},
		lookupIP: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
		dialContext: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("must not dial")
		},
	})
	pu, _ := url.Parse(proxyAddr)
	for name, tc := range map[string]struct {
		rawReq string
		status int
	}{
		"unlisted host": {
			rawReq: "CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n",
			status: http.StatusForbidden,
		},
		"port 8443": {
			rawReq: "CONNECT allowed.example:8443 HTTP/1.1\r\nHost: allowed.example:8443\r\n\r\n",
			status: http.StatusForbidden,
		},
		"port 80": {
			rawReq: "CONNECT allowed.example:80 HTTP/1.1\r\nHost: allowed.example:80\r\n\r\n",
			status: http.StatusForbidden,
		},
		"plain HTTP": {
			rawReq: "GET http://allowed.example/db HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
			status: http.StatusForbidden,
		},
		"unlisted target with allowed host header": {
			rawReq: "CONNECT evil.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n",
			status: http.StatusForbidden,
		},
		"non-authority path": {
			rawReq: "CONNECT /foo HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n",
			status: http.StatusForbidden,
		},
		"authority with path": {
			rawReq: "CONNECT allowed.example:443/foo HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n",
			status: http.StatusForbidden,
		},
		"userinfo in authority": {
			rawReq: "CONNECT user@allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n",
			status: http.StatusForbidden,
		},
		"double-slash authority": {
			rawReq: "CONNECT //allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n",
			status: http.StatusForbidden,
		},
		"fragment in authority": {
			rawReq: "CONNECT allowed.example:443#frag HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n",
			status: http.StatusBadRequest,
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, err := net.Dial("tcp", pu.Host)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if _, err := io.WriteString(c, tc.rawReq); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.status {
				t.Errorf("status = %d, want %d", resp.StatusCode, tc.status)
			}
		})
	}
	if dials.Load() != 0 {
		t.Errorf("upstream dialed %d times on refused requests", dials.Load())
	}
	if len(ap.RefusedTo()) < 4 {
		t.Errorf("expected refusals recorded, got %v", ap.RefusedTo())
	}
}

func TestAllowlistProxyRefusesSNIMismatchMissingSNIAndNonTLS(t *testing.T) {
	var dials atomic.Int32
	ap, proxyAddr := startAllowlistTestProxy(t, allowlistConfig{
		hosts: []string{"allowed.example"},
		lookupIP: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
		dialContext: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("must not dial on bad SNI")
		},
	})
	pu, _ := url.Parse(proxyAddr)
	connect := func(t *testing.T) net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", pu.Host)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(c, "CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT status = %v err = %v", resp, err)
		}
		return c
	}

	t.Run("mismatched SNI", func(t *testing.T) {
		c := connect(t)
		defer c.Close()
		tc := tls.Client(c, &tls.Config{ServerName: "evil.example", InsecureSkipVerify: true}) // #nosec G402 -- test client probing SNI mismatch
		if err := tc.Handshake(); err == nil {
			t.Fatal("handshake with wrong SNI succeeded")
		}
	})
	t.Run("missing SNI", func(t *testing.T) {
		c := connect(t)
		defer c.Close()
		tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- test client probing empty SNI
		if err := tc.Handshake(); err == nil {
			t.Fatal("handshake with empty SNI succeeded")
		}
	})
	t.Run("non-TLS plaintext", func(t *testing.T) {
		c := connect(t)
		defer c.Close()
		_, _ = io.WriteString(c, "GET /secret HTTP/1.1\r\nHost: allowed.example\r\n\r\n")
		buf := make([]byte, 16)
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if n, err := c.Read(buf); err == nil && n > 0 {
			t.Fatalf("expected closed connection, got %q", buf[:n])
		}
	})
	if dials.Load() != 0 {
		t.Errorf("upstream dialed %d times on bad SNI/non-TLS", dials.Load())
	}
	joined := strings.Join(ap.RefusedTo(), " | ")
	for _, want := range []string{"SNI evil.example", "no TLS SNI", "not TLS"} {
		if !strings.Contains(joined, want) {
			t.Errorf("RefusedTo %q missing %q", joined, want)
		}
	}
}

func TestAllowlistProxyBlocksNonPublicIPsAndFallsBackDualStack(t *testing.T) {
	badSets := map[string][]netip.Addr{
		"loopback":     {netip.MustParseAddr("127.0.0.1")},
		"private":      {netip.MustParseAddr("10.0.0.1")},
		"rfc1918":      {netip.MustParseAddr("192.168.1.5")},
		"metadata":     {netip.MustParseAddr("169.254.169.254")},
		"mixed public": {netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("10.0.0.2")},
	}
	for name, addrs := range badSets {
		t.Run(name, func(t *testing.T) {
			var dials atomic.Int32
			ap, proxyAddr := startAllowlistTestProxy(t, allowlistConfig{
				hosts:    []string{"allowed.example"},
				lookupIP: func(context.Context, string) ([]netip.Addr, error) { return addrs, nil },
				dialContext: func(context.Context, string, string) (net.Conn, error) {
					dials.Add(1)
					return nil, errors.New("must not dial non-public")
				},
			})
			pu, _ := url.Parse(proxyAddr)
			client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // #nosec G402 -- test client
			if _, err := client.Get("https://allowed.example/"); err == nil {
				t.Fatal("expected refusal for non-public IP")
			}
			if dials.Load() != 0 || len(ap.RefusedTo()) == 0 {
				t.Fatalf("dials=%d refused=%v", dials.Load(), ap.RefusedTo())
			}
		})
	}

	t.Run("dual-stack fallback", func(t *testing.T) {
		srv, pool, _ := makeTestTLSServer(t, "allowed.example", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "dual-ok")
		}))
		var tried []string
		_, proxyAddr := startAllowlistTestProxy(t, allowlistConfig{
			hosts: []string{"allowed.example"},
			lookupIP: func(context.Context, string) ([]netip.Addr, error) {
				// Return IPv6 first and IPv4 second (both public); dialUpstream
				// orders IPv4 first, so failing IPv4 forces fallback to IPv6.
				return []netip.Addr{netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946"), netip.MustParseAddr("93.184.216.34")}, nil
			},
			dialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				tried = append(tried, addr)
				if addr == "93.184.216.34:443" {
					return nil, errors.New("network is unreachable")
				}
				return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
			},
		})
		pu, _ := url.Parse(proxyAddr)
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
		resp, err := client.Get("https://allowed.example/")
		if err != nil {
			t.Fatalf("dual-stack fallback failed: %v (tried %v)", err, tried)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if string(b) != "dual-ok" {
			t.Fatalf("got %q, want dual-ok", b)
		}
		wantTried := []string{"93.184.216.34:443", "[2606:2800:220:1:248:1893:25c8:1946]:443"}
		if !slices.Equal(tried, wantTried) {
			t.Fatalf("tried = %v, want %v", tried, wantTried)
		}
	})
}

func TestAllowlistProxyChainsUpstreamCorporateProxy(t *testing.T) {
	targetSrv, targetPool, _ := makeTestTLSServer(t, "allowed.example", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "via-upstream")
	}))
	// Local upstream HTTP CONNECT proxy that forwards allowed.example:443 to targetSrv.
	var upConnects atomic.Int32
	upHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "connect only", http.StatusMethodNotAllowed)
			return
		}
		upConnects.Add(1)
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		cc, _, err := hj.Hijack()
		if err != nil {
			return
		}
		defer cc.Close()
		up, err := net.Dial("tcp", targetSrv.Listener.Addr().String())
		if err != nil {
			return
		}
		defer up.Close()
		_, _ = io.WriteString(cc, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() { _, _ = io.Copy(up, cc) }()
		_, _ = io.Copy(cc, up)
	})

	t.Run("http upstream proxy", func(t *testing.T) {
		upSrv := httptest.NewServer(upHandler)
		defer upSrv.Close()
		upConnects.Store(0)
		_, proxyAddr := startAllowlistTestProxy(t, allowlistConfig{
			hosts:  []string{"allowed.example"},
			egress: Egress{Proxy: upSrv.URL},
		})
		pu, _ := url.Parse(proxyAddr)
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: targetPool, MinVersion: tls.VersionTLS12}}}
		resp, err := client.Get("https://allowed.example/ok")
		if err != nil {
			t.Fatalf("upstream http proxy chain failed: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(b) != "via-upstream" || upConnects.Load() != 1 {
			t.Fatalf("got %q connects=%d", b, upConnects.Load())
		}
		// Unlisted host must be refused before reaching upstream proxy.
		if _, err := client.Get("https://evil.example/no"); err == nil {
			t.Fatal("unlisted host succeeded through upstream proxy")
		}
		if upConnects.Load() != 1 {
			t.Errorf("upstream proxy was contacted for unlisted host: connects=%d", upConnects.Load())
		}
	})

	t.Run("https upstream proxy with extra CA", func(t *testing.T) {
		upTLS, _, upCAFile := makeTestTLSServer(t, "proxy.example", upHandler)
		upConnects.Store(0)
		_, proxyAddr := startAllowlistTestProxy(t, allowlistConfig{
			hosts:  []string{"allowed.example"},
			egress: Egress{Proxy: "https://proxy.example:" + strings.Split(upTLS.Listener.Addr().String(), ":")[1], CAFile: upCAFile},
			lookupIP: func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			},
		})
		pu, _ := url.Parse(proxyAddr)
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: targetPool, MinVersion: tls.VersionTLS12}}}
		resp, err := client.Get("https://allowed.example/ok")
		if err != nil {
			t.Fatalf("upstream https proxy chain failed: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(b) != "via-upstream" || upConnects.Load() != 1 {
			t.Fatalf("got %q connects=%d", b, upConnects.Load())
		}
	})

	t.Run("blocked upstream proxy IP refused", func(t *testing.T) {
		var dials atomic.Int32
		_, proxyAddr := startAllowlistTestProxy(t, allowlistConfig{
			hosts:  []string{"allowed.example"},
			egress: Egress{Proxy: "http://proxy.example:3128"},
			lookupIP: func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
			},
			dialContext: func(context.Context, string, string) (net.Conn, error) {
				dials.Add(1)
				return nil, errors.New("must not dial metadata")
			},
		})
		pu, _ := url.Parse(proxyAddr)
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // #nosec G402 -- test client
		if _, err := client.Get("https://allowed.example/"); err == nil {
			t.Fatal("metadata upstream proxy should be refused")
		}
		if dials.Load() != 0 {
			t.Errorf("metadata IP dialed %d times", dials.Load())
		}
	})
}

func TestAllowlistProxyCloseBeforeServeClosesListener(t *testing.T) {
	ap, err := newAllowlistProxy(allowlistConfig{hosts: []string{"allowed.example"}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := ap.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ap.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("Serve after Close = %v, want ErrServerClosed", err)
	}
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("listener not closed after early Close: %v", err)
	}
}

func TestAllowlistProxyCloseCancelsInFlightDial(t *testing.T) {
	dialStarted := make(chan struct{})
	dialCanceled := make(chan struct{})
	ap, proxyAddr := startAllowlistTestProxy(t, allowlistConfig{
		hosts: []string{"allowed.example"},
		lookupIP: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
		dialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			close(dialStarted)
			<-ctx.Done()
			close(dialCanceled)
			return nil, ctx.Err()
		},
	})
	pu, _ := url.Parse(proxyAddr)
	reqDone := make(chan struct{})
	go func() {
		defer close(reqDone)
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // #nosec G402 -- test client
		_, _ = client.Get("https://allowed.example/")
	}()
	select {
	case <-dialStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("dial never started")
	}
	_ = ap.Close()
	select {
	case <-dialCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not cancel in-flight dial")
	}
	<-reqDone
	if refused := ap.RefusedTo(); len(refused) != 0 {
		t.Fatalf("Close recorded spurious refusal on allowed host: %v", refused)
	}
}

func TestAllowlistProxyCapsConcurrentConnections(t *testing.T) {
	srv, pool, _ := makeTestTLSServer(t, "allowed.example", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "slot-ok")
	}))
	_, proxyAddr := startAllowlistTestProxy(t, allowlistConfig{
		hosts:    []string{"allowed.example"},
		maxConns: 2,
		lookupIP: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
		dialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})
	pu, _ := url.Parse(proxyAddr)
	holdConnect := func() net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", pu.Host)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(c, "CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n"); err != nil {
			_ = c.Close()
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
		if err != nil || resp.StatusCode != http.StatusOK {
			_ = c.Close()
			t.Fatalf("held CONNECT status=%v err=%v", resp, err)
		}
		return c
	}
	c1 := holdConnect()
	defer c1.Close()
	c2 := holdConnect()
	defer c2.Close()

	// Third concurrent connection must be rejected/closed immediately rather than accepted.
	c3, err := net.Dial("tcp", pu.Host)
	if err == nil {
		defer c3.Close()
		_ = c3.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(c3, "CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n")
		if resp, rerr := http.ReadResponse(bufio.NewReader(c3), &http.Request{Method: http.MethodConnect}); rerr == nil {
			_ = resp.Body.Close()
			t.Fatalf("expected excess connection to be rejected, got status %d", resp.StatusCode)
		}
	}

	// Releasing one held connection must free its slot so a new HTTPS request succeeds.
	_ = c1.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
		resp, err := client.Get("https://allowed.example/ok")
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if string(b) != "slot-ok" {
				t.Fatalf("got %q, want slot-ok", b)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("request did not succeed after freeing slot: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestAllowlistProxyCloseCancelsStalledUpstreamProxyConnect(t *testing.T) {
	gotConnect := make(chan struct{})
	releaseUpstream := make(chan struct{})
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	defer close(releaseUpstream)
	go func() {
		c, err := upLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		// Read the CONNECT request line and stall without replying.
		_, _ = bufio.NewReader(c).ReadString('\n')
		close(gotConnect)
		<-releaseUpstream
	}()

	ap, err := newAllowlistProxy(allowlistConfig{
		hosts:  []string{"allowed.example"},
		egress: Egress{Proxy: "http://" + upLn.Addr().String()},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = ap.Serve(ln)
	}()

	pu, _ := url.Parse("http://" + ln.Addr().String())
	reqDone := make(chan struct{})
	go func() {
		defer close(reqDone)
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // #nosec G402 -- test client
		_, _ = client.Get("https://allowed.example/")
	}()

	select {
	case <-gotConnect:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream proxy never received CONNECT")
	}
	_ = ap.Close()
	select {
	case <-served:
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not finish promptly when upstream proxy CONNECT stalled")
	}
	select {
	case <-reqDone:
	case <-time.After(2 * time.Second):
		t.Fatal("client request did not finish after Close")
	}
	if refused := ap.RefusedTo(); len(refused) != 0 {
		t.Fatalf("Close recorded spurious refusal during stalled proxy CONNECT: %v", refused)
	}
}

type failingListener struct {
	err error
}

func (l failingListener) Accept() (net.Conn, error) { return nil, l.err }
func (l failingListener) Close() error              { return nil }
func (l failingListener) Addr() net.Addr            { return dummyAddr{} }

func TestAllowlistProxyServeReturnsListenerError(t *testing.T) {
	ap, err := newAllowlistProxy(allowlistConfig{hosts: []string{"allowed.example"}})
	if err != nil {
		t.Fatal(err)
	}
	want := errors.New("listener boom")
	got := ap.Serve(failingListener{err: want})
	if !errors.Is(got, want) {
		t.Fatalf("Serve error = %v, want %v", got, want)
	}
}

type failAfterOneListener struct {
	net.Listener
	accepted atomic.Bool
	failNow  chan struct{}
	err      error
}

func (l *failAfterOneListener) Accept() (net.Conn, error) {
	if !l.accepted.Swap(true) {
		return l.Listener.Accept()
	}
	<-l.failNow
	return nil, l.err
}

func TestAllowlistProxyServeListenerErrorClosesHijackedTunnel(t *testing.T) {
	ap, err := newAllowlistProxy(allowlistConfig{hosts: []string{"allowed.example"}})
	if err != nil {
		t.Fatal(err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()
	want := errors.New("listener boom")
	fl := &failAfterOneListener{Listener: rawLn, failNow: make(chan struct{}), err: want}
	served := make(chan error, 1)
	go func() { served <- ap.Serve(fl) }()

	c, err := net.Dial("tcp", rawLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := io.WriteString(c, "CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status=%v err=%v", resp, err)
	}

	// Trigger a listener failure without calling ap.Close(); Serve must close
	// the active hijacked tunnel and return instead of hanging on p.wg.Wait().
	close(fl.failNow)
	select {
	case err := <-served:
		if !errors.Is(err, want) {
			t.Fatalf("Serve error = %v, want %v", err, want)
		}
	case <-time.After(2 * time.Second):
		_ = ap.Close()
		t.Fatal("Serve hung on active hijacked tunnel after listener error")
	}
}

func TestClipRefusalPreservesUTF8(t *testing.T) {
	for name, in := range map[string]string{
		"2-byte boundary": strings.Repeat("a", 159) + "é" + "tail",
		"3-byte boundary": strings.Repeat("a", 158) + "☃" + "tail",
		"4-byte boundary": strings.Repeat("a", 159) + "𝄞" + "tail",
	} {
		t.Run(name, func(t *testing.T) {
			got := clipRefusal(in)
			if !utf8.ValidString(got) {
				t.Fatalf("invalid UTF-8: %q", got)
			}
			if !strings.HasSuffix(got, "...") {
				t.Fatalf("expected ellipsis suffix: %q", got)
			}
		})
	}
}
