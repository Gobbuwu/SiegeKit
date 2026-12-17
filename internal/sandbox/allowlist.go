package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

// allowlistConfig configures an update-container HTTPS CONNECT allowlist proxy
// (ADR 0107).
type allowlistConfig struct {
	hosts    []string
	egress   Egress
	maxConns int // 0 uses maxAllowlistConns
	// lookupIP and dialContext replace system DNS and TCP dialing in tests.
	lookupIP    func(ctx context.Context, host string) ([]netip.Addr, error)
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// allowlistLookup and allowlistDial are nil outside container tests in this
// package so Engine.Run uses the real resolver and TCP dialer in production.
var (
	allowlistLookup func(ctx context.Context, host string) ([]netip.Addr, error)
	allowlistDial   func(ctx context.Context, network, addr string) (net.Conn, error)
)

const (
	maxClientHelloBytes = 64 << 10
	maxRefusedNotes     = 20
	maxAllowlistConns   = 64
	clientHelloTimeout  = 15 * time.Second
	upstreamDialTimeout = 10 * time.Second
)

// allowlistProxy accepts HTTP CONNECT requests for port 443 on an exact set of
// declared DNS hosts, inspects the TLS ClientHello SNI without terminating TLS,
// rejects non-public resolved IPs (or blocked IPs when chaining through a
// user-configured corporate proxy), and transparently tunnels matching TLS
// streams (ADR 0107).
type allowlistProxy struct {
	allowed     map[string]bool
	maxConns    int
	proxyURL    *url.URL
	proxyCAs    *x509.CertPool
	lookupIP    func(ctx context.Context, host string) ([]netip.Addr, error)
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	ctx         context.Context
	cancel      context.CancelFunc

	mu       sync.Mutex
	wg       sync.WaitGroup
	srv      *http.Server
	hijacked map[net.Conn]struct{}
	refused  []string
	closed   bool
}

func newAllowlistProxy(cfg allowlistConfig) (*allowlistProxy, error) {
	if len(cfg.hosts) == 0 {
		return nil, errors.New("allowlist proxy requires at least one allowed host")
	}
	allowed := make(map[string]bool, len(cfg.hosts))
	for _, h := range cfg.hosts {
		if err := CheckAllowedHost(h); err != nil {
			return nil, err
		}
		allowed[h] = true
	}
	var proxyURL *url.URL
	var proxyCAs *x509.CertPool
	if cfg.egress.Proxy != "" {
		if err := CheckProxy(cfg.egress.Proxy); err != nil {
			return nil, err
		}
		u, err := url.Parse(cfg.egress.Proxy)
		if err != nil {
			return nil, err
		}
		proxyURL = u
		if u.Scheme == "https" && cfg.egress.CAFile != "" {
			pool, err := systemPoolWithCA(cfg.egress.CAFile)
			if err != nil {
				return nil, err
			}
			proxyCAs = pool
		}
	}
	lookup := cfg.lookupIP
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	dial := cfg.dialContext
	if dial == nil {
		dial = (&net.Dialer{Timeout: upstreamDialTimeout}).DialContext
	}
	maxConns := cfg.maxConns
	if maxConns <= 0 {
		maxConns = maxAllowlistConns
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &allowlistProxy{
		allowed:     allowed,
		maxConns:    maxConns,
		proxyURL:    proxyURL,
		proxyCAs:    proxyCAs,
		lookupIP:    lookup,
		dialContext: dial,
		ctx:         ctx,
		cancel:      cancel,
		hijacked:    map[net.Conn]struct{}{},
	}, nil
}

func systemPoolWithCA(caFile string) (*x509.CertPool, error) {
	if err := checkMountFile("CA file", caFile); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(caFile) // #nosec G304 -- checked regular file from validated Egress.CAFile
	if err != nil {
		return nil, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		// System roots are unavailable (e.g. minimal rootfs); continue with caller CA only.
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("CA file %s holds no usable PEM certificate", caFile)
	}
	return pool, nil
}

func (p *allowlistProxy) Serve(l net.Listener) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = l.Close()
		return http.ErrServerClosed
	}
	p.srv = &http.Server{
		Handler:           http.HandlerFunc(p.serveHTTP),
		ReadHeaderTimeout: 30 * time.Second,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	p.srv.SetKeepAlivesEnabled(false)
	srv := p.srv
	p.mu.Unlock()
	err := srv.Serve(newLimitListener(l, p.maxConns))
	p.closeHijacked()
	p.wg.Wait()
	return err
}

// limitListener caps concurrent accepted connections on the update proxy socket
// so an untrusted update container cannot exhaust host file descriptors or
// memory outside its cgroup limits (T19).
type limitListener struct {
	net.Listener
	slots chan struct{}
}

func newLimitListener(l net.Listener, max int) net.Listener {
	return &limitListener{Listener: l, slots: make(chan struct{}, max)}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &limitConn{Conn: c, slots: l.slots}, nil
		default:
			_ = c.Close()
		}
	}
}

type limitConn struct {
	net.Conn
	slots chan struct{}
	once  sync.Once
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { <-c.slots })
	return err
}

func (c *limitConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (p *allowlistProxy) closeHijacked() *http.Server {
	p.mu.Lock()
	p.closed = true
	srv := p.srv
	conns := make([]net.Conn, 0, len(p.hijacked))
	for c := range p.hijacked {
		conns = append(conns, c)
	}
	p.mu.Unlock()
	p.cancel()
	for _, c := range conns {
		_ = c.Close()
	}
	return srv
}

func (p *allowlistProxy) Close() error {
	if srv := p.closeHijacked(); srv != nil {
		return srv.Close()
	}
	return nil
}

func (p *allowlistProxy) RefusedTo() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.refused...)
}

func (p *allowlistProxy) noteRefused(what string) {
	what = clipRefusal(what)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	if len(p.refused) < maxRefusedNotes && !slices.Contains(p.refused, what) {
		p.refused = append(p.refused, what)
	}
}

func clipRefusal(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	if len(s) > 160 {
		i := 160
		for i > 0 && !utf8.RuneStart(s[i]) {
			i--
		}
		return s[:i] + "..."
	}
	return s
}

func (p *allowlistProxy) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.hijacked[c] = struct{}{}
	return true
}

func (p *allowlistProxy) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.hijacked, c)
	p.mu.Unlock()
}

func (p *allowlistProxy) enter() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.wg.Add(1)
	return true
}

func (p *allowlistProxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if !p.enter() {
		return
	}
	defer p.wg.Done()
	if r.Method != http.MethodConnect {
		dest := r.Host
		if r.URL.IsAbs() {
			dest = r.URL.Scheme + "://" + r.URL.Host
		}
		p.noteRefused(r.Method + " " + dest)
		http.Error(w, "SiegeKit update egress proxy: only HTTPS CONNECT to allowed publisher hosts is permitted", http.StatusForbidden)
		return
	}
	// Require RFC 9110 authority-form target matching the Host header.
	if r.URL.Host == "" || r.URL.User != nil || r.URL.Path != "" || r.URL.RawQuery != "" || !strings.EqualFold(r.URL.Host, r.Host) || !strings.EqualFold(r.RequestURI, r.Host) {
		p.noteRefused("CONNECT " + r.RequestURI + " (Host " + r.Host + ")")
		http.Error(w, "SiegeKit update egress proxy: CONNECT target and Host header do not match", http.StatusForbidden)
		return
	}
	targetHostPort := r.URL.Host
	host, port, err := net.SplitHostPort(targetHostPort)
	if err != nil {
		p.noteRefused("CONNECT " + targetHostPort + " (" + err.Error() + ")")
		http.Error(w, "SiegeKit update egress proxy: CONNECT requires host:443", http.StatusForbidden)
		return
	}
	host = strings.ToLower(host)
	if port != "443" || !p.allowed[host] {
		p.noteRefused("CONNECT " + targetHostPort)
		http.Error(w, "SiegeKit update egress proxy: destination is not in this plugin's allowedHosts (port 443 only)", http.StatusForbidden)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "SiegeKit update egress proxy: cannot tunnel", http.StatusInternalServerError)
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		p.noteRefused("CONNECT " + host + ":443 (hijack: " + err.Error() + ")")
		return
	}
	if !p.track(conn) {
		_ = conn.Close()
		return
	}
	defer p.untrack(conn)
	defer conn.Close()
	if buf.Reader.Buffered() > 0 {
		p.noteRefused("CONNECT " + host + ":443 (early data)")
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		p.noteRefused("CONNECT " + host + ":443 (write 200: " + err.Error() + ")")
		return
	}
	if err := conn.SetReadDeadline(time.Now().Add(clientHelloTimeout)); err != nil {
		p.noteRefused("CONNECT " + host + ":443 (deadline: " + err.Error() + ")")
		return
	}
	sni, rawHello, err := readClientHelloSNI(conn)
	if err != nil {
		p.noteRefused("CONNECT " + host + ":443 (not TLS: " + err.Error() + ")")
		return
	}
	// Clear the handshake deadline immediately so large multi-minute database
	// downloads do not hit a 15-second idle-read timeout while streaming downstream.
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		p.noteRefused("CONNECT " + host + ":443 (clear deadline: " + err.Error() + ")")
		return
	}
	if sni == "" {
		p.noteRefused("CONNECT " + host + ":443 (no TLS SNI)")
		return
	}
	if !strings.EqualFold(sni, host) {
		p.noteRefused("CONNECT " + host + ":443 (SNI " + sni + ")")
		return
	}

	upCtx, cancel := context.WithTimeout(p.ctx, 30*time.Second)
	up, extra, err := p.dialUpstream(upCtx, host)
	cancel()
	if err != nil {
		p.noteRefused("CONNECT " + host + ":443 (" + err.Error() + ")")
		return
	}
	if !p.track(up) {
		_ = up.Close()
		return
	}
	defer p.untrack(up)
	defer up.Close()

	if _, err := up.Write(rawHello); err != nil {
		p.noteRefused("CONNECT " + host + ":443 (send hello: " + err.Error() + ")")
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		if len(extra) > 0 {
			_, _ = conn.Write(extra)
		}
		_, _ = io.Copy(conn, up)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(up, conn)
		if cw, ok := up.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

// readClientHelloSNI peeks the TLS ClientHello from conn using Go's stdlib
// crypto/tls parser (without terminating TLS or writing any bytes to conn) and
// returns the lowercase SNI ServerName plus the exact bytes read so they can be
// replayed verbatim to upstream.
func readClientHelloSNI(conn net.Conn) (string, []byte, error) {
	var raw bytes.Buffer
	var gotSNI string
	errStop := errors.New("sni-captured")
	rc := &sniPeekConn{r: io.TeeReader(io.LimitReader(conn, maxClientHelloBytes), &raw)}
	srv := tls.Server(rc, &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			gotSNI = chi.ServerName
			return nil, errStop
		},
	})
	err := srv.Handshake()
	if !errors.Is(err, errStop) {
		return "", nil, err
	}
	return strings.ToLower(gotSNI), raw.Bytes(), nil
}

// sniPeekConn wraps an io.Reader as a read-only net.Conn whose Write discards
// TLS alert records generated when GetConfigForClient stops the handshake.
type sniPeekConn struct {
	r io.Reader
}

func (c *sniPeekConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *sniPeekConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *sniPeekConn) Close() error                     { return nil }
func (c *sniPeekConn) LocalAddr() net.Addr              { return dummyAddr{} }
func (c *sniPeekConn) RemoteAddr() net.Addr             { return dummyAddr{} }
func (c *sniPeekConn) SetDeadline(time.Time) error      { return nil }
func (c *sniPeekConn) SetReadDeadline(time.Time) error  { return nil }
func (c *sniPeekConn) SetWriteDeadline(time.Time) error { return nil }

type dummyAddr struct{}

func (dummyAddr) Network() string { return "tcp" }
func (dummyAddr) String() string  { return "0.0.0.0:0" }

func (p *allowlistProxy) dialUpstream(ctx context.Context, host string) (net.Conn, []byte, error) {
	if p.proxyURL != nil {
		return p.dialViaProxy(ctx, host)
	}
	addrs, err := p.lookupIP(ctx, host)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, nil, fmt.Errorf("resolve %s: no addresses", host)
	}
	// Require every resolved IP to be public so split-horizon or DNS rebinding
	// responses cannot steer an update container onto loopback, RFC1918, or
	// cloud metadata ranges (T16, T19).
	var v4, v6 []netip.Addr
	for _, a := range addrs {
		a = a.Unmap()
		if target.Classify(a) != target.Public {
			return nil, nil, fmt.Errorf("refused non-public address %s for %s", a, host)
		}
		if a.Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	ordered := append(v4, v6...)
	var lastErr error
	for _, a := range ordered {
		dctx, cancel := context.WithTimeout(ctx, upstreamDialTimeout)
		c, err := p.dialContext(dctx, "tcp", net.JoinHostPort(a.String(), "443"))
		cancel()
		if err == nil {
			return c, nil, nil
		}
		lastErr = err
	}
	return nil, nil, lastErr
}

func (p *allowlistProxy) dialViaProxy(ctx context.Context, targetHost string) (net.Conn, []byte, error) {
	phost := p.proxyURL.Hostname()
	pport := p.proxyURL.Port()
	if pport == "" {
		if p.proxyURL.Scheme == "https" {
			pport = "443"
		} else {
			pport = "80"
		}
	}
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(phost); err == nil {
		addrs = []netip.Addr{ip}
	} else {
		var lerr error
		addrs, lerr = p.lookupIP(ctx, phost)
		if lerr != nil {
			return nil, nil, fmt.Errorf("resolve proxy %s: %w", phost, lerr)
		}
		if len(addrs) == 0 {
			return nil, nil, fmt.Errorf("resolve proxy %s: no addresses", phost)
		}
	}
	var v4, v6 []netip.Addr
	for _, a := range addrs {
		a = a.Unmap()
		if target.Classify(a) == target.Blocked {
			return nil, nil, fmt.Errorf("refused blocked proxy address %s", a)
		}
		if a.Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	var conn net.Conn
	var lastErr error
	for _, a := range append(v4, v6...) {
		dctx, cancel := context.WithTimeout(ctx, upstreamDialTimeout)
		c, err := p.dialContext(dctx, "tcp", net.JoinHostPort(a.String(), pport))
		cancel()
		if err == nil {
			conn = c
			break
		}
		lastErr = err
	}
	if conn == nil {
		return nil, nil, lastErr
	}
	rawConn := conn
	stop := context.AfterFunc(ctx, func() { _ = rawConn.Close() })
	keep := false
	defer func() {
		if !keep {
			stop()
			_ = conn.Close()
		}
	}()
	if p.proxyURL.Scheme == "https" {
		tc := tls.Client(conn, &tls.Config{
			ServerName: phost,
			RootCAs:    p.proxyCAs,
			MinVersion: tls.VersionTLS12,
		})
		if err := tc.HandshakeContext(ctx); err != nil {
			return nil, nil, fmt.Errorf("proxy TLS handshake: %w", err)
		}
		conn = tc
	}
	if err := conn.SetDeadline(time.Now().Add(clientHelloTimeout)); err != nil {
		return nil, nil, err
	}
	authority := net.JoinHostPort(targetHost, "443")
	reqLine := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority)
	if _, err := io.WriteString(conn, reqLine); err != nil {
		return nil, nil, fmt.Errorf("proxy CONNECT write: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, nil, fmt.Errorf("proxy CONNECT read: %w", err)
	}
	_ = resp.Body.Close()
	if errkind.Status(resp.StatusCode) != http.StatusOK {
		return nil, nil, fmt.Errorf("upstream proxy returned %s", resp.Status)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, nil, err
	}
	var extra []byte
	if n := br.Buffered(); n > 0 {
		extra = make([]byte, n)
		if _, err := io.ReadFull(br, extra); err != nil {
			return nil, nil, err
		}
	}
	if !stop() {
		return nil, nil, ctx.Err()
	}
	keep = true
	return conn, extra, nil
}
