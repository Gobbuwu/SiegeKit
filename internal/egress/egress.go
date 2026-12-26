// Package egress is the proxy that active tests reach the target through
// (ADR 0006, ADR 0018). It accepts requests only for the target origin,
// connects only to the pinned addresses, caps the request rate, labels the
// traffic, inspects HTTPS with a per-run certificate authority, and stops
// after repeated server errors or when the host stops serving the app
// (ADR 0071).
package egress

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
	"net/http/httputil"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

// Config describes one run's proxy.
type Config struct {
	Target *target.URL
	Addrs  []netip.Addr // pinned under ADR 0005
	// Client is the only network TCP connections are accepted from. Unix
	// socket connections (the relay, ADR 0019) are accepted without it.
	Client netip.Prefix
	// VerifyTLS checks the target's certificate (deployed mode). Local mode
	// accepts self-signed development certificates.
	VerifyTLS bool
	// Local is the target's mode: true only for a local target. egress
	// does not read it; a check that would send a request for an object
	// the recording never showed (access-control's control read, an ID
	// that should not exist) sends it only when Local is set, so the zero
	// value never guesses IDs on a deployed target (ADR 0074 item 15).
	Local bool
	Rate  float64 // requests per second
	Burst int
	// MaxConns limits connections to the target, so at most that many
	// requests are in flight. Idle connections from the tool hold no slot:
	// a tool keeps idle keep-alive connections open, and while the proxy
	// counted them, new requests waited up to 27 s, past the tool's own
	// timeout, and were lost without an error (measured with Nuclei,
	// ADR 0026). The relay bounds the tool's open connections.
	MaxConns        int
	MaxServerErrors int // consecutive 5xx or upstream failures before stopping
	// Wait is how long the proxy waits for the target to accept a
	// connection, finish the TLS handshake and send an answer head; zero
	// means TargetWait. Only this clock decides that the target did not
	// answer in time (ADR 0076 "Who ended a request").
	Wait    time.Duration
	Version string
	// ReadOnly allows only GET and HEAD requests. Non-destructive plugins
	// get it on deployed targets, so a tool default that submits forms
	// cannot change data there (owner decision 2026-11-19, ADR 0023).
	ReadOnly bool
	// Header is sent on every request to the target, replacing a header of
	// the same name (ADR 0070): SIEGEKIT_EXTRA_HEADERS, checked by
	// ParseExtraHeaders. It is set only for the target's own origin, never
	// for another host such as a backend or a mail catcher.
	Header http.Header
	// Watch is the check's watch on the host (ADR 0071): every answer is
	// shown to it, and once it sees the host's own block page instead of
	// the app, the proxy stops and Send refuses. Nil watches nothing; it is
	// set only for the target's own origin.
	Watch *Unit
	// Agent is a wrapped tool's User-Agent for a request SiegeKit sends
	// again in its place (ADR 0091), labelled as the proxy labels the
	// tool's own (Label). Empty for SiegeKit's own requests.
	Agent string
	// LocalAddr binds outgoing TCP connections from the host to that local
	// IP address (ADR 0096). Ignored when Dial is set.
	LocalAddr netip.Addr

	// Dial and RootCAs replace the network and system roots in tests.
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	RootCAs *x509.CertPool
}

// Stats counts what the proxy did.
type Stats struct {
	Requests     int // answered by the target
	Refused      int // refused requests and connections
	ServerErrors int // answers with a 5xx status
	// Unreached counts requests the target did not answer, by kind. A
	// request the tool gave up on first (it closed the connection or its
	// own time limit ended) is not counted: the target did not fail it
	// (error-handling audit 2026-11-29, ADR 0076).
	Unreached Unreached
	// RefusedTo lists what was refused, such as "CONNECT other.test:443"
	// or "POST app.test:8080 (only GET and HEAD)", each once, at most
	// MaxRefusedTo entries.
	RefusedTo []string
}

// Unreached counts requests the target did not answer, by kind
// (errkind): it took too long, refused the connection, reset it, or closed
// it without an answer (Other).
type Unreached struct {
	Timeout, Refused, Reset, Other int
}

// MaxRefusedTo caps Stats.RefusedTo.
const MaxRefusedTo = 20

// Proxy is a running egress proxy.
type Proxy struct {
	cfg       Config
	authority string // host[:port] as sent upstream
	ca        *authority
	leaf      tls.Certificate
	transport *http.Transport
	bucket    *bucket

	mu          sync.Mutex
	stats       Stats
	consecutive int
	stopReason  string
	block       *Block
	stop        chan struct{}
	ctx         context.Context // ends at Close, for the watch's fetches
	cancel      context.CancelFunc
	hijacked    map[net.Conn]struct{}
	closed      bool
	listener    net.Listener
	srv         *http.Server
}

// New checks cfg and prepares the proxy and its certificate authority.
func New(cfg Config) (*Proxy, error) {
	switch {
	case cfg.Target == nil:
		return nil, errors.New("no target")
	case len(cfg.Addrs) == 0:
		return nil, errors.New("no pinned addresses")
	case cfg.Rate <= 0 || cfg.Burst < 1 || cfg.MaxConns < 1 || cfg.MaxServerErrors < 1:
		return nil, errors.New("rate, burst, connection and server-error limits must be positive")
	}
	for _, a := range cfg.Addrs {
		if target.Classify(a) == target.Blocked {
			return nil, fmt.Errorf("%s is in a range SiegeKit never tests", a)
		}
	}
	p := &Proxy{
		cfg:       cfg,
		authority: authorityOf(cfg.Target),
		bucket:    newBucket(cfg.Rate, cfg.Burst),
		stop:      make(chan struct{}),
		hijacked:  map[net.Conn]struct{}{},
	}
	if cfg.Target.Scheme == "https" {
		ca, err := newAuthority(cfg.Target)
		if err != nil {
			return nil, err
		}
		leaf, err := ca.leaf(cfg.Target)
		if err != nil {
			return nil, err
		}
		p.ca, p.leaf = ca, leaf
	}
	// The proxy's own clock decides a target timeout, below the tools' own
	// timeouts: a tool's give-up is never counted, because its clock can
	// include SiegeKit's own connection queue and its reason (its timeout,
	// SiegeKit stopping or killing it, an interrupt) cannot be seen
	// (ADR 0076 "Who ended a request"). Each pinned address gets the whole
	// wait, so one that drops packets does not use up the next one's
	// (fresh review round 10, PR #102).
	wait := cfg.Wait
	if wait <= 0 {
		wait = TargetWait
	}
	dial := cfg.Dial
	if dial == nil {
		dial = defaultDialer(cfg, 0).DialContext
	}
	waited := cfg
	waited.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, wait)
		defer cancel()
		return dial(ctx, network, addr)
	}
	p.transport = newTransport(waited)
	p.transport.TLSHandshakeTimeout = wait
	p.transport.ResponseHeaderTimeout = wait
	p.ctx, p.cancel = context.WithCancel(context.Background())
	return p, nil
}

// TargetWait is how long the proxy waits for the target by default: below
// the 10 s that ffuf v2.3.0 (pkg/ffuf/optionsparser.go line 177) and
// nuclei v3.11.1 (cmd/nuclei/main.go line 436, -timeout) wait by default,
// so on a target that accepts requests and never answers the proxy's
// timeout comes first and is counted.
const TargetWait = 9 * time.Second

// CACertPEM is the certificate the tool container trusts; nil for an http
// target. The private key never leaves this process.
func (p *Proxy) CACertPEM() []byte {
	if p.ca == nil {
		return nil
	}
	return p.ca.certPEM
}

// Stopped is closed when the proxy stops forwarding after repeated errors.
func (p *Proxy) Stopped() <-chan struct{} { return p.stop }

// Block is what the watch saw when it stopped the proxy, or nil.
func (p *Proxy) Block() *Block {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.block
}

// StopReason says why the proxy stopped, or "".
func (p *Proxy) StopReason() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stopReason
}

func defaultDialer(cfg Config, timeout time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: timeout}
	if cfg.LocalAddr.IsValid() {
		d.LocalAddr = &net.TCPAddr{IP: cfg.LocalAddr.AsSlice()}
	}
	return d
}

// newTransport sends every upstream request to a pinned address of the
// target, whatever the request named.
func newTransport(cfg Config) *http.Transport {
	dial := cfg.Dial
	if dial == nil {
		dial = defaultDialer(cfg, 10*time.Second).DialContext
	}
	port := strconv.Itoa(cfg.Target.Port)
	return &http.Transport{
		Proxy: nil,
		// Every upstream connection goes to a pinned address, whatever the
		// request named.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var last error
			tried := false
			for _, a := range cfg.Addrs {
				if cfg.LocalAddr.IsValid() && a.Is4() != cfg.LocalAddr.Is4() {
					continue
				}
				tried = true
				c, err := dial(ctx, "tcp", net.JoinHostPort(a.String(), port))
				if err == nil {
					return c, nil
				}
				last = err
			}
			if !tried && len(cfg.Addrs) > 0 && cfg.LocalAddr.IsValid() {
				return nil, notSent{fmt.Errorf("no pinned address matches local address %s", cfg.LocalAddr)}
			}
			return nil, last
		},
		TLSClientConfig: &tls.Config{
			ServerName: cfg.Target.Host,
			RootCAs:    cfg.RootCAs,
			MinVersion: tls.VersionTLS12,
			// Local mode only: development servers often use self-signed
			// certificates (ADR 0018 item 4).
			InsecureSkipVerify: !cfg.VerifyTLS, // #nosec G402 -- local mode only, see ADR 0018
		},
		ForceAttemptHTTP2:     false,
		DisableCompression:    true,
		MaxIdleConns:          cfg.MaxConns,
		MaxConnsPerHost:       cfg.MaxConns,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
	}
}

func validateDirectConfig(cfg Config) error {
	if cfg.Target == nil {
		return errors.New("no target")
	}
	if len(cfg.Addrs) == 0 {
		return errors.New("no pinned addresses")
	}
	for _, a := range cfg.Addrs {
		if target.Classify(a.Unmap()) == target.Blocked {
			return fmt.Errorf("%s is in a range SiegeKit never tests", a)
		}
	}
	return nil
}

// Reachable sends one GET for the target URL from the host, through the
// same pinned transport as the proxy, and returns nil if the target
// answered with any HTTP status. It is the check before the first plugin
// of a run, so that a target that is down is not sent a full scan.
func Reachable(ctx context.Context, cfg Config) error {
	if err := validateDirectConfig(cfg); err != nil {
		return err
	}
	tr := newTransport(cfg)
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.Target.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", Label("", cfg.Version))
	addExtra(req.Header, cfg.Header)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return fmt.Errorf("the target did not answer: %w", errkind.Wrap(err))
	}
	return resp.Body.Close()
}

// ErrTooLarge is returned by SendHeader when an answer is larger than its
// limit.
var ErrTooLarge = errkind.ErrTooLarge

// Answer is the target's answer to one request sent by SendHeader.
type Answer struct {
	Status errkind.Status
	Header http.Header
	Body   []byte
	// Took is the time from sending the request to reading the whole body.
	Took time.Duration
}

// SendHeader sends one request for path (which must start with "/") on
// the target's origin from the host, through the same pinned transport as
// the proxy, with header, such as a session cookie for the access-control
// check (ADR 0035), and reads at most max bytes of the answer; a longer
// body is an error, returned with the status and headers. Redirects are not
// followed. A ReadOnly config allows only GET and HEAD. SiegeKit's own
// checks send through it, most of them through a Session (ADR 0082).
// User-Agent is SiegeKit's own, after cfg.Agent if set, and Host, the connection, transfer
// and proxy headers cannot be set.
// cfg.Header is added last.
func SendHeader(ctx context.Context, cfg Config, method, path string, header http.Header, body []byte, max int64) (*Answer, error) {
	if err := validateDirectConfig(cfg); err != nil {
		return nil, notSent{err}
	}
	// A backstop: the flags' URLs are checked by target.OnOrigin (ADR 0042).
	if !target.SendablePath(path) {
		return nil, notSent{fmt.Errorf("path %q must start with a single /", path)}
	}
	if cfg.ReadOnly && method != http.MethodGet && method != http.MethodHead {
		return nil, notSent{fmt.Errorf("%s is not allowed: only GET and HEAD requests may be sent to this target", method)}
	}
	tr := newTransport(cfg)
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, cfg.Target.Origin()+path, rd)
	if err != nil {
		return nil, notSent{err}
	}
	for k, vs := range header {
		if fixedHeader[http.CanonicalHeaderKey(k)] || strings.HasPrefix(http.CanonicalHeaderKey(k), "Proxy-") {
			continue
		}
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("User-Agent", Label(cfg.Agent, cfg.Version))
	addExtra(req.Header, cfg.Header)
	if b := cfg.Watch.Block(); b != nil {
		return nil, notSent{&BlockedError{Block: b}}
	}
	start := time.Now()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("the target did not answer: %w", errkind.Wrap(err))
	}
	defer resp.Body.Close()
	a := &Answer{Status: errkind.Status(resp.StatusCode), Header: resp.Header}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	a.Took = time.Since(start)
	shape := Shape{Status: a.Status, Type: mediaType(a.Header), Len: int64(len(b))}
	if err != nil || shape.Len > maxShapeBody {
		shape.Len = -1
	}
	if err != nil {
		cfg.Watch.answer(ctx, shape)
		return a, err
	}
	if int64(len(b)) > max {
		cfg.Watch.answer(ctx, Shape{Status: a.Status, Type: shape.Type, Len: -1})
		return a, fmt.Errorf("%w %d bytes", ErrTooLarge, max)
	}
	a.Body = b
	if blk := cfg.Watch.answer(ctx, shape); blk != nil {
		// This answer was the block page too: the check gets the stop,
		// not the page, and the answer without its body, so the request
		// is counted as answered by the target.
		return &Answer{Status: a.Status, Header: a.Header, Took: a.Took}, &BlockedError{Block: blk}
	}
	return a, nil
}

// Label is the User-Agent a request goes out with: a tool's own, ua,
// followed by SiegeKit's label, or SiegeKit's label alone, so the target's
// owner can tell SiegeKit's requests in a log.
func Label(ua, version string) string {
	return strings.TrimSpace(ua + " SiegeKit/" + version)
}

// notSent is an error SendHeader returned before sending anything: the
// request never reached the target (errkind.NotSent, plan 03b Q4). Its
// text is the error's own, and it is also errkind.ErrNotSent.
type notSent struct{ error }

func (e notSent) Unwrap() []error { return []error{e.error, errkind.ErrNotSent} }

// BlockedError is returned by SendHeader once the check's watch saw the host stop
// serving the app (ADR 0071).
type BlockedError struct{ Block *Block }

func (e *BlockedError) Error() string { return "stopped by SiegeKit: " + e.Block.Reason }

// IsBlocked reports whether err is or wraps a BlockedError. A check whose
// request got one must stop: every later request is refused too, and its
// pacing would only wait (ADR 0071).
func IsBlocked(err error) bool {
	var b *BlockedError
	return errors.As(err, &b)
}

// fixedHeader are request headers SendHeader never takes from its caller:
// SiegeKit labels every request, and the transport owns the rest.
var fixedHeader = map[string]bool{
	"Host": true, "User-Agent": true, "Content-Length": true, "Connection": true, "Keep-Alive": true,
	"Transfer-Encoding": true, "Te": true, "Trailer": true, "Upgrade": true, "Accept-Encoding": true,
}

// Stats returns a copy of the counters.
func (p *Proxy) Stats() Stats {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.stats
	s.RefusedTo = append([]string(nil), p.stats.RefusedTo...)
	return s
}

// Serve accepts client connections on l until Close.
func (p *Proxy) Serve(l net.Listener) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = l.Close()
		return http.ErrServerClosed
	}
	p.listener = &filterListener{Listener: l, p: p}
	p.srv = &http.Server{
		Handler:           http.HandlerFunc(p.serveClient),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	// No connection from the tool is reused: the proxy closes the tool's
	// connection with no answer when the target gave none, and a client
	// sends a request again when a connection it reused closes before an
	// answer (Go's net/http, in ffuf and nuclei, does for a GET). That
	// would reach a failing target twice and count it twice (fresh review
	// round 10, PR #102). Cost measured (linux/amd64, 4 cores, 8 requests
	// in parallel): 16,352 to 10,218 requests a second over http and 3,537
	// to 1,289 over https (a new tunnel and handshake each), far above the
	// rate cap of 100.
	p.srv.SetKeepAlivesEnabled(false)
	srv, fl := p.srv, p.listener
	p.mu.Unlock()
	return srv.Serve(fl)
}

// Close stops the proxy and closes every connection.
func (p *Proxy) Close() error {
	p.mu.Lock()
	p.closed = true
	srv := p.srv
	conns := make([]net.Conn, 0, len(p.hijacked))
	for c := range p.hijacked {
		conns = append(conns, c)
	}
	p.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	p.transport.CloseIdleConnections()
	p.cancel()
	if srv != nil {
		return srv.Close()
	}
	return nil
}

// refuse answers 403 and records what was refused: the method and
// destination, plus a note when the destination itself was allowed.
func (p *Proxy) refuse(w http.ResponseWriter, what, format string, a ...any) {
	p.mu.Lock()
	p.countRefused(what)
	p.mu.Unlock()
	http.Error(w, "SiegeKit egress proxy: "+fmt.Sprintf(format, a...), http.StatusForbidden)
}

// countRefused counts one refusal. The caller holds p.mu.
func (p *Proxy) countRefused(what string) {
	p.stats.Refused++
	if len(p.stats.RefusedTo) < MaxRefusedTo && !slices.Contains(p.stats.RefusedTo, what) {
		p.stats.RefusedTo = append(p.stats.RefusedTo, what)
	}
}

// destination names where a request was going, for Stats.RefusedTo. The
// host comes from the client and is cut to keep reports readable.
func destination(r *http.Request) string {
	host := r.Host
	if r.URL.IsAbs() {
		host = r.URL.Scheme + "://" + r.URL.Host
	}
	return named(r.Method, host)
}

func named(method, host string) string {
	if len(host) > 100 {
		host = host[:100] + "..."
	}
	return strings.ToValidUTF8(method, "?") + " " + strings.ToValidUTF8(host, "?")
}

// serveClient handles requests on a client connection: CONNECT tunnels for
// an https target, absolute-form requests for an http target.
func (p *Proxy) serveClient(w http.ResponseWriter, r *http.Request) {
	t := p.cfg.Target
	if r.Method == http.MethodConnect {
		if t.Scheme != "https" || !p.sameOrigin(r.Host) || (r.URL.Host != "" && !p.sameOrigin(r.URL.Host)) {
			p.refuse(w, destination(r), "only %s is allowed", t)
			return
		}
		p.tunnel(w)
		return
	}
	if !r.URL.IsAbs() || r.URL.Scheme != t.Scheme || !p.sameOrigin(r.URL.Host) {
		p.refuse(w, destination(r), "only %s is allowed", t)
		return
	}
	p.forward(w, r)
}

// tunnel answers CONNECT and serves the decrypted requests inside it.
func (p *Proxy) tunnel(w http.ResponseWriter) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "cannot tunnel", http.StatusInternalServerError)
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	if !p.track(conn) {
		_ = conn.Close()
		return
	}
	defer p.untrack(conn)
	defer conn.Close()
	if buf.Reader.Buffered() > 0 {
		return // the client sent data before the tunnel was established
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		return
	}
	tc := tls.Server(conn, &tls.Config{
		Certificates: []tls.Certificate{p.leaf},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	})
	inner := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.IsAbs() && (r.URL.Scheme != "https" || !p.sameOrigin(r.URL.Host)) {
				p.refuse(w, destination(r), "only %s is allowed", p.cfg.Target)
				return
			}
			p.forward(w, r)
		}),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	inner.SetKeepAlivesEnabled(false) // as in Serve: no tool connection is reused
	_ = inner.Serve(newOneConnListener(tc))
}

// forward sends one request to the target and copies the answer back.
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request) {
	if !p.sameOrigin(r.Host) {
		p.refuse(w, named(r.Method, "Host: "+r.Host), "the Host header must name %s", p.authority)
		return
	}
	if p.cfg.ReadOnly && r.Method != http.MethodGet && r.Method != http.MethodHead {
		p.refuse(w, destination(r)+" (only GET and HEAD)", "only GET and HEAD requests are allowed for this check on a deployed target")
		return
	}
	select {
	case <-p.stop:
		http.Error(w, "SiegeKit egress proxy: the run was stopped: "+p.StopReason(), http.StatusServiceUnavailable)
		return
	default:
	}
	if err := p.bucket.wait(r.Context()); err != nil {
		return
	}
	// A request body the tool stops sending is the tool giving up, not the
	// target failing (fresh review, PR #102).
	body := &toolBody{}
	if r.Body != nil && r.Body != http.NoBody {
		body.ReadCloser, r.Body = r.Body, body
	}
	// The request is decided once, as it ends, from what only the
	// transport and the two bodies know (fresh reviews of PR #102 found a
	// fact missing from the hooks' merged error in rounds 1, 2, 4 and 5).
	// The hooks add no facts. TestForwardDecidesOnce covers every way it
	// ends.
	way := &tried{rt: p.transport, tool: r.Context()}
	sw := &switchWriter{ResponseWriter: w}
	defer func() {
		f, what := way.facts(sw)
		f.ToolClosed, f.BodyFailed = r.Context().Err() != nil, body.failed() || sw.err != nil
		o := errkind.OutcomeOf(f)
		p.record(o, what)
		if way.unanswered {
			// As from the target itself, so the tool's own handling of a
			// host that does not answer still works: on the proxy's own
			// timeout the tool waits, as for a target that never answers,
			// until its own timeout, since nuclei v3.11.1 skips such a host
			// only on its own timeout and a closed connection (EOF) is not
			// one (pkg/protocols/common/hosterrorscache, checkError);
			// otherwise its connection closes with no answer.
			if o == errkind.Timeout {
				hold(r.Context(), p.ctx)
			}
			panic(http.ErrAbortHandler)
		}
	}()
	t := p.cfg.Target
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = t.Scheme
			pr.Out.URL.Host = p.authority
			pr.Out.Host = p.authority
			pr.Out.Header.Set("User-Agent", Label(pr.In.Header.Get("User-Agent"), p.cfg.Version))
			addExtra(pr.Out.Header, p.cfg.Header)
			// Answers come uncompressed, as to the watch's start-page
			// fetch, so their lengths can be compared (ADR 0071): a
			// compressed block page never matched the start page, and Go's
			// client, in ffuf and Nuclei, asks for gzip by itself.
			pr.Out.Header.Del("Accept-Encoding")
		},
		Transport: way,
		ModifyResponse: func(resp *http.Response) error {
			// An upgraded connection has no answer to measure.
			st := errkind.Status(resp.StatusCode)
			if p.cfg.Watch != nil && st != http.StatusSwitchingProtocols {
				// The answer's shape is known once its body was copied to
				// the tool.
				shape := Shape{Status: st, Type: mediaType(resp.Header)}
				resp.Body = &countingBody{ReadCloser: resp.Body, done: func(n int64, complete bool) {
					shape.Len = n
					if !complete || n > maxShapeBody {
						shape.Len = -1
					}
					if b := p.cfg.Watch.answer(p.ctx, shape); b != nil {
						p.halt(b)
					}
				}}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			if way.sent && way.answer == nil {
				// The target gave no answer: the tool gets none either
				// (see the deferred decision above). A 502 is an answer
				// to a tool.
				way.unanswered = true
				return
			}
			http.Error(w, "SiegeKit egress proxy: the target could not be reached", http.StatusBadGateway)
		},
		ErrorLog: log.New(io.Discard, "", 0),
	}
	rp.ServeHTTP(sw, r)
}

// maxHold is the longest the proxy keeps a tool waiting after its own
// timeout (TargetWait): the 60 s the proxy waited for an answer head
// before ADR 0076. A tool that waits longer then gets its connection
// closed.
const maxHold = 60 * time.Second

// hold waits until the tool gives up (tool ends), the proxy closes
// (proxy ends), or maxHold passes.
func hold(tool, proxy context.Context) {
	t := time.NewTimer(maxHold)
	defer t.Stop()
	select {
	case <-tool.Done():
	case <-proxy.Done():
	case <-t.C:
	}
}

// switchWriter is the tool's side of one request. It records whether
// ReverseProxy took the tool's connection over for a protocol switch,
// which it does only once the target's 101 passed every one of its checks
// (fresh review round 6, PR #102: a copy of those checks missed some). A
// 101 with no switch is then the target's answer failing, and a takeover
// that failed is the tool's side, not the target's.
type switchWriter struct {
	http.ResponseWriter
	switched bool
	err      error
}

func (w *switchWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, b, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		w.err = err
	} else {
		w.switched = true
	}
	return c, b, err
}

// Unwrap gives http.NewResponseController the tool's ResponseWriter, so
// flushing still reaches it.
func (w *switchWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// record counts one upstream request by its outcome (errkind.OutcomeOf)
// and moves the stop: MaxServerErrors requests in a row that the target
// failed (5xx answers and requests it did not answer, ADR 0076) stop the
// proxy. Requests counts only answers (an unreachable target counts none,
// so the plugin is reported as failed). A request the tool gave up on, at
// any point, or one never sent, is not the target's failure: not counted,
// and the stop does not move either way. The proxy's own timeout
// (Config.Wait) counts a target that never answers, so it still stops the
// run.
func (p *Proxy) record(o errkind.Outcome, what string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if o == errkind.ToolGaveUp || o == errkind.NotSent {
		return
	}
	if o.Answer() {
		p.stats.Requests++
	}
	switch o {
	case errkind.ServerError:
		p.stats.ServerErrors++
	case errkind.Timeout:
		p.stats.Unreached.Timeout++
	case errkind.Refused:
		p.stats.Unreached.Refused++
	case errkind.Reset:
		p.stats.Unreached.Reset++
	case errkind.NoAnswer:
		p.stats.Unreached.Other++
	}
	if !o.TargetFailed() {
		p.consecutive = 0
		return
	}
	p.consecutive++
	if p.consecutive >= p.cfg.MaxServerErrors && p.stopReason == "" {
		p.stopReason = fmt.Sprintf("%d failed requests in a row (last: %s)", p.consecutive, what)
		close(p.stop)
	}
}

// halt stops the proxy because the watch saw the host stop serving the
// app (ADR 0071).
func (p *Proxy) halt(b *Block) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopReason == "" {
		p.stopReason, p.block = b.Reason, b
		close(p.stop)
	}
}

// sameOrigin reports whether hostport names the target host and port. A
// missing port means the scheme's default.
func (p *Proxy) sameOrigin(hostport string) bool {
	t := p.cfg.Target
	host, port := hostport, ""
	if h, pt, err := net.SplitHostPort(hostport); err == nil {
		host, port = h, pt
	} else if strings.HasPrefix(hostport, "[") && strings.HasSuffix(hostport, "]") {
		host = hostport[1 : len(hostport)-1]
	}
	n := map[string]int{"http": 80, "https": 443}[t.Scheme]
	if port != "" {
		v, err := strconv.Atoi(port)
		if err != nil || strconv.Itoa(v) != port {
			return false
		}
		n = v
	}
	if n != t.Port {
		return false
	}
	if t.IP.IsValid() {
		a, err := netip.ParseAddr(host)
		return err == nil && a == t.IP
	}
	return strings.TrimSuffix(strings.ToLower(host), ".") == t.Host
}

func authorityOf(t *target.URL) string {
	h := t.Host
	if t.IP.Is6() {
		h = "[" + h + "]"
	}
	if t.Port != map[string]int{"http": 80, "https": 443}[t.Scheme] {
		h += ":" + strconv.Itoa(t.Port)
	}
	return h
}

func (p *Proxy) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.hijacked[c] = struct{}{}
	return true
}

func (p *Proxy) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.hijacked, c)
	p.mu.Unlock()
}

// filterListener accepts connections only from the client network.
type filterListener struct {
	net.Listener
	p *Proxy
}

func (l *filterListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		allowed := l.Listener.Addr().Network() == "unix"
		if !allowed {
			ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
			allowed = err == nil && l.p.cfg.Client.IsValid() && l.p.cfg.Client.Contains(ap.Addr().Unmap())
		}
		if !allowed {
			l.p.mu.Lock()
			l.p.countRefused("connection from outside the tool's network")
			l.p.mu.Unlock()
			_ = c.Close()
			continue
		}
		return c, nil
	}
}

// oneConnListener hands out one connection, then blocks until it is closed,
// so http.Server.Serve returns when the tunnel ends.
type oneConnListener struct {
	conn net.Conn
	done chan struct{}
	once sync.Once
	used bool
	mu   sync.Mutex
}

func newOneConnListener(c net.Conn) *oneConnListener {
	l := &oneConnListener{done: make(chan struct{})}
	l.conn = &notifyConn{Conn: c, closed: func() { l.once.Do(func() { close(l.done) }) }}
	return l
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if !l.used {
		l.used = true
		l.mu.Unlock()
		return l.conn, nil
	}
	l.mu.Unlock()
	<-l.done
	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error   { return nil }
func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

type notifyConn struct {
	net.Conn
	once   sync.Once
	closed func()
}

func (c *notifyConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.closed)
	return err
}

// bucket is a token bucket: requests wait for a token.
type bucket struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newBucket(rate float64, burst int) *bucket {
	return &bucket{rate: rate, burst: float64(burst), tokens: float64(burst), last: time.Now()}
}

func (b *bucket) wait(ctx context.Context) error {
	for {
		b.mu.Lock()
		now := time.Now()
		b.tokens = min(b.burst, b.tokens+now.Sub(b.last).Seconds()*b.rate)
		b.last = now
		if b.tokens >= 1 {
			b.tokens--
			b.mu.Unlock()
			return nil
		}
		d := time.Duration((1 - b.tokens) / b.rate * float64(time.Second))
		b.mu.Unlock()
		t := time.NewTimer(d)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		}
	}
}

// toolBody is a request body that remembers whether reading it from the
// tool failed.
type toolBody struct {
	io.ReadCloser
	mu  sync.Mutex
	err error
}

func (b *toolBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	// A read after the transport closed the body on its own failure
	// (net/http transfer.go body.Read then returns ErrBodyReadAfterClose)
	// is not the tool giving up.
	if err != nil && err != io.EOF && !errors.Is(err, http.ErrBodyReadAfterClose) {
		b.mu.Lock()
		b.err = err
		b.mu.Unlock()
	}
	return n, err
}

// targetBody is the target's answer as the proxy copies it to the tool. It
// keeps the first read that failed, so an answer that broke off is decided
// as one (forward).
type targetBody struct {
	io.ReadCloser
	tool context.Context // the tool's request
	mu   sync.Mutex
	err  error
}

func (b *targetBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	// A read that failed because the tool left (its request ended, or the
	// proxy closed the body when the tool stopped reading) is not the
	// target's failure: the target answered (tools stop reading long
	// answers on purpose, such as Nuclei at its size limit).
	if err != nil && err != io.EOF && !errors.Is(err, http.ErrBodyReadAfterClose) && b.tool.Err() == nil {
		b.mu.Lock()
		if b.err == nil {
			b.err = err
		}
		b.mu.Unlock()
	}
	return n, err
}

// failure is the read that failed, or nil; nil for no answer.
func (b *targetBody) failure() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.err
}

// tried is one request's way to the target. It records what only the
// transport knows: that the target was tried, and what it answered or the
// error it gave. A request ReverseProxy refused before trying the target
// (a malformed Upgrade, fresh review round 5) is the tool's, not the
// target's.
type tried struct {
	rt     http.RoundTripper
	tool   context.Context // the tool's request
	sent   bool
	answer *http.Response
	status errkind.Status // answer's status, converted once where it is read
	err    error
	body   *targetBody
	// unanswered is set when the request was sent and the target gave no
	// answer, so the tool gets none either.
	unanswered bool
}

func (t *tried) RoundTrip(req *http.Request) (*http.Response, error) {
	t.sent = true
	resp, err := t.rt.RoundTrip(req)
	if err != nil {
		t.err = err
		return nil, err
	}
	t.answer, t.status = resp, errkind.Status(resp.StatusCode)
	if t.status == http.StatusSwitchingProtocols {
		return resp, nil // the body is the connection: the proxy needs it as it is
	}
	t.body = &targetBody{ReadCloser: resp.Body, tool: t.tool}
	resp.Body = t.body
	return resp, nil
}

// facts are what the request came to, for errkind.OutcomeOf, and the words
// for the stop's reason.
func (t *tried) facts(sw *switchWriter) (errkind.Request, string) {
	switch {
	case !t.sent:
		return errkind.Request{NotSent: true}, "the tool's request was not sent"
	case t.answer == nil && t.tool.Err() != nil && errors.Is(t.err, context.Canceled):
		return errkind.Request{Err: t.err}, "the tool gave up before the target answered"
	case t.answer == nil:
		return errkind.Request{Err: t.err}, "the target could not be reached: " + t.err.Error()
	case t.status == http.StatusSwitchingProtocols && !sw.switched && sw.err == nil:
		err := errors.New("the target's switch to another protocol could not be used")
		return errkind.Request{Status: t.status, Err: err}, err.Error()
	}
	if err := t.body.failure(); err != nil {
		return errkind.Request{Status: t.status, Err: err}, "the target's answer broke off: " + err.Error()
	}
	return errkind.Request{Status: t.status}, "the target answered " + t.answer.Status
}

// failed reports whether reading the body from the tool failed.
func (b *toolBody) failed() bool {
	if b.ReadCloser == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.err != nil
}
