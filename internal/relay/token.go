package relay

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"time"
)

var dialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// GenerateRelayCert creates an ephemeral self-signed P-256 certificate valid
// for loopback and container VM host gateway names (ADR 0119) so relay.token
// travels over pinned TLS 1.3 across the VM bridge.
func GenerateRelayCert() (tls.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		DNSNames:              []string{"host.docker.internal", "host.lima.internal", "host.containers.internal", "localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        leaf,
	}
	return cert, certPEM, nil
}

const (
	// TokenHexLen is the exact length of a 256-bit lowercase hex token.
	TokenHexLen = 64
	// DefaultHandshakeTimeout bounds how long a peer may take to send the
	// 65-byte token handshake line.
	DefaultHandshakeTimeout = 5 * time.Second
)

// ValidateTokenHex reports whether tokenHex is exactly 64 lowercase hex
// characters (256 bits).
func ValidateTokenHex(tokenHex string) error {
	if len(tokenHex) != TokenHexLen {
		return fmt.Errorf("relay token must be %d lowercase hex characters, got %d", TokenHexLen, len(tokenHex))
	}
	for i := 0; i < len(tokenHex); i++ {
		b := tokenHex[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
			return errors.New("relay token must contain only lowercase hex characters")
		}
	}
	return nil
}

type tokenListener struct {
	ln         net.Listener
	want       []byte
	timeout    time.Duration
	ready      chan net.Conn
	closed     chan struct{}
	acceptDone chan struct{}
	acceptErr  error
	slots      chan struct{}

	mu        sync.Mutex
	isClosed  bool
	pending   map[net.Conn]struct{}
	wg        sync.WaitGroup
	closeOnce sync.Once
}

// NewTokenListener wraps ln so each incoming connection must send the 64-byte
// lowercase hex token followed by "\n" within handshakeTimeout before Accept
// returns it. Handshakes run asynchronously bounded by MaxConns so slow or
// unauthenticated peers cannot stall Accept.
func NewTokenListener(ln net.Listener, tokenHex string, handshakeTimeout time.Duration) (net.Listener, error) {
	if ln == nil {
		return nil, errors.New("token listener requires a non-nil listener")
	}
	if err := ValidateTokenHex(tokenHex); err != nil {
		return nil, err
	}
	if handshakeTimeout <= 0 {
		handshakeTimeout = DefaultHandshakeTimeout
	}
	tl := &tokenListener{
		ln:         ln,
		want:       []byte(tokenHex + "\n"),
		timeout:    handshakeTimeout,
		ready:      make(chan net.Conn, MaxConns),
		closed:     make(chan struct{}),
		acceptDone: make(chan struct{}),
		slots:      make(chan struct{}, MaxConns),
		pending:    make(map[net.Conn]struct{}),
	}
	go tl.acceptLoop()
	return tl, nil
}

func (tl *tokenListener) acceptLoop() {
	defer close(tl.acceptDone)
	for {
		c, err := tl.ln.Accept()
		if err != nil {
			tl.acceptErr = err
			return
		}
		select {
		case tl.slots <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		tl.mu.Lock()
		if tl.isClosed {
			tl.mu.Unlock()
			<-tl.slots
			_ = c.Close()
			return
		}
		tl.pending[c] = struct{}{}
		tl.wg.Add(1)
		tl.mu.Unlock()
		go tl.handshake(c)
	}
}

func (tl *tokenListener) handshake(c net.Conn) {
	defer tl.wg.Done()
	defer func() { <-tl.slots }()
	defer func() {
		tl.mu.Lock()
		delete(tl.pending, c)
		tl.mu.Unlock()
	}()
	_ = c.SetReadDeadline(time.Now().Add(tl.timeout))
	var buf [TokenHexLen + 1]byte
	if _, err := io.ReadFull(c, buf[:]); err != nil || subtle.ConstantTimeCompare(buf[:], tl.want) != 1 {
		_ = c.Close()
		return
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		_ = c.Close()
		return
	}
	select {
	case tl.ready <- c:
	case <-tl.closed:
		_ = c.Close()
	}
}

func (tl *tokenListener) Accept() (net.Conn, error) {
	select {
	case <-tl.closed:
		return nil, net.ErrClosed
	default:
	}
	select {
	case c := <-tl.ready:
		return c, nil
	case <-tl.closed:
		return nil, net.ErrClosed
	case <-tl.acceptDone:
		select {
		case c := <-tl.ready:
			return c, nil
		default:
			return nil, tl.acceptErr
		}
	}
}

func (tl *tokenListener) Close() error {
	var err error
	tl.closeOnce.Do(func() {
		close(tl.closed)
		err = tl.ln.Close()
		tl.mu.Lock()
		tl.isClosed = true
		for c := range tl.pending {
			_ = c.Close()
		}
		tl.mu.Unlock()
		tl.wg.Wait()
		for {
			select {
			case c := <-tl.ready:
				_ = c.Close()
			default:
				return
			}
		}
	})
	return err
}

func (tl *tokenListener) Addr() net.Addr {
	return tl.ln.Addr()
}

// ServeUnixToTCP accepts connections on unixLn, dials the first reachable TCP
// address in addrs (preferring the last working address), optionally wraps the
// connection in TLS 1.3 pinned to caPEM when non-empty, writes tokenHex+"\n",
// and forwards bidirectionally with CloseWrite half-close propagation until
// ctx ends or unixLn closes.
func ServeUnixToTCP(ctx context.Context, unixLn net.Listener, addrs []string, tokenHex string, caPEM []byte) error {
	if unixLn == nil {
		return errors.New("unix listener is nil")
	}
	if len(addrs) == 0 {
		return errors.New("at least one target address is required")
	}
	for _, a := range addrs {
		if a == "" {
			return errors.New("target address cannot be empty")
		}
	}
	if err := ValidateTokenHex(tokenHex); err != nil {
		return err
	}
	var pool *x509.CertPool
	if len(caPEM) > 0 {
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return errors.New("invalid relay CA certificate")
		}
	}
	var lastMu sync.RWMutex
	lastAddr := ""
	return serveConns(ctx, unixLn, func(c net.Conn) {
		forwardUnixToTCP(ctx, c, addrs, tokenHex, pool, &lastMu, &lastAddr)
	})
}

const gatewayDialTimeout = 2 * time.Second

func orderedAddrs(addrs []string, preferred string) []string {
	if preferred == "" || addrs[0] == preferred {
		return addrs
	}
	found := false
	for _, a := range addrs {
		if a == preferred {
			found = true
			break
		}
	}
	if !found {
		return addrs
	}
	out := make([]string, 0, len(addrs))
	out = append(out, preferred)
	for _, a := range addrs {
		if a != preferred {
			out = append(out, a)
		}
	}
	return out
}

func forwardUnixToTCP(ctx context.Context, c net.Conn, addrs []string, tokenHex string, pool *x509.CertPool, lastMu *sync.RWMutex, lastAddr *string) {
	defer c.Close()
	lastMu.RLock()
	preferred := *lastAddr
	lastMu.RUnlock()

	var up net.Conn
	for _, addr := range orderedAddrs(addrs, preferred) {
		if ctx.Err() != nil {
			return
		}
		dctx, cancel := context.WithTimeout(ctx, gatewayDialTimeout)
		conn, err := dialContext(dctx, "tcp", addr)
		cancel()
		if err != nil {
			continue
		}
		if pool != nil {
			host, _, _ := net.SplitHostPort(addr)
			tc := tls.Client(conn, &tls.Config{
				RootCAs:    pool,
				ServerName: host,
				MinVersion: tls.VersionTLS13,
			})
			hctx, hcancel := context.WithTimeout(ctx, DefaultHandshakeTimeout)
			err = tc.HandshakeContext(hctx)
			hcancel()
			if err != nil {
				_ = tc.Close()
				continue
			}
			conn = tc
		}
		up = conn
		if addr != preferred {
			lastMu.Lock()
			*lastAddr = addr
			lastMu.Unlock()
		}
		break
	}
	if up == nil {
		return
	}
	defer up.Close()
	_ = up.SetWriteDeadline(time.Now().Add(DefaultHandshakeTimeout))
	if _, err := io.WriteString(up, tokenHex+"\n"); err != nil {
		return
	}
	if err := up.SetWriteDeadline(time.Time{}); err != nil {
		return
	}
	bridge(ctx, c, up)
}
