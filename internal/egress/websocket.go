package egress

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6455 Sec-WebSocket-Accept requires SHA-1
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

// RFC 6455 WebSocket handshake GUID (Section 1.3).
const wsAcceptGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// maxWSFrameCap caps any single incoming RFC 6455 frame allocation.
const maxWSFrameCap = 16 << 20

// Upgrader opens a WebSocket connection or returns the non-101 HTTP response.
type Upgrader func(ctx context.Context, cfg Config, path string, header http.Header, maxBody int64) (*Upgraded, error)

// Upgraded is the outcome of a WebSocket handshake attempt. When Status is 101
// Switching Protocols, Conn is non-nil and owns the underlying network
// connection until Close. Otherwise Body holds the server's HTTP response and
// Conn is nil.
type Upgraded struct {
	Status errkind.Status
	Header http.Header
	Body   []byte
	Conn   *WSConn
	Took   time.Duration
}

// WSConn is an RFC 6455 client connection bound to a pinned target Session.
// When ReadOnly is true, frame writes are refused before touching the wire and
// Close closes the socket directly without transmitting a close frame.
type WSConn struct {
	conn     net.Conn
	br       *bufio.Reader
	readOnly bool
	wmu      sync.Mutex
	closed   bool
}

func newWSConn(conn net.Conn, br *bufio.Reader, readOnly bool) *WSConn {
	return &WSConn{conn: conn, br: br, readOnly: readOnly}
}

// WriteText sends one complete masked RFC 6455 text frame.
func (c *WSConn) WriteText(ctx context.Context, msg []byte) error {
	if c == nil {
		return notSent{errors.New("websocket connection is closed")}
	}
	if c.readOnly {
		return notSent{errors.New("websocket frame writes are not allowed on a read-only target")}
	}
	if err := ctx.Err(); err != nil {
		return notSent{err}
	}
	return c.writeFrame(ctx, 0x1, msg)
}

func (c *WSConn) writeFrame(ctx context.Context, opcode byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(TargetWait)
	}
	_ = c.conn.SetWriteDeadline(dl)
	defer func() { _ = c.conn.SetWriteDeadline(time.Time{}) }()

	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	n := len(payload)
	hdr := make([]byte, 0, 14)
	hdr = append(hdr, 0x80|(opcode&0x0f))
	switch {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n <= 0xffff:
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n)) // #nosec G115 -- 126 <= len(payload) <= 0xffff
		hdr = append(hdr, 0x80|126, ext[0], ext[1])
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, 0x80|127)
		hdr = append(hdr, ext[:]...)
	}
	hdr = append(hdr, mask[:]...)
	if _, err := c.conn.Write(hdr); err != nil {
		return errkind.Wrap(err)
	}
	if n == 0 {
		return nil
	}
	masked := make([]byte, n)
	for i, b := range payload {
		masked[i] = b ^ mask[i%4]
	}
	if _, err := c.conn.Write(masked); err != nil {
		return errkind.Wrap(err)
	}
	return nil
}

// ReadText reads the next complete RFC 6455 text message, transparently handling
// continuation frames and server Ping frames, capped at maxBytes.
func (c *WSConn) ReadText(ctx context.Context, maxBytes int64) ([]byte, error) {
	if c == nil {
		return nil, net.ErrClosed
	}
	var out []byte
	inText := false
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		dl, ok := ctx.Deadline()
		if !ok {
			dl = time.Now().Add(TargetWait)
		}
		_ = c.conn.SetReadDeadline(dl)
		fin, opcode, payload, err := c.readFrame(maxBytes - int64(len(out)))
		_ = c.conn.SetReadDeadline(time.Time{})
		if err != nil {
			return nil, err
		}
		switch opcode {
		case 0x8: // Close
			if !c.readOnly {
				_ = c.writeFrame(ctx, 0x8, nil)
			}
			return nil, io.EOF
		case 0x9: // Ping
			if !c.readOnly {
				if err := c.writeFrame(ctx, 0xA, payload); err != nil {
					return nil, err
				}
			}
			continue
		case 0xA: // Pong
			continue
		case 0x1: // Text
			if inText {
				return nil, errors.New("unexpected interleaved RFC 6455 text frame")
			}
			out = append(out, payload...)
			if maxBytes >= 0 && int64(len(out)) > maxBytes {
				return nil, fmt.Errorf("%w %d bytes", ErrTooLarge, maxBytes)
			}
			if fin {
				return out, nil
			}
			inText = true
		case 0x0: // Continuation
			if !inText {
				return nil, errors.New("unexpected RFC 6455 continuation frame")
			}
			out = append(out, payload...)
			if maxBytes >= 0 && int64(len(out)) > maxBytes {
				return nil, fmt.Errorf("%w %d bytes", ErrTooLarge, maxBytes)
			}
			if fin {
				return out, nil
			}
		default:
			return nil, fmt.Errorf("unsupported RFC 6455 opcode 0x%x", opcode)
		}
	}
}

func (c *WSConn) readFrame(remMax int64) (fin bool, opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return false, 0, nil, errkind.Wrap(err)
	}
	fin = hdr[0]&0x80 != 0
	opcode = hdr[0] & 0x0f
	masked := hdr[1]&0x80 != 0
	n := uint64(hdr[1] & 0x7f)
	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, errkind.Wrap(err)
		}
		n = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, errkind.Wrap(err)
		}
		n = binary.BigEndian.Uint64(ext[:])
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(c.br, mask[:]); err != nil {
			return false, 0, nil, errkind.Wrap(err)
		}
	}
	if opcode < 0x8 && (n > maxWSFrameCap || (remMax >= 0 && n > uint64(remMax))) {
		capVal := remMax
		if capVal < 0 || capVal > maxWSFrameCap {
			capVal = maxWSFrameCap
		}
		return false, 0, nil, fmt.Errorf("%w %d bytes", ErrTooLarge, capVal)
	}
	if opcode >= 0x8 && n > 125 {
		return false, 0, nil, errors.New("RFC 6455 control frame exceeds 125 bytes")
	}
	payload = make([]byte, n)
	if _, err := io.ReadFull(c.br, payload); err != nil {
		return false, 0, nil, errkind.Wrap(err)
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return fin, opcode, payload, nil
}

// Close closes the WebSocket connection. When not ReadOnly, it sends an RFC
// 6455 Close frame before closing the underlying socket.
func (c *WSConn) Close() error {
	if c == nil {
		return nil
	}
	c.wmu.Lock()
	already := c.closed
	c.wmu.Unlock()
	if already {
		return nil
	}
	if !c.readOnly {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_ = c.writeFrame(ctx, 0x8, nil)
		cancel()
	}
	c.wmu.Lock()
	c.closed = true
	c.wmu.Unlock()
	return c.conn.Close()
}

// Upgrade opens an HTTP/1.1 GET WebSocket connection on path (starting with "/")
// through cfg's pinned addresses and egress controls.
func Upgrade(ctx context.Context, cfg Config, path string, header http.Header, maxBody int64) (*Upgraded, error) {
	if err := validateDirectConfig(cfg); err != nil {
		return nil, notSent{err}
	}
	if !target.SendablePath(path) {
		return nil, notSent{fmt.Errorf("path %q must start with a single /", path)}
	}
	if b := cfg.Watch.Block(); b != nil {
		return nil, notSent{&BlockedError{Block: b}}
	}
	wait := cfg.Wait
	if wait <= 0 {
		wait = 15 * time.Second
	}
	dialCtx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()

	var nonceRaw [16]byte
	if _, err := rand.Read(nonceRaw[:]); err != nil {
		return nil, notSent{err}
	}
	nonce := base64.StdEncoding.EncodeToString(nonceRaw[:])

	req, err := http.NewRequestWithContext(dialCtx, http.MethodGet, cfg.Target.Origin()+path, nil)
	if err != nil {
		return nil, notSent{err}
	}
	for k, vs := range header {
		ck := http.CanonicalHeaderKey(k)
		if fixedHeader[ck] || strings.HasPrefix(ck, "Proxy-") || strings.HasPrefix(ck, "Sec-Websocket-") {
			continue
		}
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", nonce)
	req.Header.Set("User-Agent", Label(cfg.Agent, cfg.Version))
	addExtra(req.Header, cfg.Header)

	conn, err := dialPinned(dialCtx, cfg, wait)
	if err != nil {
		return nil, err
	}
	closeOnErr := true
	defer func() {
		if closeOnErr {
			_ = conn.Close()
		}
	}()
	if cfg.Target.Scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName:         cfg.Target.Host,
			RootCAs:            cfg.RootCAs,
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: !cfg.VerifyTLS, // #nosec G402 -- local mode only, see ADR 0018
		})
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			return nil, fmt.Errorf("the target did not answer: %w", errkind.Wrap(err))
		}
		conn = tlsConn
	}
	if dl, ok := dialCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	start := time.Now()
	if err := req.Write(conn); err != nil {
		return nil, fmt.Errorf("the target did not answer: %w", errkind.Wrap(err))
	}
	br := bufio.NewReaderSize(conn, 4096)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return nil, fmt.Errorf("the target did not answer: %w", errkind.Wrap(err))
	}
	status := errkind.Status(resp.StatusCode)
	if status == http.StatusSwitchingProtocols {
		if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") ||
			!headerValuesContainToken(resp.Header.Values("Connection"), "upgrade") ||
			resp.Header.Get("Sec-WebSocket-Accept") != computeWSAccept(nonce) {
			return nil, errors.New("the target did not answer with a valid WebSocket upgrade")
		}
		_ = conn.SetDeadline(time.Time{})
		closeOnErr = false
		return &Upgraded{
			Status: status,
			Header: resp.Header,
			Conn:   newWSConn(conn, br, cfg.ReadOnly),
			Took:   time.Since(start),
		}, nil
	}
	defer resp.Body.Close()
	a := &Upgraded{Status: status, Header: resp.Header}
	b, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	a.Took = time.Since(start)
	shape := Shape{Status: a.Status, Type: mediaType(a.Header), Len: int64(len(b))}
	if readErr != nil || shape.Len > maxShapeBody {
		shape.Len = -1
	}
	if readErr != nil {
		cfg.Watch.answer(ctx, shape)
		return a, readErr
	}
	if int64(len(b)) > maxBody {
		cfg.Watch.answer(ctx, Shape{Status: a.Status, Type: shape.Type, Len: -1})
		return a, fmt.Errorf("%w %d bytes", ErrTooLarge, maxBody)
	}
	a.Body = b
	if blk := cfg.Watch.answer(ctx, shape); blk != nil {
		return &Upgraded{Status: a.Status, Header: a.Header, Took: a.Took}, &BlockedError{Block: blk}
	}
	return a, nil
}

func dialPinned(ctx context.Context, cfg Config, wait time.Duration) (net.Conn, error) {
	dial := cfg.Dial
	if dial == nil {
		dial = defaultDialer(cfg, wait).DialContext
	}
	var last error
	tried := false
	port := strconv.Itoa(cfg.Target.Port)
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
	if last == nil {
		return nil, notSent{errors.New("no pinned addresses")}
	}
	return nil, fmt.Errorf("the target did not answer: %w", errkind.Wrap(last))
}

func computeWSAccept(nonce string) string {
	// #nosec G401 -- RFC 6455 Sec-WebSocket-Accept requires SHA-1
	sum := sha1.Sum([]byte(nonce + wsAcceptGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func headerValuesContainToken(vals []string, want string) bool {
	for _, v := range vals {
		if headerContainsToken(v, want) {
			return true
		}
	}
	return false
}

func headerContainsToken(v, want string) bool {
	for _, part := range strings.Split(v, ",") {
		if strings.EqualFold(strings.TrimSpace(part), want) {
			return true
		}
	}
	return false
}
