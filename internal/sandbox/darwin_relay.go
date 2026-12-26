package sandbox

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/relay"
	"github.com/Gobbuwu/SiegeKit/internal/waiterbin"
)

const (
	darwinTokenFile       = "relay.token"
	darwinPortFile        = "relay.port"
	darwinCertFile        = "relay.crt"
	darwinWaiterFile      = "siegekit-waiter"
	darwinTokenMount      = "/siegekit/token"
	darwinRelayVolMount   = "/siegekit/relay"
	darwinRelaySock       = "egress.sock"
	darwinBridgeSocket    = "/var/tmp/" + darwinRelaySock
	darwinHandshakeWindow = 5 * time.Second
)

var reRelayVol = regexp.MustCompile(`^siegekit-relay-[0-9a-f]{16}-vol$`)

// UsesVMRelay reports whether the current platform runs containers inside a
// Linux VM and bridges container-to-host egress through the token-authenticated
// TCP transport (ADR 0119).
func UsesVMRelay() bool {
	return goos == "darwin"
}

// ListenEgress listens on 127.0.0.1:0 wrapped with a per-run 256-bit
// token-authenticated listener and writes relay.token (mode 0444) and
// relay.port (mode 0444) inside dir for StartRelay on macOS (ADR 0119).
func ListenEgress(dir string) (net.Listener, error) {
	if err := checkMountPath(dir); err != nil {
		return nil, fmt.Errorf("relay directory: %w", err)
	}
	var rawTok [32]byte
	if _, err := rand.Read(rawTok[:]); err != nil {
		return nil, err
	}
	tokenHex := hex.EncodeToString(rawTok[:])

	cert, certPEM, err := relay.GenerateRelayCert()
	if err != nil {
		return nil, err
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	_, portStr, err := net.SplitHostPort(rawLn.Addr().String())
	if err != nil {
		_ = rawLn.Close()
		return nil, err
	}
	tlsLn := tls.NewListener(rawLn, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	ln, err := relay.NewTokenListener(tlsLn, tokenHex, darwinHandshakeWindow)
	if err != nil {
		_ = tlsLn.Close()
		return nil, err
	}
	tokPath := filepath.Join(dir, darwinTokenFile)
	portPath := filepath.Join(dir, darwinPortFile)
	certPath := filepath.Join(dir, darwinCertFile)
	if err := writeReadOnlyFile(tokPath, []byte(tokenHex+"\n")); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("write relay token: %w", err)
	}
	if err := writeReadOnlyFile(portPath, []byte(portStr+"\n")); err != nil {
		_ = ln.Close()
		_ = os.Remove(tokPath)
		return nil, fmt.Errorf("write relay port: %w", err)
	}
	if err := writeReadOnlyFile(certPath, certPEM); err != nil {
		_ = ln.Close()
		_ = os.Remove(tokPath)
		_ = os.Remove(portPath)
		return nil, fmt.Errorf("write relay cert: %w", err)
	}
	return ln, nil
}

func writeReadOnlyFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o444) // #nosec G302 G304 -- per-run relay dir; container non-root user must read it
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Chmod(0o444); err != nil { // #nosec G302 -- umask aside, container user must read it
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}

func readDarwinRelayDir(dir string) (int, error) {
	portPath := filepath.Join(dir, darwinPortFile)
	if err := checkMountFile("relay port file", portPath); err != nil {
		return 0, err
	}
	b, err := os.ReadFile(portPath) // #nosec G304 -- validated regular file inside relay dir
	if err != nil {
		return 0, err
	}
	portStr := strings.TrimSpace(string(b))
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("relay port %q is invalid", portStr)
	}
	if err := checkMountFile("relay token file", filepath.Join(dir, darwinTokenFile)); err != nil {
		return 0, err
	}
	if err := checkMountFile("relay cert file", filepath.Join(dir, darwinCertFile)); err != nil {
		return 0, err
	}
	return port, nil
}

func writeDarwinWaiter(dir string) error {
	bin, err := waiterbin.Binary(runtime.GOARCH)
	if err != nil {
		return err
	}
	dst := filepath.Join(dir, darwinWaiterFile)
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o755) // #nosec G302 G304 -- relay container user runs it inside private dir
	if err != nil {
		return err
	}
	_, werr := f.Write(bin)
	cerr := f.Chmod(0o755) // #nosec G302 -- executable inside container
	ferr := f.Close()
	if err := errors.Join(werr, cerr, ferr); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return nil
}

func (e *Engine) startDarwinRelay(ctx context.Context, dir, name string) (string, error) {
	port, err := readDarwinRelayDir(dir)
	if err != nil {
		return "", err
	}
	if err := writeDarwinWaiter(dir); err != nil {
		return "", fmt.Errorf("install relay waiter: %w", err)
	}
	vol := name + "-vol"
	vcmd := e.command(ctx, MetaLimit, "volume", "create", vol)
	vout, err := vcmd.CombinedOutput()
	vcmd.cancel()
	if err != nil {
		return "", fmt.Errorf("create relay volume %s: %w", vol, vcmd.failure(string(vout), err))
	}
	uid, gid := ToolIdentity(os.Getuid(), os.Getgid())
	args := []string{
		"run", "-d", "--rm", "--name", name, "--pull", "never",
		"--user", fmt.Sprintf("%d:%d", uid, gid),
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
		"--pids-limit", "64", "--memory", "64m", "--memory-swap", "64m", "--cpus", "1",
		"--mount", "type=bind,source=" + dir + ",target=" + darwinTokenMount + ",readonly",
		"--mount", "type=volume,source=" + vol + ",target=/var/tmp",
		"--entrypoint", darwinTokenMount + "/" + darwinWaiterFile,
		RelayImage,
		fmt.Sprintf("--relay-bridge=%s,%d,%s/%s,%s/%s", darwinBridgeSocket, port, darwinTokenMount, darwinTokenFile, darwinTokenMount, darwinCertFile),
	}
	args = e.sameOnEveryEngine(args)
	cmd := e.command(ctx, RelayStartLimit, args...) // fixed arguments; dir is checked above
	out, err := cmd.CombinedOutput()
	cmd.cancel()
	if err != nil {
		startErr := fmt.Errorf("start relay: %w", cmd.failure(string(out), err))
		return "", errors.Join(startErr, e.forceRemove(name), e.removeRelayVolume(vol))
	}
	if err := e.waitForRelayLogs(ctx, name); err != nil {
		return "", errors.Join(err, e.removeRelayVolume(vol))
	}
	return name, nil
}

func (e *Engine) removeRelayVolume(vol string) error {
	if !reRelayVol.MatchString(vol) {
		return fmt.Errorf("%q is not a relay volume", vol)
	}
	ctx, cancel := context.WithTimeoutCause(context.Background(), MetaLimit, errEngineLimit)
	defer cancel()
	for {
		cmd := e.command(ctx, MetaLimit, "volume", "rm", vol)
		out, err := cmd.CombinedOutput()
		cmd.cancel()
		msg := string(out)
		if err == nil || isNoSuchVolume(msg) {
			return nil
		}
		m := strings.ToLower(msg)
		if !strings.Contains(m, "in use") && !strings.Contains(m, "being used") {
			return fmt.Errorf("remove relay volume %s: %w", vol, cmd.failure(msg, err))
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("remove relay volume %s: %w", vol, cmd.failure(msg, err))
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func isNoSuchVolume(msg string) bool {
	m := strings.ToLower(msg)
	return strings.Contains(m, "no such volume") || strings.Contains(m, "volume not found")
}
