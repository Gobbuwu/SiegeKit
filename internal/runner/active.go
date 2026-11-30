package runner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
)

// ActiveResult is the outcome of one run behind the egress proxy.
type ActiveResult struct {
	*sandbox.Result
	Stats egress.Stats
	// Stopped is why the proxy stopped the run, or "" (ADR 0005 item 3).
	Stopped string
	// Block is set when the proxy stopped because the host stopped serving
	// the app (ADR 0071); Stopped then holds its reason.
	Block *egress.Block
	// CleanupErr is set when the relay container, or the tool's container
	// after the proxy stopped the run, could not be removed: it may still be
	// running (ADR 0076).
	CleanupErr error
}

// relayStarted is told the name of each relay container RunTargetOnly
// starts. Tests use it to check only their own relays (other packages'
// tests start relays on the same engine at the same time).
var relayStarted = func(string) {}

// RunTargetOnly runs s with no network except the egress proxy for cfg's
// target (ADR 0018, ADR 0019). On an error after the proxy started, the
// result still holds what the proxy counted. parent is a private directory for the
// proxy's socket; it must be short enough for a Unix socket path. relayBin
// is a static SiegeKit binary that runs the relay (ADR 0021), normally the
// running one (os.Executable).
func RunTargetOnly(ctx context.Context, e *sandbox.Engine, s sandbox.Spec, cfg egress.Config, parent, relayBin string) (out *ActiveResult, err error) {
	dir, err := os.MkdirTemp(parent, "egress-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	// The relay container's user must reach the socket; nothing else in dir
	// is secret (the CA key never leaves this process).
	if err := os.Chmod(dir, 0o711); err != nil { // #nosec G302 -- traverse only, for the relay's user
		return nil, err
	}
	sock := filepath.Join(dir, sandbox.RelaySocket)
	if len(sock) > 100 {
		return nil, fmt.Errorf("socket path %s is too long", sock)
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sock, 0o666); err != nil { // #nosec G302 -- the relay runs as another user; the directory admits no listing
		_ = l.Close()
		return nil, err
	}
	p, err := egress.New(cfg)
	if err != nil {
		_ = l.Close()
		return nil, err
	}
	// Serve returns before Close only when the proxy fails; the run is then
	// stopped and reported, not left to find no target (ADR 0076).
	served, serveErr := make(chan struct{}), make(chan error, 1)
	go func() {
		defer close(served)
		if err := p.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
		}
	}()
	defer func() {
		_ = p.Close()
		<-served
	}()
	s.Network, s.CAFile = "target-only", ""
	if pem := p.CACertPEM(); pem != nil {
		s.CAFile = filepath.Join(dir, "ca.pem")
		if err := os.WriteFile(s.CAFile, pem, 0o644); err != nil { // #nosec G306 -- a public certificate the tool must read
			return nil, err
		}
	}
	relay, err := e.StartRelay(ctx, dir, relayBin)
	if err != nil {
		return nil, err
	}
	relayStarted(relay)
	defer func() {
		// A relay that may still run is a failure to report, not to drop.
		if rerr := e.StopRelay(relay); rerr != nil {
			if out != nil {
				out.CleanupErr = errors.Join(out.CleanupErr, rerr)
			} else {
				err = errors.Join(err, rerr)
			}
		}
	}()
	s.Relay = relay

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-p.Stopped():
			cancel()
		case <-served:
			cancel()
		case <-runCtx.Done():
		}
	}()
	res, err := e.Run(runCtx, s)
	out = &ActiveResult{Result: res, Stats: p.Stats(), Stopped: p.StopReason(), Block: p.Block()}
	select {
	case serr := <-serveErr:
		// The canceled run's container may not have been removed either.
		out.CleanupErr = errors.Join(out.CleanupErr, withoutCanceled(err))
		return out, fmt.Errorf("SiegeKit's egress proxy stopped serving, so the tool could not reach the target: %v", serr)
	default:
	}
	if out.Stopped != "" && errors.Is(err, context.Canceled) && ctx.Err() == nil {
		// The proxy stopped the run: report it as a result, not an error.
		// Removing the tool's container may have failed too (sandbox.Run
		// joins it to the cancel).
		out.Result = &sandbox.Result{Status: sandbox.Failed, ExitCode: -1}
		out.CleanupErr = withoutCanceled(err)
		return out, nil
	}
	return out, err
}

// withoutCanceled returns the errors joined in err other than
// context.Canceled, or nil.
func withoutCanceled(err error) error {
	j, ok := err.(interface{ Unwrap() []error })
	if !ok {
		return nil
	}
	var rest []error
	for _, e := range j.Unwrap() {
		if !errors.Is(e, context.Canceled) {
			rest = append(rest, e)
		}
	}
	return errors.Join(rest...)
}
