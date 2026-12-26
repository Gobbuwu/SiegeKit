package runner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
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

var usesVMRelay = sandbox.UsesVMRelay

func prepareTargetRelay(parent string, cfg egress.Config) (outer, rdir string, l net.Listener, outCfg egress.Config, err error) {
	outer, err = sandbox.MkdirTemp(parent, "egress-")
	if err != nil {
		return "", "", nil, cfg, err
	}
	// Keep outer 0700 so other local users cannot discover or traverse to the
	// 0666 Unix socket or 0444 relay token/cert; expose only the 0711 child
	// directory r/ to the relay container (matching sandbox.Engine.Run).
	rdir = filepath.Join(outer, "r")
	if err := os.Mkdir(rdir, 0o711); err != nil { // #nosec G301 -- traverse only, for the relay's user; outer is 0700
		_ = os.RemoveAll(outer)
		return "", "", nil, cfg, err
	}
	if err := os.Chmod(rdir, 0o711); err != nil { // #nosec G302 -- traverse only, for the relay's user; outer is 0700
		_ = os.RemoveAll(outer)
		return "", "", nil, cfg, err
	}
	if usesVMRelay() {
		l, err = sandbox.ListenEgress(rdir)
		if err != nil {
			_ = os.RemoveAll(outer)
			return "", "", nil, cfg, err
		}
		if !cfg.Client.IsValid() {
			cfg.Client = netip.MustParsePrefix("127.0.0.1/32")
		}
		return outer, rdir, l, cfg, nil
	}
	sock := filepath.Join(rdir, sandbox.RelaySocket)
	if len(sock) > 100 {
		_ = os.RemoveAll(outer)
		return "", "", nil, cfg, fmt.Errorf("socket path %s is too long", sock)
	}
	l, err = net.Listen("unix", sock)
	if err != nil {
		_ = os.RemoveAll(outer)
		return "", "", nil, cfg, err
	}
	if err := os.Chmod(sock, 0o666); err != nil { // #nosec G302 -- the relay runs as another user; outer directory is 0700
		_ = l.Close()
		_ = os.RemoveAll(outer)
		return "", "", nil, cfg, err
	}
	return outer, rdir, l, cfg, nil
}

// RunTargetOnly runs s with no network except the egress proxy for cfg's
// target (ADR 0018, ADR 0019). On an error after the proxy started, the
// result still holds what the proxy counted. parent is a private directory for the
// proxy's socket; it must be short enough for a Unix socket path. relayBin
// is a static SiegeKit binary that runs the relay (ADR 0021), normally the
// running one (os.Executable).
func RunTargetOnly(ctx context.Context, e *sandbox.Engine, s sandbox.Spec, cfg egress.Config, parent, relayBin string) (out *ActiveResult, err error) {
	outer, dir, l, cfg, err := prepareTargetRelay(parent, cfg)
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(outer)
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
		s.CAFile = filepath.Join(outer, "ca.pem")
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
	var serr error
	select {
	case serr = <-serveErr:
	default:
	}
	return finish(&ActiveResult{Result: res, Stats: p.Stats(), Stopped: p.StopReason(), Block: p.Block()}, err, serr, ctx.Err() != nil)
}

// finish is RunTargetOnly's one exit once the tool's run ended, so every
// path keeps the same things (fresh reviews of PR #102 found a path that
// dropped them, twice): the proxy's counts in out, and a tool container
// that could not be removed in CleanupErr (sandbox.Run joins that error to
// the cancel). runErr is the run's error, serveErr the proxy's failure to
// serve, and callerDone whether the caller's own context ended.
func finish(out *ActiveResult, runErr, serveErr error, callerDone bool) (*ActiveResult, error) {
	out.CleanupErr = errors.Join(out.CleanupErr, withoutCanceled(runErr))
	switch {
	case serveErr != nil:
		return out, fmt.Errorf("SiegeKit's egress proxy stopped serving, so the tool could not reach the target: %v", serveErr)
	case out.Stopped != "" && errors.Is(runErr, context.Canceled) && !callerDone:
		// The proxy stopped the run: a result, not an error.
		out.Result = &sandbox.Result{Status: sandbox.Failed, ExitCode: -1}
		return out, nil
	}
	return out, runErr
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
