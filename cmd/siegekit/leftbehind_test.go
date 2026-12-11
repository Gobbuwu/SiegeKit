package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"syscall"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
)

// interruptExec stands for the person pressing Ctrl-C while a tool runs:
// it sends the process SIGINT and returns once the scan's context ends.
type interruptExec struct{}

func (interruptExec) Run(ctx context.Context, _ sandbox.Spec) (*sandbox.Result, error) {
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGINT); err != nil {
		return nil, err
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

// TestLeftBehindOnEveryExit checks that a container the engine could not
// remove is said whatever path the command leaves by: a report, an
// interrupt, a URL scan and an update (fresh review round 4, PR #102: an
// interrupt dropped it; ADR 0076 item 7).
func TestLeftBehindOnEveryExit(t *testing.T) {
	const gone = "SiegeKit could not remove container siegekit-aaaa: still listed after 30s: timed out"
	left := errors.New(gone)
	for name, tc := range map[string]struct {
		args   []string
		ex     runner.Executor
		active runner.ActiveRunner
		code   int
		also   string
	}{
		"report":      {args: []string{"scan", "--no-save", "--only", "gitleaks"}, ex: emptySARIF, code: exitOK},
		"interrupted": {args: []string{"scan", "--no-save", "--only", "gitleaks"}, ex: interruptExec{}, code: exitInvalid, also: "interrupted; no report written"},
		"url, report": {args: []string{"scan", "--no-save", "--only", "zap", "http://localhost:3000/"}, code: exitOK},
		"url, interrupted": {args: []string{"scan", "--no-save", "--only", "zap", "http://localhost:3000/"}, active: func(ctx context.Context, _ sandbox.Spec, _ egress.Config) (*runner.ActiveResult, error) {
			if err := syscall.Kill(syscall.Getpid(), syscall.SIGINT); err != nil {
				return nil, err
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}, code: exitInvalid, also: "interrupted; no report written"},
		"update": {args: []string{"update", "--only", "trivy", "--yes"}, ex: emptySARIF, code: exitOK},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("XDG_DATA_HOME", t.TempDir())
			target := t.TempDir()
			args := tc.args
			if strings.HasPrefix(args[len(args)-1], "http") {
				old := resolver
				resolver = fakeResolver{"localhost": "127.0.0.1"}
				t.Cleanup(func() { resolver = old })
				useActive(t)
				if tc.active != nil {
					activeRunner = tc.active
				}
				useEngine(t, &fakeEngine{run: emptySARIF, left: left}, nil)
			} else {
				t.Chdir(t.TempDir()) // reports go to ./siegekit-report
				if args[0] == "scan" {
					args = append(args, target)
				}
				useEngine(t, &fakeEngine{run: tc.ex, left: left}, nil)
			}
			var out, errb bytes.Buffer
			code := run(args, &out, &errb)
			if code != tc.code || !strings.Contains(errb.String(), "a container may still be running") || !strings.Contains(errb.String(), gone) || !strings.Contains(out.String()+errb.String(), tc.also) {
				t.Fatalf("exit %d (want %d)\nstdout: %s\nstderr: %s", code, tc.code, out.String(), errb.String())
			}
			if len(opened) != 0 {
				t.Errorf("%d engine(s) still listed after the exit", len(opened))
			}
		})
	}
}
