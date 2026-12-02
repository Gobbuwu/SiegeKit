package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"syscall"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/login"
	"github.com/Gobbuwu/SiegeKit/internal/ratelimit"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

// TestURLCheckExits checks the exit paths of SiegeKit's own URL checks
// that end inside a check (plan 01, Q4; ADR 0077): an error that is not a
// block followed by a block that End reports (#107: both facts are said),
// and an interrupt (no report). A block before the check starts and a check
// that is unavailable are covered for every URL check by
// TestScanURLHostBlocked and the per-check tests.
func TestURLCheckExits(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = old })
	t.Cleanup(func() { stdinIsTerminal = func() bool { return false } })
	t.Setenv(authz.SessionEnv, "Authorization: Bearer B")
	const broke = "the replay broke: connection reset by peer"
	// interrupt stands for the person pressing Ctrl-C during the check.
	interrupt := func(ctx context.Context) error {
		if err := syscall.Kill(syscall.Getpid(), syscall.SIGINT); err != nil {
			return err
		}
		<-ctx.Done()
		return ctx.Err()
	}

	for name, tc := range map[string]struct {
		id    string
		args  func(t *testing.T) []string
		input string
		// set replaces the check; it is called with the host page, so a
		// case can start the block, and with whether to interrupt.
		set func(t *testing.T, h *hostPage, stop bool)
	}{
		authz.ID: {
			id: authz.ID,
			args: func(t *testing.T) []string {
				return []string{"--har", writeHAR(t, "http://localhost:3000/rest/basket/1")}
			},
			input: "test accounts\n",
			set: func(t *testing.T, h *hostPage, stop bool) {
				useAuthz(t, authz.Result{}, nil)
				authzCheck = func(ctx context.Context, _ egress.Config, _ []authz.Request, _ authz.Accounts, _ float64) (authz.Result, error) {
					if stop {
						return authz.Result{}, interrupt(ctx)
					}
					h.blocked.Store(true)
					return authz.Result{Requests: 2}, errors.New(broke)
				}
			},
		},
		authz.WriteID: {
			id:    authz.WriteID,
			args:  func(t *testing.T) []string { return []string{"--har", writesHAR(t), "--replay-writes"} },
			input: "test accounts\nchange test data\n",
			set: func(t *testing.T, h *hostPage, stop bool) {
				useWriteCheck(t, authz.WriteResult{})
				writeCheck = func(ctx context.Context, _ egress.Config, _ []authz.Write, _ authz.Accounts, _ string, _ float64, _ target.Mode) (authz.WriteResult, error) {
					if stop {
						return authz.WriteResult{}, interrupt(ctx)
					}
					h.blocked.Store(true)
					return authz.WriteResult{Requests: 2}, errors.New(broke)
				}
			},
		},
		login.ID: {
			id:    login.ID,
			args:  func(*testing.T) []string { return loginArgs },
			input: "yes\n",
			set: func(t *testing.T, _ *hostPage, stop bool) {
				useLogin(t, login.Result{}, nil)
				loginCheck = func(ctx context.Context, _ egress.Config, _ *login.Login, _ int, _ string) (login.Result, error) {
					return login.Result{}, interrupt(ctx)
				}
			},
		},
		ratelimit.ID: {
			id:    ratelimit.ID,
			args:  func(*testing.T) []string { return rateArgs },
			input: "yes\n",
			set: func(t *testing.T, _ *hostPage, stop bool) {
				old := rateLimitCheck
				t.Cleanup(func() { rateLimitCheck = old })
				rateLimitCheck = func(ctx context.Context, _ egress.Config, _ *ratelimit.Endpoint, _ int) (ratelimit.Result, error) {
					return ratelimit.Result{}, interrupt(ctx)
				}
			},
		},
	} {
		for _, stop := range []bool{false, true} {
			if !stop && tc.id != authz.ID && tc.id != authz.WriteID {
				continue // only the replays read End after their own error
			}
			label := name + ", error then block"
			if stop {
				label = name + ", interrupted"
			}
			t.Run(label, func(t *testing.T) {
				f := useActive(t)
				useData(t)
				h := useHostPage(t, f)
				tc.set(t, h, stop)
				stdinIsTerminal = func() bool { return true }
				stdin = strings.NewReader(tc.input)
				args := append(append([]string{"scan", "--no-save"}, tc.args(t)...), "--only", tc.id, "http://localhost:3000/")
				var out, errb bytes.Buffer
				code := run(args, &out, &errb)
				if stop {
					if code != exitInvalid || !strings.Contains(errb.String(), "interrupted; no report written") {
						t.Fatalf("exit %d\n%s%s", code, out.String(), errb.String())
					}
					return
				}
				p := pluginByID(readRun(t), tc.id)
				if code != report.ExitIncomplete || p.Status() != report.Failed || p.Stop() != report.StopHostBlocked {
					t.Fatalf("exit %d, %+v\n%s%s", code, p, out.String(), errb.String())
				}
				// #107: the check's own error and the block are both said.
				if !strings.Contains(p.Reason(), broke) || !strings.Contains(p.Reason(), "stopped by SiegeKit") {
					t.Errorf("reason %q: want both the error and the block", p.Reason())
				}
			})
		}
	}
}
