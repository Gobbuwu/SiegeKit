package main

import (
	"bytes"
	"context"
	"strings"
	"syscall"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/ratelimit"
)

// TestURLCheckInterrupted checks that Ctrl-C during one of SiegeKit's own
// URL checks ends the scan with no report (plan 01, Q4; ADR 0077). Each
// check's exit paths are tested in internal/urlcheck.
func TestURLCheckInterrupted(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = old })
	useActive(t)
	useData(t)
	oldCheck := rateLimitCheck
	t.Cleanup(func() { rateLimitCheck = oldCheck })
	rateLimitCheck = func(ctx context.Context, _ *egress.Session, _ *ratelimit.Endpoint, _ int) (ratelimit.Result, error) {
		if err := syscall.Kill(syscall.Getpid(), syscall.SIGINT); err != nil {
			return ratelimit.Result{}, err
		}
		<-ctx.Done()
		return ratelimit.Result{}, ctx.Err()
	}
	var out, errb bytes.Buffer
	code := run(append(append([]string{"scan", "--no-save"}, rateArgs...), "--only", ratelimit.ID, "http://localhost:3000/"), &out, &errb)
	if code != exitInvalid || !strings.Contains(errb.String(), "interrupted; no report written") {
		t.Fatalf("exit %d\n%s%s", code, out.String(), errb.String())
	}
}
