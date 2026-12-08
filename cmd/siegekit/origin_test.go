package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
)

// TestOriginTestConsent: zap's flagged forms are posted only on a local
// target whose run a person confirmed for data changes (ADR 0088): a
// private target's typed host name, or on loopback a typed yes or
// --authorized-host. Without it zap still runs, and the reason reaches
// its findings.
func TestOriginTestConsent(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1", "lab.test": "192.168.1.5"}
	t.Cleanup(func() { resolver = old })
	var got *runner.OriginTest
	oldRun := runPlugins
	runPlugins = func(ctx context.Context, run runner.ActiveRunner, sel []*manifest.Manifest, opt runner.URLOptions) (*report.Run, error) {
		got = &opt.OriginTest
		return oldRun(ctx, run, sel, opt)
	}
	t.Cleanup(func() { runPlugins = oldRun; stdinIsTerminal = func() bool { return false } })
	for _, c := range []struct {
		name    string
		tty     bool
		input   string
		args    []string
		allowed bool
		why     string
		asked   bool
	}{
		{"loopback, yes typed", true, "yes\n", []string{"http://localhost:3000/"}, true, "", true},
		{"loopback, no", true, "no\n", []string{"http://localhost:3000/"}, false, `not confirmed: "yes" was not typed`, true},
		{"loopback, no terminal", false, "", []string{"http://localhost:3000/"}, false, "can change data, so it needs a person's confirmation", false},
		{"loopback, --authorized-host", false, "", []string{"--authorized-host", "localhost", "http://localhost:3000/"}, true, "", false},
		{"private, host typed", true, "lab.test\n", []string{"http://lab.test:3000/"}, true, "", false},
	} {
		got = nil
		useActive(t)
		useData(t)
		stdinIsTerminal = func() bool { return c.tty }
		stdin = strings.NewReader(c.input)
		var out, errb bytes.Buffer
		code := run(append([]string{"scan", "--no-save", "--only", "zap"}, c.args...), &out, &errb)
		o := out.String() + errb.String()
		if code == exitInvalid || got == nil || got.Allowed != c.allowed || !strings.Contains(got.Why, c.why) || (c.why == "") != (got.Why == "") ||
			strings.Contains(o, "which runs the form's action. Type yes") != c.asked || !strings.Contains(o, "then SiegeKit posts each form it flags for no anti-CSRF token (at most 20)") {
			t.Errorf("%s: exit %d, %+v\n%s", c.name, code, got, o)
		}
	}
}
