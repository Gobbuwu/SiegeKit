package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/ratelimit"
)

// TestScanURLMailCatcher: --mail-catcher mistakes are refused (ADR 0056);
// counting the emails is tested in internal/urlcheck.
func TestScanURLMailCatcher(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = old })
	scan := func(args ...string) (int, string) {
		t.Helper()
		var out, errb bytes.Buffer
		code := run(append([]string{"scan", "--no-save", "--authorized-host", "localhost"}, args...), &out, &errb)
		return code, out.String() + errb.String()
	}
	// Mistakes are refused before any request or audit entry.
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--mail-catcher", "http://127.0.0.1:8025/?all=1", "http://localhost:3000/"}, exitInvalid, "--mail-catcher must not have a query"},
		{[]string{"--mail-catcher", "localhost:8025", "http://localhost:3000/"}, exitInvalid, "--mail-catcher"},
		{[]string{"--mail-catcher", "http://127.0.0.1:8025/", t.TempDir()}, exitUsage, "--mail-catcher, the --login flags"},
	} {
		f := useActive(t)
		data := useData(t)
		calls := useRateLimit(t, ratelimit.Result{}, nil)
		code, out := scan(c.args...)
		if code != c.code || !strings.Contains(out, c.want) || len(f.specs)+len(*calls) != 0 {
			t.Errorf("%v: exit %d\n%s", c.args, code, out)
		}
		if _, err := os.Stat(filepath.Join(data, "siegekit", "audit.log")); err == nil {
			t.Errorf("%v: audit entry written", c.args)
		}
	}
}
