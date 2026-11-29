package main

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
)

// TestScanURLHostBlockedMasksCredentials checks a whole scan whose ZAP run
// is stopped because the host stopped serving the app (ADR 0071): the
// credential its finding quotes is masked in the terminal output, every
// report file and the saved run (ADR 0075, threat model T9).
func TestScanURLHostBlockedMasksCredentials(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1"}
	t.Cleanup(func() { resolver = old })
	const secret = "sk_live_FAKE0123456789abcdef"
	sarif := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"ZAP","rules":[{"id":"10027","name":"Information Disclosure - Suspicious Comments",
"relationships":[{"target":{"id":"798","toolComponent":{"name":"CWE"}}}]}]}},
"results":[{"ruleId":"10027","level":"warning","message":{"text":"The page holds the key '` + secret + `'"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"http://localhost:3000/main.js"},"region":{"startLine":1,"snippet":{"text":"const key = \"` + secret + `\""}}}}]}]}]}`

	f := useActive(t)
	data := useData(t)
	h := useHostPage(t, f)
	activeRunner = func(_ context.Context, s sandbox.Spec, _ egress.Config) (*runner.ActiveResult, error) {
		h.blocked.Store(true) // the host blocks during ZAP's run (D1)
		return &runner.ActiveResult{Result: &sandbox.Result{Status: sandbox.Completed}, Stats: egress.Stats{Requests: 3}},
			os.WriteFile(filepath.Join(s.OutDir, "zap.json"), []byte(sarif), 0o600)
	}
	var out, errb bytes.Buffer
	code := run([]string{"scan", "--only", "zap", "http://localhost:3000/"}, &out, &errb)
	r := readRun(t)
	if p := pluginByID(r, "zap"); code != report.ExitIncomplete || p.Stop != report.StopHostBlocked || p.Findings != 1 || len(r.Findings) != 1 {
		t.Fatalf("exit %d, zap %+v, %d finding(s)\n%s%s", code, p, len(r.Findings), out.String(), errb.String())
	}
	if !strings.Contains(r.Findings[0].Message, "'sk_l") {
		t.Errorf("message %q", r.Findings[0].Message)
	}
	leak := secret[:5]
	if strings.Contains(out.String()+errb.String(), leak) {
		t.Errorf("terminal output holds the credential:\n%s%s", out.String(), errb.String())
	}
	var checked int
	for _, root := range []string{"siegekit-report", data} {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if bytes.Contains(b, []byte(leak)) {
				t.Errorf("%s holds the credential", p)
			}
			if strings.HasPrefix(p, "siegekit-report") || strings.Contains(p, string(filepath.Separator)+"runs"+string(filepath.Separator)) {
				checked++
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// report.html, report.json, report.sarif and the saved run.
	if checked != 4 {
		t.Errorf("%d report or saved-run file(s) checked, want 4", checked)
	}
}
