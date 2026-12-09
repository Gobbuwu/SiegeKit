package runner

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
)

// TestRunURLRecheck: zap-active's findings that carry ZAP's request are
// sent again after ZAP, on a session of their own whose requests count in
// zap-active's row (ADR 0091): the 10104 that only a followed redirect
// made is refuted and listed, the SQL error the attack alone gets is
// confirmed, and a rule SiegeKit does not re-check stays the tool's. No
// finding keeps ZAP's request, which holds the session cookie.
func TestRunURLRecheck(t *testing.T) {
	active := builtin(t, "zap-active")
	web := func(target string) string {
		return `"webRequest":{"target":"` + target + `","method":"GET","headers":{"Cookie":"session=s3cret-cookie","user-agent":""},"body":{}}`
	}
	zap := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"ZAP","rules":[{"id":"10104"},{"id":"40018"},{"id":"10058"}]}},"results":[
{"ruleId":"10104","level":"none","message":{"text":"Check for differences"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"http://app.test:8000/assets"},"region":{"startLine":1}},"properties":{"attack":"msnbot/1.1"}}],` + web("http://app.test:8000/assets") + `},
{"ruleId":"40018","level":"error","message":{"text":"RDBMS [SQLite] likely"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"http://app.test:8000/search?q=apple%27"},"region":{"startLine":1,"snippet":{"text":"SQLITE_ERROR"}}},"properties":{"attack":"apple'"}}],` + web("http://app.test:8000/search?q=apple%27") + `},
{"ruleId":"10058","level":"none","message":{"text":"GET for POST"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"http://app.test:8000/login"},"region":{"startLine":1}},"properties":{"attack":""}}],` + web("http://app.test:8000/login") + `}]}]}`
	run := func(_ context.Context, sp sandbox.Spec, _ egress.Config) (*ActiveResult, error) {
		os.WriteFile(filepath.Join(sp.OutDir, "zap.json"), []byte(zap), 0o600)
		return &ActiveResult{Result: &sandbox.Result{Status: sandbox.Completed}, Stats: egress.Stats{Requests: 100}}, nil
	}
	var sent []string
	opt := urlOpts(t)
	opt.recheckSend = func(_ context.Context, cfg egress.Config, method, path string, h http.Header, _ []byte, _ int64) (*egress.Answer, error) {
		sent = append(sent, method+" "+path+" "+egress.Label(cfg.Agent, cfg.Version)+" "+h.Get("Cookie"))
		switch {
		case path == "/assets":
			return &egress.Answer{Status: 301, Header: http.Header{"Location": {"/assets/"}}, Body: []byte("Moved")}, nil
		case strings.Contains(path, "%27"):
			return &egress.Answer{Status: 500, Header: http.Header{}, Body: []byte("SQLITE_ERROR: near")}, nil
		}
		return &egress.Answer{Status: 200, Header: http.Header{}, Body: []byte(`{"data":[]}`)}, nil
	}
	r, err := RunURL(context.Background(), run, []*manifest.Manifest{active}, opt)
	if err != nil {
		t.Fatal(err)
	}
	p := r.Plugins[0]
	if p.Status() != report.Ran || p.Requests() != 100+len(sent) || len(sent) != 10 || p.RefutedCount() != 1 {
		t.Fatalf("row %s, %d requests, %d sent, %d refuted: %v", p.Status(), p.Requests(), len(sent), p.RefutedCount(), sent)
	}
	for _, s := range sent {
		if !strings.HasSuffix(s, "session=s3cret-cookie") || !strings.Contains(s, "SiegeKit/test") {
			t.Errorf("sent %q", s)
		}
	}
	if c := p.Refuted()[0]; c.Rule != "10104" || c.Path != "/assets" || c.Cause != string(report.RefutedSameAsControl) || c.Fingerprint == "" {
		t.Errorf("refuted %+v", c)
	}
	got := map[string]findings.Verdict{}
	for _, f := range r.Findings {
		got[f.RuleID] = f.Verdict
		if f.Replay != nil {
			t.Errorf("%s kept ZAP's request", f.RuleID)
		}
	}
	if len(got) != 2 || got["40018"] != findings.Confirmed || got["10058"] != findings.Tool {
		t.Errorf("findings %v", got)
	}
	// The attack's two 500s count as the re-check's server errors.
	if serverErrors(p) != 2 {
		t.Errorf("failures %+v", p.Failures())
	}
}
