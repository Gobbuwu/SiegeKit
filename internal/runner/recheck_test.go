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
	var sent []string
	opt := urlOpts(t)
	r := runRecheck(t, opt, &sent)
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

func recheckWeb(target string) string {
	return `"webRequest":{"target":"` + target + `","method":"GET","headers":{"Cookie":"session=s3cret-cookie","user-agent":""},"body":{}}`
}

// recheckZAP is a ZAP report of a 10104 on a redirect, a 40018 with an
// SQL error and a 10058, each with the request ZAP sent.
var recheckZAP = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"ZAP","rules":[{"id":"10104"},{"id":"40018"},{"id":"10058"}]}},"results":[
{"ruleId":"10104","level":"none","message":{"text":"Check for differences"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"http://app.test:8000/assets"},"region":{"startLine":1}},"properties":{"attack":"msnbot/1.1"}}],` + recheckWeb("http://app.test:8000/assets") + `},
{"ruleId":"40018","level":"error","message":{"text":"RDBMS [SQLite] likely"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"http://app.test:8000/search?q=apple%27"},"region":{"startLine":1,"snippet":{"text":"SQLITE_ERROR"}}},"properties":{"attack":"apple'"}}],` + recheckWeb("http://app.test:8000/search?q=apple%27") + `},
{"ruleId":"10058","level":"none","message":{"text":"GET for POST"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"http://app.test:8000/login"},"region":{"startLine":1}},"properties":{"attack":""}}],` + recheckWeb("http://app.test:8000/login") + `}]}]}`

// runRecheck runs zap-active on a report of a 10104 on a redirect, a 40018
// with an SQL error and a 10058, whose re-check requests opt.recheckSend
// answers and sent records.
func runRecheck(t *testing.T, opt URLOptions, sent *[]string) *report.Run {
	t.Helper()
	active := builtin(t, "zap-active")
	run := func(_ context.Context, sp sandbox.Spec, _ egress.Config) (*ActiveResult, error) {
		os.WriteFile(filepath.Join(sp.OutDir, "zap.json"), []byte(recheckZAP), 0o600)
		os.WriteFile(filepath.Join(sp.OutDir, "zap-stats.json"), []byte(`{"statistics":{},"afPlanErrors":[]}`), 0o600)
		os.WriteFile(filepath.Join(sp.OutDir, "zap-out.txt"), nil, 0o600)
		return &ActiveResult{Result: &sandbox.Result{Status: sandbox.Completed}, Stats: egress.Stats{Requests: 100}}, nil
	}
	opt.recheckSend = func(_ context.Context, cfg egress.Config, method, path string, h http.Header, _ []byte, _ int64) (*egress.Answer, error) {
		*sent = append(*sent, method+" "+path+" "+egress.Label(cfg.Agent, cfg.Version)+" "+h.Get("Cookie"))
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
	return r
}

// TestRunURLRecheckBlocked: when the host serves its block page by the
// end of the re-check, the row is stopped and nothing the re-check decided
// stands: answers read from a block page prove nothing (ADR 0091).
func TestRunURLRecheckBlocked(t *testing.T) {
	s, w := newStartPage(t)
	opt := urlOpts(t)
	opt.Watch = w
	var sent []string
	opt.recheckSend = func(context.Context, egress.Config, string, string, http.Header, []byte, int64) (*egress.Answer, error) {
		s.blocked.Store(true)
		sent = append(sent, "")
		return &egress.Answer{Status: 200, Header: http.Header{}, Body: []byte("same")}, nil
	}
	r, err := RunURL(context.Background(), func(_ context.Context, sp sandbox.Spec, _ egress.Config) (*ActiveResult, error) {
		os.WriteFile(filepath.Join(sp.OutDir, "zap.json"), []byte(recheckZAP), 0o600)
		os.WriteFile(filepath.Join(sp.OutDir, "zap-stats.json"), []byte(`{"statistics":{},"afPlanErrors":[]}`), 0o600)
		os.WriteFile(filepath.Join(sp.OutDir, "zap-out.txt"), nil, 0o600)
		return &ActiveResult{Result: &sandbox.Result{Status: sandbox.Completed}, Stats: egress.Stats{Requests: 100}}, nil
	}, []*manifest.Manifest{builtin(t, "zap-active")}, opt)
	if err != nil {
		t.Fatal(err)
	}
	p := r.Plugins[0]
	if p.Stop() != report.StopHostBlocked || p.RefutedCount() != 0 || len(sent) == 0 {
		t.Errorf("row %s stop %q, %d refuted, %d sent", p.Status(), p.Stop(), p.RefutedCount(), len(sent))
	}
	for _, f := range r.Findings {
		if f.Verdict != findings.Tool || strings.Contains(f.Message, "SiegeKit") {
			t.Errorf("%s: %s %q", f.RuleID, f.Verdict, f.Message)
		}
	}
}
