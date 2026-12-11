package sarif

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
)

const sample = `{
  "version": "2.1.0",
  "runs": [{
    "tool": {"driver": {"name": "demo", "rules": [
      {"id": "sqli", "shortDescription": {"text": "SQL injection"},
       "properties": {"tags": ["security", "external/cwe/cwe-89", "CWE-0"], "security-severity": "9.8"}},
      {"id": "weak-hash", "name": "WeakHash", "properties": {"cwe": "CWE-0328"}}
    ]}},
    "results": [
      {"ruleId": "sqli", "level": "warning", "message": {"text": "query built from input"},
       "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/db.py"}, "region": {"startLine": 42}}}]},
      {"ruleIndex": 1, "level": "note", "message": {"text": "md5 used"}},
      {"ruleId": "unknown", "message": {"text": "default level"}}
    ]
  }]
}`

func TestToFindings(t *testing.T) {
	l, err := Read(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	fs, err := ToFindings(l, Options{Plugin: "demo", Family: "sast"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 3 {
		t.Fatalf("want 3, got %d", len(fs))
	}
	if fs[0].Severity != findings.Critical || fs[0].Title != "SQL injection" || fs[0].Location.StartLine != 42 {
		t.Errorf("first finding wrong: %+v", fs[0])
	}
	if len(fs[0].CWEs) != 1 || fs[0].CWEs[0] != "CWE-89" {
		t.Errorf("CWEs wrong: %v", fs[0].CWEs)
	}
	if fs[1].RuleID != "weak-hash" || fs[1].Severity != findings.Low || fs[1].CWEs[0] != "CWE-328" {
		t.Errorf("ruleIndex lookup wrong: %+v", fs[1])
	}
	if fs[2].Severity != findings.Medium {
		t.Errorf("missing level should default to warning/medium, got %v", fs[2].Severity)
	}
	for _, f := range fs {
		if f.Fingerprint == "" {
			t.Error("fingerprint not set")
		}
	}
}

func TestSecretsAreMasked(t *testing.T) {
	doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks"}},"results":[
	{"ruleId":"aws","message":{"text":"secret"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":".env"},"region":{"startLine":1,"snippet":{"text":"AKIAABCDEFGHIJKLMNOP"}}}}]}]}]}` // gitleaks:allow (fake key, test data)
	l, err := Read(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	fs, _ := ToFindings(l, Options{Plugin: "gitleaks", Family: "secrets"})
	if strings.Contains(fs[0].Snippet, "ABCDEFGH") {
		t.Fatalf("secret not masked: %q", fs[0].Snippet)
	}
}

func TestRejects(t *testing.T) {
	if _, err := Read(strings.NewReader(`{"version":"2.0.0","runs":[]}`)); err == nil {
		t.Error("expected version error")
	}
	if _, err := Read(strings.NewReader(`not json`)); err == nil {
		t.Error("expected decode error")
	}
	if _, err := ToFindings(&Log{}, Options{}); err == nil {
		t.Error("expected options error")
	}
}

func FuzzSARIF(f *testing.F) {
	f.Add([]byte(sample))
	f.Add([]byte(`{"version":"2.1.0","runs":[{"results":[{"ruleIndex":-5}]}]}`))
	// ZAP's shape: no helpUri, links in the rule's "references" property.
	f.Add([]byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"ZAP","rules":[{"id":"10038","properties":{"references":["javascript:x",7,"https://example.com/csp"]},"relationships":[{"target":{"id":"693","toolComponent":{"name":"CWE"}}}]}]}},"results":[{"ruleId":"10038","ruleIndex":0,"level":"warning","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"http://app.test/"}}}]}]}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		l, err := Read(bytes.NewReader(data))
		if err != nil {
			return
		}
		// Every parser, so tool-specific paths such as ZAP's help links
		// are fuzzed too.
		for _, p := range Parsers {
			fs, err := ToFindings(l, Options{Plugin: "p", Family: "secrets", Parser: p})
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range fs {
				if f.HelpURI != "" && findings.SafeHelpURI(f.HelpURI) == "" {
					t.Fatalf("%s: unsafe help link %q", p, f.HelpURI)
				}
			}
		}
	})
}

// Shapes below are copied from real gitleaks 8.30.1 and checkov 3.4.5 output.
func TestParserVariants(t *testing.T) {
	gitleaks := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks","rules":[{"id":"github-pat","shortDescription":{"text":"GitHub token"}}]}},"results":[
	{"ruleId":"github-pat","message":{"text":"found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/target/config.py"},"region":{"startLine":1,"snippet":{"text":"REDACTED"}}}}]}]}]}`
	checkov := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Checkov","rules":[{"id":"CKV_DOCKER_8","name":"Ensure the last USER is not root"}]}},"results":[
	{"ruleId":"CKV_DOCKER_8","ruleIndex":0,"level":"error","message":{"text":"root"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"target/Dockerfile"},"region":{"startLine":3}}}]}]}]}`
	for _, tc := range []struct {
		doc, parser, family, uri string
		want                     findings.Severity
	}{
		{gitleaks, "sarif-gitleaks", "secrets", "config.py", findings.High},
		{checkov, "sarif-checkov", "iac", "Dockerfile", findings.Medium},
		{checkov, "sarif", "iac", "Dockerfile", findings.High},
	} {
		l, err := Read(strings.NewReader(tc.doc))
		if err != nil {
			t.Fatal(err)
		}
		fs, err := ToFindings(l, Options{Plugin: "p", Family: tc.family, Parser: tc.parser, MountPath: "/target"})
		if err != nil {
			t.Fatal(err)
		}
		if len(fs) != 1 || fs[0].Severity != tc.want || fs[0].Location.URI != tc.uri {
			t.Errorf("%s: got %+v", tc.parser, fs)
		}
	}
}

func TestRelURI(t *testing.T) {
	for in, want := range map[string]string{
		"/target/a/b.go":        "a/b.go",
		"file:///target/a.go":   "a.go",
		"target/Dockerfile":     "Dockerfile",
		"/target/":              "/target/",
		"/targetx/a.go":         "/targetx/a.go",
		"app/main.go":           "app/main.go",
		"https://example.test/": "https://example.test/",
		// Run from the repository's top level (ADR 0068).
		"./app/x.py": "app/x.py",
		"./":         "./",
	} {
		if got := RelURI(in, "/target"); got != want {
			t.Errorf("RelURI(%q) = %q, want %q", in, got, want)
		}
	}
	for _, u := range []string{"/target/a", "./a"} {
		if got := RelURI(u, ""); got != u {
			t.Errorf("empty mount changed URI %q: %q", u, got)
		}
	}
}

func TestUnknownParser(t *testing.T) {
	if _, err := ToFindings(&Log{}, Options{Plugin: "p", Family: "iac", Parser: "x"}); err == nil {
		t.Fatal("expected rejection")
	}
}

func TestStripMount(t *testing.T) {
	cases := map[string]string{
		"aws-access-token has detected secret for file /target/cfg.py.": "aws-access-token has detected secret for file cfg.py.",
		"/target/a.py is bad":          "a.py is bad",
		"see file:///target/a.py":      "see a.py",
		`quoted "/target/x/y.go" path`: `quoted "x/y.go" path`,
		"src/target/x.py stays":        "src/target/x.py stays",
		"no path here":                 "no path here",
		"/targets/x.py is another dir": "/targets/x.py is another dir",
	}
	for in, want := range cases {
		if got := stripMount(in, "/target"); got != want {
			t.Errorf("stripMount(%q) = %q, want %q", in, got, want)
		}
	}
	if got := stripMount("/target/a", ""); got != "/target/a" {
		t.Errorf("empty mount changed the message: %q", got)
	}
}

// Results suppressed in the scanned code are left out and counted; a
// suppression that is only under review or was rejected leaves the result.
func TestSuppressedResults(t *testing.T) {
	const log = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gosec"}},"results":[
{"ruleId":"G401","message":{"text":"a"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":5}}}],"suppressions":[{"kind":"inSource","justification":"test"}]},
{"ruleId":"G401","message":{"text":"b"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":6}}}],"suppressions":[{"kind":"inSource","status":"accepted"}]},
{"ruleId":"G401","message":{"text":"c"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":7}}}],"suppressions":[{"kind":"inSource","status":"rejected"}]},
{"ruleId":"G401","message":{"text":"d"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":8}}}],"suppressions":[{"kind":"external","status":"underReview"}]},
{"ruleId":"G401","message":{"text":"e"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":9}}}],"suppressions":[]}]}]}`
	l, err := Read(strings.NewReader(log))
	if err != nil {
		t.Fatal(err)
	}
	var n int
	fs, err := ToFindings(l, Options{Plugin: "gosec", Family: "sast", Suppressed: &n})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, f := range fs {
		lines = append(lines, f.Location.StartLine)
	}
	if n != 2 || !slices.Equal(lines, []int{7, 8, 9}) {
		t.Errorf("suppressed %d, kept lines %v; want 2 and [7 8 9]", n, lines)
	}
	// Without a counter, suppressed results are still left out.
	if fs, _ := ToFindings(l, Options{Plugin: "gosec", Family: "sast"}); len(fs) != 3 {
		t.Errorf("without counter: %d findings", len(fs))
	}
}

// SiegeKit's Gitleaks rule for Supabase publishable keys gives info
// findings that say the key is public by design; every other Gitleaks rule,
// SiegeKit's secret-key rule included, gives high ones (ADR 0063).
func TestGitleaksPublishableKey(t *testing.T) {
	doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks","rules":[
{"id":"siegekit-supabase-publishable-key","shortDescription":{"text":"Supabase publishable key (sb_publishable_)"}},
{"id":"siegekit-supabase-secret-key","shortDescription":{"text":"Supabase secret key (sb_secret_)"}}]}},"results":[
{"ruleId":"siegekit-supabase-publishable-key","message":{"text":"siegekit-supabase-publishable-key has detected secret for file a.ts."},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.ts"},"region":{"startLine":1}}}]},
{"ruleId":"siegekit-supabase-secret-key","message":{"text":"siegekit-supabase-secret-key has detected secret for file a.ts."},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.ts"},"region":{"startLine":2}}}]}]}]}`
	l, err := Read(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	fs, err := ToFindings(l, Options{Plugin: "gitleaks", Family: "secrets", Parser: "sarif-gitleaks"})
	if err != nil || len(fs) != 2 {
		t.Fatalf("%+v %v", fs, err)
	}
	if fs[0].Severity != findings.Info || fs[0].Message != publishableKeyMessage || fs[0].Title != "Supabase publishable key (sb_publishable_)" {
		t.Errorf("publishable key: %+v", fs[0])
	}
	if fs[1].Severity != findings.High || !strings.Contains(fs[1].Message, "has detected secret") {
		t.Errorf("secret key: %+v", fs[1])
	}
	// The rule id only matters to Gitleaks' parser.
	fs, _ = ToFindings(l, Options{Plugin: "x", Family: "secrets", Parser: "sarif"})
	if fs[0].Severity == findings.Info || fs[0].Message == publishableKeyMessage {
		t.Errorf("plain SARIF: %+v", fs[0])
	}
}

// Opengrep writes rule severities in reportingDescriptor.defaultConfiguration.level
// and omits result.level per SARIF 2.1.0 §3.27.10 (ADR 0100).
func TestDefaultConfigurationLevel(t *testing.T) {
	doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Opengrep","rules":[
{"id":"siegekit.js-exec","shortDescription":{"text":"Command injection"},"helpUri":"https://cwe.mitre.org/data/definitions/78.html","defaultConfiguration":{"level":"error"},"properties":{"tags":["CWE-78: OS Command Injection","OWASP-A03:2021","security"]}},
{"id":"siegekit.js-jwt","shortDescription":{"text":"Unverified JWT decode"},"defaultConfiguration":{"level":"warning"},"properties":{"tags":["CWE-347"]}},
{"id":"siegekit.js-note","shortDescription":{"text":"Low severity note"},"defaultConfiguration":{"level":"note"}}
]}},"results":[
{"ruleId":"siegekit.js-exec","message":{"text":"shell command"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"web.js"},"region":{"startLine":4}}}]},
{"ruleId":"siegekit.js-jwt","message":{"text":"jwt.decode"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"web.js"},"region":{"startLine":8}}}]},
{"ruleId":"siegekit.js-note","message":{"text":"note"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"web.js"},"region":{"startLine":12}}}]},
{"ruleId":"siegekit.js-exec","level":"note","message":{"text":"overridden"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"web.js"},"region":{"startLine":16}}}]},
{"ruleId":"siegekit.js-exec","message":{"text":"suppressed"},"suppressions":[{"kind":"inSource"}],"locations":[{"physicalLocation":{"artifactLocation":{"uri":"web.js"},"region":{"startLine":20}}}]}
]}]}`
	l, err := Read(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	var suppressed int
	fs, err := ToFindings(l, Options{Plugin: "opengrep", Family: "sast", Suppressed: &suppressed})
	if err != nil {
		t.Fatal(err)
	}
	if suppressed != 1 {
		t.Fatalf("suppressed = %d, want 1", suppressed)
	}
	if len(fs) != 4 {
		t.Fatalf("len(fs) = %d, want 4", len(fs))
	}
	wantSev := []findings.Severity{findings.High, findings.Medium, findings.Low, findings.Low}
	for i, w := range wantSev {
		if fs[i].Severity != w {
			t.Errorf("finding %d (%s): severity = %s, want %s", i, fs[i].RuleID, fs[i].Severity, w)
		}
	}
	if !slices.Equal(fs[0].CWEs, []string{"CWE-78"}) {
		t.Errorf("finding 0 CWEs = %v, want [CWE-78]", fs[0].CWEs)
	}
	if fs[0].HelpURI != "https://cwe.mitre.org/data/definitions/78.html" {
		t.Errorf("finding 0 HelpURI = %q", fs[0].HelpURI)
	}
}

func TestDuplicateRuleIDUsesRuleIndex(t *testing.T) {
	doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Opengrep","rules":[
{"id":"tainted-url-host","defaultConfiguration":{"level":"error"},"properties":{"tags":["CWE-918: SSRF"]}},
{"id":"tainted-url-host","defaultConfiguration":{"level":"warning"},"properties":{"tags":["CWE-79: XSS"]}}
]}},"results":[
{"ruleId":"tainted-url-host","ruleIndex":0,"message":{"text":"java ssrf"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"App.java"},"region":{"startLine":10}}}]},
{"ruleId":"tainted-url-host","ruleIndex":1,"message":{"text":"ruby xss"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"app.rb"},"region":{"startLine":20}}}]},
{"ruleId":"unknown","ruleIndex":0,"message":{"text":"mismatched index"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.py"},"region":{"startLine":30}}}]}
]}]}`
	l, err := Read(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	fs, err := ToFindings(l, Options{Plugin: "opengrep-community", Family: "sast"})
	if err != nil || len(fs) != 3 {
		t.Fatalf("got %+v, err %v", fs, err)
	}
	if fs[0].Severity != findings.High || !slices.Equal(fs[0].CWEs, []string{"CWE-918"}) {
		t.Errorf("result 0: sev=%s cwes=%v, want High [CWE-918]", fs[0].Severity, fs[0].CWEs)
	}
	if fs[1].Severity != findings.Medium || !slices.Equal(fs[1].CWEs, []string{"CWE-79"}) {
		t.Errorf("result 1: sev=%s cwes=%v, want Medium [CWE-79]", fs[1].Severity, fs[1].CWEs)
	}
	if fs[2].Severity != findings.Medium || len(fs[2].CWEs) != 0 {
		t.Errorf("mismatched result 2 inherited rule 0: sev=%s cwes=%v", fs[2].Severity, fs[2].CWEs)
	}
}

func TestOpengrepFilesPrefixStripped(t *testing.T) {
	const prefix = "siegekit.files.opengrep-rules.opengrep-rules-f1d2b562b414783763fd02a6ed2736eaed622efa."
	doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Opengrep","rules":[
{"id":"` + prefix + `php.lang.security.exec-use","name":"` + prefix + `php.lang.security.exec-use","shortDescription":{"text":"Opengrep Finding: ` + prefix + `php.lang.security.exec-use"},"defaultConfiguration":{"level":"error"}},
{"id":"` + prefix + `","shortDescription":{"text":"Opengrep Finding: ` + prefix + `"}},
{"id":"` + prefix + `"}
]}},"results":[
{"ruleId":"` + prefix + `php.lang.security.exec-use","message":{"text":"exec"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"cmd.php"},"region":{"startLine":3}}}]},
{"ruleId":"` + prefix + `","ruleIndex":1,"message":{"text":"degenerate"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"cmd.php"},"region":{"startLine":4}}}]},
{"ruleId":"` + prefix + `","ruleIndex":2,"message":{"text":"bare prefix"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"cmd.php"},"region":{"startLine":5}}}]}
]}]}`
	l, err := Read(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	fs, err := ToFindings(l, Options{Plugin: "opengrep-community", Family: "sast"})
	if err != nil || len(fs) != 3 {
		t.Fatalf("got %+v, err %v", fs, err)
	}
	if fs[0].RuleID != "php.lang.security.exec-use" || fs[0].Sources[0].RuleID != "php.lang.security.exec-use" {
		t.Errorf("finding 0 ruleID not normalized: %+v", fs[0])
	}
	if fs[0].Title != "Opengrep Finding: php.lang.security.exec-use" {
		t.Errorf("finding 0 title = %q", fs[0].Title)
	}
	if fs[1].RuleID == "" {
		t.Errorf("degenerate prefix produced empty RuleID: %+v", fs[1])
	}
	if fs[2].RuleID == "" || fs[2].Title == "" {
		t.Errorf("bare prefix produced empty RuleID or Title: %+v", fs[2])
	}
}
