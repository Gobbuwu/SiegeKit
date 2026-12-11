package findings

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestSeverityRoundTrip(t *testing.T) {
	for s := Info; s <= Critical; s++ {
		got, err := ParseSeverity(s.String())
		if err != nil || got != s {
			t.Fatalf("%v: got %v, %v", s, got, err)
		}
	}
	if _, err := ParseSeverity("severe"); err == nil {
		t.Fatal("expected error")
	}
}

func TestDedupeAcrossToolsByCWE(t *testing.T) {
	a := Finding{RuleID: "semgrep.sqli", Severity: Medium, CWEs: []string{"CWE-89"}, Location: Location{URI: "app.py", StartLine: 10}, Sources: []Source{{Plugin: "semgrep", RuleID: "semgrep.sqli"}}}
	b := Finding{RuleID: "B608", Severity: High, CWEs: []string{"CWE-89"}, Location: Location{URI: "app.py", StartLine: 10}, Sources: []Source{{Plugin: "bandit", RuleID: "B608"}}}
	c := Finding{RuleID: "B608", Severity: Low, CWEs: []string{"CWE-89"}, Location: Location{URI: "app.py", StartLine: 11}, Sources: []Source{{Plugin: "bandit", RuleID: "B608"}}}
	out := Dedupe([]Finding{a, b, c})
	if len(out) != 2 {
		t.Fatalf("want 2 findings, got %d", len(out))
	}
	if out[0].Severity != High || len(out[0].Sources) != 2 {
		t.Fatalf("merged finding wrong: %+v", out[0])
	}
	if out[1].Location.StartLine != 11 {
		t.Fatalf("sort order wrong: %+v", out)
	}
}

func TestDedupeDoesNotAliasInput(t *testing.T) {
	src := []Source{{Plugin: "x", RuleID: "r"}}
	in := []Finding{{RuleID: "r", Sources: src}, {RuleID: "r", Sources: []Source{{Plugin: "y", RuleID: "r"}}}}
	Dedupe(in)
	if len(src) != 1 || len(in[0].Sources) != 1 {
		t.Fatal("Dedupe modified its input")
	}
}

func TestMaskSecret(t *testing.T) {
	for in, want := range map[string]string{
		"":                     "",
		"abc":                  "***",
		"AKIAABCDEFGHIJKLMNOP": "AKIA****************", // gitleaks:allow (AWS's documented fake key format, test data)
		"sk-1234567890abcdefghijklmnopqrstuvwxyz": "sk-1****************",
	} {
		if got := MaskSecret(in); got != want {
			t.Errorf("MaskSecret(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSeverityText(t *testing.T) {
	var s Severity
	if err := s.UnmarshalText([]byte("HIGH")); err != nil || s != High {
		t.Fatalf("got %v %v", s, err)
	}
	if err := s.UnmarshalText([]byte("nope")); err == nil {
		t.Fatal("expected error")
	}
	if b, _ := Critical.MarshalText(); string(b) != "critical" {
		t.Fatalf("got %s", b)
	}
	if Severity(99).String() != "unknown" {
		t.Fatal("out-of-range severity should be unknown")
	}
}

func TestDedupeKeepsDistinctAdvisories(t *testing.T) {
	loc := Location{URI: "requirements.txt", StartLine: 1}
	a := Finding{RuleID: "CVE-2019-14234", Family: "sca", CWEs: []string{"CWE-89"}, Location: loc}
	b := Finding{RuleID: "CVE-2019-14235", Family: "sca", CWEs: []string{"CWE-89"}, Location: loc}
	c := Finding{RuleID: "CVE-2019-14234", Family: "sca", Location: loc, Sources: []Source{{Plugin: "osv", RuleID: "CVE-2019-14234"}}}
	if out := Dedupe([]Finding{a, b, c}); len(out) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(out), out)
	}
}

func TestRedactCredentials(t *testing.T) {
	for _, cwe := range []string{"CWE-256", "CWE-259", "CWE-321", "CWE-522", "CWE-523", "CWE-532", "CWE-798"} {
		f := Finding{RuleID: "B105", Family: "sast", CWEs: []string{cwe},
			Message: "Possible hardcoded password: 'ghp_abcdefghijklmnop' and \"hunter22\"", Snippet: `TOKEN = "ghp_abcdefghijklmnop"`}
		f.RedactCredentials()
		if strings.Contains(f.Message+f.Snippet, "efghij") || strings.Contains(f.Message, "hunter22") {
			t.Fatalf("%s: credential kept: %+v", cwe, f)
		}
		if f.Snippet != "[snippet removed: it may contain a credential]" {
			t.Errorf("%s: snippet %q", cwe, f.Snippet)
		}
		if f.Message != "Possible hardcoded password: 'ghp_****************' and \"hunt****\"" {
			t.Errorf("%s: message %q", cwe, f.Message)
		}
	}
	for name, msg := range map[string]string{
		"escaped double quote":        `Detected secret "{\"api_key\":\"SUPER_SECRET_12345\", \"u\":\"%s\"}" logged`,
		"escaped single quote":        `Detected secret 'it\'s SUPER_SECRET_12345' logged`,
		"triple double quote":         "Detected secret \"\"\"api_key=\nSUPER_SECRET_12345 %s\"\"\" logged",
		"triple single quote":         "Detected secret '''token=\nSUPER_SECRET_12345 %s''' logged",
		"multiline backtick":          "Detected secret `token=\nSUPER_SECRET_12345` logged",
		"lf continued double quote":   "Detected secret \"api_key=\\\nSUPER_SECRET_12345 %s\" logged",
		"crlf continued double quote": "Detected secret \"api_key=\\\r\nSUPER_SECRET_12345 %s\" logged",
		"lf continued single quote":   "Detected secret 'api_key=\\\nSUPER_SECRET_12345 %s' logged",
		"crlf continued single quote": "Detected secret 'api_key=\\\r\nSUPER_SECRET_12345 %s' logged",
	} {
		f := Finding{RuleID: "python-logger-credential-disclosure", Family: "sast", CWEs: []string{"CWE-532"}, Message: msg, Snippet: "logger.info(...)"}
		f.RedactCredentials()
		if strings.Contains(f.Message+f.Snippet, "SUPER_SECRET_12345") {
			t.Errorf("%s: secret leaked in %+v", name, f)
		}
	}
	other := Finding{RuleID: "B602", Family: "sast", CWEs: []string{"CWE-78"}, Message: "call 'sh'", Snippet: "x"}
	other.RedactCredentials()
	if other.Message != "call 'sh'" || other.Snippet != "x" {
		t.Errorf("unrelated finding changed: %+v", other)
	}
}

func TestRedactCredentialsSlice(t *testing.T) {
	const removed = "[snippet removed: it may contain a credential]"
	fs := []Finding{
		{RuleID: "no-auth-over-http", Family: "sast", CWEs: []string{"CWE-523"}, Location: Location{URI: "app.py", StartLine: 12}, Snippet: "requests.get('http://a', auth=('u', 'SUPER_SECRET'))"},
		{RuleID: "use-timeout", Family: "sast", Location: Location{URI: "app.py", StartLine: 12}, Snippet: "requests.get('http://a', auth=('u', 'SUPER_SECRET'))"},
		{RuleID: "multiline-sast", Family: "sast", Location: Location{URI: "app.py", StartLine: 10}, Snippet: "line10\nline11\nSUPER_SECRET\nline13"},
		{RuleID: "gitleaks-aws", Family: "secrets", Location: Location{URI: "cfg.py", StartLine: 5}, Snippet: "AKIA****************"},
		{RuleID: "other-sast-on-secret-line", Family: "sast", Location: Location{URI: "cfg.py", StartLine: 5}, Snippet: "KEY = 'AKIAABCDEFGHIJKLMNOP'"}, // gitleaks:allow (AWS's documented fake key format, test data)
		{RuleID: "other-line", Family: "sast", Location: Location{URI: "app.py", StartLine: 30}, Snippet: "safe_call()"},
		{RuleID: "other-file", Family: "sast", Location: Location{URI: "other.py", StartLine: 12}, Snippet: "other_call()"},
	}
	RedactCredentialsSlice(fs)
	for _, i := range []int{0, 1, 2, 4} {
		if fs[i].Snippet != removed {
			t.Errorf("finding %d (%s): snippet = %q, want %q", i, fs[i].RuleID, fs[i].Snippet, removed)
		}
	}
	if fs[3].Snippet != "AKIA****************" {
		t.Errorf("secrets finding snippet changed: %q", fs[3].Snippet)
	}
	if fs[5].Snippet != "safe_call()" || fs[6].Snippet != "other_call()" {
		t.Errorf("unrelated snippets changed: %q %q", fs[5].Snippet, fs[6].Snippet)
	}

	// Multi-line credential finding overlapping a subsequent single-line
	// non-credential finding (both single-pass and two-pass readReport -> Run).
	multiCred := Finding{
		RuleID: "no-auth-over-http", Family: "sast", CWEs: []string{"CWE-523"},
		Location: Location{URI: "multi.py", StartLine: 10},
		Snippet:  "requests.get(\n  'http://a',\n  auth=('u', 'SUPER_SECRET'),\n)",
	}
	onLine12 := Finding{
		RuleID: "generic-rule", Family: "sast",
		Location: Location{URI: "multi.py", StartLine: 12},
		Snippet:  "  auth=('u', 'SUPER_SECRET'),",
	}
	onLine14 := Finding{
		RuleID: "generic-rule", Family: "sast",
		Location: Location{URI: "multi.py", StartLine: 14},
		Snippet:  "after()",
	}
	single := []Finding{multiCred, onLine12, onLine14}
	RedactCredentialsSlice(single)
	if single[1].Snippet != removed || single[2].Snippet != "after()" {
		t.Errorf("single-pass multiline cred overlap: line12=%q line14=%q", single[1].Snippet, single[2].Snippet)
	}
	pluginA := []Finding{multiCred}
	RedactCredentialsSlice(pluginA)
	combined := append(pluginA, onLine12, onLine14)
	RedactCredentialsSlice(combined)
	if combined[1].Snippet != removed || combined[2].Snippet != "after()" {
		t.Errorf("two-pass multiline cred overlap: line12=%q line14=%q", combined[1].Snippet, combined[2].Snippet)
	}
}

func TestSafeHelpURI(t *testing.T) {
	for u, want := range map[string]bool{
		"https://bandit.readthedocs.io/en/1.9.4/plugins/b602.html": true,
		"http://example.com/rule":                                  false,
		"javascript:alert(1)":                                      false,
		"https://user:pw@example.com/":                             false,
		"https:opaque":                                             false,
		"/relative":                                                false,
		"https://example.com/" + strings.Repeat("a", 2048):         false,
	} {
		if got := SafeHelpURI(u) != ""; got != want {
			t.Errorf("%.60q: kept %v, want %v", u, got, want)
		}
	}
}

func TestDedupeKeepsHelpURI(t *testing.T) {
	a := Finding{RuleID: "x", CWEs: []string{"CWE-89"}, Location: Location{URI: "a.py", StartLine: 1}, Sources: []Source{{Plugin: "semgrep", RuleID: "x"}}}
	b := a
	b.Sources = []Source{{Plugin: "bandit", RuleID: "B608"}}
	b.HelpURI = "https://example.com/b608"
	if out := Dedupe([]Finding{a, b}); len(out) != 1 || out[0].HelpURI != b.HelpURI {
		t.Fatalf("help link lost: %+v", out)
	}
}

// One advisory in two packages of a lock file whose packages share a line
// (uv.lock: line 1) is one finding; it keeps the other IDs of both, also
// when the second is more severe (ADR 0083).
func TestDedupeMergesAliases(t *testing.T) {
	dep := func(sev Severity, aliases ...string) Finding {
		return Finding{RuleID: "CVE-1", Severity: sev, Family: "sca", Aliases: aliases, Location: Location{URI: "uv.lock", StartLine: 1}, Sources: []Source{{Plugin: "trivy", RuleID: "CVE-1"}}}
	}
	for name, in := range map[string][]Finding{
		"less severe second": {dep(High, "GHSA-b"), dep(Low, "GHSA-a", "GHSA-b")},
		"more severe second": {dep(Low, "GHSA-b"), dep(High, "GHSA-a")},
	} {
		out := Dedupe(in)
		if len(out) != 1 || !slices.Equal(out[0].Aliases, []string{"GHSA-a", "GHSA-b"}) {
			t.Errorf("%s: %+v", name, out)
		}
	}
	// Findings merged by CWE have different rule IDs: an alias belongs to
	// its own rule's ID only.
	a := Finding{RuleID: "G1", CWEs: []string{"CWE-89"}, Aliases: []string{"X-1"}, Location: Location{URI: "a.go", StartLine: 1}}
	b := Finding{RuleID: "B2", CWEs: []string{"CWE-89"}, Severity: High, Aliases: []string{"Y-1"}, Location: Location{URI: "a.go", StartLine: 1}}
	if out := Dedupe([]Finding{a, b}); len(out) != 1 || !slices.Equal(out[0].Aliases, []string{"Y-1"}) {
		t.Errorf("CWE merge: %+v", out)
	}
}

func TestSortAliasesCaps(t *testing.T) {
	var ids []string
	for i := range MaxAliases + 3 {
		ids = append(ids, fmt.Sprintf("GHSA-%03d", MaxAliases+3-i), "GHSA-000")
	}
	got := SortAliases(ids)
	if len(got) != MaxAliases || got[0] != "GHSA-000" || !slices.IsSorted(got) || len(slices.Compact(slices.Clone(got))) != MaxAliases {
		t.Errorf("SortAliases = %q", got)
	}
}
