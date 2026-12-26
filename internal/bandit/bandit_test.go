package bandit

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
)

// Shape of Bandit 1.9 JSON output (fields SiegeKit reads).
const sample = `{"errors":[],"generated_at":"2026-11-19T00:00:00Z","metrics":{},"results":[
{"code":"3 def run(cmd):\n4     return subprocess.call(cmd, shell=True)\n","col_offset":11,"filename":"/target/app.py",
 "issue_confidence":"HIGH","issue_cwe":{"id":78,"link":"https://cwe.mitre.org/data/definitions/78.html"},
 "issue_severity":"HIGH","issue_text":"subprocess call with shell=True identified, security issue.",
 "line_number":4,"line_range":[4],"more_info":"https://bandit.readthedocs.io/","test_id":"B602",
 "test_name":"subprocess_popen_with_shell_equals_true"},
{"filename":"/target/a.py","issue_severity":"LOW","issue_confidence":"MEDIUM","line_number":1,"test_id":"B404","test_name":"blacklist","issue_text":"x"}]}`

func TestParse(t *testing.T) {
	fs, errs, err := Parse(strings.NewReader(sample), Options{Plugin: "bandit", Family: "sast", MountPath: "/target"})
	if err != nil {
		t.Fatal(err)
	}
	if len(errs) != 0 {
		t.Fatalf("got %d parse errors", len(errs))
	}
	if len(fs) != 2 {
		t.Fatalf("got %d findings", len(fs))
	}
	f := fs[0]
	if f.RuleID != "B602" || f.Severity != findings.High || f.Location.URI != "app.py" || f.Location.StartLine != 4 ||
		len(f.CWEs) != 1 || f.CWEs[0] != "CWE-78" || f.Confidence != "high" || f.Fingerprint == "" {
		t.Errorf("finding %+v", f)
	}
	if fs[1].Severity != findings.Low || fs[1].CWEs != nil {
		t.Errorf("finding %+v", fs[1])
	}
}

func TestParseSanitizesANSIAndControlChars(t *testing.T) {
	doc := `{
		"errors": [],
		"metrics": {},
		"results": [{
			"filename": "/target/\u001b[31mapp\r\n\u0000.py\u001b[0m",
			"line_number": 7,
			"test_id": "\u001b[31mB602\r\n\u0000",
			"test_name": "\u001b[31mevil_name\r\n\u0000",
			"issue_text": "bad\u001b[31m call\r\n\u0000here",
			"issue_severity": "HIGH",
			"issue_confidence": "\u001b[31mHIGH\r\n\u0000"
		}]
	}`
	fs, _, err := Parse(strings.NewReader(doc), Options{Plugin: "bandit", Family: "sast", MountPath: "/target"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1", len(fs))
	}
	f := fs[0]
	for _, field := range []struct {
		name, val string
	}{
		{"Location.URI", f.Location.URI},
		{"RuleID", f.RuleID},
		{"Title", f.Title},
		{"Message", f.Message},
		{"Confidence", f.Confidence},
	} {
		if strings.ContainsAny(field.val, "\x1b\r\n\x00") {
			t.Errorf("%s contains unsanitized ANSI/control bytes: %q", field.name, field.val)
		}
	}
	if f.Location.URI != "app.py" || f.RuleID != "B602" {
		t.Errorf("unexpected cleaned values: uri=%q ruleID=%q", f.Location.URI, f.RuleID)
	}
}

func TestRejects(t *testing.T) {
	for name, doc := range map[string]string{
		"not json":     "nope",
		"no results":   `{"errors":[],"metrics":{}}`,
		"no errors":    `{"results":[],"metrics":{}}`,
		"no metrics":   `{"errors":[],"results":[]}`,
		"missing rule": `{"errors":[],"metrics":{},"results":[{"filename":"a.py"}]}`,
	} {
		if _, _, err := Parse(strings.NewReader(doc), Options{Plugin: "b", Family: "sast"}); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, _, err := Parse(strings.NewReader(sample), Options{}); err == nil {
		t.Error("missing options accepted")
	}
	big := bytes.Repeat([]byte(" "), MaxSize+1)
	if _, _, err := Parse(bytes.NewReader(big), Options{Plugin: "b", Family: "sast"}); err == nil {
		t.Error("oversize accepted")
	}
}

func TestParseErrors(t *testing.T) {
	longName := strings.Repeat("a", 1100) + ".py"
	doc := `{"errors":[
		{"filename":"/target/bad.py","reason":"syntax error while parsing AST from file\n\u001b[31mextra\u001b[0m"},
		{"filename":"","reason":"could not open"},
		{"filename":"/target/\u001b[31mevil\r\n.py","reason":"bad"},
		{"filename":"/target/` + longName + `","reason":"long"}
	],"metrics":{"_totals":{"nosec":0,"skipped_tests":0}},"results":[]}`
	fs, errs, err := Parse(strings.NewReader(doc), Options{Plugin: "bandit", Family: "sast", MountPath: "/target"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("got %d findings, want 0", len(fs))
	}
	if len(errs) != 4 {
		t.Fatalf("got %d parse errors: %+v", len(errs), errs)
	}
	if errs[0].Path != "bad.py" || strings.Contains(errs[0].Reason, "\x1b") || strings.Contains(errs[0].Reason, "\n") || !strings.Contains(errs[0].Reason, "syntax error") {
		t.Errorf("errs[0] = %+v", errs[0])
	}
	if errs[1].Path != "." || errs[1].Reason != "could not open" {
		t.Errorf("errs[1] = %+v", errs[1])
	}
	if errs[2].Path != "evil.py" || strings.ContainsAny(errs[2].Path, "\x1b\r\n") {
		t.Errorf("errs[2] = %+v, want sanitized path", errs[2])
	}
	if len([]rune(errs[3].Path)) > 1024 {
		t.Errorf("errs[3].Path length = %d, want <= 1024", len([]rune(errs[3].Path)))
	}
}

func FuzzBandit(f *testing.F) {
	f.Add([]byte(sample))
	f.Add([]byte(`{"errors":[{"filename":"/target/bad.py","reason":"syntax error"}],"metrics":{},"results":[]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, errs, err := Parse(bytes.NewReader(b), Options{Plugin: "b", Family: "sast", MountPath: "/target"})
		if err != nil {
			return
		}
		for _, e := range errs {
			if strings.ContainsRune(e.Path, 0x1b) || len([]rune(e.Path)) > 1024 {
				t.Fatalf("unsanitized path %q", e.Path)
			}
			for _, r := range e.Path {
				if r < 0x20 || (r >= 0x7f && r < 0xa0) {
					t.Fatalf("control rune %U in path %q", r, e.Path)
				}
			}
		}
	})
}

// Bandit reports results hidden by "# nosec" only as totals: a bare
// comment in "nosec", one naming the test in "skipped_tests" (checked with
// Bandit 1.9.4).
func TestSuppressedCount(t *testing.T) {
	for _, tc := range []struct {
		report string
		want   int
	}{
		{`{"errors":[],"results":[],"metrics":{"_totals":{"nosec":1,"skipped_tests":1}}}`, 2},
		{`{"errors":[],"results":[],"metrics":{}}`, 0},
		{`{"errors":[],"results":[],"metrics":{"_totals":{"nosec":-5,"skipped_tests":3}}}`, 3},
		{`{"errors":[],"results":[],"metrics":{"_totals":{"nosec":9223372036854775807,"skipped_tests":9223372036854775807}}}`, 2 << 30},
	} {
		n := -1
		if _, _, err := Parse(strings.NewReader(tc.report), Options{Plugin: "bandit", Family: "sast", Suppressed: &n}); err != nil {
			t.Fatal(err)
		}
		if n != tc.want {
			t.Errorf("%s: suppressed %d, want %d", tc.report, n, tc.want)
		}
	}
}
