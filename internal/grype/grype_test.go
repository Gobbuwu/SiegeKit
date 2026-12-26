package grype

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
)

const sample = `{
  "matches": [
    {
      "vulnerability": {
        "id": "GHSA-35jh-r3h4-6jhm",
        "dataSource": "https://github.com/advisories/GHSA-35jh-r3h4-6jhm",
        "severity": "High",
        "description": "Command Injection in lodash\nMore details on second line.",
        "urls": ["https://github.com/advisories/GHSA-35jh-r3h4-6jhm"],
        "cwes": [
          {"cwe": "CWE-77"},
          {"cwe": "CWE-77"},
          {"cwe": "not-a-cwe"}
        ],
        "fix": {
          "versions": ["4.17.21", "4.17.21", "4.17.22"],
          "state": "fixed"
        },
        "advisories": [
          {"id": "SNYK-JS-LODASH-1018905", "link": "https://snyk.io/vuln/SNYK-JS-LODASH-1018905"}
        ]
      },
      "relatedVulnerabilities": [
        {
          "id": "CVE-2021-23337",
          "dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
          "severity": "High",
          "cwes": [{"cwe": "CWE-94"}]
        }
      ],
      "artifact": {
        "name": "lodash",
        "version": "4.17.20",
        "type": "npm",
        "locations": [
          {"path": "/target/web/package-lock.json"}
        ]
      }
    },
    {
      "vulnerability": {
        "id": "CVE-2019-14234",
        "dataSource": "http://insecure.example/advisory",
        "severity": "Critical",
        "description": "SQL injection in Django",
        "urls": ["https://nvd.nist.gov/vuln/detail/CVE-2019-14234"],
        "fix": {"versions": ["2.2.4"], "state": "fixed"}
      },
      "relatedVulnerabilities": [
        {"id": "GHSA-8x94-hmjh-97hq"}
      ],
      "artifact": {
        "name": "django",
        "version": "2.2.0",
        "type": "python",
        "locations": [
          {"path": "/target/requirements.txt"}
        ]
      }
    },
    {
      "vulnerability": {
        "id": "GHSA-0000-0000-0001",
        "severity": "Negligible"
      },
      "relatedVulnerabilities": [],
      "artifact": {
        "name": "tiny",
        "version": "0.1.0",
        "type": "python",
        "locations": []
      }
    },
    {
      "vulnerability": {
        "id": "GHSA-mmmm-0001-0002",
        "severity": ""
      },
      "relatedVulnerabilities": [
        {"id": "GHSA-mmmm-0001-0003", "severity": "Medium", "description": "Related summary"}
      ],
      "artifact": {
        "name": "mid",
        "version": "1.0.0",
        "type": "go-module",
        "locations": [{"path": "/target/go.mod"}]
      }
    }
  ]
}`

func TestToFindings(t *testing.T) {
	fs, err := ToFindings(strings.NewReader(sample), Options{Plugin: "grype", Family: "sca", MountPath: "/target"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 4 {
		t.Fatalf("%d findings: %+v", len(fs), fs)
	}
	type want struct {
		rule    string
		aliases []string
		title   string
		uri     string
		line    int
		sev     findings.Severity
		cwes    string
		help    string
	}
	for i, w := range []want{
		{
			rule: "CVE-2021-23337", aliases: []string{"GHSA-35jh-r3h4-6jhm", "SNYK-JS-LODASH-1018905"},
			title: "Command Injection in lodash", uri: "web/package-lock.json", line: 1,
			sev: findings.High, cwes: "CWE-77,CWE-94", help: "https://github.com/advisories/GHSA-35jh-r3h4-6jhm",
		},
		{
			rule: "CVE-2019-14234", aliases: []string{"GHSA-8x94-hmjh-97hq"},
			title: "SQL injection in Django", uri: "requirements.txt", line: 1,
			sev: findings.Critical, cwes: "", help: "https://nvd.nist.gov/vuln/detail/CVE-2019-14234",
		},
		{
			rule: "GHSA-0000-0000-0001", aliases: nil,
			title: "GHSA-0000-0000-0001", uri: ".", line: 1,
			sev: findings.Info, cwes: "", help: "",
		},
		{
			rule: "GHSA-mmmm-0001-0002", aliases: []string{"GHSA-mmmm-0001-0003"},
			title: "Related summary", uri: "go.mod", line: 1,
			sev: findings.Medium, cwes: "", help: "",
		},
	} {
		f := fs[i]
		if f.RuleID != w.rule || !slices.Equal(f.Aliases, w.aliases) || f.Title != w.title ||
			f.Location.URI != w.uri || f.Location.StartLine != w.line || f.Severity != w.sev ||
			strings.Join(f.CWEs, ",") != w.cwes || f.HelpURI != w.help || f.Verdict != findings.Tool ||
			f.Family != "sca" || len(f.Sources) != 1 || f.Sources[0].Plugin != "grype" || f.Fingerprint == "" {
			t.Errorf("[%d] got %+v, want %+v", i, f, w)
		}
	}
	if !strings.Contains(fs[0].Message, "Package: lodash") || !strings.Contains(fs[0].Message, "Installed Version: 4.17.20") || !strings.Contains(fs[0].Message, "Fixed Version: 4.17.21, 4.17.22") {
		t.Errorf("message mismatch: %q", fs[0].Message)
	}
}

func TestToFindingsSanitizesANSIAndControlChars(t *testing.T) {
	doc := `{
		"matches": [{
			"vulnerability": {
				"id": "CVE-2024-0001",
				"severity": "High",
				"description": "\u001b[31mEvil title\r\n\u0000ignored",
				"fix": {"versions": ["1.2.\u001b[31m3\r\n\u0000"], "state": "fixed"}
			},
			"artifact": {
				"name": "pkg\u001b[31mname\r\n\u0000",
				"version": "1.0.\u001b[31m0\r\n\u0000",
				"locations": [{"path": "/target/\u001b[31mpackage\r\n\u0000.json"}]
			}
		}]
	}`
	fs, err := ToFindings(strings.NewReader(doc), Options{Plugin: "grype", Family: "sca", MountPath: "/target"})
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
	} {
		if strings.ContainsAny(field.val, "\x1b\r\x00") {
			t.Errorf("%s contains unsanitized ANSI/control bytes: %q", field.name, field.val)
		}
	}
	if f.Location.URI != "package.json" || f.Title != "Evil title" {
		t.Errorf("uri=%q title=%q", f.Location.URI, f.Title)
	}
}

func TestNothingFound(t *testing.T) {
	for _, doc := range []string{`{"matches":[]}`, `{"matches":null}`} {
		fs, err := ToFindings(strings.NewReader(doc), Options{Plugin: "grype", Family: "sca"})
		if err != nil || len(fs) != 0 {
			t.Fatalf("%s: got %+v %v", doc, fs, err)
		}
	}
}

func TestRejects(t *testing.T) {
	for name, doc := range map[string]string{
		"not JSON":       `{`,
		"non-object":     `[]`,
		"null":           `null`,
		"empty object":   `{}`,
		"too large":      `{"matches":[]}` + strings.Repeat(" ", MaxSize),
		"trailing value": `{"matches":[]} {}`,
		"empty vuln ID":  `{"matches":[{"vulnerability":{"id":""},"artifact":{"name":"a","version":"1"}}]}`,
		"oversize path":  `{"matches":[{"vulnerability":{"id":"CVE-2024-0001"},"artifact":{"name":"a","version":"1","locations":[{"path":"/target/` + strings.Repeat("a", 5000) + `"}]}}]}`,
	} {
		if _, err := ToFindings(strings.NewReader(doc), Options{Plugin: "grype", Family: "sca"}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ToFindings(strings.NewReader(sample), Options{Family: "sca"}); err == nil {
		t.Error("no plugin accepted")
	}
	if _, err := ToFindings(strings.NewReader(sample), Options{Plugin: "grype"}); err == nil {
		t.Error("no family accepted")
	}
}

func TestAliases(t *testing.T) {
	many := make([]string, 0, findings.MaxAliases+5)
	for i := findings.MaxAliases + 4; i >= 0; i-- {
		many = append(many, fmt.Sprintf("GHSA-%04d", i))
	}
	for name, c := range map[string]struct {
		primary string
		aliases []string
		wantID  string
		wantAl  []string
	}{
		"promote smallest CVE from related": {
			primary: "GHSA-aaaa-bbbb-cccc", aliases: []string{"CVE-2024-9999", "CVE-2024-0001"},
			wantID: "CVE-2024-0001", wantAl: []string{"CVE-2024-9999", "GHSA-aaaa-bbbb-cccc"},
		},
		"keep primary CVE": {
			primary: "CVE-2024-5555", aliases: []string{"CVE-2024-0001", "GHSA-aaaa-bbbb-cccc"},
			wantID: "CVE-2024-5555", wantAl: []string{"CVE-2024-0001", "GHSA-aaaa-bbbb-cccc"},
		},
		"drop invalid": {
			primary: "GHSA-a", aliases: []string{"bad id", "x", "GHSA-<i>", "GHSA-a\n"},
			wantID: "GHSA-a", wantAl: nil,
		},
		"capped": {
			primary: "CVE-2024-0001", aliases: many,
			wantID: "CVE-2024-0001", wantAl: slices.Sorted(slices.Values(many))[:findings.MaxAliases],
		},
	} {
		id, al := pickIDs(c.primary, c.aliases)
		if id != c.wantID || !slices.Equal(al, c.wantAl) {
			t.Errorf("%s: got (%q, %q), want (%q, %q)", name, id, al, c.wantID, c.wantAl)
		}
	}
}

func TestLocationNormalization(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"/requirements.txt", "requirements.txt"},
		{"/web/package-lock.json", "web/package-lock.json"},
		{"/target", "."},
		{"/target/", "."},
		{"file:///target", "."},
		{"file:///target/", "."},
		{"/", "."},
		{"  /target/go.mod  ", "go.mod"},
		{"  /sub/Cargo.lock  ", "sub/Cargo.lock"},
		{"./Gemfile.lock", "Gemfile.lock"},
	}
	for _, tc := range cases {
		doc := fmt.Sprintf(`{"matches":[{"vulnerability":{"id":"CVE-2024-0001","severity":"High"},"artifact":{"name":"pkg","version":"1.0","locations":[{"path":%q}]}}]}`, tc.raw)
		fs, err := ToFindings(strings.NewReader(doc), Options{Plugin: "grype", Family: "sca", MountPath: "/target"})
		if err != nil {
			t.Fatalf("%q: %v", tc.raw, err)
		}
		if len(fs) != 1 || fs[0].Location.URI != tc.want {
			t.Errorf("%q: URI = %q, want %q", tc.raw, fs[0].Location.URI, tc.want)
		}
	}
}

func TestAmplificationBounded(t *testing.T) {
	bigName := strings.Repeat("a", 255) + "é" + strings.Repeat("b", 1<<20)
	bigDesc := strings.Repeat("d", 254) + "☃" + strings.Repeat("e", 1<<20)
	var fixList strings.Builder
	fixList.WriteByte('[')
	for i := 0; i < 5000; i++ {
		if i > 0 {
			fixList.WriteByte(',')
		}
		fmt.Fprintf(&fixList, `"1.0.%d"`, i)
	}
	fmt.Fprintf(&fixList, `,%q]`, strings.Repeat("9", 1<<20))
	var b strings.Builder
	b.WriteString(`{"matches":[`)
	fmt.Fprintf(&b, `{"vulnerability":{"id":"CVE-2024-0001","severity":"High","description":%q,"fix":{"versions":%s,"state":"fixed"}},"artifact":{"name":%q,"version":"1.0.0","locations":[{"path":"/package-lock.json"}]}}`, bigDesc, fixList.String(), bigName)
	b.WriteString(`]}`)
	start := time.Now()
	fs, err := ToFindings(strings.NewReader(b.String()), Options{Plugin: "grype", Family: "sca", MountPath: "/target"})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || !utf8.ValidString(fs[0].Title) || !utf8.ValidString(fs[0].Message) || len(fs[0].Title) > 256 || len(fs[0].Message) > 1200 {
		t.Fatalf("unexpected finding: titleLen=%d msgLen=%d", len(fs[0].Title), len(fs[0].Message))
	}
	if elapsed > 15*time.Second {
		t.Errorf("took %v, want linear time (<15s)", elapsed)
	}
}

func TestFixedVersionsBoundaries(t *testing.T) {
	// Exactly 254 bytes followed by another version must NOT leave a dangling ", ".
	v254 := strings.Repeat("1", 254)
	if got := fixedVersions([]string{v254, "2.0.0"}); got != v254 {
		t.Errorf("254-byte boundary: got %q (len=%d), want exact first version without trailing separator", got, len(got))
	}
	// 252 bytes + ", " + "4.17.21" (> 256) must NOT emit a partial version like "4.1".
	v252 := strings.Repeat("1", 252)
	if got := fixedVersions([]string{v252, "4.17.21"}); got != v252 {
		t.Errorf("252-byte boundary: got %q (len=%d), want exact first version without partial next version", got, len(got))
	}
	// Exact fit at 256 bytes keeps both whole versions.
	v247 := strings.Repeat("1", 247)
	want := v247 + ", 4.17.21"
	if got := fixedVersions([]string{v247, "4.17.21"}); got != want {
		t.Errorf("256-byte exact fit: got %q (len=%d), want %q", got, len(got), want)
	}
}

func FuzzGrype(f *testing.F) {
	f.Add([]byte(sample))
	f.Add([]byte(`{"matches":[]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		fs, err := ToFindings(bytes.NewReader(b), Options{Plugin: "grype", Family: "sca", MountPath: "/target"})
		if err != nil {
			return
		}
		for _, x := range fs {
			if x.RuleID == "" || !reAlias.MatchString(x.RuleID) || x.Fingerprint == "" || x.Location.StartLine < 1 || x.Verdict != findings.Tool {
				t.Fatalf("finding %+v", x)
			}
			if x.HelpURI != "" && findings.SafeHelpURI(x.HelpURI) == "" {
				t.Fatalf("unsafe helpUri %q", x.HelpURI)
			}
			for _, c := range x.CWEs {
				if !reCWE.MatchString(c) {
					t.Fatalf("invalid CWE %q", c)
				}
			}
			if !slices.Equal(x.Aliases, findings.SortAliases(slices.Clone(x.Aliases))) || slices.Contains(x.Aliases, x.RuleID) {
				t.Fatalf("aliases %q of %s", x.Aliases, x.RuleID)
			}
			for _, a := range x.Aliases {
				if !reAlias.MatchString(a) {
					t.Fatalf("alias %q", a)
				}
			}
		}
	})
}

func TestRecordedGolden(t *testing.T) {
	f, err := os.Open(filepath.Join("..", "runner", "testdata", "recorded", "grype.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fs, err := ToFindings(f, Options{Plugin: "grype", Family: "sca", MountPath: "/target"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 {
		t.Fatalf("expected 2 findings from recorded grype.json, got %d", len(fs))
	}
	if fs[0].Location.URI != "requirements.txt" || fs[1].Location.URI != "package-lock.json" {
		t.Fatalf("recorded URIs = %q, %q; want requirements.txt, package-lock.json", fs[0].Location.URI, fs[1].Location.URI)
	}
}
