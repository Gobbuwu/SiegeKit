package osv

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/trivy"
)

const sample = `{
  "results": [
    {
      "source": {
        "path": "/target/package-lock.json",
        "type": "lockfile"
      },
      "packages": [
        {
          "package": {"name": "lodash", "version": "4.17.20", "ecosystem": "npm"},
          "groups": [
            {
              "ids": ["GHSA-35jh-r3h4-6jhm", "CVE-2021-23337"],
              "aliases": ["CVE-2021-23337", "GHSA-35jh-r3h4-6jhm", "PYSEC-2021-99"],
              "max_severity": "7.2"
            }
          ],
          "vulnerabilities": [
            {
              "id": "GHSA-35jh-r3h4-6jhm",
              "summary": "Command Injection in lodash",
              "aliases": ["CVE-2021-23337"],
              "affected": [
                {
                  "package": {"name": "lodash", "ecosystem": "npm"},
                  "ranges": [
                    {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}
                  ]
                }
              ],
              "references": [
                {"type": "WEB", "url": "https://github.com/lodash/lodash"},
                {"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337"}
              ],
              "database_specific": {
                "cwe_ids": ["CWE-94", "CWE-94", "not a cwe"],
                "severity": "CRITICAL"
              }
            }
          ]
        },
        {
          "package": {"name": "minimist", "version": "1.2.5", "ecosystem": "npm"},
          "groups": [
            {
              "ids": ["GHSA-xvch-5gv4-984h"],
              "aliases": ["GHSA-xvch-5gv4-984h", "RUSTSEC-2021-0001"],
              "max_severity": ""
            }
          ],
          "vulnerabilities": [
            {
              "id": "GHSA-xvch-5gv4-984h",
              "summary": "Prototype Pollution in minimist",
              "database_specific": {
                "cwe_ids": ["CWE-1321"],
                "severity": "MODERATE"
              },
              "references": [
                {"type": "ADVISORY", "url": "http://insecure.example/x"}
              ]
            }
          ],
          "dependency_groups": ["dev"]
        },
        {
          "package": {"name": "qs", "version": "6.0.0", "ecosystem": "npm"},
          "vulnerabilities": [
            {
              "id": "GHSA-hrpp-h998-j3pp",
              "aliases": ["CVE-2022-24999"],
              "summary": "qs prototype pollution",
              "database_specific": {"severity": "CRITICAL"}
            }
          ],
          "dependency_groups": ["dev", "prod"]
        }
      ]
    },
    {
      "source": {
        "path": "/target/requirements.txt",
        "type": "lockfile"
      },
      "packages": [
        {
          "package": {"name": "django", "version": "2.2.0", "ecosystem": "PyPI"},
          "groups": [
            {
              "ids": ["PYSEC-2019-14", "CVE-2019-14234"],
              "aliases": ["CVE-2019-14234", "GHSA-test-0001-0002"],
              "max_severity": "2.5"
            }
          ],
          "vulnerabilities": [
            {
              "id": "PYSEC-2019-14",
              "aliases": ["CVE-2019-14234"]
            }
          ]
        },
        {
          "package": {"name": "unknown-pkg", "version": "0.1.0", "ecosystem": "PyPI"},
          "groups": [
            {
              "ids": ["GHSA-0000-0000-0001"],
              "max_severity": "not-a-number"
            }
          ],
          "vulnerabilities": [
            {
              "id": "GHSA-0000-0000-0001",
              "database_specific": {"severity": "UNKNOWN"}
            }
          ]
        },
        {
          "package": {"name": "actions/checkout", "commit": "abc123def456", "ecosystem": "GitHub Actions"},
          "groups": [
            {
              "ids": ["GHSA-cccc-0001-0002"],
              "max_severity": "9.1"
            }
          ],
          "vulnerabilities": [
            {
              "id": "GHSA-cccc-0001-0002",
              "summary": "Critical action flaw",
              "affected": [
                {
                  "package": {"name": "actions/checkout", "ecosystem": "GitHub Actions"},
                  "ranges": [
                    {"type": "GIT", "events": [{"fixed": "4.2.0"}, {"fixed": "4.1.1"}, {"fixed": "4.2.0"}]}
                  ]
                }
              ],
              "references": [
                {"type": "WEB", "url": "https://github.com/actions/checkout/security/advisories/GHSA-cccc-0001-0002"}
              ]
            }
          ]
        },
        {
          "package": {"name": "mid-pkg", "version": "1.0.0", "ecosystem": "PyPI"},
          "groups": [
            {
              "ids": ["GHSA-mmmm-0001-0002"],
              "max_severity": "5.5"
            },
            {
              "ids": ["GHSA-nan0-0001-0002"],
              "max_severity": "NaN"
            }
          ],
          "vulnerabilities": [
            {"id": "GHSA-mmmm-0001-0002"},
            {"id": "GHSA-nan0-0001-0002", "database_specific": {"severity": "HIGH"}}
          ]
        }
      ]
    }
  ]
}`

func TestToFindings(t *testing.T) {
	fs, err := ToFindings(strings.NewReader(sample), Options{Plugin: "osv-scanner", Family: "sca", MountPath: "/target"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 8 {
		t.Fatalf("%d findings: %+v", len(fs), fs)
	}
	type want struct {
		rule    string
		aliases []string
		title   string
		uri     string
		line    int
		sev     findings.Severity
		dev     bool
		cwes    string
		help    string
	}
	for i, w := range []want{
		{
			rule: "CVE-2021-23337", aliases: []string{"GHSA-35jh-r3h4-6jhm", "PYSEC-2021-99"},
			title: "Command Injection in lodash", uri: "package-lock.json", line: 1,
			sev: findings.High, dev: false, cwes: "CWE-94", help: "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
		},
		{
			rule: "GHSA-xvch-5gv4-984h", aliases: []string{"RUSTSEC-2021-0001"},
			title: "Prototype Pollution in minimist", uri: "package-lock.json", line: 1,
			sev: findings.Medium, dev: true, cwes: "CWE-1321", help: "",
		},
		{
			// Fallback when Groups is empty; dev+prod is not dev-only.
			rule: "CVE-2022-24999", aliases: []string{"GHSA-hrpp-h998-j3pp"},
			title: "qs prototype pollution", uri: "package-lock.json", line: 1,
			sev: findings.Critical, dev: false, cwes: "", help: "",
		},
		{
			rule: "CVE-2019-14234", aliases: []string{"GHSA-test-0001-0002", "PYSEC-2019-14"},
			title: "CVE-2019-14234", uri: "requirements.txt", line: 1,
			sev: findings.Low, dev: false, cwes: "", help: "",
		},
		{
			rule: "GHSA-0000-0000-0001", aliases: nil,
			title: "GHSA-0000-0000-0001", uri: "requirements.txt", line: 1,
			sev: findings.Info, dev: false, cwes: "", help: "",
		},
		{
			rule: "GHSA-cccc-0001-0002", aliases: nil,
			title: "Critical action flaw", uri: "requirements.txt", line: 1,
			sev: findings.Critical, dev: false, cwes: "", help: "https://github.com/actions/checkout/security/advisories/GHSA-cccc-0001-0002",
		},
		{
			rule: "GHSA-mmmm-0001-0002", aliases: nil,
			title: "GHSA-mmmm-0001-0002", uri: "requirements.txt", line: 1,
			sev: findings.Medium, dev: false, cwes: "", help: "",
		},
		{
			rule: "GHSA-nan0-0001-0002", aliases: nil,
			title: "GHSA-nan0-0001-0002", uri: "requirements.txt", line: 1,
			sev: findings.High, dev: false, cwes: "", help: "",
		},
	} {
		f := fs[i]
		if f.RuleID != w.rule || !slices.Equal(f.Aliases, w.aliases) || f.Title != w.title ||
			f.Location.URI != w.uri || f.Location.StartLine != w.line || f.Severity != w.sev ||
			strings.HasSuffix(f.Message, trivy.DevNote) != w.dev || strings.Join(f.CWEs, ",") != w.cwes ||
			f.HelpURI != w.help || f.Family != "sca" || f.Verdict != findings.Tool ||
			len(f.Sources) != 1 || f.Sources[0].Plugin != "osv-scanner" || f.Sources[0].RuleID != f.RuleID ||
			f.Fingerprint == "" {
			t.Errorf("%d: got %+v, want %+v", i, f, w)
		}
	}
	if !strings.Contains(fs[0].Message, "Fixed Version: 4.17.21") || !strings.Contains(fs[0].Message, "Package: lodash") {
		t.Errorf("message missing package/fixed info: %q", fs[0].Message)
	}
	if !strings.Contains(fs[5].Message, "Installed Version: abc123def456") || !strings.Contains(fs[5].Message, "Fixed Version: 4.1.1, 4.2.0") {
		t.Errorf("commit/fixed message mismatch: %q", fs[5].Message)
	}
}

func TestToFindingsSanitizesANSIAndControlChars(t *testing.T) {
	doc := `{
		"results": [{
			"source": {"path": "/target/\u001b[31mgo\r\n\u0000.mod", "type": "lockfile"},
			"packages": [{
				"package": {"name": "mod\u001b[31mpkg\r\n\u0000", "version": "1.0.\u001b[31m0\r\n\u0000", "ecosystem": "Go"},
				"groups": [{"ids": ["CVE-2024-0001"], "max_severity": "7.5"}],
				"vulnerabilities": [{
					"id": "CVE-2024-0001",
					"summary": "\u001b[31mEvil summary\r\n\u0000",
					"affected": [{"package": {"name": "mod\u001b[31mpkg\r\n\u0000"}, "ranges": [{"type": "SEMVER", "events": [{"fixed": "1.0.\u001b[31m1\r\n\u0000"}]}]}]
				}]
			}]
		}]
	}`
	fs, err := ToFindings(strings.NewReader(doc), Options{Plugin: "osv-scanner", Family: "sca", MountPath: "/target"})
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
		if strings.ContainsAny(field.val, "\x1b\r\x00") || strings.Contains(field.val, "[31m") {
			t.Errorf("%s contains unsanitized ANSI/control bytes: %q", field.name, field.val)
		}
	}
	if f.Location.URI != "go.mod" || f.Title != "Evil summary" {
		t.Errorf("uri=%q title=%q", f.Location.URI, f.Title)
	}
}

func TestNothingFound(t *testing.T) {
	for _, doc := range []string{`{"results":[]}`, `{"results":null}`} {
		fs, err := ToFindings(strings.NewReader(doc), Options{Plugin: "osv-scanner", Family: "sca"})
		if err != nil || len(fs) != 0 {
			t.Fatalf("%s: got %+v %v", doc, fs, err)
		}
	}
}

func TestRejects(t *testing.T) {
	for name, doc := range map[string]string{
		"not JSON":          `{`,
		"non-object":        `[]`,
		"SARIF":             `{"version":"2.1.0","runs":[]}`,
		"empty object":      `{}`,
		"too large":         `{"results":[]}` + strings.Repeat(" ", MaxSize),
		"trailing value":    `{"results":[]} {}`,
		"empty group ID":    `{"results":[{"source":{"path":"/target/a"},"packages":[{"package":{"name":"a","version":"1"},"groups":[{"ids":[]}]}]}]}`,
		"empty vuln ID":     `{"results":[{"source":{"path":"/target/a"},"packages":[{"package":{"name":"a","version":"1"},"vulnerabilities":[{"id":""}]}]}]}`,
		"oversize src path": `{"results":[{"source":{"path":"/target/` + strings.Repeat("a", 5000) + `"},"packages":[]}]}`,
	} {
		if _, err := ToFindings(strings.NewReader(doc), Options{Plugin: "osv-scanner", Family: "sca"}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ToFindings(strings.NewReader(sample), Options{Family: "sca"}); err == nil {
		t.Error("no plugin accepted")
	}
	if _, err := ToFindings(strings.NewReader(sample), Options{Plugin: "osv-scanner"}); err == nil {
		t.Error("no family accepted")
	}
}

func TestAliases(t *testing.T) {
	many := make([]string, 0, findings.MaxAliases+5)
	for i := findings.MaxAliases + 4; i >= 0; i-- {
		many = append(many, fmt.Sprintf("GHSA-%04d", i))
	}
	for name, c := range map[string]struct {
		ids     []string
		aliases []string
		wantID  string
		wantAl  []string
	}{
		"promote CVE": {
			ids: []string{"GHSA-6q48-6c7w-9gw2"}, aliases: []string{"CVE-2026-144304", "PYSEC-2026-1"},
			wantID: "CVE-2026-144304", wantAl: []string{"GHSA-6q48-6c7w-9gw2", "PYSEC-2026-1"},
		},
		"multi CVE in ids deterministic": {
			ids: []string{"CVE-2024-9999", "CVE-2024-0001"}, aliases: []string{"GHSA-aaaa-bbbb-cccc"},
			wantID: "CVE-2024-0001", wantAl: []string{"CVE-2024-9999", "GHSA-aaaa-bbbb-cccc"},
		},
		"drop invalid": {
			ids: []string{"GHSA-a", "bad id", ""}, aliases: []string{"GHSA-a", "x", "GHSA-<i>", "GHSA-a\n"},
			wantID: "GHSA-a", wantAl: nil,
		},
		"capped": {
			ids: []string{"CVE-2024-0001"}, aliases: many,
			wantID: "CVE-2024-0001", wantAl: slices.Sorted(slices.Values(many))[:findings.MaxAliases],
		},
	} {
		id, al := pickIDs(c.ids, c.aliases)
		if id != c.wantID || !slices.Equal(al, c.wantAl) {
			t.Errorf("%s: got (%q, %q), want (%q, %q)", name, id, al, c.wantID, c.wantAl)
		}
	}
}

func TestAmplificationDoSBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"results":[{"source":{"path":"/target/package-lock.json","type":"lockfile"},"packages":[{"package":{"name":"a","version":"1.0.0","ecosystem":"npm"},"groups":[`)
	const n = 5000
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"ids":["GHSA-1111-2222-3333",""]}`)
	}
	b.WriteString(`],"vulnerabilities":[`)
	// First entry has many fixed events; followed by duplicate IDs and empty IDs.
	b.WriteString(`{"id":"GHSA-1111-2222-3333","summary":"First summary","affected":[{"package":{"name":"a","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[`)
	for i := 0; i < 500; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"fixed":"1.0.%d"}`, i)
	}
	b.WriteString(`]}]}]}`)
	for i := 1; i < n; i++ {
		if i%2 == 0 {
			b.WriteString(`,{"id":"GHSA-1111-2222-3333","summary":"Duplicate"}`)
		} else {
			b.WriteString(`,{}`)
		}
	}
	b.WriteString(`]}]}]}`)

	start := time.Now()
	fs, err := ToFindings(strings.NewReader(b.String()), Options{Plugin: "osv-scanner", Family: "sca", MountPath: "/target"})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != n {
		t.Fatalf("len(fs) = %d, want %d", len(fs), n)
	}
	if fs[0].Title != "First summary" {
		t.Errorf("first group title = %q, want First summary", fs[0].Title)
	}
	if fs[1].Title != "GHSA-1111-2222-3333" {
		t.Errorf("duplicate group should not re-claim vulnerability: title = %q", fs[1].Title)
	}
	if elapsed > 15*time.Second {
		t.Errorf("amplification input took %v, want linear time (<15s)", elapsed)
	}
}

func TestPackageFieldAmplificationBounded(t *testing.T) {
	bigName := strings.Repeat("a", 255) + "é" + strings.Repeat("b", 4<<20)
	bigVer := strings.Repeat("1", 254) + "☃" + strings.Repeat("2", 4<<20)
	var b strings.Builder
	fmt.Fprintf(&b, `{"results":[{"source":{"path":"/target/package-lock.json","type":"lockfile"},"packages":[{"package":{"name":%q,"version":%q,"ecosystem":"npm"},"groups":[`, bigName, bigVer)
	const n = 5000
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"ids":["GHSA-0000-0000-%05d"]}`, i)
	}
	b.WriteString(`]}]}]}`)
	start := time.Now()
	fs, err := ToFindings(strings.NewReader(b.String()), Options{Plugin: "osv-scanner", Family: "sca", MountPath: "/target"})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != n {
		t.Fatalf("len(fs) = %d, want %d", len(fs), n)
	}
	if elapsed > 15*time.Second {
		t.Errorf("package field amplification took %v, want linear time (<15s)", elapsed)
	}
	for i, f := range fs {
		if !utf8.ValidString(f.Message) {
			t.Fatalf("finding %d message is invalid UTF-8", i)
		}
		if len(f.Message) > 1024 {
			t.Fatalf("finding %d message len = %d, want <= 1024", i, len(f.Message))
		}
	}

	// Matching large package.name / affected[].package.name across many fixed events.
	var fb strings.Builder
	bigMatch := strings.Repeat("p", 4<<20)
	fmt.Fprintf(&fb, `{"results":[{"source":{"path":"/target/package-lock.json","type":"lockfile"},"packages":[{"package":{"name":%q,"version":"1.0.0","ecosystem":"npm"},"groups":[{"ids":["GHSA-1111-2222-3333"]}],"vulnerabilities":[{"id":"GHSA-1111-2222-3333","affected":[{"package":{"name":%q,"ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[`, bigMatch, bigMatch)
	for i := 0; i < 50000; i++ {
		if i > 0 {
			fb.WriteByte(',')
		}
		fb.WriteString(`{"fixed":"1.2.3"}`)
	}
	fb.WriteString(`]}]}]}]}]}]}`)
	start = time.Now()
	fs2, err := ToFindings(strings.NewReader(fb.String()), Options{Plugin: "osv-scanner", Family: "sca", MountPath: "/target"})
	elapsed = time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs2) != 1 || !strings.Contains(fs2[0].Message, "Fixed Version: 1.2.3") {
		t.Fatalf("unexpected fixedVersions result: %+v", fs2)
	}
	if elapsed > 15*time.Second {
		t.Errorf("fixedVersions with large matching name took %v, want linear time (<15s)", elapsed)
	}
}

const fuzzSeed = `{"results":[{"source":{"path":"/target/p","type":"lockfile"},"packages":[{"package":{"name":"a","version":"1","ecosystem":"npm"},"groups":[{"ids":["GHSA-1111-2222-3333"],"aliases":["CVE-2024-0001","GHSA-1111-2222-3333"],"max_severity":"9.1"}],"vulnerabilities":[{"id":"GHSA-1111-2222-3333","summary":"s","aliases":["CVE-2024-0001"],"affected":[{"ranges":[{"type":"SEMVER","events":[{"fixed":"2"}]}]}],"references":[{"type":"ADVISORY","url":"https://osv.dev/1"}],"database_specific":{"cwe_ids":["CWE-1"],"severity":"HIGH"}}],"dependency_groups":["dev"]}]}]}`

func FuzzOSV(f *testing.F) {
	f.Add([]byte(fuzzSeed))
	f.Add([]byte(sample))
	f.Fuzz(func(t *testing.T, b []byte) {
		fs, err := ToFindings(bytes.NewReader(b), Options{Plugin: "osv-scanner", Family: "sca", MountPath: "/target"})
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
	f, err := os.Open(filepath.Join("..", "runner", "testdata", "recorded", "osv.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fs, err := ToFindings(f, Options{Plugin: "osv-scanner", Family: "sca", MountPath: "/target"})
	if err != nil {
		t.Fatal(err)
	}
	for i := range fs {
		fs[i].RedactCredentials()
	}
	got, err := json.MarshalIndent(fs, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	golden := filepath.Join("..", "runner", "testdata", "recorded", "osv-scanner.golden.json")
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read %s: %v\ngot:\n%s", golden, err, got)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("mismatch with %s\ngot:\n%s", golden, got)
	}
}
