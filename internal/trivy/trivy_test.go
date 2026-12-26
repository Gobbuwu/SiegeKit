package trivy

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
)

// sample is shaped like Trivy 0.76.2's JSON with --list-all-pkgs and
// --include-dev-deps (fields checked against the recording in
// internal/runner/testdata/recorded/trivy.json): one production and one
// development dependency, and the same package and version twice, once in
// production and once in development, told apart by their UIDs.
const sample = `{
  "SchemaVersion": 2,
  "ArtifactName": "/target",
  "Results": [
    {
      "Target": "package-lock.json",
      "Class": "lang-pkgs",
      "Type": "npm",
      "Packages": [
        {"Name": "lodash", "Version": "4.17.20", "Identifier": {"UID": "p1"}, "Locations": [{"StartLine": 5, "EndLine": 5}]},
        {"Name": "minimist", "Version": "1.2.5", "Dev": true, "Identifier": {"UID": "d1"}, "Locations": [{"StartLine": 6, "EndLine": 6}]},
        {"Name": "qs", "Version": "6.0.0", "Identifier": {"UID": "p2"}, "Locations": [{"StartLine": 9, "EndLine": 9}, {"StartLine": 20, "EndLine": 20}]},
        {"Name": "qs", "Version": "6.0.0", "Dev": true, "Identifier": {"UID": "d2"}, "Locations": [{"StartLine": 30, "EndLine": 30}]}
      ],
      "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2021-23337", "PkgName": "lodash", "PkgIdentifier": {"UID": "p1"}, "InstalledVersion": "4.17.20", "FixedVersion": "4.17.21",
         "Title": "lodash: command injection", "Severity": "HIGH", "SeveritySource": "ghsa", "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2021-23337",
         "CweIDs": ["CWE-94", "CWE-94", "not a cwe"], "CVSS": {"ghsa": {"V3Score": 7.2}, "nvd": {"V3Score": 9.9}}},
        {"VulnerabilityID": "CVE-2021-44906", "PkgName": "minimist", "PkgIdentifier": {"UID": "d1"}, "InstalledVersion": "1.2.5", "FixedVersion": "1.2.6",
         "Title": "minimist: prototype pollution", "Severity": "CRITICAL", "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2021-44906", "CweIDs": ["CWE-1321"]},
        {"VulnerabilityID": "CVE-2022-24999", "PkgName": "qs", "PkgIdentifier": {"UID": "p2"}, "InstalledVersion": "6.0.0", "Severity": "MEDIUM"},
        {"VulnerabilityID": "CVE-2022-24999", "PkgName": "qs", "PkgIdentifier": {"UID": "d2"}, "InstalledVersion": "6.0.0", "Severity": "MEDIUM"}
      ]
    },
    {
      "Target": "requirements.txt",
      "Class": "lang-pkgs",
      "Type": "pip",
      "Packages": [{"Name": "django", "Version": "2.2.0"}],
      "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2019-14234", "PkgName": "django", "InstalledVersion": "2.2.0", "Severity": "LOW", "PrimaryURL": "http://insecure.example/x"},
        {"VulnerabilityID": "CVE-2000-0001", "PkgName": "django", "PkgPath": "/target/vendor/django/METADATA", "InstalledVersion": "2.2.0", "Severity": "UNKNOWN"}
      ]
    }
  ]
}`

func TestToFindings(t *testing.T) {
	fs, err := ToFindings(strings.NewReader(sample), Options{Plugin: "trivy", Family: "sca", MountPath: "/target"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 6 {
		t.Fatalf("%d findings: %+v", len(fs), fs)
	}
	type want struct {
		title, uri string
		line       int
		sev        findings.Severity
		dev        bool
		cwes       string
		help       string
	}
	for i, w := range []want{
		// The severity source's CVSS v3 score (7.2) wins over the label and
		// over other sources, as in Trivy's SARIF output.
		{"lodash: command injection", "package-lock.json", 5, findings.High, false, "CWE-94", "https://avd.aquasec.com/nvd/cve-2021-23337"},
		{"minimist: prototype pollution", "package-lock.json", 6, findings.Critical, true, "CWE-1321", "https://avd.aquasec.com/nvd/cve-2021-44906"},
		// The first location of the first package with that name and
		// version, as in Trivy's SARIF output; dev only for the dev copy.
		{"CVE-2022-24999", "package-lock.json", 9, findings.Medium, false, "", ""},
		{"CVE-2022-24999", "package-lock.json", 9, findings.Medium, true, "", ""},
		// No location: line 1. Only https help links are kept.
		{"CVE-2019-14234", "requirements.txt", 1, findings.Low, false, "", ""},
		// PkgPath replaces the target; UNKNOWN is info.
		{"CVE-2000-0001", "vendor/django/METADATA", 1, findings.Info, false, "", ""},
	} {
		f := fs[i]
		if f.Title != w.title || f.Location.URI != w.uri || f.Location.StartLine != w.line || f.Severity != w.sev ||
			strings.HasSuffix(f.Message, DevNote) != w.dev || strings.Join(f.CWEs, ",") != w.cwes || f.HelpURI != w.help ||
			f.Family != "sca" || f.Sources[0].Plugin != "trivy" || f.Sources[0].RuleID != f.RuleID || f.Fingerprint == "" {
			t.Errorf("%d: %+v", i, f)
		}
	}
	if m := fs[0].Message; m != "Package: lodash\nInstalled Version: 4.17.20\nVulnerability CVE-2021-23337\nSeverity: HIGH\nFixed Version: 4.17.21\nLink: [CVE-2021-23337](https://avd.aquasec.com/nvd/cve-2021-23337)" {
		t.Errorf("message %q", m)
	}
	// The dev and production copies are one issue at one place.
	if fs[2].Fingerprint != fs[3].Fingerprint {
		t.Error("dev and production copies have different fingerprints")
	}
}

func TestToFindingsSanitizesANSIAndControlChars(t *testing.T) {
	doc := `{
		"SchemaVersion": 2,
		"ArtifactName": "/target",
		"Results": [{
			"Target": "/target/\u001b[31mpkg\r\n\u0000.lock",
			"Vulnerabilities": [{
				"VulnerabilityID": "\u001b[31mCVE-2024-0001\r\n\u0000",
				"PkgName": "bad\u001b[31mpkg\r\n\u0000",
				"InstalledVersion": "1.0.\u001b[31m0\r\n\u0000",
				"FixedVersion": "1.0.\u001b[31m1\r\n\u0000",
				"Title": "\u001b[31mVuln title\r\n\u0000",
				"Severity": "HIGH\u001b[31m",
				"PrimaryURL": "https://example.invalid/\u001b[31ma\r\n\u0000"
			}],
			"Secrets": [{
				"RuleID": "\u001b[31mgeneric-key\r\n\u0000",
				"Severity": "HIGH",
				"Title": "\u001b[31mSecret title\r\n\u0000",
				"StartLine": 1,
				"Match": "KEY=123456"
			}]
		}]
	}`
	fs, err := ToFindings(strings.NewReader(doc), Options{Plugin: "trivy", Family: "sca", MountPath: "/target"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 {
		t.Fatalf("got %d findings, want 2", len(fs))
	}
	for i, f := range fs {
		for _, field := range []struct {
			name, val string
		}{
			{"Location.URI", f.Location.URI},
			{"RuleID", f.RuleID},
			{"Title", f.Title},
			{"Message", f.Message},
		} {
			if strings.ContainsAny(field.val, "\x1b\r\x00") || strings.Contains(field.val, "[31m") {
				t.Errorf("[%d] %s contains unsanitized ANSI/control bytes: %q", i, field.name, field.val)
			}
		}
	}
	if fs[0].Location.URI != "pkg.lock" || fs[0].RuleID != "CVE-2024-0001" {
		t.Errorf("vuln uri=%q ruleID=%q", fs[0].Location.URI, fs[0].RuleID)
	}
	if fs[1].RuleID != "generic-key" || fs[1].Title != "Secret title" {
		t.Errorf("secret ruleID=%q title=%q", fs[1].RuleID, fs[1].Title)
	}
}

// Without a UID, the first package with the same name and version decides.
func TestDevWithoutUID(t *testing.T) {
	doc := `{"SchemaVersion":2,"ArtifactName":"/target","Results":[{"Target":"yarn.lock","Packages":[{"Name":"a","Version":"1","Dev":true}],
"Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"a","InstalledVersion":"1","Severity":"HIGH"}]}]}`
	fs, err := ToFindings(strings.NewReader(doc), Options{Plugin: "trivy", Family: "sca"})
	if err != nil || len(fs) != 1 || !strings.HasSuffix(fs[0].Message, DevNote) {
		t.Fatalf("%+v %v", fs, err)
	}
}

// Trivy leaves Results out when it finds nothing.
func TestNothingFound(t *testing.T) {
	fs, err := ToFindings(strings.NewReader(`{"SchemaVersion":2,"ArtifactName":"/target"}`), Options{Plugin: "trivy", Family: "sca"})
	if err != nil || len(fs) != 0 {
		t.Fatalf("%+v %v", fs, err)
	}
}

func TestRejects(t *testing.T) {
	for name, doc := range map[string]string{
		"not JSON":       `{`,
		"SARIF":          `{"version":"2.1.0","runs":[]}`,
		"schema 1":       `{"SchemaVersion":1,"ArtifactName":"x"}`,
		"no artifact":    `{"SchemaVersion":2}`,
		"no ID":          `{"SchemaVersion":2,"ArtifactName":"x","Results":[{"Target":"a","Vulnerabilities":[{"PkgName":"a"}]}]}`,
		"secret no ID":   `{"SchemaVersion":2,"ArtifactName":"x","Results":[{"Target":"/etc/app.env","Secrets":[{"Category":"GitHub","Severity":"HIGH"}]}]}`,
		"too large":      `{"SchemaVersion":2,"ArtifactName":"x","Results":[]}` + strings.Repeat(" ", MaxSize),
		"wrong type":     `{"SchemaVersion":"2","ArtifactName":"x"}`,
		"trailing value": `{"SchemaVersion":2,"ArtifactName":"x"} {}`,
	} {
		if _, err := ToFindings(strings.NewReader(doc), Options{Plugin: "trivy", Family: "sca"}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ToFindings(strings.NewReader(sample), Options{Family: "sca"}); err == nil {
		t.Error("no plugin accepted")
	}
}

func TestToFindingsSecrets(t *testing.T) {
	rawToken := "ghp_" + strings.Repeat("1a2B3c4D5e6F", 3)
	doc := fmt.Sprintf(`{
  "SchemaVersion": 2,
  "ArtifactName": "test:local",
  "Results": [
    {
      "Target": "test:local (alpine 3.18.0)",
      "Class": "os-pkgs",
      "Type": "alpine",
      "Packages": [{"Name": "openssl", "Version": "3.1.0-r0"}],
      "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2023-2650", "PkgName": "openssl", "InstalledVersion": "3.1.0-r0", "FixedVersion": "3.1.0-r1", "Title": "openssl DoS", "Severity": "HIGH"}
      ]
    },
    {
      "Target": "/app/.env",
      "Class": "secret",
      "Secrets": [
        {"RuleID": "github-pat", "Category": "GitHub", "Severity": "CRITICAL", "Title": "GitHub Personal Access Token", "StartLine": 4, "EndLine": 4, "Match": %q},
        {"RuleID": "generic-api-key", "Category": "general", "Severity": "CUSTOM", "Title": "Generic API Key", "StartLine": 0, "Deleted": true, "Match": %q}
      ]
    }
  ]
}`, "GITHUB_TOKEN="+rawToken, "KEY="+rawToken)

	fs, err := ToFindings(strings.NewReader(doc), Options{Plugin: "trivy", Family: "sca"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(fs), fs)
	}
	if fs[0].Family != "sca" || fs[0].RuleID != "CVE-2023-2650" {
		t.Errorf("vuln finding = %+v", fs[0])
	}
	s1 := fs[1]
	if s1.Family != "secrets" || s1.Verdict != findings.Tool || s1.RuleID != "github-pat" || s1.Severity != findings.Critical ||
		s1.Location.URI != "app/.env" || s1.Location.StartLine != 4 || !slices.Equal(s1.CWEs, []string{"CWE-798"}) ||
		len(s1.Sources) != 1 || s1.Sources[0].Plugin != "trivy" || s1.Sources[0].RuleID != "github-pat" || s1.Fingerprint == "" {
		t.Errorf("first secret finding = %+v", s1)
	}
	s2 := fs[2]
	if s2.Family != "secrets" || s2.Severity != findings.High || s2.Location.StartLine != 1 ||
		!strings.Contains(s2.Message, "earlier image layer") {
		t.Errorf("deleted secret finding = %+v", s2)
	}
	for _, f := range fs {
		if strings.Contains(f.Title+f.Message+f.Snippet, rawToken) {
			t.Errorf("raw secret leaked in %+v", f)
		}
	}
}

func FuzzToFindings(f *testing.F) {
	f.Add([]byte(fuzzSeed))
	f.Add([]byte(`{"SchemaVersion":2,"ArtifactName":"img.tar","Results":[{"Target":"/etc/app.env","Secrets":[{"RuleID":"github-pat","Severity":"HIGH","Title":"Token","StartLine":0,"Deleted":true,"Match":"SECRET=123"}]}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		fs, err := ToFindings(bytes.NewReader(b), Options{Plugin: "trivy", Family: "sca", MountPath: "/target"})
		if err != nil {
			return
		}
		for _, x := range fs {
			if x.Location.StartLine < 1 || x.Fingerprint == "" {
				t.Fatalf("invalid finding metadata: %+v", x)
			}
			if x.Family == "secrets" {
				if !slices.Contains(x.CWEs, "CWE-798") || x.Snippet != "" {
					t.Fatalf("secret invariant violated: %+v", x)
				}
			}
		}
	})
}

// fuzzSeed is a small report: Go minimizes each new input for up to 60 s by
// default, and with the 4 KB sample as the seed that minimizing took the
// whole run (measured 2026-11-23: 10 inputs in 30 s; with this seed and an
// empty cache, 6.1 and 6.8 million in two 30 s runs).
const fuzzSeed = `{"SchemaVersion":2,"ArtifactName":"/t","Results":[{"Target":"p","Packages":[{"Name":"a","Version":"1","Dev":true,"Identifier":{"UID":"u"},"Locations":[{"StartLine":5}]}],
"Vulnerabilities":[{"VulnerabilityID":"CVE-1","VendorIDs":["GHSA-1","CVE-1"],"PkgName":"a","PkgIdentifier":{"UID":"u"},"InstalledVersion":"1","Severity":"HIGH","SeveritySource":"n","CVSS":{"n":{"V3Score":9.1}},"CweIDs":["CWE-1"]}]}]}`

func FuzzTrivy(f *testing.F) {
	f.Add([]byte(fuzzSeed))
	f.Fuzz(func(t *testing.T, b []byte) {
		fs, err := ToFindings(bytes.NewReader(b), Options{Plugin: "trivy", Family: "sca", MountPath: "/target"})
		if err != nil {
			return
		}
		for _, x := range fs {
			if x.RuleID == "" || x.Fingerprint == "" || x.Location.StartLine < 1 {
				t.Fatalf("finding %+v", x)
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

// Trivy's database makes a CVE the primary ID and keeps the advisory's own
// IDs in VendorIDs (measured on flask, Trivy 0.76.2, database of
// 2026-12-05: CVE-2026-144304 with VendorIDs ["GHSA-6q48-6c7w-9gw2"]).
// They are untrusted: only IDs of the expected shape are kept (ADR 0083).
func TestAliases(t *testing.T) {
	many := make([]string, 0, findings.MaxAliases+5)
	for i := findings.MaxAliases + 4; i >= 0; i-- {
		many = append(many, fmt.Sprintf("GHSA-%04d", i))
	}
	for name, c := range map[string]struct {
		ids  []string
		want []string
	}{
		"measured": {[]string{"GHSA-6q48-6c7w-9gw2"}, []string{"GHSA-6q48-6c7w-9gw2"}},
		"shapes":   {[]string{"RHSA-2024:1234", "openSUSE-SU-2024:1234-1", "PYSEC-2026-4320", "GO-2024-1"}, []string{"GO-2024-1", "PYSEC-2026-4320", "RHSA-2024:1234", "openSUSE-SU-2024:1234-1"}},
		"dropped":  {[]string{"CVE-2026-144304", "GHSA-a", "GHSA-a", "", "x", "GHSA-a b", "GHSA-<i>", "-1", "GHSA-" + strings.Repeat("a", 65), "GHSA-\u202e", "GHSA-a\n"}, []string{"GHSA-a"}},
		"capped":   {many, slices.Sorted(slices.Values(many))[:findings.MaxAliases]},
		"none":     {nil, nil},
	} {
		if got := aliases(vuln{VulnerabilityID: "CVE-2026-144304", VendorIDs: c.ids}); !slices.Equal(got, c.want) {
			t.Errorf("%s: aliases = %q, want %q", name, got, c.want)
		}
	}
}

func TestReadLog(t *testing.T) {
	log := strings.Join([]string{
		`2026-12-11T10:00:00Z	INFO	Vulnerability scanning is enabled`,
		`2026-12-11T10:00:01Z	DEBUG	[fs] Walk error	file_path="package-lock.json" err="failed to parse /target/package-lock.json: invalid character 'x' looking for beginning of value"`,
		`2026-12-11T10:00:01Z	DEBUG	[fs] Walk error	file_path="/target/sub/poetry.lock" err="toml decode error"`,
		`2026-12-11T10:00:02Z	DEBUG	[analyzer] Analysis error	err="failed to parse /target/go.mod: syntax error"`,
		`2026-12-11T10:00:02Z	WARN	Unable to parse pyproject.toml	file_path="/target/pyproject.toml" err="unexpected EOF"`,
		`2026-12-11T10:00:02Z	DEBUG	[analyzer] Analysis error	err="failed to parse /target/my app/go.mod: bad module"`,
		`2026-12-11T10:00:02Z	DEBUG	[analyzer] Analysis error	err="unexpected analyzer failure"`,
		`2026-12-11T10:00:02Z	DEBUG	[fs] Analyzing file	file_path="/target/tests/Walk error/package.json"`,
		`2026-12-11T10:00:02Z	DEBUG	[fs] Walk error	file_path="\x00" err="io error"`,
		`2026-12-11T10:00:02Z	DEBUG	[fs] Walk error	err="bad file_path=fake.lock" file_path="\x1b[31m/target/real\n.lock"`,
		"\x1b[33m2026-12-11T10:00:03Z\tDEBUG\t[fs] Walk error\tfile_path=\"package-lock.json\" err=\"duplicate\"\x1b[0m",
	}, "\n")
	errs, err := ReadLog(strings.NewReader(log), "/target")
	if err != nil {
		t.Fatal(err)
	}
	if len(errs) != 7 {
		t.Fatalf("got %d parse errors: %+v", len(errs), errs)
	}
	wantPaths := []string{"package-lock.json", "sub/poetry.lock", "go.mod", "pyproject.toml", "my app/go.mod", ".", "real.lock"}
	for i, w := range wantPaths {
		if errs[i].Path != w {
			t.Errorf("errs[%d].Path = %q, want %q", i, errs[i].Path, w)
		}
		if strings.Contains(errs[i].Detail, "/target/") || strings.Contains(errs[i].Detail, "\x1b") {
			t.Errorf("errs[%d].Detail not cleaned: %q", i, errs[i].Detail)
		}
	}
	// Separate test for Walk error with control-char-only path (since "." was already deduplicated above).
	emptyPathErrs, err := ReadLog(strings.NewReader("2026-12-11T10:00:02Z\tDEBUG\t[fs] Walk error\tfile_path=\"\\x00\" err=\"io error\"\n"), "/target")
	if err != nil || len(emptyPathErrs) != 1 || emptyPathErrs[0].Path != "." {
		t.Fatalf("emptyPathErrs = %+v err=%v, want single '.' gap", emptyPathErrs, err)
	}
}

func FuzzTrivyLog(f *testing.F) {
	f.Add([]byte("2026-12-11T10:00:01Z\tDEBUG\t[fs] Walk error\tfile_path=\"package-lock.json\" err=\"bad json\"\n"))
	f.Add([]byte("2026-12-11T10:00:02Z\tDEBUG\t[analyzer] Analysis error\terr=\"failed to parse /target/go.mod: syntax error\"\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		errs, err := ReadLog(bytes.NewReader(b), "/target")
		if err != nil {
			return
		}
		for _, e := range errs {
			if e.Path == "" || strings.ContainsRune(e.Path, 0x1b) || len([]rune(e.Path)) > 1024 {
				t.Fatalf("unsanitized path in %+v", e)
			}
			for _, r := range e.Path {
				if r < 0x20 || (r >= 0x7f && r < 0xa0) {
					t.Fatalf("control rune %U in path %+v", r, e)
				}
			}
		}
	})
}
