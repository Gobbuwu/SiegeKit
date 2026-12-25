package manifest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const schemaDir = "../../schemas"

func readFixture(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestSchemaFixtures keeps the Go validator and the JSON Schema fixtures in step (ADR 0012).
func TestSchemaFixtures(t *testing.T) {
	for _, tc := range []struct {
		dir   string
		valid bool
	}{{"valid", true}, {"invalid", false}} {
		files, err := filepath.Glob(filepath.Join(schemaDir, "testdata", tc.dir, "*.json"))
		if err != nil {
			t.Fatal(err)
		}
		if len(files) == 0 {
			t.Fatalf("no fixtures in %s", tc.dir)
		}
		for _, f := range files {
			t.Run(tc.dir+"/"+filepath.Base(f), func(t *testing.T) {
				_, err := Parse(readFixture(t, f))
				if tc.valid && err != nil {
					t.Errorf("expected valid, got %v", err)
				}
				if !tc.valid && err == nil {
					t.Errorf("expected rejection, got none")
				}
			})
		}
	}
}

// TestSchemaEnumsMatch fails if the JSON Schema and the Go validator allow different values.
func TestSchemaEnumsMatch(t *testing.T) {
	var s map[string]any
	if err := json.Unmarshal(readFixture(t, filepath.Join(schemaDir, "plugin-manifest.schema.json")), &s); err != nil {
		t.Fatal(err)
	}
	get := func(path ...string) []string {
		var cur any = s
		for _, k := range path {
			m, ok := cur.(map[string]any)
			if !ok {
				t.Fatalf("schema path %v not found", path)
			}
			cur = m[k]
		}
		var out []string
		for _, v := range cur.([]any) {
			out = append(out, v.(string))
		}
		return out
	}
	art := []string{"properties", "tool", "properties", "artifacts", "items", "properties"}
	for _, c := range []struct {
		name   string
		schema []string
		goVals []string
	}{
		{"family", get("properties", "family", "enum"), Families},
		{"mode", get("properties", "mode", "enum"), Modes},
		{"targets", get("properties", "targets", "items", "enum"), Targets},
		{"platform", get(append(slices.Clone(art), "platform", "enum")...), Platforms},
		{"kind", get(append(slices.Clone(art), "kind", "enum")...), Kinds},
		{"gpu", get("properties", "resources", "properties", "gpu", "enum"), GPUModes},
		{"network", get("properties", "network", "enum"), Networks},
		{"format", get("properties", "output", "properties", "format", "enum"), Formats},
		{"parser", get("properties", "output", "properties", "parser", "enum"), Parsers},
		{"stdout parser", get("properties", "output", "properties", "stdout", "properties", "parser", "enum"), StdoutParsers},
	} {
		if !slices.Equal(c.schema, c.goVals) {
			t.Errorf("%s: schema %v != Go %v", c.name, c.schema, c.goVals)
		}
	}
}

func validJSON(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(readFixture(t, filepath.Join(schemaDir, "testdata", "valid", "passive.json")), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRejections(t *testing.T) {
	cases := map[string]func(m map[string]any){
		"timeout above max": func(m map[string]any) {
			m["resources"].(map[string]any)["timeoutSeconds"] = 7200
		},
		"missing destructive":   func(m map[string]any) { delete(m, "destructive") },
		"missing schemaVersion": func(m map[string]any) { delete(m, "schemaVersion") },
		"duplicate target":      func(m map[string]any) { m["targets"] = []string{"repo", "repo"} },
		"empty license": func(m map[string]any) {
			m["tool"].(map[string]any)["license"] = ""
		},
		"uppercase sha": func(m map[string]any) {
			a := m["tool"].(map[string]any)["artifacts"].([]any)[0].(map[string]any)
			a["sha256"] = strings.Repeat("A", 64)
		},
		"image digest differs from sha256": func(m map[string]any) {
			a := m["tool"].(map[string]any)["artifacts"].([]any)[0].(map[string]any)
			a["sha256"] = strings.Repeat("1", 64)
		},
		"output file traversal":  func(m map[string]any) { m["output"].(map[string]any)["file"] = "../x" },
		"output file dotdot":     func(m map[string]any) { m["output"].(map[string]any)["file"] = ".." },
		"output file missing":    func(m map[string]any) { delete(m["output"].(map[string]any), "file") },
		"unknown parser":         func(m map[string]any) { m["output"].(map[string]any)["parser"] = "custom" },
		"sarif parser on json":   func(m map[string]any) { m["output"].(map[string]any)["format"] = "json" },
		"nuclei parser on sarif": func(m map[string]any) { m["output"].(map[string]any)["parser"] = "nuclei-jsonl" },
		"ffuf parser on sarif":   func(m map[string]any) { m["output"].(map[string]any)["parser"] = "ffuf-json" },
		"osv parser on sarif":    func(m map[string]any) { m["output"].(map[string]any)["parser"] = "osv-json" },
		"syft parser on sarif":   func(m map[string]any) { m["output"].(map[string]any)["parser"] = "syft-cdx-json" },
		"grype parser on sarif":  func(m map[string]any) { m["output"].(map[string]any)["parser"] = "grype-json" },
		"mobsf parser on sarif":  func(m map[string]any) { m["output"].(map[string]any)["parser"] = "mobsf-json" },
		"mobsf parser on repo": func(m map[string]any) {
			m["output"].(map[string]any)["format"] = "json"
			m["output"].(map[string]any)["parser"] = "mobsf-json"
		},
		"hashcat parser on sarif": func(m map[string]any) { m["output"].(map[string]any)["parser"] = "hashcat-json" },
		"hashcat parser on repo": func(m map[string]any) {
			m["family"] = "credential-audit"
			m["mode"] = "offline"
			m["output"].(map[string]any)["format"] = "json"
			m["output"].(map[string]any)["parser"] = "hashcat-json"
		},
		"wordlist placeholder without wordlist": func(m map[string]any) {
			m["run"].(map[string]any)["args"] = []string{"-w", "{wordlist}"}
		},
		"wordlist not used": func(m map[string]any) {
			m["run"].(map[string]any)["wordlist"] = map[string]any{"local": "deployed.txt", "deployed": "deployed.txt"}
		},
		"wordlist on repo target": func(m map[string]any) {
			m["run"].(map[string]any)["args"] = []string{"-w", "{wordlist}"}
			m["run"].(map[string]any)["wordlist"] = map[string]any{"local": "deployed.txt", "deployed": "deployed.txt"}
		},
		"unknown wordlist": func(m map[string]any) {
			m["targets"] = []string{"url"}
			m["run"].(map[string]any)["args"] = []string{"-w", "{wordlist}"}
			m["run"].(map[string]any)["wordlist"] = map[string]any{"local": "big.txt", "deployed": "deployed.txt"}
		},
		"schemathesis parser on sarif": func(m map[string]any) { m["output"].(map[string]any)["parser"] = "schemathesis-json" },
		"schemathesis parser without spec": func(m map[string]any) {
			m["output"].(map[string]any)["format"] = "json"
			m["output"].(map[string]any)["parser"] = "schemathesis-json"
		},
		"openapi on repo target": func(m map[string]any) {
			m["run"].(map[string]any)["args"] = []string{"run", "{openapi}"}
		},
		"findings exit code 0": func(m map[string]any) {
			m["run"].(map[string]any)["findingsExitCodes"] = []int{0}
		},
		"findings exit code repeated": func(m map[string]any) {
			m["run"].(map[string]any)["findingsExitCodes"] = []int{1, 1}
		},
		"findings exit code 126": func(m map[string]any) {
			m["run"].(map[string]any)["findingsExitCodes"] = []int{126}
		},
		"too many findings exit codes": func(m map[string]any) {
			m["run"].(map[string]any)["findingsExitCodes"] = []int{1, 2, 3, 4, 5}
		},
		"data without section": func(m map[string]any) {
			m["run"].(map[string]any)["args"] = []string{"--db", "{data}"}
		},
		"config placeholder without config": func(m map[string]any) {
			m["run"].(map[string]any)["args"] = []string{"-autorun", "{config}"}
		},
		"config without placeholder": func(m map[string]any) {
			m["run"].(map[string]any)["config"] = map[string]any{"a": "b"}
		},
		"config not an object": func(m map[string]any) {
			m["run"].(map[string]any)["args"] = []string{"{config}"}
			m["run"].(map[string]any)["config"] = []any{"x"}
		},
		"config unknown placeholder": func(m map[string]any) {
			m["run"].(map[string]any)["args"] = []string{"{config}"}
			m["run"].(map[string]any)["config"] = map[string]any{"a": []any{map[string]any{"b": "{outdir}"}}}
		},
		"config too deep": func(m map[string]any) {
			var v any = "x"
			for range 18 {
				v = map[string]any{"a": v}
			}
			m["run"].(map[string]any)["args"] = []string{"{config}"}
			m["run"].(map[string]any)["config"] = v
		},
		"localOnly passive":     func(m map[string]any) { m["localOnly"] = true },
		"data mount traversal":  func(m map[string]any) { m["data"] = dataSection("/tmp/../etc") },
		"data mount on target":  func(m map[string]any) { m["data"] = dataSection("/target/db") },
		"data mount in workdir": func(m map[string]any) { m["data"] = dataSection("/tmp/work/db") },
		"data update uses target": func(m map[string]any) {
			d := dataSection("/tmp/db")
			d["updateArgs"] = []string{"{target}"}
			m["data"] = d
		},
		"data max age zero": func(m map[string]any) {
			d := dataSection("/tmp/db")
			d["maxAgeDays"] = 0
			m["data"] = d
		},
		"data missing allowedHosts": func(m map[string]any) {
			d := dataSection("/tmp/db")
			delete(d, "allowedHosts")
			m["data"] = d
		},
		"data empty allowedHosts": func(m map[string]any) {
			d := dataSection("/tmp/db")
			d["allowedHosts"] = []string{}
			m["data"] = d
		},
		"data duplicate allowedHosts": func(m map[string]any) {
			d := dataSection("/tmp/db")
			d["allowedHosts"] = []string{"db.example.com", "db.example.com"}
			m["data"] = d
		},
		"data uppercase allowedHost": func(m map[string]any) {
			d := dataSection("/tmp/db")
			d["allowedHosts"] = []string{"DB.example.com"}
			m["data"] = d
		},
		"data wildcard allowedHost": func(m map[string]any) {
			d := dataSection("/tmp/db")
			d["allowedHosts"] = []string{"*.example.com"}
			m["data"] = d
		},
		"data allowedHost with port": func(m map[string]any) {
			d := dataSection("/tmp/db")
			d["allowedHosts"] = []string{"db.example.com:443"}
			m["data"] = d
		},
		"data allowedHost with scheme": func(m map[string]any) {
			d := dataSection("/tmp/db")
			d["allowedHosts"] = []string{"https://db.example.com"}
			m["data"] = d
		},
		"data allowedHost IPv4 literal": func(m map[string]any) {
			d := dataSection("/tmp/db")
			d["allowedHosts"] = []string{"1.2.3.4"}
			m["data"] = d
		},
		"data allowedHost localhost": func(m map[string]any) {
			d := dataSection("/tmp/db")
			d["allowedHosts"] = []string{"localhost"}
			m["data"] = d
		},
		"data allowedHost .local": func(m map[string]any) {
			d := dataSection("/tmp/db")
			d["allowedHosts"] = []string{"db.local"}
			m["data"] = d
		},
		"data allowedHost .localhost": func(m map[string]any) {
			d := dataSection("/tmp/db")
			d["allowedHosts"] = []string{"db.localhost"}
			m["data"] = d
		},
		"data too many allowedHosts": func(m map[string]any) {
			d := dataSection("/tmp/db")
			hosts := make([]string, 17)
			for i := range hosts {
				hosts[i] = string(rune('a'+i)) + ".example.com"
			}
			d["allowedHosts"] = hosts
			m["data"] = d
		},
		"unknown nested field": func(m map[string]any) {
			m["run"].(map[string]any)["shell"] = "/bin/sh"
		},
		"file on oci-image": func(m map[string]any) {
			a := m["tool"].(map[string]any)["artifacts"].([]any)[0].(map[string]any)
			a["file"] = "tool"
		},
		"file on archive": func(m map[string]any) {
			t := m["tool"].(map[string]any)
			t["artifacts"] = append(t["artifacts"].([]any), map[string]any{
				"platform": "any", "kind": "archive",
				"ref":    "https://github.com/org/repo/releases/download/v1.0.0/tool.tar.gz",
				"sha256": strings.Repeat("a", 64), "size": 100, "mount": "/siegekit/files/tool", "file": "tool",
			})
		},
		"binary file traversal": func(m map[string]any) {
			t := m["tool"].(map[string]any)
			t["artifacts"] = append(t["artifacts"].([]any), map[string]any{
				"platform": "linux/amd64", "kind": "binary",
				"ref":    "https://github.com/org/repo/releases/download/v1.0.0/tool_x86",
				"sha256": strings.Repeat("a", 64), "size": 100, "mount": "/siegekit/files/tool", "file": "../tool",
			})
		},
		"binary file slash": func(m map[string]any) {
			t := m["tool"].(map[string]any)
			t["artifacts"] = append(t["artifacts"].([]any), map[string]any{
				"platform": "linux/amd64", "kind": "binary",
				"ref":    "https://github.com/org/repo/releases/download/v1.0.0/tool_x86",
				"sha256": strings.Repeat("a", 64), "size": 100, "mount": "/siegekit/files/tool", "file": "bin/tool",
			})
		},
		"fuzz parser on json": func(m map[string]any) {
			m["family"] = "fuzz"
			m["mode"] = "offline"
			m["output"].(map[string]any)["format"] = "json"
			m["output"].(map[string]any)["parser"] = "go-fuzz-text"
		},
		"fuzz parser on non-fuzz family": func(m map[string]any) {
			m["mode"] = "offline"
			m["output"].(map[string]any)["format"] = "text"
			m["output"].(map[string]any)["parser"] = "atheris-text"
		},
		"fuzz placeholder on passive sast": func(m map[string]any) {
			m["run"].(map[string]any)["args"] = []string{"--fuzz", "{fuzztarget}"}
		},
		"goModules on active plugin": func(m map[string]any) {
			m["mode"] = "active"
			m["targets"] = []string{"url"}
			m["run"].(map[string]any)["goModules"] = true
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			m := validJSON(t)
			mutate(m)
			if _, err := Parse(mustMarshal(t, m)); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
}

func TestBinaryArtifactFile(t *testing.T) {
	m := validJSON(t)
	tool := m["tool"].(map[string]any)
	tool["artifacts"] = append(tool["artifacts"].([]any), map[string]any{
		"platform": "linux/amd64", "kind": "binary",
		"ref":    "https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_linux_x86",
		"sha256": strings.Repeat("b", 64), "size": 100, "mount": "/siegekit/files/opengrep", "file": "opengrep",
	})
	parsed, err := Parse(mustMarshal(t, m))
	if err != nil {
		t.Fatalf("expected valid binary artifact with file, got %v", err)
	}
	if got := parsed.Tool.Artifacts[1].File; got != "opengrep" {
		t.Fatalf("artifact File = %q, want %q", got, "opengrep")
	}
}

func TestOutputStreamFiles(t *testing.T) {
	t.Run("valid stdoutFile and stderrFile", func(t *testing.T) {
		m := validJSON(t)
		out := m["output"].(map[string]any)
		out["stdoutFile"] = "tool-out.txt"
		out["stderrFile"] = "tool-err.txt"
		parsed, err := Parse(mustMarshal(t, m))
		if err != nil {
			t.Fatalf("expected valid output stream files, got %v", err)
		}
		if parsed.Output.StdoutFile != "tool-out.txt" || parsed.Output.StderrFile != "tool-err.txt" {
			t.Fatalf("got stdoutFile=%q stderrFile=%q", parsed.Output.StdoutFile, parsed.Output.StderrFile)
		}
	})
	bad := map[string]func(map[string]any){
		"stdoutFile equals file": func(out map[string]any) {
			out["stdoutFile"] = out["file"]
		},
		"stderrFile equals file": func(out map[string]any) {
			out["stderrFile"] = out["file"]
		},
		"stdoutFile equals stderrFile": func(out map[string]any) {
			out["stdoutFile"] = "same.txt"
			out["stderrFile"] = "same.txt"
		},
		"stdoutFile traversal": func(out map[string]any) {
			out["stdoutFile"] = "../bad.txt"
		},
		"stderrFile slash": func(out map[string]any) {
			out["stderrFile"] = "sub/bad.txt"
		},
		"stderrFile with stdout object": func(out map[string]any) {
			out["stdout"] = map[string]any{"file": "out.json", "stderrFile": "err.txt", "parser": "gosec-errors"}
			out["stderrFile"] = "other.txt"
		},
		"stdoutFile with stdout object": func(out map[string]any) {
			out["stdout"] = map[string]any{"file": "out.json", "stderrFile": "err.txt", "parser": "gosec-errors"}
			out["stdoutFile"] = "other.txt"
		},
	}
	for name, mutate := range bad {
		t.Run(name, func(t *testing.T) {
			m := validJSON(t)
			mutate(m["output"].(map[string]any))
			if _, err := Parse(mustMarshal(t, m)); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
}

func TestRejectsDuplicateKeys(t *testing.T) {
	b := readFixture(t, filepath.Join(schemaDir, "testdata", "valid", "passive.json"))
	dup := strings.Replace(string(b), `"network": "none"`, `"network": "none", "network": "none"`, 1)
	if dup == string(b) {
		t.Fatal("fixture layout changed; update test")
	}
	_, err := Parse([]byte(dup))
	if err == nil || !strings.Contains(err.Error(), "duplicate key") {
		t.Fatalf("expected duplicate key error, got %v", err)
	}
}

func TestRejectsTrailingData(t *testing.T) {
	b := readFixture(t, filepath.Join(schemaDir, "testdata", "valid", "passive.json"))
	if _, err := Parse(append(b, []byte(` {}`)...)); err == nil {
		t.Fatal("expected rejection of trailing data")
	}
}

func TestRejectsOversize(t *testing.T) {
	big := make([]byte, MaxFileSize+1)
	if _, err := Parse(big); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("expected size error, got %v", err)
	}
}

func TestReportsAllProblems(t *testing.T) {
	_, err := Parse([]byte(`{"schemaVersion":2,"id":"X"}`))
	ve, ok := err.(*ValidationError)
	if !ok {
		t.Fatalf("expected *ValidationError, got %T: %v", err, err)
	}
	if len(ve.Problems) < 5 {
		t.Fatalf("expected many problems, got %v", ve.Problems)
	}
}

func FuzzParse(f *testing.F) {
	for _, dir := range []string{"valid", "invalid"} {
		files, _ := filepath.Glob(filepath.Join(schemaDir, "testdata", dir, "*.json"))
		for _, p := range files {
			if b, err := os.ReadFile(p); err == nil {
				f.Add(b)
			}
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := Parse(data)
		if err == nil {
			// Anything accepted must still pass validation when re-encoded.
			if _, err := Parse(mustMarshal(t, m)); err != nil {
				t.Fatalf("accepted manifest fails after round trip: %v", err)
			}
		}
	})
}

func dataSection(mount string) map[string]any {
	return map[string]any{
		"mount":        mount,
		"updateArgs":   []string{"update", "--dir", "{data}"},
		"maxAgeDays":   7,
		"allowedHosts": []string{"db.example.com"},
	}
}

func TestAcceptsDataSection(t *testing.T) {
	m := validJSON(t)
	m["data"] = dataSection("/tmp/tool/db")
	m["run"].(map[string]any)["args"] = []string{"scan", "--db", "{data}", "{target}"}
	if _, err := Parse(mustMarshal(t, m)); err != nil {
		t.Fatal(err)
	}
}

func TestAcceptsOSVJSONParser(t *testing.T) {
	for _, parser := range []string{"osv-json", "syft-cdx-json", "grype-json"} {
		m := validJSON(t)
		m["output"].(map[string]any)["format"] = "json"
		m["output"].(map[string]any)["parser"] = parser
		if _, err := Parse(mustMarshal(t, m)); err != nil {
			t.Fatalf("%s: %v", parser, err)
		}
	}
}

// TestRecordedRequestsRules checks where run.recordedRequests is allowed (ADR 0047).
func TestRecordedRequestsRules(t *testing.T) {
	for _, c := range []struct {
		name   string
		mutate func(m map[string]any)
		want   string
	}{
		{"not ZAP", func(m map[string]any) { m["run"].(map[string]any)["recordedRequests"] = true }, "only for ZAP plugins"},
		{"not local-only", func(m map[string]any) {
			m["tool"].(map[string]any)["name"] = "zap"
			m["run"].(map[string]any)["recordedRequests"] = true
		}, "only for destructive plugins that run on local targets only"},
	} {
		m := validJSON(t)
		c.mutate(m)
		if _, err := Parse(mustMarshal(t, m)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	// The ZAP attack scan's manifest without its spider job.
	b, err := os.ReadFile("../../plugins/zap-active/plugin.json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(mustMarshal(t, m)); err != nil {
		t.Fatalf("zap-active: %v", err)
	}
	c := m["run"].(map[string]any)["config"].(map[string]any)
	c["jobs"] = slices.DeleteFunc(c["jobs"].([]any), func(j any) bool { return j.(map[string]any)["type"] == "spider" })
	if _, err := Parse(mustMarshal(t, m)); err == nil || !strings.Contains(err.Error(), "needs a spider job") {
		t.Errorf("no spider: %v", err)
	}
}

// TestReservedURLListMount checks that artifacts cannot mount URLListMount (ADR 0104).
func TestReservedURLListMount(t *testing.T) {
	if URLListMount != "/siegekit/files/urls" {
		t.Fatalf("URLListMount = %q", URLListMount)
	}
	m := validJSON(t)
	tool := m["tool"].(map[string]any)
	tool["artifacts"] = append(tool["artifacts"].([]any), map[string]any{
		"platform": "any", "kind": "archive",
		"ref":    "https://github.com/org/repo/releases/download/v1.0.0/tool.tar.gz",
		"sha256": strings.Repeat("a", 64), "size": 100, "mount": URLListMount,
	})
	if _, err := Parse(mustMarshal(t, m)); err == nil || !strings.Contains(err.Error(), "is reserved for the shared URL list") {
		t.Fatalf("expected reserved mount error, got %v", err)
	}
}

// TestGitleaksRulesRules checks where run.gitleaksRules is allowed and how
// it must be written (ADR 0063), starting from the built-in history scan.
func TestGitleaksRulesRules(t *testing.T) {
	b, err := os.ReadFile("../../plugins/gitleaks-history/plugin.json")
	if err != nil {
		t.Fatal(err)
	}
	load := func() map[string]any {
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	parsed, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if ids := parsed.Run.GitleaksRuleIDs(); !slices.Equal(ids, []string{"env-file-committed", "siegekit-supabase-secret-key", "siegekit-supabase-publishable-key"}) {
		t.Errorf("rule ids %v", ids)
	}
	run := func(m map[string]any) map[string]any { return m["run"].(map[string]any) }
	for _, c := range []struct {
		name   string
		mutate func(m map[string]any)
		want   string
	}{
		{"not gitleaks", func(m map[string]any) { m["tool"].(map[string]any)["name"] = "trufflehog" }, "only for Gitleaks plugins that target repo (and optionally image)"},
		{"url target", func(m map[string]any) { m["targets"] = []string{"repo", "url"} }, "only for Gitleaks plugins that target repo (and optionally image)"},
		{"id not on its own line", func(m map[string]any) {
			run(m)["gitleaksRules"] = "[[rules]]\nid=\"x-y\"\nregex = '''x'''\n"
		}, "must write each rule's id"},
		{"a rule without a readable id", func(m map[string]any) {
			run(m)["gitleaksRules"] = run(m)["gitleaksRules"].(string) + "\n[[rules]]\nregex = '''x'''\n"
		}, "must write each rule's id"},
		{"duplicate id", func(m map[string]any) {
			run(m)["gitleaksRules"] = "[[rules]]\nid = \"a-b\"\nregex = '''x'''\n[[rules]]\nid = \"a-b\"\nregex = '''y'''\n"
		}, "defines rule \"a-b\" twice"},
		{"too large", func(m map[string]any) {
			run(m)["gitleaksRules"] = "[[rules]]\nid = \"a-b\"\nregex = '''x'''\n#" + strings.Repeat("x", 16<<10)
		}, "UTF-8 text up to 16 KiB"},
		{"env sets the config", func(m map[string]any) {
			run(m)["env"].(map[string]any)["GITLEAKS_CONFIG_TOML"] = "x"
		}, "must not set GITLEAKS_CONFIG"},
		{"repository config not listed", func(m map[string]any) {
			m["repoIgnores"].(map[string]any)["files"] = []string{".gitleaksignore"}
		}, "needs .gitleaks.toml in repoIgnores.files"},
	} {
		m := load()
		c.mutate(m)
		if _, err := Parse(mustMarshal(t, m)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

// TestRepoRootRules checks where run.inRepoRoot and output.gitIgnoredNote
// are allowed (ADR 0068), starting from the built-in Gitleaks plugin.
func TestRepoRootRules(t *testing.T) {
	b, err := os.ReadFile("../../plugins/gitleaks/plugin.json")
	if err != nil {
		t.Fatal(err)
	}
	if m, err := Parse(b); err != nil || !m.Run.InRepoRoot || !m.Output.GitIgnoredNote {
		t.Fatalf("gitleaks: %v", err)
	}
	for _, c := range []struct {
		name   string
		mutate func(m map[string]any)
		want   string
	}{
		{"url target", func(m map[string]any) { m["targets"] = []string{"repo", "url"} }, "run.inRepoRoot is only for plugins that target repo (and optionally image)"},
		{"{target} in args", func(m map[string]any) { m["run"].(map[string]any)["args"] = []string{"dir", "{target}"} }, "must name the repository as \".\", not {target}"},
		{"{target} inside an arg", func(m map[string]any) { m["run"].(map[string]any)["args"] = []string{"--source={target}"} }, "not {target}"},
		{"note on a history scan", func(m map[string]any) { m["requiresGit"] = true }, "output.gitIgnoredNote is only for secrets plugins"},
		{"note on another family", func(m map[string]any) { m["family"] = "sast" }, "output.gitIgnoredNote is only for secrets plugins"},
	} {
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		c.mutate(m)
		if _, err := Parse(mustMarshal(t, m)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

// TestGoModulesRules checks where run.goModules is allowed (ADR 0066),
// starting from the built-in gosec plugin.
func TestGoModulesRules(t *testing.T) {
	b, err := os.ReadFile("../../plugins/gosec/plugin.json")
	if err != nil {
		t.Fatal(err)
	}
	if m, err := Parse(b); err != nil || !m.Run.GoModules {
		t.Fatalf("gosec: %v", err)
	}
	for _, c := range []struct {
		name   string
		mutate func(m map[string]any)
		want   string
	}{
		{"url target", func(m map[string]any) { m["targets"] = []string{"repo", "url"} }, "run.goModules is only for passive or offline plugins whose only target is repo"},
		{"data section", func(m map[string]any) {
			m["data"] = map[string]any{"mount": "/tmp/x", "updateArgs": []string{"u"}, "maxAgeDays": 7, "allowedHosts": []string{"db.example.com"}}
		}, "run.goModules is only for passive or offline plugins whose only target is repo, with no data section"},
		{"env sets GOCACHE", func(m map[string]any) { m["run"].(map[string]any)["env"].(map[string]any)["GOCACHE"] = "/tmp/c" }, "must not set GOCACHE"},
		{"env sets GOFLAGS", func(m map[string]any) { m["run"].(map[string]any)["env"].(map[string]any)["GOFLAGS"] = "-mod=mod" }, "must not set GOFLAGS"},
	} {
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		c.mutate(m)
		if _, err := Parse(mustMarshal(t, m)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

func TestOptInField(t *testing.T) {
	m := validJSON(t)
	m["optIn"] = true
	parsed, err := Parse(mustMarshal(t, m))
	if err != nil {
		t.Fatalf("Parse with optIn=true: %v", err)
	}
	if !parsed.OptIn {
		t.Fatal("expected parsed.OptIn == true")
	}
	var s map[string]any
	if err := json.Unmarshal(readFixture(t, filepath.Join(schemaDir, "plugin-manifest.schema.json")), &s); err != nil {
		t.Fatal(err)
	}
	props := s["properties"].(map[string]any)
	optIn, ok := props["optIn"].(map[string]any)
	if !ok || optIn["type"] != "boolean" {
		t.Fatalf("schema missing boolean optIn property: %v", optIn)
	}
}

func TestBuiltinZAPAcceptsWarningExitCode(t *testing.T) {
	// ZAP -cmd -autorun exits 2 when a plan completes with warnings even with
	// failOnWarning=false; accepting exit 2 lets applyActiveCompleteness inspect
	// zap-stats.json and zap-out.txt while exit 1 (plan error) still fails.
	for _, id := range []string{"zap", "zap-active"} {
		m, err := Load(filepath.Join("..", "..", "plugins", id, "plugin.json"))
		if err != nil {
			t.Fatalf("Load(%s): %v", id, err)
		}
		if !slices.Equal(m.Run.FindingsExitCodes, []int{2}) {
			t.Errorf("%s: findingsExitCodes = %v, want [2]", id, m.Run.FindingsExitCodes)
		}
	}
}

func TestImageTargetRules(t *testing.T) {
	b, err := os.ReadFile("../../plugins/gitleaks/plugin.json")
	if err != nil {
		t.Fatal(err)
	}
	m, err := Parse(b)
	if err != nil {
		t.Fatalf("gitleaks repo+image manifest rejected: %v", err)
	}
	if !slices.Equal(m.Targets, []string{"repo", "image"}) {
		t.Fatalf("targets = %v", m.Targets)
	}

	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	raw["targets"] = []string{"repo", "url"}
	if _, err := Parse(mustMarshal(t, raw)); err == nil || !strings.Contains(err.Error(), "repo (and optionally image)") {
		t.Fatalf("expected repo+url rejection, got %v", err)
	}
}
