package syft

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const sampleSBOM = `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "version": 1,
  "metadata": {
    "component": {
      "type": "file",
      "name": "/target"
    }
  },
  "components": [
    {
      "type": "library",
      "name": "django",
      "version": "2.2.0",
      "purl": "pkg:pypi/django@2.2.0",
      "properties": [
        {"name": "syft:package:foundBy", "value": "python-package-cataloger"},
        {"name": "syft:location:0:path", "value": "/target/requirements.txt"},
        {"name": "syft:location:1:path", "value": "/target"}
      ]
    },
    {
      "type": "library",
      "name": "lodash",
      "version": "4.17.20",
      "purl": "pkg:npm/lodash@4.17.20",
      "properties": [
        {"name": "syft:location:0:path", "value": "/target/web/package-lock.json"}
      ],
      "components": [
        {
          "type": "library",
          "name": "nested-dep",
          "version": "1.0.0",
          "properties": [
            {"name": "syft:location:0:path", "value": "/target/web/sub/package.json"}
          ]
        }
      ]
    }
  ]
}`

func TestParse(t *testing.T) {
	res, err := Parse(strings.NewReader(sampleSBOM), Options{MountPath: "/target"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Packages != 3 {
		t.Fatalf("Packages = %d, want 3", res.Packages)
	}
	if res.Summary != "CycloneDX 1.6 SBOM: 3 package(s)" {
		t.Errorf("Summary = %q", res.Summary)
	}
	if bytes.Contains(res.SBOM, []byte("/target")) {
		t.Errorf("sanitized SBOM leaked /target:\n%s", res.SBOM)
	}
	var doc map[string]any
	if err := json.Unmarshal(res.SBOM, &doc); err != nil {
		t.Fatalf("sanitized SBOM invalid JSON: %v", err)
	}
	meta := doc["metadata"].(map[string]any)["component"].(map[string]any)
	if meta["name"] != "." {
		t.Errorf("metadata.component.name = %v, want '.'", meta["name"])
	}
	comps := doc["components"].([]any)
	props0 := comps[0].(map[string]any)["properties"].([]any)
	if props0[1].(map[string]any)["value"] != "requirements.txt" {
		t.Errorf("location 0 = %v, want requirements.txt", props0[1])
	}
	if props0[2].(map[string]any)["value"] != "." {
		t.Errorf("location 1 = %v, want '.'", props0[2])
	}
	nested := comps[1].(map[string]any)["components"].([]any)[0].(map[string]any)
	nprops := nested["properties"].([]any)
	if nprops[0].(map[string]any)["value"] != "web/sub/package.json" {
		t.Errorf("nested location = %v, want web/sub/package.json", nprops[0])
	}
}

func TestParseEmpty(t *testing.T) {
	for _, doc := range []string{
		`{"bomFormat":"CycloneDX","specVersion":"1.6"}`,
		`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`,
		`{"bomFormat":"CycloneDX","specVersion":"1.6","components":null}`,
	} {
		res, err := Parse(strings.NewReader(doc), Options{MountPath: "/target"})
		if err != nil || res.Packages != 0 || res.Summary != "CycloneDX 1.6 SBOM: 0 package(s)" {
			t.Fatalf("%s: got %+v %v", doc, res, err)
		}
	}
}

func TestRejects(t *testing.T) {
	deep := strings.Repeat(`{"name":"a","components":[`, 40) + `{}` + strings.Repeat(`]}`, 40)
	for name, doc := range map[string]string{
		"not JSON":             `{`,
		"non-object":           `[]`,
		"null":                 `null`,
		"wrong bomFormat":      `{"bomFormat":"SPDX","specVersion":"2.3"}`,
		"missing bomFormat":    `{"specVersion":"1.6"}`,
		"bad specVersion":      `{"bomFormat":"CycloneDX","specVersion":"1.6;rm -rf"}`,
		"oversize specVersion": `{"bomFormat":"CycloneDX","specVersion":"1.` + strings.Repeat("0", 100) + `"}`,
		"missing spec":         `{"bomFormat":"CycloneDX"}`,
		"too large":            `{"bomFormat":"CycloneDX","specVersion":"1.6"}` + strings.Repeat(" ", MaxSize),
		"trailing value":       `{"bomFormat":"CycloneDX","specVersion":"1.6"} {}`,
		"deeply nested":        `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[` + deep + `]}`,
	} {
		if _, err := Parse(strings.NewReader(doc), Options{MountPath: "/target"}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Multi-KiB invalid bomFormat / specVersion must not amplify returned errors (T7).
	bigVal := strings.Repeat("X", 60) + "é" + strings.Repeat("Y", 8192)
	for name, doc := range map[string]string{
		"huge bomFormat":   `{"bomFormat":"` + bigVal + `","specVersion":"1.6"}`,
		"huge specVersion": `{"bomFormat":"CycloneDX","specVersion":"` + bigVal + `"}`,
	} {
		_, err := Parse(strings.NewReader(doc), Options{MountPath: "/target"})
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if len(err.Error()) >= 256 {
			t.Errorf("%s: error too long (%d bytes): %.120s...", name, len(err.Error()), err.Error())
		}
		if !strings.Contains(err.Error(), "...") {
			t.Errorf("%s: truncated error missing ellipsis: %q", name, err.Error())
		}
	}
}

func TestDepthBounded(t *testing.T) {
	deepComps := strings.Repeat(`{"name":"a","components":[`, 40) + `{}` + strings.Repeat(`]}`, 40)
	deepMeta := strings.Repeat(`{"x":`, 40) + `1` + strings.Repeat(`}`, 40)
	for name, doc := range map[string]string{
		"deep components": `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[` + deepComps + `]}`,
		"deep metadata":   `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"extra":` + deepMeta + `}}`,
	} {
		if _, err := Parse(strings.NewReader(doc), Options{MountPath: "/target"}); err == nil {
			t.Errorf("%s: accepted deeply nested JSON", name)
		}
	}
}

func TestNoHTMLEscapingAndEncodedSizeCap(t *testing.T) {
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"foo","version":">=1.0 <2.0","purl":"pkg:npm/foo@1.0.0?a=1&b=2"}]}`
	res, err := Parse(strings.NewReader(doc), Options{MountPath: "/target"})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(res.SBOM, []byte(`\u003c`)) || bytes.Contains(res.SBOM, []byte(`\u003e`)) || bytes.Contains(res.SBOM, []byte(`\u0026`)) {
		t.Fatalf("HTML characters escaped in SBOM: %s", res.SBOM)
	}
	if !bytes.Contains(res.SBOM, []byte(`pkg:npm/foo@1.0.0?a=1&b=2`)) || !bytes.Contains(res.SBOM, []byte(`>=1.0 <2.0`)) {
		t.Fatalf("PURL or version range altered: %s", res.SBOM)
	}
	if bytes.HasSuffix(res.SBOM, []byte("\n\n")) {
		t.Fatalf("double trailing newline in encoded SBOM")
	}
	// Construct a single-string input strictly <= MaxSize whose re-encoded output
	// exceeds MaxSize: raw UTF-8 U+2028 (3 bytes) encodes to \u2028 (6 bytes) in
	// Go's encoding/json even with SetEscapeHTML(false), so ~17 MiB expands past
	// MaxSize (32 MiB) in milliseconds with O(1) JSON values.
	prefix := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"extra":"`
	suffix := `"}}`
	unit := "\u2028"
	reps := (MaxSize/2 + 1024) / len(unit)
	doc2 := prefix + strings.Repeat(unit, reps) + suffix
	if len(doc2) > MaxSize {
		t.Fatalf("test input %d exceeds MaxSize %d", len(doc2), MaxSize)
	}
	if _, err := Parse(strings.NewReader(doc2), Options{MountPath: "/target"}); err == nil {
		t.Errorf("encoded SBOM exceeding MaxSize was accepted")
	}
}

func TestSanitizeExtendedPaths(t *testing.T) {
	doc := `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "metadata": {
    "properties": [
      {"name": "syft:source:path", "value": "/target/"},
      {"name": "syft:source:uri", "value": "file:///target/sub/app"}
    ],
    "component": {
      "type": "file",
      "name": "/target/"
    }
  },
  "components": [
    {
      "type": "library",
      "name": "target",
      "version": "1.0.0",
      "properties": [
        {"name": "syft:location:0:path", "value": "/target/go.mod"},
        {"name": "syft:location:0:accessPath", "value": "/target/go.mod"},
        {"name": "syft:location:0:realPath", "value": "file:///target/go.mod"},
        {"name": "syft:metadata:virtualPath", "value": "/target/vendor/go.mod"},
        {"name": "syft:package:foundBy", "value": "go-module-file-cataloger"}
      ],
      "evidence": {
        "occurrences": [
          {"location": "/target/go.mod"},
          {"location": "file:///target/"}
        ]
      }
    },
    {
      "type": "file",
      "name": "/target/cmd/app",
      "version": "0.0.0"
    }
  ]
}`
	res, err := Parse(strings.NewReader(doc), Options{MountPath: "/target"})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(res.SBOM, []byte("/target")) {
		t.Fatalf("sanitized SBOM leaked /target:\n%s", res.SBOM)
	}
	var out map[string]any
	if err := json.Unmarshal(res.SBOM, &out); err != nil {
		t.Fatal(err)
	}
	meta := out["metadata"].(map[string]any)
	mprops := meta["properties"].([]any)
	if mprops[0].(map[string]any)["value"] != "." || mprops[1].(map[string]any)["value"] != "sub/app" {
		t.Errorf("metadata.properties = %v", mprops)
	}
	if meta["component"].(map[string]any)["name"] != "." {
		t.Errorf("metadata.component.name = %v, want '.'", meta["component"].(map[string]any)["name"])
	}
	comps := out["components"].([]any)
	c0 := comps[0].(map[string]any)
	if c0["name"] != "target" {
		t.Errorf("package literally named 'target' was rewritten to %v", c0["name"])
	}
	props := c0["properties"].([]any)
	wantVals := []string{"go.mod", "go.mod", "go.mod", "vendor/go.mod", "go-module-file-cataloger"}
	for i, w := range wantVals {
		if got := props[i].(map[string]any)["value"]; got != w {
			t.Errorf("prop[%d] = %v, want %q", i, got, w)
		}
	}
	occs := c0["evidence"].(map[string]any)["occurrences"].([]any)
	if occs[0].(map[string]any)["location"] != "go.mod" || occs[1].(map[string]any)["location"] != "." {
		t.Errorf("evidence.occurrences = %v", occs)
	}
	c1 := comps[1].(map[string]any)
	if c1["name"] != "cmd/app" {
		t.Errorf("file component name = %v, want cmd/app", c1["name"])
	}
}

func FuzzSyft(f *testing.F) {
	f.Add([]byte(sampleSBOM))
	f.Add([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		res, err := Parse(bytes.NewReader(b), Options{MountPath: "/target"})
		if err != nil {
			return
		}
		if res.Packages < 0 || res.Summary == "" || !json.Valid(res.SBOM) {
			t.Fatalf("invalid result: packages=%d summary=%q validJSON=%v", res.Packages, res.Summary, json.Valid(res.SBOM))
		}
		var doc map[string]any
		if err := json.Unmarshal(res.SBOM, &doc); err != nil {
			t.Fatalf("re-unmarshal failed: %v", err)
		}
		if doc["bomFormat"] != "CycloneDX" {
			t.Fatalf("bomFormat = %v", doc["bomFormat"])
		}
	})
}
