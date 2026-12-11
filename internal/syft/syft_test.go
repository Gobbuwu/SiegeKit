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
		"not JSON":          `{`,
		"non-object":        `[]`,
		"null":              `null`,
		"wrong bomFormat":   `{"bomFormat":"SPDX","specVersion":"2.3"}`,
		"missing bomFormat": `{"specVersion":"1.6"}`,
		"bad specVersion":   `{"bomFormat":"CycloneDX","specVersion":"1.6;rm -rf"}`,
		"missing spec":      `{"bomFormat":"CycloneDX"}`,
		"too large":         `{"bomFormat":"CycloneDX","specVersion":"1.6"}` + strings.Repeat(" ", MaxSize),
		"trailing value":    `{"bomFormat":"CycloneDX","specVersion":"1.6"} {}`,
		"deeply nested":     `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[` + deep + `]}`,
	} {
		if _, err := Parse(strings.NewReader(doc), Options{MountPath: "/target"}); err == nil {
			t.Errorf("%s: accepted", name)
		}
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
