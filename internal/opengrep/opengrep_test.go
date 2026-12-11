package opengrep

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestRulesFormat(t *testing.T) {
	if len(Rules) == 0 {
		t.Fatal("embedded rules.yaml is empty")
	}
	if !utf8.Valid(Rules) {
		t.Fatal("rules.yaml must be valid UTF-8")
	}
	if bytes.Contains(Rules, []byte("\r\n")) {
		t.Fatal("rules.yaml must use LF line endings")
	}
	text := string(Rules)
	for _, want := range []string{
		"SPDX-License-Identifier: Apache-2.0",
		"siegekit.js-dynamic-code-exec",
		"siegekit.js-command-injection",
		"siegekit.js-dom-xss",
		"siegekit.js-sql-injection",
		"siegekit.js-jwt-decode-no-verify",
		"siegekit.js-path-traversal",
		"siegekit.llm05-eval-output",
		"siegekit.llm05-exec-output",
		"siegekit.llm05-sql-output",
		"siegekit.llm05-html-output",
		"shortDescription:",
		"CWE-78",
		"CWE-79",
		"CWE-89",
		"CWE-95",
		"CWE-347",
		"CWE-22",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("rules.yaml missing %q", want)
		}
	}
}

func TestWriteInputDir(t *testing.T) {
	work := t.TempDir()
	dir, err := WriteInputDir(work)
	if err != nil {
		t.Fatalf("WriteInputDir: %v", err)
	}
	if filepath.Dir(dir) != work {
		t.Fatalf("dir %q not under %q", dir, work)
	}
	p := filepath.Join(dir, RulesFile)
	got, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	if !bytes.Equal(got, Rules) {
		t.Fatal("written rules differ from embedded Rules")
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o755 {
			t.Fatalf("dir mode = %v, err = %v", st, err)
		}
		if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o644 {
			t.Fatalf("file mode = %v, err = %v", st, err)
		}
	}
}
