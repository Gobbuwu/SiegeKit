package opengrep

import (
	"bytes"
	"errors"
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
	// js-command-injection must exclude LLM05 sinks so findings.Dedupe does not
	// swallow siegekit.llm05-exec-output, and must not keep unused $CMD patterns.
	cmdIdx := strings.Index(text, "id: siegekit.js-command-injection")
	domIdx := strings.Index(text, "id: siegekit.js-dom-xss")
	cmdBlock := text[cmdIdx:domIdx]
	for _, want := range []string{"pattern-not: $CP.exec($LLM.output_text, ...)", "pattern-not: $CP.exec($LLM.choices[0].message.content, ...)"} {
		if !strings.Contains(cmdBlock, want) {
			t.Errorf("js-command-injection missing %q", want)
		}
	}
	if strings.Contains(cmdBlock, "$CMD") {
		t.Error("js-command-injection contains unused $CMD pattern")
	}
	// llm05-exec-output must constrain $CP so RegExp.exec(response.output_text) is not flagged.
	llmExecIdx := strings.Index(text, "id: siegekit.llm05-exec-output")
	llmSQLIdx := strings.Index(text, "id: siegekit.llm05-sql-output")
	llmExecBlock := text[llmExecIdx:llmSQLIdx]
	if !strings.Contains(llmExecBlock, "regex: ^(child_process|cp|childProcess|proc)$") {
		t.Error("llm05-exec-output missing $CP metavariable-regex constraint")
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

func TestWriteInputDirErrors(t *testing.T) {
	if _, err := WriteInputDir(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("WriteInputDir on missing parent succeeded, want error")
	}
	oldChmod := chmod
	t.Cleanup(func() { chmod = oldChmod })

	wantErr := errors.New("chmod denied")
	chmod = func(string, os.FileMode) error { return wantErr }
	if _, err := WriteInputDir(t.TempDir()); !errors.Is(err, wantErr) {
		t.Fatalf("first chmod error = %v, want %v", err, wantErr)
	}

	calls := 0
	chmod = func(name string, mode os.FileMode) error {
		calls++
		if calls == 2 {
			return wantErr
		}
		return oldChmod(name, mode)
	}
	if _, err := WriteInputDir(t.TempDir()); !errors.Is(err, wantErr) {
		t.Fatalf("second chmod error = %v, want %v", err, wantErr)
	}
}
