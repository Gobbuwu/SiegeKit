package checkov

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

func TestReadParsingErrors(t *testing.T) {
	t.Run("summary only empty repo", func(t *testing.T) {
		doc := `{"passed":0,"failed":0,"skipped":0,"parsing_errors":0,"resource_count":0,"checkov_version":"3.4.5"}`
		got, err := ReadParsingErrors(strings.NewReader(doc), "/target")
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 0 {
			t.Fatalf("got %q, want empty", got)
		}
	})
	t.Run("single framework object", func(t *testing.T) {
		doc := `{"check_type":"terraform","results":{"failed_checks":[],"parsing_errors":["/target/infra/broken.tf","/target/infra/broken.tf","./bad.tf"]},"summary":{"parsing_errors":2}}`
		got, err := ReadParsingErrors(strings.NewReader(doc), "/target")
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"infra/broken.tf", "bad.tf"}
		if !slices.Equal(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	})
	t.Run("multiple frameworks array", func(t *testing.T) {
		doc := `[
			{"check_type":"terraform","results":{"parsing_errors":["/target/a.tf"]}},
			{"check_type":"dockerfile","results":{"parsing_errors":["/target/Dockerfile","/target/a.tf"]}},
			{"check_type":"kubernetes","results":{"parsing_errors":[]}}
		]`
		got, err := ReadParsingErrors(strings.NewReader(doc), "/target")
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"a.tf", "Dockerfile"}
		if !slices.Equal(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	})
	t.Run("rejects malformed", func(t *testing.T) {
		for name, doc := range map[string]string{
			"empty":     "",
			"not json":  "{",
			"number":    "42",
			"string":    `"ok"`,
			"null":      "null",
			"trailing":  `{"parsing_errors":0} {}`,
			"empty obj": `{}`,
		} {
			if _, err := ReadParsingErrors(strings.NewReader(doc), "/target"); err == nil {
				t.Errorf("%s: expected error", name)
			}
		}
	})
}

func FuzzCheckovJSON(f *testing.F) {
	f.Add([]byte(`{"passed":0,"failed":0,"skipped":0,"parsing_errors":0}`))
	f.Add([]byte(`{"check_type":"terraform","results":{"parsing_errors":["/target/bad.tf"]}}`))
	f.Add([]byte(`[{"check_type":"terraform","results":{"parsing_errors":["/target/a.tf"]}}]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		paths, err := ReadParsingErrors(bytes.NewReader(b), "/target")
		if err != nil {
			return
		}
		if len(paths) > MaxPaths {
			t.Fatalf("too many paths: %d", len(paths))
		}
		for _, p := range paths {
			if p == "" {
				t.Fatal("empty path returned")
			}
		}
	})
}
