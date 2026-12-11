package checks

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestDetectLanguages(t *testing.T) {
	dir := t.TempDir()
	for _, rel := range []string{
		"main.go",
		"sub/app.py",
		"sub/script.pyw",
		"web/index.tsx",
		"web/util.mjs",
		"android/MainActivity.java",
		"android/Helper.kt",
		"ios/App.swift",
		"ios/Bridge.m",
		"cli/lib.rs",
		"scripts/deploy.sh",
		"README.md",
		"Dockerfile",
		// Dependency and VCS dirs must be ignored (checks.SkipDir).
		"node_modules/pkg/ignored.rb",
		"vendor/dep/ignored.php",
		".git/hooks/ignored.cs",
		".venv/lib/ignored.cpp",
		"__pycache__/ignored.c",
	} {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := DetectLanguages(context.Background(), dir)
	if err != nil {
		t.Fatalf("DetectLanguages: %v", err)
	}
	want := []string{"Go", "Java", "JavaScript", "Kotlin", "Objective-C", "Python", "Rust", "Shell", "Swift", "TypeScript"}
	if !slices.Equal(got, want) {
		t.Fatalf("DetectLanguages = %v, want %v", got, want)
	}

	// Config-only directory returns empty slice.
	empty := t.TempDir()
	if err := os.WriteFile(filepath.Join(empty, "Dockerfile"), []byte("FROM scratch\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err = DetectLanguages(context.Background(), empty)
	if err != nil || len(got) != 0 {
		t.Fatalf("empty dir: got %v, err %v", got, err)
	}
}
