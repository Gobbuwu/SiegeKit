package testpath

import "testing"

func TestIsTest(t *testing.T) {
	for rel, want := range map[string]bool{
		// Porchlet's pgTAP probe (SK-4) and Supabase's own layout.
		"supabase/tests/database/000_baseline.test.sql": true,
		"supabase/tests/x.sql":                          true,
		"db/checks.test.sql":                            true,
		"supabase/migrations/001_init.sql":              false,
		"supabase/seed.sql":                             false,
		// The folders and names weak-passwords and the route reader used.
		"test/a.yml": true, "Tests/a.yml": true, "pkg/testdata/a.go": true, "fixtures/u.json": true,
		"src/__tests__/a.js": true, "spec/models/user_spec.rb": true, "e2e/fixtures.ts": true,
		"e2e-tests/cypress/x.js": true, "App.Tests/Config.cs": true, "AppIntegrationTests/a.cs": true,
		"src/a.test.ts": true, "src/a.spec.jsx": true, "src/a.test.mjs": true, "src/a.spec.cts": true,
		"a_test.go": true, "a_test.py": true, "test_a.py": true, "UserTest.java": true, "UserTests.cs": true,
		// Not tests.
		"src/latest.ts": false, "src/contest/a.go": false, "src/testing.go": false, "attest.py": false,
		"spectrum/a.js": false, "src/a.testing.js": false, "e2e-tests/run.go": false, "README.md": false,
	} {
		if got := IsTest(rel); got != want {
			t.Errorf("IsTest(%q) = %v, want %v", rel, got, want)
		}
	}
}

func TestIsExample(t *testing.T) {
	for rel, want := range map[string]bool{
		"example/main.go":                   true,
		"examples/auth/app.py":              true,
		"_examples/rest/main.go":            true,
		"pkg/Examples/demo.ts":              true,
		"_archived/explorer/explorer.go":    false,
		"src/example_service.go":            false,
		"cmd/siegekit/main.go":              false,
		"src/examples_helper/middleware.go": false,
	} {
		if got := IsExample(rel); got != want {
			t.Errorf("IsExample(%q) = %v, want %v", rel, got, want)
		}
	}
}

func TestIsDocOrTemplate(t *testing.T) {
	for rel, want := range map[string]bool{
		"docs/guide.py":          true,
		"doc/setup.sh":           true,
		"guides/quickstart.js":   true,
		"README.md":              true,
		"SECURITY.rst":           true,
		"notes.adoc":             true,
		"notes.txt":              true,
		".env.example":           true,
		"sub/.env.local.example": true,
		"config.yaml.sample":     true,
		"app.conf.template":      true,
		"settings.py.dist":       true,
		"src/app.py":             false,
		"attest/verify.go":       false,
		"latest/handler.go":      false,
		".env.production":        false,
		"docker/docker.go":       false,
		"template/main.go":       false,
	} {
		if got := IsDocOrTemplate(rel); got != want {
			t.Errorf("IsDocOrTemplate(%q) = %v, want %v", rel, got, want)
		}
	}
}
