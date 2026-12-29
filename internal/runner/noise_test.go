package runner

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
)

func TestFilterRepoStaticNoise_SAST(t *testing.T) {
	for _, pluginID := range []string{"bandit", "gosec", "opengrep", "opengrep-community"} {
		t.Run(pluginID, func(t *testing.T) {
			m := &manifest.Manifest{ID: pluginID, Family: "sast"}
			in := []findings.Finding{
				{RuleID: "R1", Location: findings.Location{URI: "src/app.py", StartLine: 10}},
				{RuleID: "R2", Location: findings.Location{URI: "tests/test_app.py", StartLine: 20}},
				{RuleID: "R3", Location: findings.Location{URI: "src/__tests__/helper.js", StartLine: 5}},
				{RuleID: "R4", Location: findings.Location{URI: "_examples/rest/main.go", StartLine: 12}},
			}
			var suppressed int
			got, note, err := filterRepoStaticNoise(m, t.TempDir(), in, &suppressed)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if suppressed != 0 {
				t.Fatalf("suppressed = %d, want 0", suppressed)
			}
			if len(got) != 1 || got[0].RuleID != "R1" {
				t.Fatalf("got %+v, want only R1", got)
			}
			wantNote := "3 finding(s) not reported: 2 in tests, 1 in examples"
			if note != wantNote {
				t.Fatalf("note = %q, want %q", note, wantNote)
			}
		})
	}
}

func TestFilterRepoStaticNoise_BanditLowSignalRules(t *testing.T) {
	m := &manifest.Manifest{ID: "bandit", Family: "sast"}
	in := []findings.Finding{
		{RuleID: "B101", Location: findings.Location{URI: "src/app.py", StartLine: 1}},
		{RuleID: "B105", Location: findings.Location{URI: "src/tok.py", StartLine: 2}},
		{RuleID: "B110", Location: findings.Location{URI: "src/compat.py", StartLine: 3}},
		{RuleID: "B403", Location: findings.Location{URI: "src/cache.py", StartLine: 4}},
		{RuleID: "B404", Location: findings.Location{URI: "src/term.py", StartLine: 5}},
		{RuleID: "B603", Location: findings.Location{URI: "src/proc.py", StartLine: 6}},
		{RuleID: "B101", Location: findings.Location{URI: "tests/test_app.py", StartLine: 7}},
		{RuleID: "B602", Location: findings.Location{URI: "src/app.py", StartLine: 10}},
		{RuleID: "B301", Location: findings.Location{URI: "src/cache.py", StartLine: 11}},
		{RuleID: "B201", Location: findings.Location{URI: "src/server.py", StartLine: 12}},
		{RuleID: "B104", Location: findings.Location{URI: "src/server.py", StartLine: 13}},
		{RuleID: "B307", Location: findings.Location{URI: "src/cli.py", StartLine: 14}},
		{RuleID: "B324", Location: findings.Location{URI: "src/auth.py", StartLine: 15}},
	}
	var suppressed int
	got, note, err := filterRepoStaticNoise(m, t.TempDir(), in, &suppressed)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if suppressed != 0 {
		t.Fatalf("suppressed = %d, want 0", suppressed)
	}
	var kept []string
	for _, f := range got {
		kept = append(kept, f.RuleID)
	}
	wantKept := []string{"B105", "B602", "B301", "B201", "B104", "B307", "B324"}
	if !slices.Equal(kept, wantKept) {
		t.Fatalf("kept = %v, want %v", kept, wantKept)
	}
	wantNote := "6 finding(s) not reported: 1 in tests, 5 low-signal lint rules"
	if note != wantNote {
		t.Fatalf("note = %q, want %q", note, wantNote)
	}
}

func TestFilterRepoStaticNoise_GosecNolint(t *testing.T) {
	dir := t.TempDir()
	goFile := filepath.Join(dir, "pkg", "hash.go")
	if err := os.MkdirAll(filepath.Dir(goFile), 0o755); err != nil {
		t.Fatal(err)
	}
	src := strings.Join([]string{
		"package pkg",
		"func a() {",
		"\tuseMD5() //nolint:gosec",
		"\tuseMD5() // nolint:govet,gosec // legacy",
		"\tuseMD5() //nolint:G401",
		"\tuseMD5() //nolint",
		"\t// nolint -- intentional compatibility hash",
		"\tuseMD5()",
		"\tuseMD5() //nolint:errcheck",
		"\t//nolint:govet",
		"\tuseMD5()",
		"\t//nolint:gosec",
		"\totherCall()",
		"\tuseMD5()",
		"}",
	}, "\n") + "\n"
	if err := os.WriteFile(goFile, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	testGoFile := filepath.Join(dir, "pkg", "hash_test.go")
	if err := os.WriteFile(testGoFile, []byte("package pkg\nfunc b() {\n\tuseMD5() //nolint:gosec\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	m := &manifest.Manifest{ID: "gosec", Family: "sast"}
	in := []findings.Finding{
		{RuleID: "G401", Location: findings.Location{URI: "pkg/hash.go", StartLine: 3}},      // nolint:gosec -> suppressed
		{RuleID: "G401", Location: findings.Location{URI: "pkg/hash.go", StartLine: 4}},      // nolint:govet,gosec -> suppressed
		{RuleID: "G401", Location: findings.Location{URI: "pkg/hash.go", StartLine: 5}},      // nolint:G401 -> suppressed
		{RuleID: "G401", Location: findings.Location{URI: "pkg/hash.go", StartLine: 6}},      // bare nolint -> suppressed
		{RuleID: "G401", Location: findings.Location{URI: "pkg/hash.go", StartLine: 8}},      // preceding nolint -> suppressed
		{RuleID: "G401", Location: findings.Location{URI: "pkg/hash.go", StartLine: 9}},      // errcheck only -> kept
		{RuleID: "G401", Location: findings.Location{URI: "pkg/hash.go", StartLine: 11}},     // govet only -> kept
		{RuleID: "G401", Location: findings.Location{URI: "pkg/hash.go", StartLine: 14}},     // non-contiguous nolint -> kept
		{RuleID: "G401", Location: findings.Location{URI: "pkg/hash_test.go", StartLine: 3}}, // test + nolint:gosec -> suppressed only, not double-counted
	}
	var suppressed int
	got, note, err := filterRepoStaticNoise(m, dir, in, &suppressed)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if suppressed != 6 {
		t.Fatalf("suppressed = %d, want 6", suppressed)
	}
	if note != "" {
		t.Fatalf("note = %q, want empty (nolint uses Suppressed counter)", note)
	}
	var lines []int
	for _, f := range got {
		lines = append(lines, f.Location.StartLine)
	}
	if !slices.Equal(lines, []int{9, 11, 14}) {
		t.Fatalf("kept lines = %v, want [9 11 14]", lines)
	}
}

func TestFilterRepoStaticNoise_GitleaksAndUUIDs(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"dataconnect/seed.gql": `posterUrl: "https://firebasestorage.googleapis.com/v0/b/app/o/img.png?alt=media&token=123e4567-e89b-12d3-a456-426614174000"` + "\n",
		"config/fido.ts":       `  aaguid: "08987058-cadc-4b81-b6e1-30de50dcbe96",` + "\n",
		"config/mixed.ts":      `  apiKey: "123e4567-e89b-12d3-a456-426614174000", secret: "xK9mP2vL8nQ4rT7wY1zC5bN3mJ6hG0fD"` + "\n",
		"config/prod.ts":       `  tokenUrl: "https://api.example.test/v1?token=xK9mP2vL8nQ4rT7wY1zC5bN3mJ6hG0fD"` + "\n",
		"config/eth.ts":        `  const tokenAddr = '0x36435796Ca9be2bf150CE0dECc2D8Fab5C4d6E13'` + "\n",
		"config/eth_priv.ts":   `  const privKey = '0x11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff'` + "\n",
		"config/bearer.ts":     `  headers: { id: "123e4567-e89b-12d3-a456-426614174000", Authorization: "Bearer xK9mP2vL8nQ4rT7wY1zC5bN3mJ6hG0fD" }` + "\n",
		"config/access_tok.ts": `  callback: "https://api.example.test/cb?state=123e4567-e89b-12d3-a456-426614174000&access_token=xK9mP2vL8nQ4rT7wY1zC5bN3mJ6hG0fD"` + "\n",
		"config/userinfo.ts":   `  endpoint: "https://svc:xK9mP2vL8nQ4rT7wY1zC5bN3mJ6hG0fD@api.example.test/items/123e4567-e89b-12d3-a456-426614174000"` + "\n",
		"config/binary.bin":    "aaguid=\"08987058-cadc-4b81-b6e1-30de50dcbe96\"\x00extra\n",
		"config/oversized.ts":  strings.Repeat(" ", (1<<20)+64) + "\naaguid=\"08987058-cadc-4b81-b6e1-30de50dcbe96\"\n",
	}
	for rel, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	for _, pluginID := range []string{"gitleaks", "gitleaks-history"} {
		t.Run(pluginID, func(t *testing.T) {
			m := &manifest.Manifest{ID: pluginID, Family: "secrets"}
			in := []findings.Finding{
				// Unprefixed rules in tests/docs/examples -> filtered.
				{RuleID: "generic-api-key", Location: findings.Location{URI: "tests/fixture.js", StartLine: 1}},
				{RuleID: "private-key", Location: findings.Location{URI: "test/cert.pem", StartLine: 1}},
				{RuleID: "curl-auth-header", Location: findings.Location{URI: "docs/usage.md", StartLine: 4}},
				{RuleID: "env-file-committed", Location: findings.Location{URI: ".env.local.example", StartLine: 1}},
				{RuleID: "jwt", Location: findings.Location{URI: "examples/sample.py", StartLine: 2}},
				// Provider-prefixed rules in tests/docs -> ALWAYS KEPT.
				{RuleID: "github-pat", Severity: findings.High, Location: findings.Location{URI: "tests/auth_test.py", StartLine: 3}},
				{RuleID: "siegekit-supabase-secret-key", Severity: findings.High, Location: findings.Location{URI: "README.md", StartLine: 9}},
				{RuleID: "aws-access-token", Severity: findings.High, Location: findings.Location{URI: "examples/deploy.sh", StartLine: 5}},
				// Production UUIDs and public 20-byte addresses -> filtered; 64-hex keys -> KEPT.
				{RuleID: "generic-api-key", Location: findings.Location{URI: "dataconnect/seed.gql", StartLine: 1}},
				{RuleID: "generic-api-key", Location: findings.Location{URI: "config/fido.ts", StartLine: 1}},
				{RuleID: "generic-api-key", Location: findings.Location{URI: "config/eth.ts", StartLine: 1}},
				// Production lines sharing a UUID with a real secret or holding a 64-hex key -> KEPT.
				{RuleID: "generic-api-key", Location: findings.Location{URI: "config/eth_priv.ts", StartLine: 1}},
				{RuleID: "generic-api-key", Location: findings.Location{URI: "config/mixed.ts", StartLine: 1}},
				{RuleID: "generic-api-key", Location: findings.Location{URI: "config/prod.ts", StartLine: 1}},
				{RuleID: "generic-api-key", Location: findings.Location{URI: "config/bearer.ts", StartLine: 1}},
				{RuleID: "generic-api-key", Location: findings.Location{URI: "config/access_tok.ts", StartLine: 1}},
				{RuleID: "generic-api-key", Location: findings.Location{URI: "config/userinfo.ts", StartLine: 1}},
				// T7 boundary paths (binary, >1MiB, traversal, degenerate URIs, missing file) -> KEPT conservatively.
				{RuleID: "generic-api-key", Location: findings.Location{URI: "config/binary.bin", StartLine: 1}},
				{RuleID: "generic-api-key", Location: findings.Location{URI: "config/oversized.ts", StartLine: 2}},
				{RuleID: "generic-api-key", Location: findings.Location{URI: "../escape.ts", StartLine: 1}},
				{RuleID: "generic-api-key", Location: findings.Location{URI: ".", StartLine: 1}},
				{RuleID: "generic-api-key", Location: findings.Location{URI: "", StartLine: 1}},
				{RuleID: "generic-api-key", Location: findings.Location{URI: "/", StartLine: 1}},
				{RuleID: "generic-api-key", Location: findings.Location{URI: "deleted/secret.ts", StartLine: 4}},
			}
			var suppressed int
			got, note, err := filterRepoStaticNoise(m, dir, in, &suppressed)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if suppressed != 0 {
				t.Fatalf("suppressed = %d, want 0", suppressed)
			}
			var kept []string
			for _, f := range got {
				kept = append(kept, f.RuleID+"@"+f.Location.URI)
			}
			wantKept := []string{
				"github-pat@tests/auth_test.py",
				"siegekit-supabase-secret-key@README.md",
				"aws-access-token@examples/deploy.sh",
				"generic-api-key@config/eth_priv.ts",
				"generic-api-key@config/mixed.ts",
				"generic-api-key@config/prod.ts",
				"generic-api-key@config/bearer.ts",
				"generic-api-key@config/access_tok.ts",
				"generic-api-key@config/userinfo.ts",
				"generic-api-key@config/binary.bin",
				"generic-api-key@config/oversized.ts",
				"generic-api-key@../escape.ts",
				"generic-api-key@.",
				"generic-api-key@",
				"generic-api-key@/",
				"generic-api-key@deleted/secret.ts",
			}
			if !slices.Equal(kept, wantKept) {
				t.Fatalf("kept = %v, want %v", kept, wantKept)
			}
			wantNote := "8 finding(s) not reported: 2 in tests, 2 in docs or templates, 1 in examples, 3 UUID or public-address values"
			if note != wantNote {
				t.Fatalf("note = %q, want %q", note, wantNote)
			}

			// OCI image scan mode passes empty targetDir -> zero filtering!
			var imgSuppressed int
			imgGot, imgNote, err := filterRepoStaticNoise(m, "", in, &imgSuppressed)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(imgGot) != len(in) || imgNote != "" {
				t.Fatalf("empty targetDir must not filter image scans: len=%d note=%q", len(imgGot), imgNote)
			}
		})
	}
}

func TestFilterRepoStaticNoise_GitleaksSymlinkEscape(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "escape.ts"), []byte("aaguid: \"08987058-cadc-4b81-b6e1-30de50dcbe96\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Symlink(filepath.Join(outside, "escape.ts"), filepath.Join(dir, "escape_link.ts")); err != nil {
		t.Skipf("symlink creation unsupported on host: %v", err)
	}
	m := &manifest.Manifest{ID: "gitleaks", Family: "secrets"}
	in := []findings.Finding{{RuleID: "generic-api-key", Location: findings.Location{URI: "escape_link.ts", StartLine: 1}}}
	var suppressed int
	got, note, err := filterRepoStaticNoise(m, dir, in, &suppressed)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 || note != "" || suppressed != 0 {
		t.Fatalf("symlink escaping targetDir must stay kept conservatively: len=%d note=%q suppressed=%d", len(got), note, suppressed)
	}
}

func TestFilterRepoStaticNoise_OpenRootError(t *testing.T) {
	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	for _, pluginID := range []string{"gosec", "gitleaks"} {
		m := &manifest.Manifest{ID: pluginID}
		in := []findings.Finding{{RuleID: "R1", Location: findings.Location{URI: "a.go", StartLine: 1}}}
		var suppressed int
		if _, _, err := filterRepoStaticNoise(m, missingDir, in, &suppressed); err == nil {
			t.Fatalf("%s: expected error when targetDir does not exist", pluginID)
		}
	}
}
