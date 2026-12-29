package checks

import (
	"context"
	"errors"
	"path"
	"slices"
	"strings"
	"testing"
)

func TestIsEnvFile(t *testing.T) {
	for name, want := range map[string]bool{
		".env": true, ".env.local": true, ".env.production": true, ".env.EXAMPLE": false,
		".env.example": false, ".env.sample": false, ".env.template": false, ".env.dist": false,
		".env.local.example": false, ".env.production.sample": false, ".env.test.template": false, ".env.staging.dist": false,
		"env": false, ".envrc": false, "x.env": false, ".env.": false,
	} {
		if IsEnvFile(name) != want {
			t.Errorf("IsEnvFile(%q) = %v", name, !want)
		}
	}
}

func TestDotenv(t *testing.T) {
	type result struct{ rule, uri string }
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  []result
	}{
		{"ignored", map[string]string{".git/HEAD": "", ".gitignore": "node_modules\n.env\n", ".env": "A=1"}, nil},
		{"ignored by glob", map[string]string{".git/HEAD": "", ".gitignore": ".env*\n", ".env.local": "A=1", "app/.env": "B"}, nil},
		{"ignored by info/exclude", map[string]string{".git/HEAD": "", ".git/info/exclude": "/.env\n", ".env": "A=1"}, nil},
		{"anchored pattern does not cover subfolders", map[string]string{".git/HEAD": "", ".gitignore": "/.env\n", "api/.env": "A"},
			[]result{{"env-file-not-ignored", "api/.env"}}},
		{"nested .gitignore", map[string]string{".git/HEAD": "", ".gitignore": "/.env\n", "api/.gitignore": ".env\n", "api/.env": "A", ".env": "B"}, nil},
		{"ignored directory", map[string]string{".git/HEAD": "", ".gitignore": "secrets/\n", "secrets/.env": "A"}, nil},
		{"negated", map[string]string{".git/HEAD": "", ".gitignore": ".env*\n!.env.local\n", ".env.local": "A"},
			[]result{{"env-file-not-ignored", ".env.local"}}},
		{"not ignored", map[string]string{".git/HEAD": "", ".gitignore": "dist\n", ".env": "A", ".env.example": "A="},
			[]result{{"env-file-not-ignored", ".env"}}},
		{"multi-dot template ignored", map[string]string{".git/HEAD": "", ".gitignore": "dist\n", ".env.local.example": "A="},
			[]result{{"gitignore-missing-env", ".gitignore"}}},
		{"test env fixture ignored", map[string]string{".git/HEAD": "", ".gitignore": "dist\n", "tests/test_apps/.env": "A=1", "setup.py": "name='lib'"}, nil},
		{"python library optional dotenv in pyproject emits nothing", map[string]string{".git/HEAD": "", ".gitignore": "dist\n", "pyproject.toml": "[project.optional-dependencies]\ndotenv = [\"python-dotenv\"]\n"}, nil},
		{"pure library repo emits nothing", map[string]string{".git/HEAD": "", ".gitignore": "# empty\n", "go.mod": "module example.com/lib\n", "lib.go": "package lib\n"}, nil},
		{"dotenv dependency triggers gitignore-missing-env", map[string]string{".git/HEAD": "", "go.mod": "module example.com/app\nrequire github.com/joho/godotenv v1.5.1\n"},
			[]result{{"gitignore-missing-env", ".gitignore"}}},
		{"no env file, no rule", map[string]string{".git/HEAD": "", ".gitignore": "dist\n", ".env.example": "A="},
			[]result{{"gitignore-missing-env", ".gitignore"}}},
		{"no .gitignore on app", map[string]string{".git/HEAD": "", "Dockerfile": "FROM scratch\n", "main.go": ""},
			[]result{{"gitignore-missing-env", ".gitignore"}}},
		{"comment is not a rule on app", map[string]string{".git/HEAD": "", ".gitignore": "# .env\n", "package.json": "{}"},
			[]result{{"gitignore-missing-env", ".gitignore"}}},
		{"CRLF and **/", map[string]string{".git/HEAD": "", ".gitignore": "**/.env\r\n", "a/b/.env": "A", ".env": "B"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs, err := runDotenv(context.Background(), tree(t, tc.files), nil)
			if err != nil {
				t.Fatal(err)
			}
			var got []result
			for _, f := range fs {
				got = append(got, result{f.RuleID, f.Location.URI})
				if f.Fingerprint == "" || len(f.Sources) != 1 || f.Sources[0].Plugin != dotenvID {
					t.Errorf("incomplete finding %+v", f)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// A folder that is not a git repository has nothing to commit by mistake:
// the check is skipped, not reported as ran with nothing found (ADR 0067).
func TestDotenvNotAGitRepository(t *testing.T) {
	_, err := runDotenv(context.Background(), tree(t, map[string]string{".env": "A=1"}), nil)
	var na NotApplicable
	if !errors.As(err, &na) || !strings.Contains(na.Reason, "not a git repository") {
		t.Fatalf("got %v", err)
	}
}

// FuzzDotenv feeds hostile .gitignore contents and paths to the matcher
// (ADR 0015: every built-in check has a fuzz target in CI).
func FuzzDotenv(f *testing.F) {
	f.Add("*.env\n!.env.example\n/build/\n**/secret\n\\#x\n", "a/b/.env.local")
	f.Add("[\n**\n!\n/\n", ".env")
	f.Fuzz(func(t *testing.T, gitignore, rel string) {
		IsEnvFile(path.Base(rel))
		var rules []ignoreRule
		for _, line := range strings.Split(gitignore, "\n") {
			if r, ok := parseIgnore(line); ok {
				rules = append(rules, r)
			}
		}
		g := &ignores{root: t.TempDir(), cache: map[string][]ignoreRule{}}
		parts := strings.Split(rel, "/")
		if len(parts) > 40 {
			return // the walk stops at 40 levels
		}
		for i := range parts {
			g.cache[strings.Join(parts[:i], "/")] = rules
		}
		g.ignored(rel)
	})
}

// git negates a class with "[!...]" (as with "[^...]"); path.Match reads
// "!" as a plain character. Expected answers from git 2.43 check-ignore.
func TestIgnoreNegatedClass(t *testing.T) {
	for _, c := range []struct {
		pattern string
		ignored map[string]bool
	}{
		{"[!a].log", map[string]bool{"a.log": false, "b.log": true, "!.log": true}},
		{"[^a].log", map[string]bool{"a.log": false, "b.log": true}},
		{`\[!a].log`, map[string]bool{"[!a].log": true, "b.log": false}},
		{".env[!.]*", map[string]bool{".envx": true, ".env.local": false}},
		// "]" first in a class is a member, so the second class is negated too.
		{"[!]a][!b].log", map[string]bool{"xc.log": true, "]c.log": false, "xb.log": false, "ac.log": false, "!c.log": true}},
		// "-" first or last in a class is a member.
		{"[-_]x.log", map[string]bool{"-x.log": true, "_x.log": true, "ax.log": false}},
		{"[a-]y.log", map[string]bool{"-y.log": true, "ay.log": true, "by.log": false}},
	} {
		r, ok := parseIgnore(c.pattern)
		if !ok {
			t.Fatalf("%q not parsed", c.pattern)
		}
		g := &ignores{root: t.TempDir(), cache: map[string][]ignoreRule{"": {r}}}
		for name, want := range c.ignored {
			if got := g.ignored(name); got != want {
				t.Errorf("%q on %q: %v, want %v", c.pattern, name, got, want)
			}
		}
	}
}
