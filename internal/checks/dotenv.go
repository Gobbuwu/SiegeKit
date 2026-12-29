package checks

import (
	"bytes"
	"context"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/testpath"
)

// dotenv warns when environment files (.env) are not excluded from git, so
// the next "git add ." would commit them. Files already committed are found
// by the gitleaks-history plugin. It only runs on git repositories.
const dotenvID = "dotenv-gitignore"

var dotenv = Check{
	ID:      dotenvID,
	Name:    "Environment files left out of git",
	Family:  "secrets",
	Targets: []string{"repo"},
	Run:     noResult(runDotenv),
}

// envTemplates are committed on purpose and hold no real values.
var envTemplates = map[string]bool{"example": true, "sample": true, "template": true, "dist": true}

// appMarkerFiles signal an application, service, or infrastructure repo where
// creating a .env file is realistic (ADR 0121); pure libraries lack these.
var appMarkerFiles = map[string]bool{
	"Dockerfile":          true,
	"Containerfile":       true,
	"docker-compose.yml":  true,
	"docker-compose.yaml": true,
	"compose.yml":         true,
	"compose.yaml":        true,
	"package.json":        true,
	"composer.json":       true,
	"Gemfile":             true,
	"Procfile":            true,
	"vercel.json":         true,
	"netlify.toml":        true,
	"fly.toml":            true,
	"serverless.yml":      true,
	"serverless.yaml":     true,
	"database.rules.json": true,
}

// IsEnvFile reports whether base is an environment file (.env or .env.*)
// that is not a template such as .env.example or .env.local.example.
func IsEnvFile(base string) bool {
	if base == ".env" {
		return true
	}
	rest, ok := strings.CutPrefix(base, ".env.")
	if !ok || rest == "" {
		return false
	}
	if idx := strings.LastIndexByte(rest, '.'); idx >= 0 {
		rest = rest[idx+1:]
	}
	return !envTemplates[strings.ToLower(rest)]
}

func isAppOrEnvMarker(p, rel string) bool {
	if testpath.IsTest(rel) {
		return false
	}
	base := path.Base(rel)
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		return true
	}
	if appMarkerFiles[base] || strings.HasSuffix(base, ".tf") || strings.HasSuffix(base, ".rules") || isSupabasePath(rel) {
		return true
	}
	isReqTxt := strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt")
	if base == "go.mod" || isReqTxt {
		if data, err := readFile(p); err == nil && data != nil {
			return bytes.Contains(bytes.ToLower(data), []byte("dotenv"))
		}
	}
	return false
}

func runDotenv(ctx context.Context, root string, g *gaps) ([]findings.Finding, error) {
	if st, err := os.Lstat(filepath.Join(root, ".git")); err != nil || !st.IsDir() {
		return nil, NotApplicable{"not a git repository (no .git directory at the top level), so nothing can be committed by mistake"}
	}
	var envFiles []string
	hasEnvUsage := false
	err := walkTree(ctx, root, g, func(p, rel string) error {
		if !testpath.IsTest(rel) && IsEnvFile(path.Base(rel)) {
			envFiles = append(envFiles, rel)
		}
		if !hasEnvUsage && isAppOrEnvMarker(p, rel) {
			hasEnvUsage = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	ig := &ignores{root: root, cache: map[string][]ignoreRule{}, g: g}
	var out []findings.Finding
	for _, rel := range envFiles {
		if ig.ignored(rel) {
			continue
		}
		out = append(out, findings.Finding{
			Verdict:  findings.Confirmed,
			RuleID:   "env-file-not-ignored",
			Title:    "Environment file is not excluded by .gitignore",
			Message:  rel + " is not listed in .gitignore, so \"git add .\" would commit it and any secrets in it. Add .env (or .env*) to .gitignore and keep only a template such as .env.example in git.",
			Severity: findings.Medium,
			CWEs:     []string{"CWE-538"},
			Location: findings.Location{URI: rel},
			Family:   "secrets",
		})
	}
	if len(envFiles) == 0 && hasEnvUsage && !ig.ignored(".env") {
		out = append(out, findings.Finding{
			Verdict:  findings.Confirmed,
			RuleID:   "gitignore-missing-env",
			Title:    ".gitignore does not exclude .env",
			Message:  "The repository's .gitignore does not exclude .env. If you or a tool create one, \"git add .\" would commit it. Add .env (or .env*) to .gitignore.",
			Severity: findings.Low,
			CWEs:     []string{"CWE-538"},
			Location: findings.Location{URI: ".gitignore"},
			Family:   "secrets",
		})
	}
	for i := range out {
		out[i].Sources = []findings.Source{{Plugin: dotenvID, RuleID: out[i].RuleID}}
		out[i].ComputeFingerprint()
	}
	return out, nil
}

// ignoreRule is one .gitignore line.
type ignoreRule struct {
	pattern  string
	negate   bool
	dirOnly  bool
	anchored bool
}

// ignores answers whether a path is ignored by the .gitignore files on its
// way from the root, plus .git/info/exclude. It follows git's rules for the
// common cases: comments, negation, directory-only patterns, anchoring by a
// slash, and a leading "**/". Other uses of "**" are matched as "*".
type ignores struct {
	root  string
	cache map[string][]ignoreRule // by directory, "" for the root
	g     *gaps                   // ignore files too large to read
}

func (g *ignores) rules(dir string) []ignoreRule {
	if r, ok := g.cache[dir]; ok {
		return r
	}
	var rules []ignoreRule
	files := []string{filepath.Join(g.root, filepath.FromSlash(dir), ".gitignore")}
	if dir == "" {
		files = append([]string{filepath.Join(g.root, ".git", "info", "exclude")}, files...)
	}
	for _, f := range files {
		data, err := readFile(f)
		if err == nil && data == nil {
			rel, _ := filepath.Rel(g.root, f)
			g.g.add(report.GapTooLarge, filepath.ToSlash(rel), "an ignore file over 1 MiB, or not a regular file; its rules were not read, so an environment file it excludes may be reported")
		}
		if err != nil || data == nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			if r, ok := parseIgnore(line); ok {
				rules = append(rules, r)
			}
		}
	}
	g.cache[dir] = rules
	return rules
}

func parseIgnore(line string) (ignoreRule, bool) {
	line = strings.TrimRight(line, "\r")
	line = strings.TrimRight(line, " \t")
	if line == "" || strings.HasPrefix(line, "#") {
		return ignoreRule{}, false
	}
	var r ignoreRule
	if strings.HasPrefix(line, "!") {
		r.negate, line = true, line[1:]
	}
	// A leading "\#" or "\!" stays escaped: path.Match reads "\c" as c.
	if strings.HasSuffix(line, "/") {
		r.dirOnly, line = true, strings.TrimRight(line, "/")
	}
	if p, ok := strings.CutPrefix(line, "**/"); ok {
		line = p
	} else if strings.Contains(line, "/") {
		r.anchored, line = true, strings.TrimPrefix(line, "/")
	}
	line = strings.ReplaceAll(line, "**", "*")
	if line == "" {
		return ignoreRule{}, false
	}
	r.pattern = gitClasses(line)
	return r, true
}

// gitClasses rewrites git's bracket classes in path.Match's syntax, where
// the two differ (measured with git check-ignore, ADR 0068): git negates a
// class with "!" as well as "^", where path.Match reads "!" as a member,
// and git reads a "]" first in a class, and a "-" first or last, as
// members, where path.Match refuses them unescaped. A class git leaves
// open stays as it is, and path.Match refuses it.
func gitClasses(p string) string {
	var out strings.Builder
	for i := 0; i < len(p); i++ {
		switch {
		case p[i] == '\\' && i+1 < len(p):
			out.WriteString(p[i : i+2]) // the next character is literal
			i++
		case p[i] == '[':
			j := i + 1
			neg := j < len(p) && (p[j] == '!' || p[j] == '^')
			if neg {
				j++
			}
			start := j
			if j < len(p) && p[j] == ']' {
				j++
			}
			for j < len(p) && p[j] != ']' {
				if p[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(p) {
				out.WriteString(p[i:])
				return out.String()
			}
			out.WriteByte('[')
			if neg {
				out.WriteByte('^')
			}
			for k := start; k < j; k++ {
				c := p[k]
				switch {
				case c == '\\' && k+1 < j:
					out.WriteString(p[k : k+2])
					k++
					continue
				case c == ']', c == '-' && (k == start || k == j-1):
					out.WriteByte('\\')
				}
				out.WriteByte(c)
			}
			out.WriteByte(']')
			i = j
		default:
			out.WriteByte(p[i])
		}
	}
	return out.String()
}

// ignored reports whether the file at rel (slash-separated) is ignored. As
// in git, a file inside an ignored directory is ignored, and the last
// matching rule wins, with deeper .gitignore files after shallower ones.
func (g *ignores) ignored(rel string) bool {
	parts := strings.Split(rel, "/")
	// A parent directory that is ignored hides everything in it.
	for i := 1; i < len(parts); i++ {
		if g.match(strings.Join(parts[:i], "/"), true) {
			return true
		}
	}
	return g.match(rel, false)
}

// match applies the rules of every directory above p to p itself.
func (g *ignores) match(p string, isDir bool) bool {
	parts := strings.Split(p, "/")
	result := false
	for depth := 0; depth < len(parts); depth++ {
		dir := strings.Join(parts[:depth], "/")
		sub := strings.Join(parts[depth:], "/")
		for _, r := range g.rules(dir) {
			if r.dirOnly && !isDir {
				continue
			}
			target := sub
			if !r.anchored {
				target = path.Base(sub)
			}
			if ok, _ := path.Match(r.pattern, target); ok {
				result = !r.negate
			}
		}
	}
	return result
}
