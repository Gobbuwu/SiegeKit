package runner

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/Gobbuwu/SiegeKit/internal/checks"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/testpath"
)

var (
	// noisyNonProdGitleaksRules are generic or fixture rules whose matches in
	// tests, docs, templates, or examples are routinely test/dummy data.
	// Provider-prefixed secret rules (GitHub, AWS, Stripe, Supabase, etc.)
	// stay reported everywhere (ADR 0121).
	noisyNonProdGitleaksRules = map[string]bool{
		"generic-api-key":        true,
		"jwt":                    true,
		"private-key":            true,
		"pkcs12-file":            true,
		"curl-auth-header":       true,
		"kubernetes-secret-yaml": true,
		"env-file-committed":     true,
	}

	// lowSignalBanditRules are non-vulnerability Python style, import, and
	// defensive assert/try-except-pass rules that overwhelm real code scans;
	// filtered post-parse in SiegeKit rather than CLI -s so repository .bandit
	// configs still apply (ADR 0068, ADR 0121).
	lowSignalBanditRules = map[string]bool{
		"B101": true, // assert_used
		"B105": true, // hardcoded_password_string variable-name heuristic (weak-passwords covers credentials)
		"B110": true, // try_except_pass
		"B403": true, // import_pickle (B301 checks pickle calls)
		"B404": true, // import_subprocess (B602 checks shell=True calls)
		"B603": true, // subprocess_without_shell_equals_true
	}

	reNolintDirective    = regexp.MustCompile(`//\s*nolint\b(.*)$`)
	reNonSecretID        = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|0x[0-9a-f]{40})\b`)
	reNonUUIDQueryToken  = regexp.MustCompile(`(?i)[?&][A-Za-z0-9_.-]*(?:key|token|secret|auth|pass|pwd)=([A-Za-z0-9/+_%=-]{10,})`)
	reNonUUIDBearerToken = regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+[A-Za-z0-9/+_.=-]{10,}`)
	reNonUUIDUserinfo    = regexp.MustCompile(`https?://[^/\s"'` + "`" + `]+:[^@\s"'` + "`" + `]+@`)
	reURL                = regexp.MustCompile(`https?://[^\s"'` + "`" + `]+`)
	reNonUUIDAssignToken = regexp.MustCompile(`(?i)(?:key|api|token|secret|auth|pass|pwd|credential|bearer)[A-Za-z0-9_.-]*\s*[:=]\s*["']?([A-Za-z0-9/+_=-]{10,})`)
	reNonUUIDQuotedToken = regexp.MustCompile(`["']([A-Za-z0-9/+_=-]{16,})["']`)
)

// filterRepoStaticNoise applies transparent post-parse noise reduction on
// directory ("repo") scans per ADR 0121. Empty targetDir (used by container
// image scans) performs zero filtering.
func filterRepoStaticNoise(m *manifest.Manifest, targetDir string, fs []findings.Finding, suppressed *int) ([]findings.Finding, string, error) {
	if targetDir == "" || len(fs) == 0 {
		return fs, "", nil
	}
	isSAST := m.ID == "bandit" || m.ID == "gosec" || m.ID == "opengrep" || m.ID == "opengrep-community"
	isGitleaks := m.ID == "gitleaks" || m.ID == "gitleaks-history"
	if !isSAST && !isGitleaks {
		return fs, "", nil
	}

	var reader *repoLineReader
	if m.ID == "gosec" || isGitleaks {
		r, err := openRepoLineReader(targetDir)
		if err != nil {
			return nil, "", fmt.Errorf("open target root: %w", err)
		}
		defer r.close()
		reader = r
	}

	counts := map[string]int{}
	kept := make([]findings.Finding, 0, len(fs))
	for _, f := range fs {
		uri := filepath.ToSlash(strings.TrimPrefix(f.Location.URI, "./"))
		switch {
		case m.ID == "gosec" && reader != nil && hasGosecNolint(reader, uri, f.Location.StartLine, f.RuleID):
			if suppressed != nil {
				*suppressed++
			}
		case isSAST && testpath.IsTest(uri):
			counts["in tests"]++
		case isSAST && testpath.IsExample(uri):
			counts["in examples"]++
		case m.ID == "bandit" && lowSignalBanditRules[f.RuleID]:
			counts["low-signal lint rules"]++
		case isGitleaks && noisyNonProdGitleaksRules[f.RuleID] && testpath.IsTest(uri):
			counts["in tests"]++
		case isGitleaks && noisyNonProdGitleaksRules[f.RuleID] && testpath.IsDocOrTemplate(uri):
			counts["in docs or templates"]++
		case isGitleaks && noisyNonProdGitleaksRules[f.RuleID] && testpath.IsExample(uri):
			counts["in examples"]++
		case isGitleaks && f.RuleID == "generic-api-key" && reader != nil && isUUIDOrAddressOnlyGenericKey(reader, uri, f.Location.StartLine):
			counts["UUID or public-address values"]++
		default:
			kept = append(kept, f)
		}
	}
	return kept, formatNoiseSummary(counts), nil
}

func formatNoiseSummary(counts map[string]int) string {
	order := []string{"in tests", "in docs or templates", "in examples", "low-signal lint rules", "UUID or public-address values"}
	var parts []string
	total := 0
	for _, k := range order {
		if n := counts[k]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, k))
			total += n
		}
	}
	if total == 0 {
		return ""
	}
	return fmt.Sprintf("%d finding(s) not reported: %s", total, strings.Join(parts, ", "))
}

type repoLineReader struct {
	root  *os.Root
	cache map[string][]string
}

func openRepoLineReader(targetDir string) (*repoLineReader, error) {
	root, err := os.OpenRoot(targetDir)
	if err != nil {
		return nil, err
	}
	return &repoLineReader{root: root, cache: map[string][]string{}}, nil
}

func (r *repoLineReader) close() {
	if r != nil && r.root != nil {
		_ = r.root.Close()
	}
}

func (r *repoLineReader) lines(uri string) ([]string, bool) {
	if r == nil || r.root == nil {
		return nil, false
	}
	clean := strings.TrimPrefix(filepath.ToSlash(uri), "/")
	if clean == "" || clean == "." {
		return nil, false
	}
	if cached, ok := r.cache[clean]; ok {
		return cached, cached != nil
	}
	f, err := r.root.Open(filepath.FromSlash(clean))
	if err != nil {
		r.cache[clean] = nil
		return nil, false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > checks.MaxFileSize {
		r.cache[clean] = nil
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(f, checks.MaxFileSize+1))
	if err != nil || len(b) > checks.MaxFileSize || bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b) {
		r.cache[clean] = nil
		return nil, false
	}
	ls := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	r.cache[clean] = ls
	return ls, true
}

func hasGosecNolint(r *repoLineReader, uri string, startLine int, ruleID string) bool {
	if startLine <= 0 {
		return false
	}
	lines, ok := r.lines(uri)
	if !ok || startLine > len(lines) {
		return false
	}
	idx := startLine - 1
	if lineHasGosecNolint(lines[idx], ruleID) {
		return true
	}
	for j := idx - 1; j >= 0; j-- {
		trimmed := strings.TrimSpace(lines[j])
		if !strings.HasPrefix(trimmed, "//") {
			break
		}
		if lineHasGosecNolint(lines[j], ruleID) {
			return true
		}
	}
	return false
}

func lineHasGosecNolint(line, ruleID string) bool {
	m := reNolintDirective.FindStringSubmatch(line)
	if m == nil {
		return false
	}
	rest := m[1]
	if rest == "" || rest[0] == ' ' || rest[0] == '\t' || strings.HasPrefix(rest, "//") || strings.HasPrefix(rest, "--") {
		return true
	}
	if !strings.HasPrefix(rest, ":") {
		return false
	}
	list := rest[1:]
	if k := strings.Index(list, "//"); k >= 0 {
		list = list[:k]
	}
	if k := strings.Index(list, "--"); k >= 0 {
		list = list[:k]
	}
	for _, tok := range parseNolintList(list) {
		if strings.EqualFold(tok, "gosec") || (ruleID != "" && strings.EqualFold(tok, ruleID)) {
			return true
		}
	}
	return false
}

func parseNolintList(s string) []string {
	var out []string
	for len(s) > 0 {
		s = strings.TrimLeft(s, " \t")
		if s == "" {
			break
		}
		end := strings.IndexAny(s, ", \t")
		if end < 0 {
			out = append(out, s)
			break
		}
		tok := s[:end]
		if tok != "" {
			out = append(out, tok)
		}
		rest := strings.TrimLeft(s[end:], " \t")
		if !strings.HasPrefix(rest, ",") {
			break // trailing explanation text without '//'
		}
		s = rest[1:]
	}
	return out
}

func isUUIDOrAddressOnlyGenericKey(r *repoLineReader, uri string, startLine int) bool {
	if startLine <= 0 {
		return false
	}
	lines, ok := r.lines(uri)
	if !ok || startLine > len(lines) {
		return false
	}
	line := lines[startLine-1]
	if !reNonSecretID.MatchString(line) {
		return false
	}
	stripped := reNonSecretID.ReplaceAllString(line, "")
	if reNonUUIDQueryToken.MatchString(stripped) || reNonUUIDBearerToken.MatchString(stripped) || reNonUUIDUserinfo.MatchString(stripped) {
		return false
	}
	noURLs := reURL.ReplaceAllString(stripped, "")
	if reNonUUIDAssignToken.MatchString(noURLs) || reNonUUIDQuotedToken.MatchString(noURLs) {
		return false
	}
	return true
}
