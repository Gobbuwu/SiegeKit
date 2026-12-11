package checks

import (
	"context"
	"path"
	"sort"
	"strings"
)

// languageByExt maps lowercase file extensions to canonical language names
// reported in report.json's languages summary (ADR 0009, ADR 0100).
var languageByExt = map[string]string{
	".py":    "Python",
	".pyw":   "Python",
	".go":    "Go",
	".js":    "JavaScript",
	".jsx":   "JavaScript",
	".mjs":   "JavaScript",
	".cjs":   "JavaScript",
	".ts":    "TypeScript",
	".tsx":   "TypeScript",
	".mts":   "TypeScript",
	".cts":   "TypeScript",
	".java":  "Java",
	".kt":    "Kotlin",
	".kts":   "Kotlin",
	".swift": "Swift",
	".m":     "Objective-C",
	".mm":    "Objective-C",
	".rb":    "Ruby",
	".php":   "PHP",
	".rs":    "Rust",
	".c":     "C",
	".h":     "C",
	".cc":    "C++",
	".cpp":   "C++",
	".cxx":   "C++",
	".hpp":   "C++",
	".hh":    "C++",
	".cs":    "C#",
	".scala": "Scala",
	".dart":  "Dart",
	".ex":    "Elixir",
	".exs":   "Elixir",
	".sh":    "Shell",
	".bash":  "Shell",
	".sol":   "Solidity",
}

// DetectLanguages returns the sorted unique programming languages detected
// under root, obeying the same limits, symlink refusal, and skipped
// directories as SiegeKit's own repository checks (ADR 0009, ADR 0100). If
// the walk stops at MaxFiles, the languages seen so far are returned along
// with ErrTooManyFiles.
func DetectLanguages(ctx context.Context, root string) ([]string, error) {
	seen := map[string]bool{}
	err := walkTree(ctx, root, nil, func(_, rel string) error {
		ext := strings.ToLower(path.Ext(rel))
		if lang, ok := languageByExt[ext]; ok {
			seen[lang] = true
		}
		return nil
	})
	out := make([]string, 0, len(seen))
	for lang := range seen {
		out = append(out, lang)
	}
	sort.Strings(out)
	return out, err
}
