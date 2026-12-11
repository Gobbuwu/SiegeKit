package trivy

import (
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/logparse"
)

// MaxLogSize is the largest Trivy debug log accepted, in bytes.
const MaxLogSize = 64 << 20

// MaxLogLine is the largest single log line inspected before truncation.
const MaxLogLine = 1 << 20

// MaxParseErrors caps the number of unique file parse errors returned.
const MaxParseErrors = 10000

// ParseError is one file Trivy failed to parse while scanning a repository
// (ADR 0067, ADR 0102).
type ParseError struct {
	Path   string
	Detail string
}

var reAnalysisPath = regexp.MustCompile(`(?i)(?:failed|unable) to parse\s+([^:"]+):`)

// ReadLog reads Trivy v0.76.2's debug stderr log and returns the files Trivy
// could not parse (lockfiles and manifests logged via "Walk error", "Unable to
// parse", and "Analysis error"). Tool output is untrusted (threat model T7):
// total size, line length, and item count are capped.
func ReadLog(r io.Reader, mountPath string) ([]ParseError, error) {
	seen := map[string]bool{}
	var out []ParseError
	err := logparse.ScanLines(r, MaxLogSize, MaxLogLine, func(line string) bool {
		if len(out) >= MaxParseErrors {
			return false
		}
		if line == "" {
			return true
		}
		if pe, ok := parseLogLine(line, mountPath); ok && pe.Path != "" && !seen[pe.Path] {
			seen[pe.Path] = true
			out = append(out, pe)
		}
		return true
	})
	if err != nil {
		return nil, fmt.Errorf("read Trivy log: %w", err)
	}
	return out, nil
}

func splitTrivyLine(line string) (msg, fields string) {
	parts := strings.SplitN(line, "\t", 4)
	switch len(parts) {
	case 4:
		return strings.TrimSpace(parts[2]), parts[3]
	case 3:
		_, m, f := logparse.SplitZerologLine(parts[2])
		return m, f
	default:
		_, m, f := logparse.SplitZerologLine(line)
		return m, f
	}
}

func parseLogLine(raw, mountPath string) (ParseError, bool) {
	line := logparse.StripANSI(raw)
	msg, fields := splitTrivyLine(line)
	switch {
	case strings.Contains(msg, "Walk error"), strings.Contains(msg, "Unable to parse"):
		fp := logparse.ExtractField(fields, "file_path")
		p := logparse.CleanPath(fp, mountPath)
		if p == "" {
			p = "."
		}
		detail := logparse.ExtractField(fields, "err")
		return ParseError{Path: p, Detail: logparse.CleanText(detail, mountPath, 200)}, true
	case strings.Contains(msg, "Analysis error"):
		detail := logparse.ExtractField(fields, "err")
		if detail == "" {
			return ParseError{}, false
		}
		rawPath := ""
		if m := reAnalysisPath.FindStringSubmatch(detail); len(m) >= 2 {
			rawPath = m[1]
		}
		if rawPath == "" {
			rawPath = logparse.ExtractField(fields, "file_path")
		}
		p := logparse.CleanPath(rawPath, mountPath)
		if p == "" {
			p = "."
		}
		return ParseError{Path: p, Detail: logparse.CleanText(detail, mountPath, 200)}, true
	default:
		return ParseError{}, false
	}
}
