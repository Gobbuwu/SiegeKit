package trivy

import (
	"bytes"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Gobbuwu/SiegeKit/internal/sarif"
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

var (
	reANSI         = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	reAnalysisPath = regexp.MustCompile(`(?i)(?:failed|unable) to parse\s+([^\s:"]+):`)
)

// ReadLog reads Trivy v0.76.2's debug stderr log and returns the files Trivy
// could not parse (lockfiles and manifests logged via "Walk error", "Unable to
// parse", and "Analysis error"). Tool output is untrusted (threat model T7):
// total size, line length, and item count are capped.
func ReadLog(r io.Reader, mountPath string) ([]ParseError, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxLogSize+1))
	if err != nil {
		return nil, fmt.Errorf("read Trivy log: %w", err)
	}
	if len(data) > MaxLogSize {
		return nil, fmt.Errorf("Trivy log larger than %d bytes", MaxLogSize)
	}
	seen := map[string]bool{}
	var out []ParseError
	for rem := data; len(rem) > 0 && len(out) < MaxParseErrors; {
		var raw []byte
		if idx := bytes.IndexByte(rem, '\n'); idx >= 0 {
			raw, rem = rem[:idx], rem[idx+1:]
		} else {
			raw, rem = rem, nil
		}
		if len(raw) > MaxLogLine {
			raw = raw[:MaxLogLine]
		}
		line := strings.TrimRight(string(raw), "\r")
		if line != "" {
			if pe, ok := parseLogLine(line, mountPath); ok && pe.Path != "" && !seen[pe.Path] {
				seen[pe.Path] = true
				out = append(out, pe)
			}
		}
	}
	return out, nil
}

func parseLogLine(raw, mountPath string) (ParseError, bool) {
	line := reANSI.ReplaceAllString(raw, "")
	switch {
	case strings.Contains(line, "Walk error"):
		fp := extractField(line, "file_path")
		if fp == "" {
			return ParseError{}, false
		}
		detail := extractField(line, "err")
		return ParseError{Path: sarif.RelURI(fp, mountPath), Detail: cleanDetail(detail, mountPath)}, true
	case strings.Contains(line, "Unable to parse"):
		fp := extractField(line, "file_path")
		if fp == "" {
			return ParseError{}, false
		}
		detail := extractField(line, "err")
		return ParseError{Path: sarif.RelURI(fp, mountPath), Detail: cleanDetail(detail, mountPath)}, true
	case strings.Contains(line, "Analysis error"):
		detail := extractField(line, "err")
		if detail == "" {
			return ParseError{}, false
		}
		m := reAnalysisPath.FindStringSubmatch(detail)
		if len(m) < 2 {
			return ParseError{}, false
		}
		return ParseError{Path: sarif.RelURI(m[1], mountPath), Detail: cleanDetail(detail, mountPath)}, true
	default:
		return ParseError{}, false
	}
}

// extractField extracts a logfmt/slog key=value or key="value" field from line.
func extractField(line, key string) string {
	needle := key + "="
	idx := 0
	for {
		pos := strings.Index(line[idx:], needle)
		if pos < 0 {
			return ""
		}
		start := idx + pos
		if start > 0 && line[start-1] != ' ' && line[start-1] != '\t' {
			idx = start + len(needle)
			continue
		}
		val := line[start+len(needle):]
		if val == "" {
			return ""
		}
		if val[0] == '"' {
			// Scan for the closing unescaped quote.
			for i := 1; i < len(val); i++ {
				if val[i] == '\\' {
					i++
					continue
				}
				if val[i] == '"' {
					if uq, err := strconv.Unquote(val[:i+1]); err == nil {
						return uq
					}
					return val[1:i]
				}
			}
			return val[1:]
		}
		if end := strings.IndexAny(val, " \t\r\n"); end >= 0 {
			return val[:end]
		}
		return val
	}
}

func cleanDetail(s, mountPath string) string {
	s = reANSI.ReplaceAllString(s, "")
	if mountPath != "" {
		m := strings.TrimRight(mountPath, "/")
		s = strings.ReplaceAll(s, m+"/", "")
		s = strings.ReplaceAll(s, m, "")
	}
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 0x20 || (r >= 0x7f && r < 0xa0) || r == utf8.RuneError {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.Join(strings.Fields(s), " ")
	rs := []rune(s)
	if len(rs) > 200 {
		s = string(rs[:200]) + "…"
	}
	return s
}
