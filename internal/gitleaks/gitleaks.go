// Package gitleaks parses Gitleaks v8.30.1's debug stderr log for skipped
// files, archive errors, permission problems, and early git-log aborts
// (ADR 0067, ADR 0102). Tool output is untrusted input (threat model T7) and
// must never echo secret values (threat model T9): only normalized file paths,
// MIME types, and fixed reason phrases are kept.
package gitleaks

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

// MaxLogSize is the largest Gitleaks stderr log accepted, in bytes.
const MaxLogSize = 128 << 20

// MaxLogLine is the largest single log line inspected before truncation.
const MaxLogLine = 1 << 20

// MaxSkipped caps the number of unique skipped entries kept.
const MaxSkipped = 10000

// MaxProblems caps the number of problem messages kept.
const MaxProblems = 50

// SkipKind classifies why Gitleaks skipped a file or archive.
type SkipKind int

const (
	KindBinary SkipKind = iota + 1
	KindSymlink
	KindTooDeep
	KindNotParsed
	KindTooLarge
)

// Skipped is one file or archive Gitleaks could not inspect.
type Skipped struct {
	Kind   SkipKind
	Path   string
	Detail string
}

// LogSummary holds the completeness and stop signals extracted from Gitleaks's
// debug stderr log.
type LogSummary struct {
	Skipped        []Skipped
	Problems       []string
	Aborted        bool
	CommitsScanned int
	SawCommitsLine bool
}

var (
	reANSI    = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	reCommits = regexp.MustCompile(`\b([0-9]+)\s+commits\s+scanned\.`)
	reMIME    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+-]{0,63}/[A-Za-z0-9][A-Za-z0-9.+-]{0,63}$`)
)

// ReadLog reads Gitleaks v8.30.1's debug stderr log. When history is false
// (gitleaks dir), skipped paths inside .git are ignored because git history is
// scanned separately by gitleaks-history.
func ReadLog(r io.Reader, mountPath string, history bool) (LogSummary, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxLogSize+1))
	if err != nil {
		return LogSummary{}, fmt.Errorf("read Gitleaks log: %w", err)
	}
	if len(data) > MaxLogSize {
		return LogSummary{}, fmt.Errorf("Gitleaks log larger than %d bytes", MaxLogSize)
	}
	var sum LogSummary
	type key struct {
		kind SkipKind
		path string
	}
	seen := map[key]bool{}
	addSkip := func(kind SkipKind, rawPath, detail string) {
		if len(sum.Skipped) >= MaxSkipped {
			return
		}
		p := cleanPath(rawPath, mountPath)
		if p == "" {
			return
		}
		if !history && isGitInternal(p) {
			return
		}
		k := key{kind: kind, path: p}
		if seen[k] {
			return
		}
		seen[k] = true
		sum.Skipped = append(sum.Skipped, Skipped{Kind: kind, Path: p, Detail: detail})
	}
	addProblem := func(msg string) {
		if len(sum.Problems) < MaxProblems {
			sum.Problems = append(sum.Problems, msg)
		}
	}

	for rem := data; len(rem) > 0; {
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
			processLine(reANSI.ReplaceAllString(line, ""), mountPath, &sum, addSkip, addProblem)
		}
	}
	return sum, nil
}

func processLine(line, mountPath string, sum *LogSummary, addSkip func(SkipKind, string, string), addProblem func(string)) {
	if strings.Contains(line, "command aborted") {
		sum.Aborted = true
		return
	}
	if strings.Contains(line, "partial scan completed") {
		addProblem("Gitleaks reported a partial scan")
		return
	}
	if strings.Contains(line, "no commits scanned") {
		sum.CommitsScanned = 0
		sum.SawCommitsLine = true
		return
	}
	if m := reCommits.FindStringSubmatch(line); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil && n >= 0 {
			sum.CommitsScanned = n
			sum.SawCommitsLine = true
		}
		return
	}

	// Intentional non-gap skips (ADR 0067 decisions 3 and 8).
	if strings.Contains(line, "skipping empty file") ||
		strings.Contains(line, "global allowlist") ||
		strings.Contains(line, "rule allowlist") {
		return
	}

	pathVal := extractField(line, "path")
	if pathVal == "" {
		pathVal = extractField(line, "file")
	}

	switch {
	case strings.Contains(line, "skipping binary file"):
		mime := extractField(line, "mime_type")
		if !reMIME.MatchString(mime) {
			mime = ""
		}
		addSkip(KindBinary, pathVal, mime)
	case strings.Contains(line, "skipping symlink"):
		if pathVal == "" {
			pathVal = extractField(line, "symlink")
		}
		addSkip(KindSymlink, pathVal, "")
	case strings.Contains(line, "exceeds max archive depth"):
		addSkip(KindTooDeep, pathVal, "archive nested deeper than 2 levels")
	case strings.Contains(line, "skipping unknown archive type") ||
		strings.Contains(line, "could not open archive inner file") ||
		strings.Contains(line, "could not read archive blob") ||
		strings.Contains(line, "could read compressed file") ||
		strings.Contains(line, "could not read compressed file") ||
		strings.Contains(line, "could not copy archive file") ||
		strings.Contains(line, "could not create tmp file") ||
		strings.Contains(line, "failed to walk archive"):
		if pathVal == "" {
			pathVal = "."
		}
		addSkip(KindNotParsed, pathVal, "could not read archive")
	case strings.Contains(line, "skipping file: too large") ||
		strings.Contains(line, "skipping fragment"):
		addSkip(KindTooLarge, pathVal, "")
	case strings.Contains(line, "[git] "):
		addProblem("Gitleaks reported a git error")
	case strings.Contains(line, "failed scan directory"):
		addProblem("Gitleaks failed while scanning the directory")
	case strings.Contains(line, "could not get info") ||
		strings.Contains(line, "could not open file") ||
		strings.Contains(line, "could not read file:") ||
		strings.Contains(line, "skipping directory") ||
		strings.Contains(line, "permission denied"):
		p := cleanPath(pathVal, mountPath)
		if p == "" {
			addProblem("Gitleaks could not read a target file")
		} else {
			addProblem("Gitleaks could not read " + p)
		}
	}
}

func isGitInternal(p string) bool {
	return p == ".git" || strings.HasPrefix(p, ".git/")
}

func cleanPath(raw, mountPath string) string {
	p := sarif.RelURI(raw, mountPath)
	p = strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) || r == utf8.RuneError {
			return -1
		}
		return r
	}, strings.ToValidUTF8(p, ""))
	return strings.TrimSpace(p)
}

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
