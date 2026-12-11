// Package gitleaks parses Gitleaks v8.30.1's debug stderr log for skipped
// files, archive errors, permission problems, and early git-log aborts
// (ADR 0067, ADR 0102). Tool output is untrusted input (threat model T7) and
// must never echo secret values (threat model T9): only normalized file paths,
// MIME types, and fixed reason phrases are kept.
package gitleaks

import (
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/logparse"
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
	reCommits = regexp.MustCompile(`^([0-9]+)\s+commits\s+scanned\.?$`)
	reMIME    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+-]{0,63}/[A-Za-z0-9][A-Za-z0-9.+-]{0,63}$`)
)

// ReadLog reads Gitleaks v8.30.1's debug stderr log. When history is false
// (gitleaks dir), skipped paths inside .git are ignored because git history is
// scanned separately by gitleaks-history.
func ReadLog(r io.Reader, mountPath string, history bool) (LogSummary, error) {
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
		p := logparse.CleanPath(rawPath, mountPath)
		if p == "" {
			p = "."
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

	err := logparse.ScanLines(r, MaxLogSize, MaxLogLine, func(line string) bool {
		if line != "" {
			processLine(logparse.StripANSI(line), mountPath, &sum, addSkip, addProblem)
		}
		return true
	})
	if err != nil {
		return LogSummary{}, fmt.Errorf("read Gitleaks log: %w", err)
	}
	return sum, nil
}

func processLine(line, mountPath string, sum *LogSummary, addSkip func(SkipKind, string, string), addProblem func(string)) {
	level, msg, fields := logparse.SplitZerologLine(line)

	if msg == "command aborted" {
		sum.Aborted = true
		return
	}
	if strings.HasPrefix(msg, "partial scan completed") {
		addProblem("Gitleaks reported a partial scan")
		return
	}
	if msg == "no commits scanned" {
		sum.CommitsScanned = 0
		sum.SawCommitsLine = true
		return
	}
	if m := reCommits.FindStringSubmatch(msg); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil && n >= 0 {
			sum.CommitsScanned = n
			sum.SawCommitsLine = true
		}
		return
	}

	if strings.HasPrefix(msg, "[git] ") {
		rest := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(msg, "[git] ")))
		if strings.HasPrefix(rest, "warning:") || strings.HasPrefix(rest, "hint:") {
			return
		}
		addProblem("Gitleaks reported a git error")
		return
	}

	// Intentional non-gap skips (ADR 0067 decisions 3 and 8).
	if strings.Contains(msg, "skipping empty file") ||
		strings.Contains(msg, "global allowlist") ||
		strings.Contains(msg, "rule allowlist") {
		return
	}

	getPath := func() string {
		if p := logparse.ExtractField(fields, "path"); p != "" {
			return p
		}
		return logparse.ExtractField(fields, "file")
	}

	switch {
	case strings.Contains(msg, "skipping binary file"):
		mime := logparse.ExtractField(fields, "mime_type")
		if !reMIME.MatchString(mime) {
			mime = ""
		}
		addSkip(KindBinary, getPath(), mime)
	case strings.Contains(msg, "skipping symlink"):
		pathVal := getPath()
		if pathVal == "" {
			pathVal = logparse.ExtractField(fields, "symlink")
		}
		addSkip(KindSymlink, pathVal, "")
	case strings.Contains(msg, "exceeds max archive depth"):
		addSkip(KindTooDeep, getPath(), "archive nested deeper than 2 levels")
	case strings.Contains(msg, "skipping unknown archive type") ||
		strings.Contains(msg, "could not open archive inner file") ||
		strings.Contains(msg, "could not read archive blob") ||
		strings.Contains(msg, "could read compressed file") ||
		strings.Contains(msg, "could not read compressed file") ||
		strings.Contains(msg, "could not copy archive file") ||
		strings.Contains(msg, "could not create tmp file") ||
		strings.Contains(msg, "failed to walk archive"):
		addSkip(KindNotParsed, getPath(), "could not read archive")
	case strings.Contains(msg, "skipping file: too large") ||
		strings.Contains(msg, "skipping fragment"):
		addSkip(KindTooLarge, getPath(), "")
	case strings.Contains(msg, "failed scan directory"):
		addProblem("Gitleaks failed while scanning the directory")
	case strings.Contains(msg, "could not get info") ||
		strings.Contains(msg, "could not open file") ||
		strings.Contains(msg, "could not read file:") ||
		strings.Contains(msg, "skipping directory") ||
		strings.Contains(msg, "permission denied"):
		if isDecompressError(msg) {
			addSkip(KindNotParsed, getPath(), "could not read archive")
		} else {
			addReadProblem(getPath(), mountPath, addProblem)
		}
	case msg == "" && (level == "ERR" || level == "WRN" || level == "FTL" || level == ""):
		errField := logparse.ExtractField(fields, "error")
		if strings.Contains(errField, "could not read file:") {
			if isDecompressError(errField) {
				addSkip(KindNotParsed, getPath(), "could not read archive")
			} else {
				addReadProblem(getPath(), mountPath, addProblem)
			}
		} else if strings.Contains(errField, "permission denied") {
			addReadProblem(getPath(), mountPath, addProblem)
		}
	}
}

// isDecompressError reports whether a Gitleaks "could not read file: ..."
// error came from mholt/archives failing to decompress a file (including
// false-positive substring extension matches like ".browserslistrc" matching
// ".br" in mholt/archives v0.1.2) rather than an OS filesystem error.
func isDecompressError(s string) bool {
	_, rest, ok := strings.Cut(s, "could not read file:")
	if !ok {
		return false
	}
	low := strings.TrimSpace(strings.ToLower(rest))
	if strings.Contains(low, "permission denied") ||
		strings.HasPrefix(low, "open ") ||
		strings.HasPrefix(low, "read ") ||
		strings.HasPrefix(low, "stat ") {
		return false
	}
	for _, tok := range []string{
		"brotli:", "bzip2", "flate:", "gzip:", "zlib:", "xz:", "lz4", "lzip",
		"minlz", "snappy:", "zstd", "magic number mismatch", "corrupt input",
		"invalid header", "invalid checksum",
	} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

func addReadProblem(pathVal, mountPath string, addProblem func(string)) {
	p := logparse.CleanPath(pathVal, mountPath)
	if p == "" {
		addProblem("Gitleaks could not read a target file")
		return
	}
	addProblem("Gitleaks could not read " + p)
}

func isGitInternal(p string) bool {
	return p == ".git" || strings.HasPrefix(p, ".git/")
}
