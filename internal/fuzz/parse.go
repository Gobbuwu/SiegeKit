package fuzz

import (
	"fmt"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
)

const maxOutputBytes = 4 << 20

// ParseOptions configures output parsing for one fuzz runner execution.
type ParseOptions struct {
	Plugin    string
	Family    string
	MountPath string // container workspace root stripped from locations (e.g. "/siegekit/scratch/repo")
	ExitCode  int
	Target    Target
}

// ParseResult holds parsed crash findings, a clean summary line, or a setup
// problem when the fuzzer failed to start or build.
type ParseResult struct {
	Findings []findings.Finding
	Summary  string
	Problem  string
}

var (
	reANSI        = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	reGoFailLine  = regexp.MustCompile(`^--- FAIL:\s+([A-Za-z0-9_/.-]+)`)
	reGoFrame     = regexp.MustCompile(`^\s*([^\s:]+\.go):([0-9]+)(?:\s|\+|$)`)
	reGoExecs     = regexp.MustCompile(`execs:\s*([0-9]+)\s*\(([^)]+)\)`)
	reGoBuildErr  = regexp.MustCompile(`(?m)^FAIL\s+\S+\s+\[build failed\]|cannot find module providing package|cannot find package`)
	rePyFrame     = regexp.MustCompile(`^\s*File "([^"]+\.py)", line ([0-9]+)`)
	reASanFrame   = regexp.MustCompile(`#\d+\s+0x[0-9a-f]+\s+in\s+.*?\s+([^\s:()]+):([0-9]+)`)
	reSanitizer   = regexp.MustCompile(`ERROR:\s+(AddressSanitizer|UndefinedBehaviorSanitizer|ThreadSanitizer):\s*([^\n]+)`)
	reLibFuzzDone = regexp.MustCompile(`Done\s+([0-9]+)\s+(?:runs\s+)?in\s+([0-9]+\s+second\(s\))`)
	reRustPanic   = regexp.MustCompile(`panicked at\s+([^\s:]+):([0-9]+):[0-9]+:`)
	reRustFrame   = regexp.MustCompile(`^\s+at\s+([^\s:]+):([0-9]+):[0-9]+`)
)

func readCleanOutput(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, maxOutputBytes))
	s := reANSI.ReplaceAllString(string(b), "")
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if r < 0x20 || (r >= 0x7f && r < 0xa0) || r == utf8.RuneError {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	return s
}

func stripMount(raw, mount string) string {
	p := strings.ReplaceAll(strings.TrimSpace(raw), `\`, `/`)
	for _, m := range []string{mount, "/siegekit/scratch/repo", "/target"} {
		if m != "" {
			prefix := strings.TrimRight(m, "/") + "/"
			p = strings.TrimPrefix(p, prefix)
		}
	}
	p = strings.TrimPrefix(p, "./")
	p = path.Clean(p)
	if p == "." || p == ".." || strings.HasPrefix(p, "../") || strings.HasPrefix(p, "/") {
		return ""
	}
	return p
}

func stripContainerMessage(msg, mount string) string {
	var kept []string
	for _, line := range strings.Split(msg, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "Base64:") {
			continue
		}
		kept = append(kept, line)
	}
	out := strings.Join(kept, "\n")
	for _, m := range []string{mount, "/siegekit/scratch/repo", "/target"} {
		if m != "" {
			out = strings.ReplaceAll(out, strings.TrimRight(m, "/")+"/", "")
		}
	}
	return strings.TrimSpace(out)
}

func lastNonEmptyLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); l != "" {
			if runes := []rune(l); len(runes) > 240 {
				return string(runes[:240]) + "…"
			}
			return l
		}
	}
	return "no error output"
}

func fallbackURI(t Target) string {
	if i := strings.IndexByte(t.Display, ':'); i > 0 {
		return t.Display[:i]
	}
	if t.Name != "" && strings.Contains(t.Name, ".") {
		return t.Name
	}
	return path.Join(t.Dir, t.Name+".rs")
}

func makeFinding(opt ParseOptions, ruleID, title, message string, cwes []string, uri string, line int) findings.Finding {
	if uri == "" {
		uri = fallbackURI(opt.Target)
		line = 0
	}
	family := opt.Family
	if family == "" {
		family = "fuzz"
	}
	message = stripContainerMessage(message, opt.MountPath)
	f := findings.Finding{
		RuleID:   ruleID,
		Title:    title,
		Message:  message,
		Severity: findings.High,
		CWEs:     cwes,
		Location: findings.Location{URI: uri, StartLine: line},
		Family:   family,
		Sources:  []findings.Source{{Plugin: opt.Plugin, RuleID: ruleID}},
		Verdict:  findings.Tool,
		Variant:  opt.Target.Name,
	}
	f.RedactCredentials()
	f.ComputeFingerprint()
	return f
}

// ParseGoFuzz parses combined stdout+stderr from `go test -fuzz=...`.
func ParseGoFuzz(r io.Reader, opt ParseOptions) ParseResult {
	text := readCleanOutput(r)
	lines := strings.Split(text, "\n")

	if reGoBuildErr.MatchString(text) {
		return ParseResult{Problem: lastNonEmptyLine(text)}
	}

	var (
		hasFail   bool
		detail    string
		frameURI  string
		frameLine int
		lastExecs string
	)
	for _, line := range lines {
		if m := reGoExecs.FindStringSubmatch(line); len(m) == 3 {
			lastExecs = fmt.Sprintf("%s execs (%s)", m[1], m[2])
		}
		if m := reGoFailLine.FindStringSubmatch(strings.TrimSpace(line)); len(m) == 2 {
			hasFail = true
			if opt.Target.Name == "" {
				opt.Target.Name = m[1]
			}
		}
		if hasFail && detail == "" {
			if idx := strings.Index(line, "panic:"); idx >= 0 {
				detail = strings.TrimSpace(line[idx:])
			} else if strings.Contains(line, ".go:") && !strings.Contains(line, "testing.go:") {
				// e.g. fuzz_test.go:12: message
				if trim := strings.TrimSpace(line); trim != "" && !strings.HasPrefix(trim, "--- FAIL:") {
					detail = trim
				}
			}
		}
		if m := reGoFrame.FindStringSubmatch(line); len(m) == 3 && frameURI == "" {
			if clean := stripMount(m[1], opt.MountPath); clean != "" && !strings.HasSuffix(clean, "/testing.go") && clean != "testing.go" {
				n, _ := strconv.Atoi(m[2])
				frameURI, frameLine = clean, n
			}
		}
	}

	if hasFail {
		msg := "Go fuzz target " + opt.Target.Display + " crashed"
		if opt.Target.Display == "" {
			msg = "Go fuzz target " + opt.Target.Name + " crashed"
		}
		if detail != "" {
			msg += ": " + detail
		}
		f := makeFinding(opt, "go-fuzz-crash", "Go fuzz target crashed", msg, []string{"CWE-20"}, frameURI, frameLine)
		return ParseResult{Findings: []findings.Finding{f}}
	}

	hasPass := false
	for _, line := range lines {
		if strings.TrimSpace(line) == "PASS" {
			hasPass = true
			break
		}
	}
	if !hasPass && opt.ExitCode != 0 {
		return ParseResult{Problem: lastNonEmptyLine(text)}
	}
	if strings.Contains(text, "no tests to run") {
		return ParseResult{Problem: lastNonEmptyLine(text)}
	}
	if lastExecs != "" {
		return ParseResult{Summary: lastExecs}
	}
	return ParseResult{Summary: "0 crashes"}
}

// ParseAtheris parses combined stdout+stderr from an Atheris/libFuzzer run.
func ParseAtheris(r io.Reader, opt ParseOptions) ParseResult {
	text := readCleanOutput(r)
	lines := strings.Split(text, "\n")

	if strings.Contains(text, "ERROR: no interesting inputs were found") {
		return ParseResult{Problem: lastNonEmptyLine(text)}
	}

	var (
		pyCrash   bool
		excLine   string
		pyURI     string
		pyLine    int
		sanMatch  []string
		sanURI    string
		sanLine   int
		libFuzErr bool
		doneStr   string
		inTrace   bool
	)
	for _, line := range lines {
		if m := reLibFuzzDone.FindStringSubmatch(line); len(m) == 3 {
			doneStr = m[1] + " runs in " + m[2]
		}
		if strings.Contains(line, "=== Uncaught Python exception: ===") {
			pyCrash = true
			inTrace = false
			continue
		}
		if pyCrash && !inTrace && excLine == "" {
			trim := strings.TrimSpace(line)
			if trim != "" && !strings.HasPrefix(trim, "Traceback ") {
				excLine = trim
			}
		}
		if pyCrash && strings.HasPrefix(strings.TrimSpace(line), "Traceback ") {
			inTrace = true
			continue
		}
		if pyCrash && inTrace {
			if m := rePyFrame.FindStringSubmatch(line); len(m) == 3 {
				if clean := stripMount(m[1], opt.MountPath); clean != "" && !strings.HasPrefix(clean, "atheris/") {
					n, _ := strconv.Atoi(m[2])
					pyURI, pyLine = clean, n
				}
			}
		}
		if m := reSanitizer.FindStringSubmatch(line); len(m) == 3 && sanMatch == nil {
			sanMatch = m
		}
		if sanMatch != nil && sanURI == "" {
			if m := reASanFrame.FindStringSubmatch(line); len(m) == 3 {
				if clean := stripMount(m[1], opt.MountPath); clean != "" {
					n, _ := strconv.Atoi(m[2])
					sanURI, sanLine = clean, n
				}
			}
		}
		if strings.Contains(line, "ERROR: libFuzzer:") {
			libFuzErr = true
		}
	}

	switch {
	case sanMatch != nil:
		msg := fmt.Sprintf("Atheris native extension crashed (%s: %s)", sanMatch[1], strings.TrimSpace(sanMatch[2]))
		f := makeFinding(opt, "atheris-crash", "Atheris fuzz target crashed", msg, []string{"CWE-119"}, sanURI, sanLine)
		return ParseResult{Findings: []findings.Finding{f}}
	case pyCrash || (libFuzErr && strings.Contains(text, "Test unit written to")):
		msg := "Atheris fuzz target crashed"
		if excLine != "" {
			msg += ": " + excLine
		}
		f := makeFinding(opt, "atheris-crash", "Atheris fuzz target crashed", msg, []string{"CWE-20"}, pyURI, pyLine)
		return ParseResult{Findings: []findings.Finding{f}}
	case opt.ExitCode != 0:
		return ParseResult{Problem: lastNonEmptyLine(text)}
	}
	if doneStr != "" {
		return ParseResult{Summary: doneStr}
	}
	return ParseResult{Summary: "0 crashes"}
}

// ParseCargoFuzz parses combined stdout+stderr from `cargo-fuzz run`.
func ParseCargoFuzz(r io.Reader, opt ParseOptions) ParseResult {
	text := readCleanOutput(r)
	lines := strings.Split(text, "\n")

	var (
		panicURI  string
		panicLine int
		panicMsg  string
		inPanic   bool
		sanMatch  []string
		sanURI    string
		sanLine   int
		libFuzErr bool
		doneStr   string
	)
	for _, line := range lines {
		if m := reLibFuzzDone.FindStringSubmatch(line); len(m) == 3 {
			doneStr = m[1] + " runs in " + m[2]
		}
		if m := reRustPanic.FindStringSubmatch(line); len(m) == 3 && panicMsg == "" {
			inPanic = true
			if clean := stripMount(m[1], opt.MountPath); clean != "" {
				n, _ := strconv.Atoi(m[2])
				panicURI, panicLine = clean, n
			}
			continue
		}
		if inPanic && panicMsg == "" {
			trim := strings.TrimSpace(line)
			if trim != "" {
				panicMsg = trim
				inPanic = false
			}
		}
		if m := reRustFrame.FindStringSubmatch(line); len(m) == 3 && panicURI == "" {
			if clean := stripMount(m[1], opt.MountPath); clean != "" && !strings.HasPrefix(clean, "rustc/") {
				n, _ := strconv.Atoi(m[2])
				panicURI, panicLine = clean, n
			}
		}
		if m := reSanitizer.FindStringSubmatch(line); len(m) == 3 && sanMatch == nil {
			sanMatch = m
		}
		if sanMatch != nil && sanURI == "" {
			if m := reASanFrame.FindStringSubmatch(line); len(m) == 3 {
				if clean := stripMount(m[1], opt.MountPath); clean != "" {
					n, _ := strconv.Atoi(m[2])
					sanURI, sanLine = clean, n
				}
			}
		}
		if strings.Contains(line, "ERROR: libFuzzer:") {
			libFuzErr = true
		}
	}

	switch {
	case sanMatch != nil:
		msg := fmt.Sprintf("cargo-fuzz target crashed (%s: %s)", sanMatch[1], strings.TrimSpace(sanMatch[2]))
		f := makeFinding(opt, "cargo-fuzz-crash", "cargo-fuzz target crashed", msg, []string{"CWE-119"}, sanURI, sanLine)
		return ParseResult{Findings: []findings.Finding{f}}
	case panicMsg != "" || (libFuzErr && strings.Contains(text, "Test unit written to")):
		msg := "cargo-fuzz target panicked"
		if panicMsg != "" {
			msg += ": " + panicMsg
		}
		f := makeFinding(opt, "cargo-fuzz-crash", "cargo-fuzz target crashed", msg, []string{"CWE-20"}, panicURI, panicLine)
		return ParseResult{Findings: []findings.Finding{f}}
	case opt.ExitCode != 0:
		return ParseResult{Problem: lastNonEmptyLine(text)}
	}
	if doneStr != "" {
		return ParseResult{Summary: doneStr}
	}
	return ParseResult{Summary: "0 crashes"}
}
