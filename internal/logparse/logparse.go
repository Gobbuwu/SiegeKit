// Package logparse provides bounded streaming log scanning, ANSI and control
// character sanitization, and quote-aware structured log field parsing for
// untrusted tool output (threat model T7, ADR 0067, ADR 0102).
package logparse

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Gobbuwu/SiegeKit/internal/sarif"
)

// MaxPathRunes caps any target-relative path extracted from untrusted tool
// output before it enters a report or terminal message (threat model T7).
const MaxPathRunes = 1024

var reANSI = regexp.MustCompile("\x1b(?:\\[[0-9;?]*[ -/]*[@-~]|\\][^\x07\x1b]*(?:\x07|\x1b\\\\))")

// StripANSI removes ANSI CSI and OSC escape sequences from s, returning s
// unchanged without running the regex when no ESC byte is present.
func StripANSI(s string) string {
	if strings.IndexByte(s, 0x1b) < 0 {
		return s
	}
	return reANSI.ReplaceAllString(s, "")
}

// CleanPath sanitizes a file path from untrusted tool output: strips ANSI
// escapes, invalid UTF-8, control characters, and outer whitespace before
// normalizing relative to mountPath, and caps length at MaxPathRunes.
func CleanPath(raw, mountPath string) string {
	p := StripANSI(raw)
	p = strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) || r == utf8.RuneError {
			return -1
		}
		return r
	}, strings.ToValidUTF8(p, ""))
	p = strings.TrimSpace(p)
	if m := strings.Trim(mountPath, "/"); m != "" {
		if p == "/"+m || p == "/"+m+"/" || p == "file:///"+m || p == "file:///"+m+"/" {
			return ""
		}
	}
	p = sarif.RelURI(p, mountPath)
	p = strings.TrimSpace(p)
	if rs := []rune(p); len(rs) > MaxPathRunes {
		p = string(rs[:MaxPathRunes])
	}
	return p
}

// CleanText sanitizes a free-text detail or error message from untrusted tool
// output: strips ANSI escapes and mountPath, collapses whitespace and removes
// control characters, and truncates to maxRunes runes if positive.
func CleanText(s, mountPath string, maxRunes int) string {
	s = StripANSI(s)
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
	if maxRunes > 0 {
		if rs := []rune(s); len(rs) > maxRunes {
			s = string(rs[:maxRunes]) + "…"
		}
	}
	return s
}

// SplitZerologLine splits a zerolog console-formatted line into its 3-letter
// level (if present), free-text message, and trailing key=value fields. Lines
// starting with "[git] " carry raw git stderr with no structured fields.
func SplitZerologLine(line string) (level, msg, fields string) {
	body := strings.TrimLeft(line, " \t")
	if body == "" {
		return "", "", ""
	}
	if sp := strings.IndexAny(body, " \t"); sp > 0 {
		first := body[:sp]
		afterFirst := strings.TrimLeft(body[sp:], " \t")
		if isZerologLevel(first) {
			level = first
			body = afterFirst
		} else if sp2 := strings.IndexAny(afterFirst, " \t"); sp2 > 0 {
			if isZerologLevel(afterFirst[:sp2]) {
				level = afterFirst[:sp2]
				body = strings.TrimLeft(afterFirst[sp2:], " \t")
			}
		} else if isZerologLevel(afterFirst) {
			return afterFirst, "", ""
		}
	}
	if strings.HasPrefix(body, "[git] ") {
		return level, body, ""
	}
	for i := 0; i < len(body); {
		if i > 0 && body[i-1] != ' ' && body[i-1] != '\t' {
			i++
			continue
		}
		if isFieldStart(body[i:]) {
			return level, strings.TrimSpace(body[:i]), body[i:]
		}
		// Advance to next whitespace.
		for i < len(body) && body[i] != ' ' && body[i] != '\t' {
			i++
		}
		for i < len(body) && (body[i] == ' ' || body[i] == '\t') {
			i++
		}
	}
	return level, strings.TrimSpace(body), ""
}

func isZerologLevel(s string) bool {
	switch s {
	case "TRC", "DBG", "INF", "WRN", "ERR", "FTL", "PNC":
		return true
	}
	return false
}

func isFieldStart(s string) bool {
	if len(s) < 2 {
		return false
	}
	c0 := s[0]
	if !((c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z') || c0 == '_') {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c == '=' {
			return true
		}
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return false
}

// ExtractField extracts the first key=value or key="quoted" field matching key
// from a logfmt/zerolog/slog field sequence. Scanning is quote-aware so key=
// inside another field's quoted value is ignored.
func ExtractField(s, key string) string {
	for i := 0; i < len(s); {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		// Skip standalone quoted tokens cleanly.
		if s[i] == '"' {
			i = skipQuoted(s, i)
			continue
		}
		keyStart := i
		for i < len(s) && s[i] != '=' && s[i] != ' ' && s[i] != '\t' {
			i++
		}
		if i >= len(s) || s[i] != '=' {
			continue
		}
		k := s[keyStart:i]
		i++ // consume '='
		valStart := i
		if i < len(s) && s[i] == '"' {
			end := skipQuoted(s, i)
			if k == key {
				raw := s[valStart:end]
				if len(raw) >= 2 && raw[len(raw)-1] == '"' {
					if uq, err := strconv.Unquote(raw); err == nil {
						return uq
					}
					return raw[1 : len(raw)-1]
				}
				return raw[1:]
			}
			i = end
			continue
		}
		for i < len(s) && s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n' {
			i++
		}
		if k == key {
			return s[valStart:i]
		}
	}
	return ""
}

func skipQuoted(s string, start int) int {
	for i := start + 1; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '"' {
			return i + 1
		}
	}
	return len(s)
}

// ScanLines streams r line by line with bounded memory. Lines longer than
// maxLine bytes are truncated to their first maxLine bytes and the remainder of
// the line is discarded until the next newline. If the stream exceeds maxBytes
// bytes before fn stops early, ScanLines returns an error.
func ScanLines(r io.Reader, maxBytes int64, maxLine int, fn func(line string) bool) error {
	if maxLine <= 0 {
		maxLine = 1 << 20
	}
	lr := &io.LimitedReader{R: r, N: maxBytes + 1}
	sc := bufio.NewScanner(lr)
	sc.Buffer(make([]byte, min(64<<10, maxLine)), maxLine+1)
	var skipping bool
	sc.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		idx := bytes.IndexByte(data, '\n')
		if skipping {
			if idx >= 0 {
				skipping = false
				return idx + 1, nil, nil
			}
			return len(data), nil, nil
		}
		if idx >= 0 {
			tok := dropCR(data[:idx])
			if len(tok) > maxLine {
				tok = tok[:maxLine]
			}
			return idx + 1, tok, nil
		}
		if len(data) >= maxLine {
			skipping = true
			return maxLine, dropCR(data[:maxLine]), nil
		}
		if atEOF {
			if len(data) == 0 {
				return 0, nil, nil
			}
			return len(data), dropCR(data), nil
		}
		return 0, nil, nil
	})
	stopped := false
	for sc.Scan() {
		if !fn(sc.Text()) {
			stopped = true
			break
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if !stopped && lr.N == 0 {
		return fmt.Errorf("log larger than %d bytes", maxBytes)
	}
	return nil
}

func dropCR(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] == '\r' {
		return b[:len(b)-1]
	}
	return b
}
