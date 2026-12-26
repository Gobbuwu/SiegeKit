// Package hashcat validates password hash files and converts offline
// hashcat results into SiegeKit findings (ADR 0117). Both hashfiles and tool
// JSON reports are untrusted input (threat model T7/T9): sizes and line counts
// are capped, symlinks are refused, and raw hashes and plaintexts are never
// echoed into findings.
package hashcat

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
)

const (
	// MaxInputBytes is the largest hashfile accepted (16 MiB).
	MaxInputBytes = 16 << 20
	// MaxReportBytes is the largest runner JSON report accepted (32 MiB).
	MaxReportBytes = 32 << 20
	// MaxHashes is the maximum number of valid hash lines analyzed per scan.
	MaxHashes = 10000

	maxScannerLineBytes = 64 * 1024
)

// ErrNoValidHashes indicates a hashfile contained no recognizable hashes.
var ErrNoValidHashes = errors.New("no supported password hashes found")

// ModeInfo describes one supported hashcat hash mode.
type ModeInfo struct {
	Code          int
	Name          string
	RuleID        string
	HexNormalized bool
	WeakAlgorithm bool
	pattern       *regexp.Regexp
}

var modeTable = []ModeInfo{
	{Code: 3200, Name: "bcrypt", RuleID: "bcrypt", pattern: regexp.MustCompile(`^\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}$`)},
	{Code: 1800, Name: "sha512crypt", RuleID: "sha512crypt", pattern: regexp.MustCompile(`^\$6\$(?:rounds=\d+\$)?[^:\s$]{1,16}\$[./A-Za-z0-9]{43,128}$`)},
	{Code: 7400, Name: "sha256crypt", RuleID: "sha256crypt", pattern: regexp.MustCompile(`^\$5\$(?:rounds=\d+\$)?[^:\s$]{1,16}\$[./A-Za-z0-9]{32,128}$`)},
	{Code: 500, Name: "md5crypt", RuleID: "md5crypt", WeakAlgorithm: true, pattern: regexp.MustCompile(`^\$1\$[^:\s$]{1,16}\$[./A-Za-z0-9]{22}$`)},
	{Code: 1600, Name: "apr1", RuleID: "apr1", WeakAlgorithm: true, pattern: regexp.MustCompile(`^\$apr1\$[^:\s$]{1,16}\$[./A-Za-z0-9]{22}$`)},
	{Code: 10900, Name: "PBKDF2-HMAC-SHA256", RuleID: "pbkdf2-sha256", pattern: regexp.MustCompile(`^sha256:\d+:[^:\s]+:[^:\s]+$`)},
	{Code: 0, Name: "MD5", RuleID: "md5", HexNormalized: true, WeakAlgorithm: true, pattern: regexp.MustCompile(`^[0-9a-fA-F]{32}$`)},
	{Code: 1000, Name: "NTLM", RuleID: "ntlm", HexNormalized: true, WeakAlgorithm: true, pattern: regexp.MustCompile(`^[0-9a-fA-F]{32}$`)},
	{Code: 100, Name: "SHA-1", RuleID: "sha1", HexNormalized: true, WeakAlgorithm: true, pattern: regexp.MustCompile(`^[0-9a-fA-F]{40}$`)},
	{Code: 1400, Name: "SHA-256", RuleID: "sha256", HexNormalized: true, WeakAlgorithm: true, pattern: regexp.MustCompile(`^[0-9a-fA-F]{64}$`)},
	{Code: 1700, Name: "SHA-512", RuleID: "sha512", HexNormalized: true, WeakAlgorithm: true, pattern: regexp.MustCompile(`^[0-9a-fA-F]{128}$`)},
}

var modesByCode = func() map[int]ModeInfo {
	m := make(map[int]ModeInfo, len(modeTable))
	for _, info := range modeTable {
		m[info.Code] = info
	}
	return m
}()

// SupportedMode returns metadata for a supported hashcat mode code.
func SupportedMode(code int) (ModeInfo, bool) {
	info, ok := modesByCode[code]
	return info, ok
}

// ParseInputOptions controls hashfile parsing and hash mode selection.
type ParseInputOptions struct {
	ExplicitMode bool
	Mode         int
}

// InputEntry records one validated hash line from a hashfile.
type InputEntry struct {
	Line    int
	Account string
	Hash    string
	Mode    int
}

// InputGap records a hashfile line that could not be parsed or exceeded limits.
type InputGap struct {
	Line   int
	Cause  report.GapCause
	Reason string
}

// InputResult holds validated hashes, sorted detected modes, and parsing gaps.
type InputResult struct {
	Entries []InputEntry
	Modes   []int
	Gaps    []InputGap
}

// NormalizedForMode returns deduplicated, newline-terminated hashes for mode.
func (r InputResult) NormalizedForMode(mode int) []byte {
	seen := make(map[string]struct{})
	var b bytes.Buffer
	for _, e := range r.Entries {
		if e.Mode != mode {
			continue
		}
		if _, ok := seen[e.Hash]; ok {
			continue
		}
		seen[e.Hash] = struct{}{}
		b.WriteString(e.Hash)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// ReadInputFile validates path (regular file, no symlinks, <= MaxInputBytes)
// and parses password hashes from it.
func ReadInputFile(path string, opt ParseInputOptions) (InputResult, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return InputResult{}, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return InputResult{}, fmt.Errorf("%s is a symlink, which SiegeKit refuses to follow", path)
	}
	if !fi.Mode().IsRegular() {
		return InputResult{}, fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Size() > MaxInputBytes {
		return InputResult{}, fmt.Errorf("%s exceeds the %d MiB hashfile size limit", path, MaxInputBytes>>20)
	}
	f, err := openNoFollow(path)
	if err != nil {
		return InputResult{}, err
	}
	defer f.Close()

	opened, err := f.Stat()
	if err != nil {
		return InputResult{}, err
	}
	if !opened.Mode().IsRegular() {
		return InputResult{}, fmt.Errorf("%s is not a regular file", path)
	}
	if opened.Size() > MaxInputBytes {
		return InputResult{}, fmt.Errorf("%s exceeds the %d MiB hashfile size limit", path, MaxInputBytes>>20)
	}
	return ParseInput(f, opt)
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// ParseInput parses password hashes from r up to MaxInputBytes and MaxHashes.
func ParseInput(r io.Reader, opt ParseInputOptions) (InputResult, error) {
	var wantInfo ModeInfo
	if opt.ExplicitMode {
		var ok bool
		wantInfo, ok = SupportedMode(opt.Mode)
		if !ok {
			return InputResult{}, fmt.Errorf("unsupported --hash-mode %d", opt.Mode)
		}
	}

	cr := &countingReader{r: io.LimitReader(r, MaxInputBytes+1)}
	sc := bufio.NewScanner(cr)
	sc.Buffer(make([]byte, 0, 4096), maxScannerLineBytes)

	var out InputResult
	modeSet := make(map[int]struct{})
	overLimitRecorded := false
	gapLimitRecorded := false

	for lineNum := 1; sc.Scan(); lineNum++ {
		if cr.n > MaxInputBytes {
			return InputResult{}, fmt.Errorf("hashfile exceeds the %d MiB size limit", MaxInputBytes>>20)
		}
		line := strings.TrimSpace(strings.TrimSuffix(sc.Text(), "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(out.Entries) >= MaxHashes {
			if !overLimitRecorded {
				overLimitRecorded = true
				if len(out.Gaps) <= report.MaxGaps {
					out.Gaps = append(out.Gaps, InputGap{
						Line:   lineNum,
						Cause:  report.GapOverLimit,
						Reason: fmt.Sprintf("more than %d hashes in file; entries from line %d onward were skipped", MaxHashes, lineNum),
					})
				}
			}
			continue
		}

		account, hash, info, ok := parseLine(line, opt.ExplicitMode, wantInfo)
		if !ok {
			if len(out.Gaps) < report.MaxGaps {
				out.Gaps = append(out.Gaps, InputGap{
					Line:   lineNum,
					Cause:  report.GapNotParsed,
					Reason: fmt.Sprintf("line %d did not match a supported hash format", lineNum),
				})
			} else if !gapLimitRecorded {
				gapLimitRecorded = true
				out.Gaps = append(out.Gaps, InputGap{
					Line:   lineNum,
					Cause:  report.GapOverLimit,
					Reason: fmt.Sprintf("more than %d unparsed lines in file; further unparsed lines from line %d onward were omitted", report.MaxGaps, lineNum),
				})
			}
			continue
		}
		if info.HexNormalized {
			hash = strings.ToLower(hash)
		}
		out.Entries = append(out.Entries, InputEntry{
			Line:    lineNum,
			Account: cleanSingleLine(account),
			Hash:    hash,
			Mode:    info.Code,
		})
		modeSet[info.Code] = struct{}{}
	}
	if err := sc.Err(); err != nil {
		return InputResult{}, err
	}
	if cr.n > MaxInputBytes {
		return InputResult{}, fmt.Errorf("hashfile exceeds the %d MiB size limit", MaxInputBytes>>20)
	}
	if len(out.Entries) == 0 {
		return out, ErrNoValidHashes
	}
	out.Modes = make([]int, 0, len(modeSet))
	for m := range modeSet {
		out.Modes = append(out.Modes, m)
	}
	sort.Ints(out.Modes)
	return out, nil
}

func parseLine(line string, explicit bool, want ModeInfo) (account, hash string, info ModeInfo, ok bool) {
	if h, m, matched := matchCandidate(line, explicit, want); matched {
		return "", h, m, true
	}
	idx := strings.IndexByte(line, ':')
	if idx <= 0 || idx >= len(line)-1 {
		return "", "", ModeInfo{}, false
	}
	acct := strings.TrimSpace(line[:idx])
	rest := strings.TrimSpace(line[idx+1:])
	// Support /etc/shadow-style trailing colon metadata after modular crypt hashes.
	if strings.HasPrefix(rest, "$") {
		if end := strings.IndexByte(rest, ':'); end > 0 {
			rest = strings.TrimSpace(rest[:end])
		}
	}
	if h, m, matched := matchCandidate(rest, explicit, want); matched {
		return acct, h, m, true
	}
	return "", "", ModeInfo{}, false
}

func matchCandidate(cand string, explicit bool, want ModeInfo) (string, ModeInfo, bool) {
	if explicit {
		if want.pattern.MatchString(cand) {
			return cand, want, true
		}
		return "", ModeInfo{}, false
	}
	for _, m := range modeTable {
		// In auto mode, 32-hex hashes default to raw MD5 (0); NTLM (1000) is selected explicitly.
		if m.Code == 1000 {
			continue
		}
		if m.pattern.MatchString(cand) {
			return cand, m, true
		}
	}
	return "", ModeInfo{}, false
}

// ParseOptions controls conversion from drive_hashcat.py JSON output to Findings.
type ParseOptions struct {
	Plugin     string
	Family     string
	TargetFile string
	Entries    []InputEntry
}

type rawReport struct {
	Results []rawModeResult `json:"results"`
}

type rawModeResult struct {
	Mode          int      `json:"mode"`
	ExitCode      int      `json:"exit_code"`
	CrackedHashes []string `json:"cracked_hashes"`
	Error         string   `json:"error"`
}

// Parse reads a drive_hashcat.py JSON report and converts cracked hashes into
// redacted SiegeKit findings mapped back to input lines and accounts.
func Parse(r io.Reader, opt ParseOptions) ([]findings.Finding, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxReportBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxReportBytes {
		return nil, fmt.Errorf("hashcat report exceeds %d MiB limit", MaxReportBytes>>20)
	}
	var rep rawReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("parse hashcat report: %w", err)
	}
	if len(rep.Results) == 0 {
		return nil, errors.New("hashcat report missing results")
	}

	target := cleanSingleLine(opt.TargetFile)
	if target == "" {
		target = "hashfile"
	}

	crackedByMode := make(map[int]map[string]struct{}, len(rep.Results))
	for _, res := range rep.Results {
		if res.ExitCode != 0 && res.ExitCode != 1 {
			msg := cleanSingleLine(res.Error)
			if msg == "" {
				msg = fmt.Sprintf("hashcat exited with code %d for mode %d", res.ExitCode, res.Mode)
			}
			return nil, errors.New(msg)
		}
		info, _ := SupportedMode(res.Mode)
		set := crackedByMode[res.Mode]
		if set == nil {
			set = make(map[string]struct{}, len(res.CrackedHashes))
			crackedByMode[res.Mode] = set
		}
		for _, rawHash := range res.CrackedHashes {
			h := strings.TrimSpace(rawHash)
			if h == "" {
				continue
			}
			if info.HexNormalized {
				h = strings.ToLower(h)
			}
			set[h] = struct{}{}
		}
	}

	out := make([]findings.Finding, 0)
	for _, entry := range opt.Entries {
		set := crackedByMode[entry.Mode]
		if len(set) == 0 {
			continue
		}
		if _, cracked := set[entry.Hash]; !cracked {
			continue
		}
		info, ok := SupportedMode(entry.Mode)
		if !ok {
			info = ModeInfo{Code: entry.Mode, Name: "mode " + strconv.Itoa(entry.Mode), RuleID: "mode-" + strconv.Itoa(entry.Mode)}
		}
		ruleID := "hashcat-" + info.RuleID
		masked := findings.MaskSecret(entry.Hash)
		who := "password hash"
		if entry.Account != "" {
			who = fmt.Sprintf("password hash for account %s", entry.Account)
		}
		algoNote := fmt.Sprintf(" (%s, mode %d)", info.Name, info.Code)
		cwes := []string{"CWE-521"}
		weakNote := ""
		if isWeakHashEffort(info, entry.Hash) {
			cwes = append(cwes, "CWE-916")
			weakNote = " The hash also uses a legacy algorithm or insufficient work factor that permits rapid offline brute force."
		}
		f := findings.Finding{
			RuleID:   ruleID,
			Title:    fmt.Sprintf("Weak password cracked from %s hash", info.Name),
			Message:  fmt.Sprintf("%s line %d contains a %s%s that was cracked offline using SiegeKit's bundled common-password dictionary (%s).%s Replace the password with a long unique value and store hashes with Argon2id or bcrypt (cost >= 12).", target, entry.Line, who, algoNote, masked, weakNote),
			Severity: findings.High,
			CWEs:     cwes,
			Location: findings.Location{URI: target, StartLine: entry.Line},
			Snippet:  masked,
			Family:   opt.Family,
			Sources:  []findings.Source{{Plugin: opt.Plugin, RuleID: ruleID}},
			Variant:  fmt.Sprintf("mode:%d:%s", entry.Mode, entry.Account),
			Verdict:  findings.Tool,
		}
		f.ComputeFingerprint()
		out = append(out, f)
	}

	out = findings.Dedupe(out)
	if out == nil {
		return []findings.Finding{}, nil
	}
	return out, nil
}

func isWeakHashEffort(info ModeInfo, hash string) bool {
	if info.WeakAlgorithm {
		return true
	}
	switch info.Code {
	case 3200:
		parts := strings.SplitN(hash, "$", 5)
		if len(parts) >= 4 {
			if cost, err := strconv.Atoi(parts[2]); err == nil && cost < 10 {
				return true
			}
		}
	case 10900:
		parts := strings.SplitN(hash, ":", 4)
		if len(parts) >= 3 {
			if iter, err := strconv.Atoi(parts[1]); err == nil && iter < 100000 {
				return true
			}
		}
	case 1800, 7400:
		const prefix = "$rounds="
		if idx := strings.Index(hash, prefix); idx >= 0 {
			rest := hash[idx+len(prefix):]
			if end := strings.IndexByte(rest, '$'); end > 0 {
				if rounds, err := strconv.Atoi(rest[:end]); err == nil && rounds < 5000 {
					return true
				}
			}
		}
	}
	return false
}

func cleanSingleLine(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s))
}
