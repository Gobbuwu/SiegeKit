package nuclei

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/logparse"
)

// MaxStatsSize is the largest Nuclei stderr stats log accepted, in bytes.
const MaxStatsSize = 64 << 20

// MaxStatsLine is the largest single stats line inspected before truncation.
const MaxStatsLine = 1 << 20

// Stats holds the completion and stop signals read from Nuclei v3.11.1's
// stderr output when run with -stats -sj (ADR 0067, ADR 0102).
type Stats struct {
	Requests              uint64
	Total                 uint64
	Matched               uint64
	HasStats              bool
	TargetUnresponsive    bool
	RuntimeErrorTemplates int
	SyntaxErrorTemplates  int
}

type statsLine struct {
	Requests json.RawMessage `json:"requests"`
	Total    json.RawMessage `json:"total"`
	Matched  json.RawMessage `json:"matched"`
}

// StoppedEarly reports whether Nuclei sent fewer requests than planned for a
// reason other than stop-at-first-match templates skipping remaining candidate
// paths after a match (e.g. graphql-detect in nuclei-templates 10.5.2).
func (st Stats) StoppedEarly() bool {
	if st.Total == 0 || st.Requests >= st.Total {
		return false
	}
	shortfall := st.Total - st.Requests
	if st.Matched == 0 || shortfall > st.Total/20 {
		return true
	}
	matchedCap := st.Matched
	if matchedCap > 1_000_000 {
		matchedCap = 1_000_000
	}
	return shortfall > matchedCap*32
}

// ReadStats reads Nuclei's stderr log (captured with -stats -sj). Tool output
// is untrusted (threat model T7): total size and line length are capped.
func ReadStats(r io.Reader) (Stats, error) {
	var out Stats
	err := logparse.ScanLines(r, MaxStatsSize, MaxStatsLine, func(line string) bool {
		if line == "" {
			return true
		}
		clean := strings.TrimSpace(logparse.StripANSI(line))
		if strings.Contains(clean, "from target list as found unresponsive") {
			out.TargetUnresponsive = true
		}
		if n, ok := parseTemplateErrorCount(clean, " templates with runtime error"); ok {
			out.RuntimeErrorTemplates = n
		}
		if n, ok := parseTemplateErrorCount(clean, " templates with syntax error"); ok {
			out.SyntaxErrorTemplates = n
		}
		if strings.HasPrefix(clean, "{") && strings.HasSuffix(clean, "}") {
			var s statsLine
			if json.Unmarshal([]byte(clean), &s) == nil && len(s.Requests) > 0 && len(s.Total) > 0 {
				req, ok1 := parseUint(s.Requests)
				tot, ok2 := parseUint(s.Total)
				if ok1 && ok2 {
					out.Requests = req
					out.Total = tot
					if len(s.Matched) > 0 {
						if m, ok3 := parseUint(s.Matched); ok3 {
							out.Matched = m
						}
					}
					out.HasStats = true
				}
			}
		}
		return true
	})
	if err != nil {
		return Stats{}, fmt.Errorf("read Nuclei stats: %w", err)
	}
	return out, nil
}

func parseTemplateErrorCount(clean, suffix string) (int, bool) {
	rest, ok := strings.CutPrefix(clean, "[WRN] Found ")
	if !ok {
		return 0, false
	}
	numStr, _, ok := strings.Cut(rest, suffix)
	if !ok || numStr == "" {
		return 0, false
	}
	for i := range len(numStr) {
		if numStr[i] < '0' || numStr[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(numStr)
	if err != nil || n <= 0 || n > 1_000_000 {
		return 0, false
	}
	return n, true
}

func parseUint(raw json.RawMessage) (uint64, bool) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		v, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
		return v, err == nil
	}
	var n uint64
	if json.Unmarshal(raw, &n) == nil {
		return n, true
	}
	return 0, false
}
