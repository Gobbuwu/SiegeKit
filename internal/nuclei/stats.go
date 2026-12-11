package nuclei

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// MaxStatsSize is the largest Nuclei stderr stats log accepted, in bytes.
const MaxStatsSize = 64 << 20

// MaxStatsLine is the largest single stats line inspected before truncation.
const MaxStatsLine = 1 << 20

// Stats holds the completion and stop signals read from Nuclei v3.11.1's
// stderr output when run with -stats -sj (ADR 0067, ADR 0102).
type Stats struct {
	Requests           uint64
	Total              uint64
	HasStats           bool
	TargetUnresponsive bool
}

var reANSI = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)

type statsLine struct {
	Requests json.RawMessage `json:"requests"`
	Total    json.RawMessage `json:"total"`
}

// ReadStats reads Nuclei's stderr log (captured with -stats -sj). Tool output
// is untrusted (threat model T7): total size and line length are capped.
func ReadStats(r io.Reader) (Stats, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxStatsSize+1))
	if err != nil {
		return Stats{}, fmt.Errorf("read Nuclei stats: %w", err)
	}
	if len(data) > MaxStatsSize {
		return Stats{}, fmt.Errorf("Nuclei stats log larger than %d bytes", MaxStatsSize)
	}
	var out Stats
	for rem := data; len(rem) > 0; {
		var raw []byte
		if idx := bytes.IndexByte(rem, '\n'); idx >= 0 {
			raw, rem = rem[:idx], rem[idx+1:]
		} else {
			raw, rem = rem, nil
		}
		if len(raw) > MaxStatsLine {
			raw = raw[:MaxStatsLine]
		}
		line := strings.TrimRight(string(raw), "\r")
		if line != "" {
			clean := strings.TrimSpace(reANSI.ReplaceAllString(line, ""))
			if strings.Contains(clean, "from target list as found unresponsive") {
				out.TargetUnresponsive = true
			}
			if strings.HasPrefix(clean, "{") && strings.HasSuffix(clean, "}") {
				var s statsLine
				if json.Unmarshal([]byte(clean), &s) == nil && len(s.Requests) > 0 && len(s.Total) > 0 {
					req, ok1 := parseUint(s.Requests)
					tot, ok2 := parseUint(s.Total)
					if ok1 && ok2 {
						out.Requests = req
						out.Total = tot
						out.HasStats = true
					}
				}
			}
		}
	}
	return out, nil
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
