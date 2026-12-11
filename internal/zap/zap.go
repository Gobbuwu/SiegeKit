// Package zap reads ZAP 2.17.0's traditional-json-plus companion report
// (zap-stats.json) and Automation Framework stdout (zap-out.txt) to detect
// plan errors and runs stopped by ZAP's own duration or scan caps
// (ADR 0067, ADR 0102). Tool output is untrusted input (threat model T7):
// sizes and lines are capped and values are only decoded.
package zap

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Gobbuwu/SiegeKit/internal/sarif"
)

// MaxStatsSize is the largest zap-stats.json accepted, in bytes.
const MaxStatsSize = sarif.MaxSize

// MaxOutSize is the largest zap-out.txt accepted, in bytes.
const MaxOutSize = 32 << 20

// MaxOutLine is the largest single stdout line inspected before truncation.
const MaxOutLine = 1 << 20

// MaxPlanErrors caps the number of Automation Framework plan errors returned.
const MaxPlanErrors = 50

// DurationLimits are the configured minute caps of ZAP's Automation Framework
// jobs from the plugin manifest.
type DurationLimits struct {
	SpiderMins      int
	PassiveWaitMins int
	ActiveScanMins  int
}

// Status holds the early-stop and plan-error signals extracted from a ZAP run.
type Status struct {
	Stopped    bool
	Reason     string
	PlanErrors []string
}

type statsDoc struct {
	Statistics   map[string]json.RawMessage `json:"statistics"`
	AFPlanErrors []string                   `json:"afPlanErrors"`
}

var (
	reANSI          = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	reJobTerminated = regexp.MustCompile(`Job\s+([A-Za-z0-9_-]+)\s+terminated`)
	reJobFinished   = regexp.MustCompile(`Job\s+([A-Za-z0-9_-]+)\s+finished,\s+time taken:\s+(\d{2}):(\d{2}):(\d{2})`)
)

// ReadStatus parses ZAP's zap-stats.json (required) and zap-out.txt (optional)
// and reports whether ZAP hit one of its own caps or recorded plan errors.
func ReadStatus(statsReader, outReader io.Reader, limits DurationLimits) (Status, error) {
	data, err := io.ReadAll(io.LimitReader(statsReader, MaxStatsSize+1))
	if err != nil {
		return Status{}, fmt.Errorf("read ZAP stats: %w", err)
	}
	if len(data) > MaxStatsSize {
		return Status{}, fmt.Errorf("ZAP stats larger than %d bytes", MaxStatsSize)
	}
	var doc statsDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return Status{}, fmt.Errorf("decode ZAP stats: %w", err)
	}
	if doc.Statistics == nil {
		return Status{}, errors.New("decode ZAP stats: missing statistics object")
	}

	var st Status
	for _, e := range doc.AFPlanErrors {
		if len(st.PlanErrors) >= MaxPlanErrors {
			break
		}
		if c := clean(e); c != "" {
			st.PlanErrors = append(st.PlanErrors, c)
		}
	}
	if raw, ok := doc.Statistics["stats.ascan.stopped"]; ok {
		if n, ok := parseInt64(raw); ok && n > 0 {
			st.Stopped = true
			st.Reason = "ZAP active scan stopped before finishing all rules"
		}
	}
	if outReader != nil {
		if err := readStdout(outReader, limits, &st); err != nil {
			return Status{}, err
		}
	}
	return st, nil
}

func readStdout(r io.Reader, limits DurationLimits, st *Status) error {
	data, err := io.ReadAll(io.LimitReader(r, MaxOutSize+1))
	if err != nil {
		return fmt.Errorf("read ZAP stdout: %w", err)
	}
	if len(data) > MaxOutSize {
		return fmt.Errorf("ZAP stdout larger than %d bytes", MaxOutSize)
	}
	for rem := data; len(rem) > 0 && !st.Stopped; {
		var raw []byte
		if idx := bytes.IndexByte(rem, '\n'); idx >= 0 {
			raw, rem = rem[:idx], rem[idx+1:]
		} else {
			raw, rem = rem, nil
		}
		if len(raw) > MaxOutLine {
			raw = raw[:MaxOutLine]
		}
		line := strings.TrimRight(string(raw), "\r")
		if line != "" {
			l := reANSI.ReplaceAllString(line, "")
			switch {
			case strings.Contains(l, "Plan stopped after reaching maximum"):
				st.Stopped = true
				st.Reason = "ZAP plan stopped at its maximum duration"
			case reJobTerminated.MatchString(l):
				m := reJobTerminated.FindStringSubmatch(l)
				st.Stopped = true
				st.Reason = fmt.Sprintf("ZAP %s job stopped at its duration limit", m[1])
			case reJobFinished.MatchString(l):
				m := reJobFinished.FindStringSubmatch(l)
				secs := parseHMS(m[2], m[3], m[4])
				switch m[1] {
				case "spider":
					if limits.SpiderMins > 0 && secs >= limits.SpiderMins*60 {
						st.Stopped = true
						st.Reason = fmt.Sprintf("ZAP spider reached its %d-minute limit", limits.SpiderMins)
					}
				case "passiveScan-wait":
					if limits.PassiveWaitMins > 0 && secs >= limits.PassiveWaitMins*60 {
						st.Stopped = true
						st.Reason = fmt.Sprintf("ZAP passiveScan-wait reached its %d-minute limit", limits.PassiveWaitMins)
					}
				case "activeScan":
					if limits.ActiveScanMins > 0 && secs >= limits.ActiveScanMins*60 {
						st.Stopped = true
						st.Reason = fmt.Sprintf("ZAP activeScan reached its %d-minute limit", limits.ActiveScanMins)
					}
				}
			}
		}
	}
	return nil
}

func parseHMS(hh, mm, ss string) int {
	h, _ := strconv.Atoi(hh)
	m, _ := strconv.Atoi(mm)
	s, _ := strconv.Atoi(ss)
	return h*3600 + m*60 + s
}

func parseInt64(raw json.RawMessage) (int64, bool) {
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n, true
	}
	var f float64
	if json.Unmarshal(raw, &f) == nil {
		return int64(f), true
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		return v, err == nil
	}
	return 0, false
}

func clean(s string) string {
	s = reANSI.ReplaceAllString(s, "")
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
