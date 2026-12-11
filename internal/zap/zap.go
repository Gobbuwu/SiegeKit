// Package zap reads ZAP 2.17.0's traditional-json-plus companion report
// (zap-stats.json) and Automation Framework stdout (zap-out.txt) to detect
// plan errors and runs stopped by ZAP's own duration or scan caps
// (ADR 0067, ADR 0102). Tool output is untrusted input (threat model T7):
// sizes and lines are capped and values are only decoded.
package zap

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/logparse"
)

// MaxStatsSize is the largest zap-stats.json accepted, in bytes. The zap-stats
// report filters out real alerts (confidences: ["falsepositive"]) so it holds
// only statistics and afPlanErrors.
const MaxStatsSize = 8 << 20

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
	reJobTerminated = regexp.MustCompile(`Job\s+([A-Za-z0-9_-]{1,64})\s+terminated`)
	reJobFinished   = regexp.MustCompile(`Job\s+([A-Za-z0-9_-]{1,64})\s+finished,\s+time taken:\s+(\d{2}):(\d{2}):(\d{2})`)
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
		if c := logparse.CleanText(e, "", 200); c != "" {
			st.PlanErrors = append(st.PlanErrors, c)
		}
	}
	if raw, ok := doc.Statistics["stats.ascan.stopped"]; ok {
		if n, ok := parseInt64(raw); ok && n > 0 {
			st.Stopped = true
			st.Reason = "ZAP active scan stopped before finishing all rules"
		}
	}
	if outReader != nil && !st.Stopped {
		if err := readStdout(outReader, limits, &st); err != nil {
			return Status{}, err
		}
	}
	return st, nil
}

func readStdout(r io.Reader, limits DurationLimits, st *Status) error {
	err := logparse.ScanLines(r, MaxOutSize, MaxOutLine, func(line string) bool {
		if line == "" {
			return true
		}
		l := logparse.StripANSI(line)
		switch {
		case strings.Contains(l, "Plan stopped after reaching maximum"):
			st.Stopped = true
			st.Reason = "ZAP plan stopped at its maximum duration"
			return false
		case strings.Contains(l, "Job "):
			if m := reJobTerminated.FindStringSubmatch(l); len(m) == 2 {
				st.Stopped = true
				st.Reason = fmt.Sprintf("ZAP %s job stopped at its duration limit", m[1])
				return false
			}
			if m := reJobFinished.FindStringSubmatch(l); len(m) == 5 {
				secs := parseHMS(m[2], m[3], m[4])
				switch m[1] {
				case "spider":
					if limits.SpiderMins > 0 && secs >= limits.SpiderMins*60 {
						st.Stopped = true
						st.Reason = fmt.Sprintf("ZAP spider reached its %d-minute limit", limits.SpiderMins)
						return false
					}
				case "passiveScan-wait":
					if limits.PassiveWaitMins > 0 && secs >= limits.PassiveWaitMins*60 {
						st.Stopped = true
						st.Reason = fmt.Sprintf("ZAP passiveScan-wait reached its %d-minute limit", limits.PassiveWaitMins)
						return false
					}
				case "activeScan":
					if limits.ActiveScanMins > 0 && secs >= limits.ActiveScanMins*60 {
						st.Stopped = true
						st.Reason = fmt.Sprintf("ZAP activeScan reached its %d-minute limit", limits.ActiveScanMins)
						return false
					}
				}
			}
		}
		return true
	})
	if err != nil {
		return fmt.Errorf("read ZAP stdout: %w", err)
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
