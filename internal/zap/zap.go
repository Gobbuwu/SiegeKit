// Package zap reads ZAP 2.17.0's traditional-json-plus companion report
// (zap-stats.json) and Automation Framework stdout (zap-out.txt) to detect
// plan errors and runs stopped by ZAP's own duration or scan caps
// (ADR 0067, ADR 0102). Tool output is untrusted input (threat model T7):
// sizes and lines are capped and values are only decoded.
package zap

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"slices"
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

// MaxSkippedRules caps the number of skipped/unstarted active scan rules returned.
const MaxSkippedRules = 500

// SkippedRule names a ZAP active scan rule that was skipped or never started
// during an active scan (ADR 0067, ADR 0103).
type SkippedRule struct {
	ID     int
	Name   string
	Reason string
}

// defaultActiveRules lists the 52 default-enabled active scan rules shipped in
// pinned docker.io/zaproxy/zap-stable@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af
// (ZAP 2.17.0 with ascanrules add-ons).
var defaultActiveRules = map[int]string{
	0:     "Directory Browsing",
	6:     "Path Traversal",
	7:     "Remote File Inclusion",
	10045: "Source Code Disclosure - /WEB-INF Folder",
	10047: "HTTPS Content Available via HTTP",
	10048: "Remote Code Execution - Shell Shock",
	10058: "GET for POST",
	10104: "User Agent Fuzzer",
	10106: "HTTP Only Site",
	20015: "Heartbleed OpenSSL Vulnerability",
	20017: "Source Code Disclosure - CVE-2012-1823",
	20018: "Remote Code Execution - CVE-2012-1823",
	20019: "External Redirect",
	30001: "Buffer Overflow",
	30002: "Format String Error",
	40003: "CRLF Injection",
	40008: "Parameter Tampering",
	40009: "Server Side Include",
	40012: "Cross Site Scripting (Reflected)",
	40014: "Cross Site Scripting (Persistent)",
	40016: "Cross Site Scripting (Persistent) - Prime",
	40017: "Cross Site Scripting (Persistent) - Spider",
	40018: "SQL Injection",
	40019: "SQL Injection - MySQL (Time Based)",
	40020: "SQL Injection - Hypersonic SQL (Time Based)",
	40021: "SQL Injection - Oracle (Time Based)",
	40022: "SQL Injection - PostgreSQL (Time Based)",
	40026: "Cross Site Scripting (DOM Based)",
	40027: "SQL Injection - MsSQL (Time Based)",
	40028: "ELMAH Information Leak",
	40029: "Trace.axd Information Leak",
	40032: ".htaccess Information Leak",
	40034: ".env Information Leak",
	40035: "Hidden File Finder",
	40042: "Spring Actuator Information Leak",
	40043: "Log4Shell",
	40044: "Exponential Entity Expansion (Billion Laughs Attack)",
	40045: "Spring4Shell",
	40048: "Remote Code Execution (React2Shell)",
	50000: "Script Active Scan Rules",
	90017: "XSLT Injection",
	90019: "Server Side Code Injection",
	90020: "Remote OS Command Injection",
	90021: "XPath Injection",
	90023: "XML External Entity Attack",
	90024: "Generic Padding Oracle",
	90026: "SOAP Action Spoofing",
	90029: "SOAP XML Injection",
	90034: "Cloud Metadata Potentially Exposed",
	90035: "Server Side Template Injection",
	90036: "Server Side Template Injection (Blind)",
	90037: "Remote OS Command Injection (Time Based)",
}

// DurationLimits are the configured minute caps of ZAP's Automation Framework
// jobs from the plugin manifest.
type DurationLimits struct {
	SpiderMins      int
	PassiveWaitMins int
	ActiveScanMins  int
	RuleMins        int
}

// Status holds the early-stop, plan-error, and rule-skip signals extracted
// from a ZAP run.
type Status struct {
	Stopped        bool
	Reason         string
	PlanErrors     []string
	SkippedRules   []SkippedRule
	DOMXSSRan      bool
	ReqBodyTooBig  int64
	RespBodyTooBig int64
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
	if raw, ok := doc.Statistics["stats.error.database.full"]; ok {
		if n, ok := parseInt64(raw); ok && n > 0 {
			st.Stopped = true
			st.Reason = "ZAP stopped after reaching its HSQLDB session size limit"
		}
	}
	if raw, ok := doc.Statistics["stats.error.diskspace.full"]; ok {
		if n, ok := parseInt64(raw); ok && n > 0 {
			st.Stopped = true
			st.Reason = "ZAP stopped after running out of space in /tmp"
		}
	}
	if raw, ok := doc.Statistics["stats.pscan.reqBodyTooBig"]; ok {
		if n, ok := parseInt64(raw); ok && n > 0 {
			st.ReqBodyTooBig = n
		}
	}
	if raw, ok := doc.Statistics["stats.pscan.respBodyTooBig"]; ok {
		if n, ok := parseInt64(raw); ok && n > 0 {
			st.RespBodyTooBig = n
		}
	}
	skippedIDs := map[int]bool{}
	for k, raw := range doc.Statistics {
		mid, ok := strings.CutPrefix(k, "stats.ascan.")
		if !ok {
			continue
		}
		idStr, ok := strings.CutSuffix(mid, ".skipped")
		if !ok {
			continue
		}
		id, err := strconv.Atoi(idStr)
		if err != nil || id < 0 || id > 1_000_000_000 || idStr != strconv.Itoa(id) || skippedIDs[id] {
			continue
		}
		if n, ok := parseInt64(raw); ok && n > 0 {
			skippedIDs[id] = true
			reason := "skipped"
			if limits.RuleMins > 0 {
				if traw, ok := doc.Statistics[fmt.Sprintf("stats.ascan.%d.time", id)]; ok {
					if tms, ok := parseInt64(traw); ok && tms >= int64(limits.RuleMins)*60_000-1000 {
						reason = fmt.Sprintf("stopped at %d-minute rule limit", limits.RuleMins)
					}
				}
			}
			st.SkippedRules = append(st.SkippedRules, SkippedRule{
				ID:     id,
				Name:   defaultActiveRules[id],
				Reason: reason,
			})
		}
	}
	if raw, ok := doc.Statistics["stats.ascan.started"]; ok {
		if n, ok := parseInt64(raw); ok && n > 0 {
			for id, name := range defaultActiveRules {
				if skippedIDs[id] {
					continue
				}
				startedKey := fmt.Sprintf("stats.ascan.%d.started", id)
				if sraw, ok := doc.Statistics[startedKey]; ok {
					if sn, ok := parseInt64(sraw); ok && sn > 0 {
						if id == 40026 {
							st.DOMXSSRan = true
						}
						continue
					}
				}
				st.SkippedRules = append(st.SkippedRules, SkippedRule{
					ID:     id,
					Name:   name,
					Reason: "never started",
				})
			}
		}
	}
	slices.SortFunc(st.SkippedRules, func(a, b SkippedRule) int {
		return cmp.Compare(a.ID, b.ID)
	})
	if len(st.SkippedRules) > MaxSkippedRules {
		st.SkippedRules = st.SkippedRules[:MaxSkippedRules]
	}
	if outReader != nil {
		if err := readStdout(outReader, limits, &st); err != nil {
			return Status{}, err
		}
	}
	return st, nil
}

const genericActiveStoppedReason = "ZAP active scan stopped before finishing all rules"

func readStdout(r io.Reader, limits DurationLimits, st *Status) error {
	setReason := func(reason string) {
		if st.Reason == "" || st.Reason == genericActiveStoppedReason {
			st.Reason = reason
		}
	}
	err := logparse.ScanLines(r, MaxOutSize, MaxOutLine, func(line string) bool {
		if line == "" {
			return true
		}
		l := logparse.StripANSI(line)
		switch {
		case strings.Contains(l, "No space left on device"):
			st.Stopped = true
			st.Reason = "ZAP stopped after running out of space in /tmp (No space left on device)"
			return false
		case strings.Contains(l, "org.parosproxy.paros.db.DatabaseException") || strings.Contains(l, "java.sql.SQLException") || strings.Contains(l, "org.hsqldb.HsqlException"):
			st.Stopped = true
			setReason("ZAP stopped after an internal HSQLDB database error")
		case strings.Contains(l, "Plan stopped after reaching maximum"):
			st.Stopped = true
			setReason("ZAP plan stopped at its maximum duration")
			return false
		case strings.Contains(l, "Job "):
			if m := reJobTerminated.FindStringSubmatch(l); len(m) == 2 {
				st.Stopped = true
				setReason(fmt.Sprintf("ZAP %s job stopped at its duration limit", m[1]))
				return false
			}
			if m := reJobFinished.FindStringSubmatch(l); len(m) == 5 {
				secs := parseHMS(m[2], m[3], m[4])
				switch m[1] {
				case "spider":
					if limits.SpiderMins > 0 && secs >= limits.SpiderMins*60 {
						st.Stopped = true
						setReason(fmt.Sprintf("ZAP spider reached its %d-minute limit", limits.SpiderMins))
						return false
					}
				case "passiveScan-wait":
					if limits.PassiveWaitMins > 0 && secs >= limits.PassiveWaitMins*60 {
						st.Stopped = true
						setReason(fmt.Sprintf("ZAP passiveScan-wait reached its %d-minute limit", limits.PassiveWaitMins))
						return false
					}
				case "activeScan":
					if limits.ActiveScanMins > 0 && secs >= limits.ActiveScanMins*60 {
						st.Stopped = true
						setReason(fmt.Sprintf("ZAP activeScan reached its %d-minute limit", limits.ActiveScanMins))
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
		if !math.IsNaN(f) && !math.IsInf(f, 0) && f >= math.MinInt64 && f < 9223372036854775808.0 && math.Trunc(f) == f {
			return int64(f), true
		}
		return 0, false
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		return v, err == nil
	}
	return 0, false
}
