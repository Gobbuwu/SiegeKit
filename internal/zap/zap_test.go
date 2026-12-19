package zap

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestReadStatus(t *testing.T) {
	limits := DurationLimits{SpiderMins: 5, PassiveWaitMins: 5, ActiveScanMins: 30}

	t.Run("clean run", func(t *testing.T) {
		stats := `{"@programName":"ZAP","statistics":{"stats.ascan.stopped":0,"automation.spider.urls.added":12},"afPlanErrors":[],"afPlanWarns":[]}`
		out := "Job spider started\nJob spider finished, time taken: 00:00:08\nJob passiveScan-wait started\nJob passiveScan-wait finished, time taken: 00:00:02\nJob report finished, time taken: 00:00:01\n"
		st, err := ReadStatus(strings.NewReader(stats), strings.NewReader(out), limits)
		if err != nil {
			t.Fatal(err)
		}
		if st.Stopped || len(st.PlanErrors) != 0 {
			t.Fatalf("got %+v", st)
		}
	})

	t.Run("active scan stopped stat with empty stdout", func(t *testing.T) {
		stats := `{"statistics":{"stats.ascan.stopped":1},"afPlanErrors":[]}`
		st, err := ReadStatus(strings.NewReader(stats), strings.NewReader(""), limits)
		if err != nil {
			t.Fatal(err)
		}
		if !st.Stopped || !strings.Contains(st.Reason, "active scan") {
			t.Fatalf("got %+v", st)
		}
	})

	t.Run("active scan stopped with No space left on device surfaces tmp error", func(t *testing.T) {
		stats := `{"statistics":{"stats.ascan.stopped":1},"afPlanErrors":[]}`
		out := "org.parosproxy.paros.db.DatabaseException: java.sql.SQLException: S1000 General error java.io.IOException: No space left on device\n"
		st, err := ReadStatus(strings.NewReader(stats), strings.NewReader(out), limits)
		if err != nil {
			t.Fatal(err)
		}
		if !st.Stopped || !strings.Contains(st.Reason, "No space left on device") {
			t.Fatalf("got %+v, want /tmp ENOSPC reason", st)
		}
	})

	t.Run("database exception on later caused-by No space left on device", func(t *testing.T) {
		stats := `{"statistics":{"stats.ascan.stopped":0},"afPlanErrors":[]}`
		out := "org.parosproxy.paros.db.DatabaseException: java.sql.SQLException\n\tCaused by: java.io.IOException: No space left on device\n"
		st, err := ReadStatus(strings.NewReader(stats), strings.NewReader(out), limits)
		if err != nil {
			t.Fatal(err)
		}
		if !st.Stopped || !strings.Contains(st.Reason, "No space left on device") {
			t.Fatalf("got %+v, want /tmp ENOSPC reason overriding generic DB error", st)
		}
	})

	t.Run("HSQLDB exception stops run without stats.ascan.stopped", func(t *testing.T) {
		stats := `{"statistics":{},"afPlanErrors":[]}`
		out := "ERROR org.parosproxy.paros.db.DatabaseException: java.sql.SQLException: file input/output error\n"
		st, err := ReadStatus(strings.NewReader(stats), strings.NewReader(out), limits)
		if err != nil {
			t.Fatal(err)
		}
		if !st.Stopped || !strings.Contains(st.Reason, "database error") {
			t.Fatalf("got %+v, want HSQLDB database error reason", st)
		}
	})

	t.Run("diskspace full stat stops run even when ascan.stopped is zero", func(t *testing.T) {
		stats := `{"statistics":{"stats.ascan.stopped":0,"stats.error.diskspace.full":1},"afPlanErrors":[]}`
		st, err := ReadStatus(strings.NewReader(stats), strings.NewReader(""), limits)
		if err != nil {
			t.Fatal(err)
		}
		if !st.Stopped || !strings.Contains(st.Reason, "running out of space in /tmp") {
			t.Fatalf("got %+v, want /tmp space reason from stats.error.diskspace.full", st)
		}
	})

	t.Run("database full stat overrides generic active scan stopped reason", func(t *testing.T) {
		stats := `{"statistics":{"stats.ascan.stopped":1,"stats.error.database.full":1},"afPlanErrors":[]}`
		st, err := ReadStatus(strings.NewReader(stats), strings.NewReader(""), limits)
		if err != nil {
			t.Fatal(err)
		}
		if !st.Stopped || !strings.Contains(st.Reason, "HSQLDB") {
			t.Fatalf("got %+v, want HSQLDB reason from stats.error.database.full", st)
		}
	})

	t.Run("spider job terminated", func(t *testing.T) {
		stats := `{"statistics":{},"afPlanErrors":[]}`
		out := "Job spider started\nJob spider terminated\nJob spider finished, time taken: 00:05:00\n"
		st, err := ReadStatus(strings.NewReader(stats), strings.NewReader(out), limits)
		if err != nil {
			t.Fatal(err)
		}
		if !st.Stopped || !strings.Contains(st.Reason, "spider") {
			t.Fatalf("got %+v", st)
		}
	})

	t.Run("overlong job name ignored", func(t *testing.T) {
		stats := `{"statistics":{},"afPlanErrors":[]}`
		out := "Job " + strings.Repeat("a", 200) + " terminated\n"
		st, err := ReadStatus(strings.NewReader(stats), strings.NewReader(out), limits)
		if err != nil {
			t.Fatal(err)
		}
		if st.Stopped || len(st.Reason) > 200 {
			t.Fatalf("overlong job name matched: %+v", st)
		}
	})

	t.Run("passiveScan-wait reached maxDuration", func(t *testing.T) {
		stats := `{"statistics":{},"afPlanErrors":[]}`
		out := "Job passiveScan-wait started\nJob passiveScan-wait finished, time taken: 00:05:01\n"
		st, err := ReadStatus(strings.NewReader(stats), strings.NewReader(out), limits)
		if err != nil {
			t.Fatal(err)
		}
		if !st.Stopped || !strings.Contains(st.Reason, "passiveScan-wait") {
			t.Fatalf("got %+v", st)
		}
	})

	t.Run("plan errors", func(t *testing.T) {
		stats := `{"statistics":{},"afPlanErrors":["Failed to access URL \u001b[31mbad\u001b[0m"]}`
		st, err := ReadStatus(strings.NewReader(stats), nil, limits)
		if err != nil {
			t.Fatal(err)
		}
		if len(st.PlanErrors) != 1 || strings.Contains(st.PlanErrors[0], "\x1b") {
			t.Fatalf("got %+v", st)
		}
	})

	t.Run("malformed stats JSON", func(t *testing.T) {
		if _, err := ReadStatus(strings.NewReader("{"), nil, limits); err == nil {
			t.Fatal("expected error")
		}
		if _, err := ReadStatus(strings.NewReader(`{}`), nil, limits); err == nil {
			t.Fatal("expected error for missing statistics object")
		}
		if MaxStatsSize > 8<<20 {
			t.Fatalf("MaxStatsSize = %d, want <= 8 MiB", MaxStatsSize)
		}
		big := bytes.Repeat([]byte(" "), MaxStatsSize+1)
		if _, err := ReadStatus(bytes.NewReader(big), nil, limits); err == nil {
			t.Fatal("expected error for oversized stats JSON")
		}
	})
}

func FuzzZAPStats(f *testing.F) {
	f.Add([]byte(`{"statistics":{"stats.ascan.stopped":0},"afPlanErrors":[]}`), []byte("Job spider finished, time taken: 00:00:05\n"))
	f.Add([]byte(`{"statistics":{"stats.ascan.stopped":1}}`), []byte("Job spider terminated\n"))
	f.Add([]byte(`{"statistics":{"stats.ascan.started":1,"stats.ascan.40026.skipped":1,"stats.pscan.respBodyTooBig":3}}`), []byte(""))
	f.Fuzz(func(t *testing.T, stats, out []byte) {
		st, err := ReadStatus(bytes.NewReader(stats), bytes.NewReader(out), DurationLimits{SpiderMins: 5, PassiveWaitMins: 5, ActiveScanMins: 30})
		if err == nil && len(st.Reason) > 200 {
			t.Fatalf("overlong reason: %d", len(st.Reason))
		}
		if err == nil && (st.ReqBodyTooBig < 0 || st.RespBodyTooBig < 0) {
			t.Fatalf("negative body skip count: %+v", st)
		}
	})
}

func TestReadStatusRulesAndBodyCaps(t *testing.T) {
	limits := DurationLimits{SpiderMins: 5, PassiveWaitMins: 5, ActiveScanMins: 30}

	t.Run("passive body size skips without active scan", func(t *testing.T) {
		stats := `{"statistics":{"stats.pscan.reqBodyTooBig":2,"stats.pscan.respBodyTooBig":15},"afPlanErrors":[]}`
		st, err := ReadStatus(strings.NewReader(stats), nil, limits)
		if err != nil {
			t.Fatal(err)
		}
		if len(st.SkippedRules) != 0 || st.ReqBodyTooBig != 2 || st.RespBodyTooBig != 15 {
			t.Fatalf("got %+v", st)
		}
	})

	t.Run("active rule skipped even when also started and non-canonical keys ignored", func(t *testing.T) {
		m := map[string]int64{
			"stats.ascan.started":        1,
			"stats.ascan.40026.skipped":  1,
			"stats.ascan.040026.skipped": 1,
			"stats.ascan.+40026.skipped": 1,
		}
		for id := range defaultActiveRules {
			m[fmt.Sprintf("stats.ascan.%d.started", id)] = 1
		}
		raw, err := json.Marshal(map[string]any{"statistics": m, "afPlanErrors": []string{}})
		if err != nil {
			t.Fatal(err)
		}
		st, err := ReadStatus(bytes.NewReader(raw), nil, limits)
		if err != nil {
			t.Fatal(err)
		}
		want := []SkippedRule{{ID: 40026, Name: "Cross Site Scripting (DOM Based)", Reason: "skipped"}}
		if !slices.Equal(st.SkippedRules, want) {
			t.Fatalf("SkippedRules = %+v, want %+v", st.SkippedRules, want)
		}
	})

	t.Run("never-started default rules and unknown skipped rule sorted by ID", func(t *testing.T) {
		m := map[string]int64{"stats.ascan.started": 1, "stats.ascan.99999.skipped": 2}
		for id := range defaultActiveRules {
			if id == 40018 || id == 90020 {
				continue
			}
			m[fmt.Sprintf("stats.ascan.%d.started", id)] = 1
		}
		raw, err := json.Marshal(map[string]any{"statistics": m, "afPlanErrors": []string{}})
		if err != nil {
			t.Fatal(err)
		}
		st, err := ReadStatus(bytes.NewReader(raw), nil, limits)
		if err != nil {
			t.Fatal(err)
		}
		want := []SkippedRule{
			{ID: 40018, Name: "SQL Injection", Reason: "never started"},
			{ID: 90020, Name: "Remote OS Command Injection", Reason: "never started"},
			{ID: 99999, Name: "", Reason: "skipped"},
		}
		if !slices.Equal(st.SkippedRules, want) {
			t.Fatalf("SkippedRules = %+v, want %+v", st.SkippedRules, want)
		}
	})

	t.Run("sort before truncating keeps default rules deterministically", func(t *testing.T) {
		m := map[string]int64{"stats.ascan.started": 1, "stats.ascan.40026.skipped": 1}
		for id := range defaultActiveRules {
			m[fmt.Sprintf("stats.ascan.%d.started", id)] = 1
		}
		for i := 100001; i <= 100600; i++ {
			m[fmt.Sprintf("stats.ascan.%d.skipped", i)] = 1
		}
		raw, err := json.Marshal(map[string]any{"statistics": m, "afPlanErrors": []string{}})
		if err != nil {
			t.Fatal(err)
		}
		for range 5 {
			st, err := ReadStatus(bytes.NewReader(raw), nil, limits)
			if err != nil {
				t.Fatal(err)
			}
			if len(st.SkippedRules) != MaxSkippedRules || st.SkippedRules[0].ID != 40026 || st.SkippedRules[0].Reason != "skipped" {
				t.Fatalf("got len=%d first=%+v", len(st.SkippedRules), st.SkippedRules[0])
			}
		}
	})

	t.Run("overflowing float64 statistic rejected", func(t *testing.T) {
		stats := `{"statistics":{"stats.pscan.respBodyTooBig":1e20,"stats.ascan.stopped":1e20,"stats.pscan.reqBodyTooBig":1.5},"afPlanErrors":[]}`
		st, err := ReadStatus(strings.NewReader(stats), nil, limits)
		if err != nil {
			t.Fatal(err)
		}
		if st.Stopped || st.RespBodyTooBig != 0 || st.ReqBodyTooBig != 0 {
			t.Fatalf("overflowing/fractional float accepted: %+v", st)
		}
	})

	t.Run("DOMXSSRan requires positive started without skipped", func(t *testing.T) {
		cases := []struct {
			name  string
			stats string
			want  bool
		}{
			{"ran", `{"statistics":{"stats.ascan.started":1,"stats.ascan.40026.started":1},"afPlanErrors":[]}`, true},
			{"skipped", `{"statistics":{"stats.ascan.started":1,"stats.ascan.40026.started":1,"stats.ascan.40026.skipped":1},"afPlanErrors":[]}`, false},
			{"ascan not started", `{"statistics":{"stats.ascan.started":0,"stats.ascan.40026.started":1},"afPlanErrors":[]}`, false},
			{"ascan absent", `{"statistics":{"stats.ascan.40026.started":1},"afPlanErrors":[]}`, false},
			{"40026 absent", `{"statistics":{"stats.ascan.started":1},"afPlanErrors":[]}`, false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				st, err := ReadStatus(strings.NewReader(tc.stats), nil, limits)
				if err != nil {
					t.Fatal(err)
				}
				if st.DOMXSSRan != tc.want {
					t.Errorf("DOMXSSRan = %v, want %v", st.DOMXSSRan, tc.want)
				}
			})
		}
	})

	t.Run("skipped rule at maxRuleDurationInMins reports rule-limit reason and keeps DOMXSSRan false", func(t *testing.T) {
		cases := []struct {
			name       string
			ruleMins   int
			timeMs     int64
			wantReason string
		}{
			{"hit 15m rule cap", 15, 900500, "stopped at 15-minute rule limit"},
			{"within 1s clock slack of 15m cap", 15, 899000, "stopped at 15-minute rule limit"},
			{"startup browser failure stays skipped", 15, 1200, "skipped"},
			{"zero RuleMins stays skipped", 0, 900500, "skipped"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				m := map[string]int64{
					"stats.ascan.started":       1,
					"stats.ascan.40026.skipped": 1,
					"stats.ascan.40026.time":    tc.timeMs,
				}
				for id := range defaultActiveRules {
					m[fmt.Sprintf("stats.ascan.%d.started", id)] = 1
				}
				raw, err := json.Marshal(map[string]any{"statistics": m, "afPlanErrors": []string{}})
				if err != nil {
					t.Fatal(err)
				}
				lim := limits
				lim.RuleMins = tc.ruleMins
				st, err := ReadStatus(bytes.NewReader(raw), nil, lim)
				if err != nil {
					t.Fatal(err)
				}
				want := []SkippedRule{{ID: 40026, Name: "Cross Site Scripting (DOM Based)", Reason: tc.wantReason}}
				if !slices.Equal(st.SkippedRules, want) {
					t.Fatalf("SkippedRules = %+v, want %+v", st.SkippedRules, want)
				}
				if st.DOMXSSRan {
					t.Errorf("DOMXSSRan = true when 40026 was skipped (%s), want false", tc.wantReason)
				}
			})
		}
	})
}

// TestBuiltinZAPManifestsDisableInsightsExitAutoAndSizeHeap holds PR #156.
// Leading hypothesis, read from the source of ZAP 2.17.0's insights add-on
// and not measured: on a HIGH insight (JVM heap at 95%, disk full, database
// full) and with no view, the add-on calls Control.exit, which discards the
// session (every alert) and ends the run with exit code 2. Gate run
// 50448064277 lost zap-active's findings with no cause named in the job log.
// Both ZAP plugins therefore turn the auto-exit off, and zap-active's heap is
// 1536 MiB, half its memory limit.
func TestBuiltinZAPManifestsDisableInsightsExitAutoAndSizeHeap(t *testing.T) {
	for _, id := range []string{"zap", "zap-active"} {
		t.Run(id, func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join("..", "..", "plugins", id, "plugin.json"))
			if err != nil {
				t.Fatal(err)
			}
			var m struct {
				Resources struct {
					MemoryMiB int `json:"memoryMiB"`
				} `json:"resources"`
				Run struct {
					Args []string `json:"args"`
				} `json:"run"`
			}
			if err := json.Unmarshal(b, &m); err != nil {
				t.Fatal(err)
			}
			args := m.Run.Args
			auto := slices.Index(args, "-autorun")
			cfg := slices.Index(args, "insights.exitAuto=false")
			if auto < 0 || cfg < 1 || cfg > auto || args[cfg-1] != "-config" {
				t.Errorf("%s: args %v lack \"-config insights.exitAuto=false\" before -autorun", id, args)
			}
			heap := 0
			for _, a := range args {
				if v, ok := strings.CutPrefix(a, "-Xmx"); ok {
					heap, _ = strconv.Atoi(strings.TrimSuffix(v, "m"))
				}
			}
			if heap <= 0 || heap > m.Resources.MemoryMiB/2 {
				t.Errorf("%s: heap %d MiB must be set and at most half of %d MiB", id, heap, m.Resources.MemoryMiB)
			}
			if id == "zap-active" && heap < 1536 {
				t.Errorf("%s: heap %d MiB, want at least 1536 MiB", id, heap)
			}
		})
	}
}
