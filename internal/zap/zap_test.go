package zap

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("should not read") }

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

	t.Run("active scan stopped stat skips stdout read", func(t *testing.T) {
		stats := `{"statistics":{"stats.ascan.stopped":1},"afPlanErrors":[]}`
		st, err := ReadStatus(strings.NewReader(stats), failReader{}, limits)
		if err != nil {
			t.Fatal(err)
		}
		if !st.Stopped || !strings.Contains(st.Reason, "active scan") {
			t.Fatalf("got %+v", st)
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
	f.Fuzz(func(t *testing.T, stats, out []byte) {
		st, err := ReadStatus(bytes.NewReader(stats), bytes.NewReader(out), DurationLimits{SpiderMins: 5, PassiveWaitMins: 5, ActiveScanMins: 30})
		if err == nil && len(st.Reason) > 200 {
			t.Fatalf("overlong reason: %d", len(st.Reason))
		}
	})
}
