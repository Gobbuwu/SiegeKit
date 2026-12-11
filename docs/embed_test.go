package docs_test

import (
	"bytes"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/docs"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
)

// TestAgentsGuideListsEveryField keeps the guide in step with report.json:
// every JSON field an assistant can read is named in it.
func TestAgentsGuideListsEveryField(t *testing.T) {
	var b bytes.Buffer
	if err := report.WriteJSON(&b, &report.Run{}); err != nil || !strings.Contains(b.String(), `"schemaVersion": 1`) {
		t.Fatalf("report.json has no schemaVersion 1: %v", err)
	}
	if !strings.Contains(docs.Agents, "currently 1") {
		t.Error("guide does not state the current schemaVersion")
	}
	for _, v := range []any{report.Run{}, report.Environment{}, report.Engine{}, report.Languages{}, report.Comparison{}, report.PluginResult{}, report.Candidate{}, findings.Finding{}, findings.Location{}, findings.Source{}} {
		rt := reflect.TypeOf(v)
		for i := range rt.NumField() {
			name, _, _ := strings.Cut(rt.Field(i).Tag.Get("json"), ",")
			if name != "" && name != "-" && !strings.Contains(docs.Agents, "`"+name+"`") {
				t.Errorf("%s.%s (%q) is not described in agents.md", rt.Name(), rt.Field(i).Name, name)
			}
		}
	}
}

// TestAgentsGuideListsEveryBlocker keeps the guide's list of the reasons a
// finding is check-by-hand complete (ADR 0089).
func TestAgentsGuideListsEveryBlocker(t *testing.T) {
	for _, v := range []findings.Verdict{findings.Confirmed, findings.Tool, findings.CheckByHand} {
		if !strings.Contains(docs.Agents, "`"+string(v)+"`") {
			t.Errorf("verdict %q is not described in agents.md", v)
		}
	}
	for _, b := range findings.Blockers {
		if !strings.Contains(docs.Agents, "`"+string(b)+"`") {
			t.Errorf("blocker %q is not described in agents.md", b)
		}
	}
	for _, c := range report.RefuteCauses { // ADR 0090
		if !strings.Contains(docs.Agents, "`"+string(c)+"`") {
			t.Errorf("refute cause %q is not described in agents.md", c)
		}
	}
}

// TestAgentsGuideListsEveryCause keeps the guide's list of skip causes,
// stops, gap causes and completeness values complete (ADR 0041, ADR 0067, ADR 0102).
func TestAgentsGuideListsEveryCause(t *testing.T) {
	for _, c := range report.Causes {
		if !strings.Contains(docs.Agents, "`"+string(c)+"`") {
			t.Errorf("cause %q is not described in agents.md", c)
		}
	}
	for _, s := range report.Stops {
		if !strings.Contains(docs.Agents, "`"+string(s)+"`") {
			t.Errorf("stop %q is not described in agents.md", s)
		}
	}
	for _, g := range report.GapCauses {
		if !strings.Contains(docs.Agents, "`"+string(g)+"`") {
			t.Errorf("gap cause %q is not described in agents.md", g)
		}
	}
	for _, c := range report.CompletenessValues {
		if !strings.Contains(docs.Agents, "`"+string(c)+"`") {
			t.Errorf("completeness %q is not described in agents.md", c)
		}
	}
}

func TestEmbeddedGuideIsCurrent(t *testing.T) {
	b, err := os.ReadFile("agents.md")
	if err != nil || string(b) != docs.Agents {
		t.Fatalf("embedded guide differs from agents.md: %v", err)
	}
}

// TestAgentsGuideListsEveryLedgerField keeps docs/agents.md in step with
// ledger.json fields, route statuses, route sources, and untested causes.
func TestAgentsGuideListsEveryLedgerField(t *testing.T) {
	var b bytes.Buffer
	if err := report.WriteLedger(&b, &report.Run{Ledger: &report.Ledger{SchemaVersion: report.LedgerSchemaVersion}}); err != nil || !strings.Contains(b.String(), `"schemaVersion": 1`) {
		t.Fatalf("ledger.json has no schemaVersion 1: %v", err)
	}
	for _, v := range []any{report.Ledger{}, report.LedgerSummary{}, report.RouteEntry{}, report.RouteCheckEntry{}} {
		rt := reflect.TypeOf(v)
		for i := range rt.NumField() {
			name, _, _ := strings.Cut(rt.Field(i).Tag.Get("json"), ",")
			if name != "" && name != "-" && !strings.Contains(docs.Agents, "`"+name+"`") {
				t.Errorf("%s.%s (%q) is not described in agents.md", rt.Name(), rt.Field(i).Name, name)
			}
		}
	}
	for _, st := range report.RouteStatuses {
		if !strings.Contains(docs.Agents, "`"+string(st)+"`") {
			t.Errorf("route status %q is not described in agents.md", st)
		}
	}
	for _, src := range report.RouteSources {
		if !strings.Contains(docs.Agents, "`"+string(src)+"`") {
			t.Errorf("route source %q is not described in agents.md", src)
		}
	}
	for _, c := range report.UntestedCauses {
		if !strings.Contains(docs.Agents, "`"+string(c)+"`") {
			t.Errorf("untested cause %q is not described in agents.md", c)
		}
	}
}
