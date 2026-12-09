package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/docs"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
)

// ADR 0090: refuted and inconclusive candidates are listed once each, at
// most MaxGaps, with no query, fragment or path parameter in their path,
// counted each, saved in report.json and said in one line.
func TestCandidates(t *testing.T) {
	f := NewFinish("access-control", "authz", "siegekit", "1")
	for i := 0; i < MaxGaps+3; i++ {
		f.Refute(RefutedOtherData, fmt.Sprintf("/r/%d?token=s3cr3t#frag", i), "GET as account B")
	}
	f.Refute(RefutedOtherData, "/r/0?token=other", "GET as account B") // the same once its query is gone
	f.Inconclusive(findings.NoControl, "/a;jsessionid=s3cr3t/b?x=1", "GET as account C: control not clear")
	f.Inconclusive(findings.NoControl, "/a/b?x=2", "GET as account C: control not clear")
	f.Ran(0)
	p := f.Done()
	if p.RefutedCount() != MaxGaps+4 || len(p.Refuted()) != MaxGaps || p.InconclusiveCount() != 2 || len(p.Inconclusive()) != 1 {
		t.Fatalf("refuted %d listed %d, inconclusive %d listed %d", p.RefutedCount(), len(p.Refuted()), p.InconclusiveCount(), len(p.Inconclusive()))
	}
	if got, want := p.Inconclusive()[0], (Candidate{Cause: "no-control", Path: "/a/b", Detail: "GET as account C: control not clear"}); got != want {
		t.Errorf("inconclusive %+v, want %+v", got, want)
	}
	if got := p.Refuted()[0]; got.Path != "/r/0" || got.Cause != "other-data" {
		t.Errorf("refuted %+v", got)
	}
	// Candidates do not change the status, the completeness or the
	// finding count (Q6).
	if p.Status() != Ran || p.Completeness() != NotProven || p.Findings() != 0 {
		t.Errorf("status %q completeness %q findings %d", p.Status(), p.Completeness(), p.Findings())
	}
	if got := p.CandidateNote(); got != "204 refuted; 2 proved nothing either way, to check by hand: /a/b (no-control: GET as account C: control not clear) and more (report.json lists up to 200 of each, each once, with its cause)" {
		t.Errorf("note %q", got)
	}
	var b bytes.Buffer
	r := &Run{Plugins: []PluginResult{p}}
	if err := WriteJSON(&b, r); err != nil {
		t.Fatal(err)
	}
	if s := b.String(); strings.Contains(s, "s3cr3t") || strings.Contains(s, "frag") || !strings.Contains(s, `"refutedCount": 204`) || !strings.Contains(s, `"inconclusiveCount": 2`) {
		t.Errorf("report.json:\n%s", s)
	}
	var back Run
	if err := json.Unmarshal(b.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if q := back.Plugins[0]; q.RefutedCount() != p.RefutedCount() || !reflect.DeepEqual(q.Refuted(), p.Refuted()) || !reflect.DeepEqual(q.Inconclusive(), p.Inconclusive()) {
		t.Error("candidates lost in a round trip")
	}
	var h bytes.Buffer
	if err := WriteHTML(&h, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.String(), "Not reported: 204 refuted") {
		t.Error("HTML report has no candidate line")
	}
	if NewFinish("x", "", "", "").Done().CandidateNote() != "" {
		t.Error("a note with no candidates")
	}
}

// TestAgentsGuideListsEveryLineField keeps the guide's description of a
// report line complete: every field of plugins[] (docs/embed_test.go
// reaches only exported types) and every refute cause (ADR 0090).
func TestAgentsGuideListsEveryLineField(t *testing.T) {
	for _, rt := range []reflect.Type{reflect.TypeFor[shown](), reflect.TypeFor[Candidate]()} {
		for i := range rt.NumField() {
			name, _, _ := strings.Cut(rt.Field(i).Tag.Get("json"), ",")
			if name != "" && name != "-" && !strings.Contains(docs.Agents, "`"+name+"`") {
				t.Errorf("%s.%s (%q) is not described in agents.md", rt.Name(), rt.Field(i).Name, name)
			}
		}
	}
	for _, c := range RefuteCauses {
		if !strings.Contains(docs.Agents, "`"+string(c)+"`") {
			t.Errorf("refute cause %q is not described in agents.md", c)
		}
	}
}
