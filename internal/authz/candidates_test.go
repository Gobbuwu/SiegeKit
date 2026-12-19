package authz

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
)

// TestEveryCandidateEnds is the read check's sum (ADR 0090, Q4): over
// every combination of answers, controls and second reads, a replay whose
// answer passed the first sign of a finding ends exactly once, reported
// (as Count counts it), refuted or inconclusive, and the counts the
// report gets add up: candidates = reported + refuted + inconclusive.
func TestEveryCandidateEnds(t *testing.T) {
	const login = "alice@x.test"
	order := `{"id":7,"owner":"alice@x.test","total":12}`
	ticked := ok(`{"t":13}`) // A's only value, changed between A's reads
	answers := []Answer{
		ok(order),
		ok(`{"id":7,"owner":"bob@x.test","total":3}`),    // A's form, other values
		ok(`{"id":7,"owner":"alice@x.test","total":13}`), // A's form, a value A's noise may hold
		ticked,
		ok(`<p>alice@x.test</p>`),
		{Status: 401, Body: []byte("log in")},
		{Err: "connection reset"},
	}
	short := []Answer{ok(order), ok(`{"id":7,"owner":"alice@x.test","total":13}`), ok(`<p>alice@x.test</p>`), {Status: 401}}
	firsts := []Answer{ok(order), ok(`<p>alice@x.test</p>`), ok(`{"t":12}`), ok(`{}`)}
	var all []Replay
	for _, path := range []string{"/api/orders/7", "/api/orders"} {
		for _, a := range firsts {
			for _, again := range []Answer{a, ok(`{"id":7,"owner":"alice@x.test","total":13}`), ticked, {Status: 500}} {
				for _, control := range []Answer{{}, ok(`{"error":"none"}`), a} {
					for _, b := range answers {
						for _, c := range short[1:] {
							for _, none := range short {
								// B alone, or B and C: C's ends are B's
								// with another sender.
								for _, tested := range [][2]bool{{true, true}, {true, false}} {
									r := Replay{Request: Request{Method: "GET", Path: path, Header: http.Header{}}, A: a, B: b, C: c, None: none,
										Again: again, Control: control, BTested: tested[0], CTested: tested[1]}
									r.noise, r.noiseOK = contentNoise(r.A, r.Again)
									all = append(all, r)
								}
							}
						}
					}
				}
			}
		}
	}
	var candidates int
	ends := map[string]int{}
	for _, r := range all {
		data := r.Outsider() || r.CrossAccount() || r.NoLogin(login)
		e, cand := r.candidate(login)
		if data && (!cand || e.kind != endReported) {
			t.Fatalf("a reported read is no reported candidate: %+v %+v", r, e)
		}
		if !cand {
			continue
		}
		candidates++
		if (e.kind == endReported) != data {
			t.Fatalf("candidate ends %+v, reported %v: %+v", e, data, r)
		}
		switch e.kind {
		case endReported:
			ends["reported"]++
			// The fingerprint a candidate carries is its finding's (ADR
			// 0092): each reported sender's finding has the one its end
			// would carry.
			for _, f := range Findings("http://o", Result{Replays: []Replay{r}}, login) {
				if f.RuleID != "no-login-secret" && f.Fingerprint != r.fingerprint("http://o", f.RuleID == "no-login-read") {
					t.Fatalf("%s fingerprint %s, candidate's %s: %+v", f.RuleID, f.Fingerprint, r.fingerprint("http://o", f.RuleID == "no-login-read"), r)
				}
			}
		case endInconclusive:
			if !findings.Blocker(e.cause).Valid() {
				t.Fatalf("blocker %q", e.cause)
			}
			ends[e.cause]++
			// Nothing left to compare happens only where no control can
			// be: a route with no ID. It is never a refutation (ADR 0090).
			if strings.HasSuffix(e.detail, "no value the app chose stayed the same between A's reads") {
				if hasID(r.Path) {
					t.Fatalf("nothing to compare on a route with an ID: %+v", r)
				}
				ends["nothing-to-compare"]++
			}
		case endRefuted:
			if !slices.Contains(report.RefuteCauses, report.RefuteCause(e.cause)) {
				t.Fatalf("cause %q", e.cause)
			}
			ends[e.cause]++
		default:
			t.Fatalf("end kind %d", e.kind)
		}
	}
	// Every end is reached (the table above covers each branch).
	for _, k := range []string{"reported", "other-data", "nothing-to-compare", "no-control", "outcome-unseen"} {
		if ends[k] == 0 {
			t.Errorf("no candidate ended %s: %v", k, ends)
		}
	}
	res := Result{Replays: all}
	c := Count(res, login)
	p := lineOf(res, login)
	if got := c.Cross + c.BOnly + c.NoLogin + p.RefutedCount() + p.InconclusiveCount(); got != candidates {
		t.Errorf("reported %d + refuted %d + inconclusive %d = %d, candidates %d", c.Cross+c.BOnly+c.NoLogin, p.RefutedCount(), p.InconclusiveCount(), got, candidates)
	}
	t.Logf("%d replays, %d candidates: %v", len(all), candidates, ends)
}

// TestEveryWriteCandidateEnds is the write replay's sum (ADR 0090, Q4): a
// sent replay that passed the first sign of a write taken is reported
// (accepted or undetermined) or refuted, never both and never dropped.
func TestEveryWriteCandidateEnds(t *testing.T) {
	page := ok("<h1>Item 1</h1><p>alice</p>")
	other := ok("<h1>Item 1</h1><p>bob</p>")
	var all []WriteReplay
	for _, method := range []string{"PUT", "POST", "DELETE"} {
		for _, tried := range []bool{false, true} {
			for _, fromSpec := range []bool{false, true} {
				for _, action := range []string{"", "a1b2"} {
					for _, answer := range []Answer{ok(`{"ok":true}`), page, {Status: 403}, {Status: 302}} {
						for _, mc := range []methodCheck{methodNotChecked, methodIgnored, methodOther, methodUnclear} {
							if method == "DELETE" && mc != methodNotChecked && answer.Status != 200 {
								continue
							}
							for _, after := range []Answer{page, other} {
								for _, blocked := range []bool{false, true} {
									r := WriteReplay{Write: Write{Method: method, Path: "/items/1", Action: action, FromSpec: fromSpec, Tried: tried, RecordedStatus: 200}, Who: AsB, Sent: "/items/1", Answer: answer, MethodCheck: mc,
										Read: true, ReadPath: "/items/1", Before: page, Again: page, After: after, Settle: after, Blocked: blocked, Control: Answer{Status: 404}}
									all = append(all, r)
								}
							}
						}
					}
				}
			}
		}
	}
	ends := map[report.RefuteCause]int{}
	reported := 0
	for _, r := range all {
		_, rep := r.Severity()
		c := r.refutedBy()
		if !r.Blocked && !r.took() && r.MethodCheck == methodNotChecked && c != "" {
			t.Fatalf("non-accepted answer refuted as candidate (%s): %+v", c, r)
		}
		if rep && c != "" {
			t.Fatalf("reported and refuted (%s): %+v", c, r)
		}
		if rep {
			reported++
			// The fingerprint a refuted or untested replay carries is the
			// one its finding has (ADR 0092), for every sender.
			for _, who := range []string{AsB, AsC, AsNoLogin} {
				x := r
				x.Who = who
				if fs := WriteFindings("http://o", WriteResult{Replays: []WriteReplay{x}}); len(fs) != 1 || fs[0].Fingerprint != x.fingerprint("http://o") {
					t.Fatalf("as %s: findings %+v, fingerprint %s", who, fs, x.fingerprint("http://o"))
				}
			}
		}
		if c != "" {
			ends[c]++
		}
	}
	if ends[report.RefutedMethodIgnored] == 0 || ends[report.RefutedByRead] == 0 || reported == 0 {
		t.Errorf("ends %v, reported %d", ends, reported)
	}
	f := report.NewFinish(WriteID, Family, "siegekit", "test")
	RecordWriteCandidates(f, "", WriteResult{Replays: all})
	f.Ran(0)
	if got := f.Done().RefutedCount(); got != ends[report.RefutedMethodIgnored]+ends[report.RefutedByRead] {
		t.Errorf("refuted %d, ends %v", got, ends)
	}
}

// lineOf is the line of a check that recorded res's candidates.
func lineOf(res Result, loginName string) report.PluginResult {
	f := report.NewFinish(ID, Family, "siegekit", "test")
	RecordCandidates(f, "", res, loginName)
	f.Ran(0)
	return f.Done()
}

// bare is cs without fingerprints, for tests that check what else a
// candidate says (TestEveryCandidateEnds checks the fingerprints).
func bare(t *testing.T, cs []report.Candidate) []report.Candidate {
	t.Helper()
	out := slices.Clone(cs)
	for i := range out {
		if out[i].Fingerprint == "" {
			t.Errorf("a candidate with no fingerprint: %+v", out[i])
		}
		out[i].Fingerprint = ""
	}
	return out
}
