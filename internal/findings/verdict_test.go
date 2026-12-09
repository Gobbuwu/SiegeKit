package findings

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestVerdictErr(t *testing.T) {
	ok := []Finding{
		{Verdict: Tool},
		{Verdict: Confirmed},
		{Verdict: CheckByHand, Blocker: NoControl, Step: "open it"},
	}
	for _, f := range ok {
		if err := f.VerdictErr(); err != nil {
			t.Errorf("%+v: %v", f, err)
		}
	}
	bad := []Finding{
		{},
		{Verdict: "maybe"},
		{Verdict: CheckByHand, Step: "open it"},
		{Verdict: CheckByHand, Blocker: NoControl},
		{Verdict: CheckByHand, Blocker: "other", Step: "open it"},
		{Verdict: Confirmed, Blocker: NoControl},
		{Verdict: Tool, Step: "open it"},
	}
	for _, f := range bad {
		if f.VerdictErr() == nil {
			t.Errorf("%+v: no error", f)
		}
	}
}

// TestVerdictNotInFingerprint: the verdict can change between runs (a later
// check decides what an earlier one could not) and the issue stays the same.
func TestVerdictNotInFingerprint(t *testing.T) {
	a := Finding{RuleID: "r", Location: Location{URI: "u"}, Verdict: Tool}
	b := a
	b.ByHand(NoControl, "open it")
	a.ComputeFingerprint()
	b.ComputeFingerprint()
	if a.Fingerprint != b.Fingerprint {
		t.Fatal("the verdict changed the fingerprint")
	}
}

// TestDedupeKeepsStrongestVerdict: a merged finding keeps the strongest
// verdict with its own blocker and step, whichever source is more severe.
func TestDedupeKeepsStrongestVerdict(t *testing.T) {
	loc := Location{URI: "https://x/a"}
	tool := Finding{RuleID: "t", CWEs: []string{"CWE-1"}, Location: loc, Severity: High, Message: "tool", Verdict: Tool, Sources: []Source{{Plugin: "zap"}}}
	hand := Finding{RuleID: "o", CWEs: []string{"CWE-1"}, Location: loc, Severity: Medium, Message: "own", Sources: []Source{{Plugin: "own"}}}
	hand.ByHand(OutcomeUnseen, "look")
	handHigh := Finding{RuleID: "h", CWEs: []string{"CWE-1"}, Location: loc, Severity: High, Message: "own high", Sources: []Source{{Plugin: "own2"}}}
	handHigh.ByHand(NoControl, "other look")
	conf := Finding{RuleID: "c", CWEs: []string{"CWE-1"}, Location: loc, Severity: Low, Message: "conf", Verdict: Confirmed, Sources: []Source{{Plugin: "c"}}}
	for _, tc := range []struct {
		in   []Finding
		want Verdict
		b    Blocker
		msg  string
	}{
		{[]Finding{tool, hand}, CheckByHand, OutcomeUnseen, "tool"},
		{[]Finding{hand, tool}, CheckByHand, OutcomeUnseen, "tool"},
		{[]Finding{hand, conf}, Confirmed, "", "own"},
		{[]Finding{conf, tool, hand}, Confirmed, "", "tool"},
		{[]Finding{tool, tool}, Tool, "", "tool"},
		// Two check-by-hand findings: the step goes with the kept text.
		{[]Finding{hand, handHigh}, CheckByHand, NoControl, "own high"},
		{[]Finding{handHigh, hand}, CheckByHand, NoControl, "own high"},
	} {
		out := Dedupe(tc.in)
		if len(out) != 1 {
			t.Fatalf("%d findings, want 1", len(out))
		}
		f := out[0]
		if f.Verdict != tc.want || f.Blocker != tc.b || f.Message != tc.msg || f.VerdictErr() != nil {
			t.Errorf("got %s/%s/%q, want %s/%s/%q (%v)", f.Verdict, f.Blocker, f.Message, tc.want, tc.b, tc.msg, f.VerdictErr())
		}
	}
}

func TestVerdictJSON(t *testing.T) {
	f := Finding{RuleID: "r", Verdict: Tool}
	b, _ := json.Marshal(f)
	if !strings.Contains(string(b), `"verdict":"tool"`) || strings.Contains(string(b), "blocker") || strings.Contains(string(b), "step") {
		t.Errorf("tool: %s", b)
	}
	f.ByHand(PatternOnly, "look at it")
	b, _ = json.Marshal(f)
	var back Finding
	if err := json.Unmarshal(b, &back); err != nil || back.Verdict != CheckByHand || back.Blocker != PatternOnly || back.Step != "look at it" {
		t.Errorf("round trip: %s -> %+v, %v", b, back, err)
	}
}

// setLater lists the functions, as "dir/file.go:func", that build findings
// without a Verdict field and set the verdict on each one before returning
// it (ADR 0089). Every other finding literal names its Verdict. Each entry
// is backed by its package's tests of the verdicts it sets; an entry that
// no longer builds a finding fails this test so the list stays exact.
var setLater = map[string]string{
	"authz/authz.go:Findings":           "Replay.verdict or ByHand after each append",
	"authz/write.go:WriteFindings":      "the switch on the proof before append",
	"authz/authz.go:fingerprint":        "never reported: only its fingerprint is read",
	"authz/write.go:fingerprint":        "never reported: only its fingerprint is read",
	"ratelimit/ratelimit.go:Findings":   "ByHand(NoControl) before return",
	"publicmaps/publicmaps.go:Findings": "add sets Verdict on every finding",
}

// TestEveryFindingHasAVerdict reads the code of cmd and internal: every
// findings.Finding literal with fields names its Verdict, unless its
// function is in setLater, and no finding is made another way (a var
// declaration or new), where a missing verdict could not be seen.
func TestEveryFindingHasAVerdict(t *testing.T) {
	root := filepath.Join("..", "..")
	used := map[string]bool{}
	var bad []string
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, p, nil, 0)
			if err != nil {
				return err
			}
			rel := filepath.ToSlash(filepath.Join(filepath.Base(filepath.Dir(p)), filepath.Base(p)))
			// Each function, and each package-level variable, whose value
			// can hold a function that builds findings (a check's run).
			type part struct {
				name string
				node ast.Node
			}
			var parts []part
			for _, decl := range f.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					if d.Body != nil {
						parts = append(parts, part{d.Name.Name, d.Body})
					}
				case *ast.GenDecl:
					for _, sp := range d.Specs {
						if vs, ok := sp.(*ast.ValueSpec); ok {
							parts = append(parts, part{vs.Names[0].Name, vs})
						}
					}
				}
			}
			for _, pt := range parts {
				me := rel + ":" + pt.name
				ast.Inspect(pt.node, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.CompositeLit:
						var lits []*ast.CompositeLit
						if isFinding(n.Type) {
							lits = append(lits, n)
						} else if at, ok := n.Type.(*ast.ArrayType); ok && isFinding(at.Elt) {
							for _, e := range n.Elts {
								if c, ok := e.(*ast.CompositeLit); ok && c.Type == nil {
									lits = append(lits, c)
								}
							}
						}
						for _, c := range lits {
							if len(c.Elts) == 0 || hasKey(c, "Verdict") {
								continue
							}
							if _, ok := setLater[me]; ok {
								used[me] = true
								continue
							}
							bad = append(bad, fset.Position(c.Pos()).String()+" in "+me+": a finding with no Verdict")
						}
					case *ast.ValueSpec:
						if isFinding(n.Type) {
							bad = append(bad, fset.Position(n.Pos()).String()+" in "+me+": a finding declared with var; build it as a literal with its Verdict")
						}
					case *ast.CallExpr:
						if id, ok := n.Fun.(*ast.Ident); ok && id.Name == "new" && len(n.Args) == 1 && isFinding(n.Args[0]) {
							bad = append(bad, fset.Position(n.Pos()).String()+" in "+me+": new(findings.Finding)")
						}
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for me := range setLater {
		if !used[me] {
			bad = append(bad, me+": in setLater but builds no finding without a Verdict; remove it")
		}
	}
	slices.Sort(bad)
	for _, b := range bad {
		t.Error(b)
	}
}

func isFinding(e ast.Expr) bool {
	switch e := e.(type) {
	case *ast.SelectorExpr:
		x, ok := e.X.(*ast.Ident)
		return ok && x.Name == "findings" && e.Sel.Name == "Finding"
	case *ast.Ident:
		return e.Name == "Finding"
	}
	return false
}

func hasKey(c *ast.CompositeLit, name string) bool {
	for _, e := range c.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			if k, ok := kv.Key.(*ast.Ident); ok && k.Name == name {
				return true
			}
		}
	}
	return false
}
