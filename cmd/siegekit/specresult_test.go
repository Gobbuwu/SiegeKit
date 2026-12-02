package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/openapi"
)

// Each consumer of the spec result handles every state: exactly one of
// "use it", "fail the checks that need it" and "do not run them" holds,
// and access-control is told when a spec may be served but was not read.
func TestSpecResultConsumers(t *testing.T) {
	s := &openapi.Spec{Source: "http://localhost:3000/openapi.json"}
	for st := specState(0); st < numSpecStates; st++ {
		r := specResult{state: st, spec: s, reason: "why"}
		effects := 0
		if r.Spec() != nil {
			effects++
		}
		if r.Failed() != "" {
			effects++
		}
		if r.Missing(true) != "" {
			effects++
		}
		if effects != 1 || r.Missing(false) != "" || (r.AuthzNote() != "") != (st == specUnknown) || r.Line(true) == "" || r.Line(false) == "" {
			t.Errorf("state %d: spec %v, failed %q, missing %q, authz %q, line %q", st, r.Spec(), r.Failed(), r.Missing(true), r.AuthzNote(), r.Line(true))
		}
	}
	if r := (specResult{state: specUnknown, reason: "x"}); r.Failed() != "x" || r.AuthzNote() != "; no routes from an OpenAPI spec: x" {
		t.Errorf("unknown: %q %q", r.Failed(), r.AuthzNote())
	}
}

// TestSpecResultReadInOnePlace fails when code outside findSpec and the
// specResult methods reads the result's state, or calls findSpec more than
// once, so a new consumer cannot decide "unknown" or "none" itself.
func TestSpecResultReadInOnePlace(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		fs := token.NewFileSet()
		file, err := parser.ParseFile(fs, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			allowed := fd.Name.Name == "findSpec"
			if fd.Recv != nil && len(fd.Recv.List) == 1 {
				if id, ok := fd.Recv.List[0].Type.(*ast.Ident); ok && id.Name == "specResult" {
					allowed = true
				}
			}
			ast.Inspect(fd, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.SelectorExpr:
					if n.Sel.Name == "state" && !allowed {
						t.Errorf("%s: %s reads the spec result's state; use its methods", fs.Position(n.Pos()), fd.Name.Name)
					}
				case *ast.CallExpr:
					if id, ok := n.Fun.(*ast.Ident); ok && id.Name == "findSpec" {
						calls++
					}
				}
				return true
			})
		}
	}
	if calls != 1 {
		t.Errorf("findSpec is called %d times, want 1", calls)
	}
}
