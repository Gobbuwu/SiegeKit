package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRunErrorsConsumed fails when an error on the run's path is dropped
// (fresh review round 4, PR #102: Detect gained an error that its only
// caller checked but never said, so a hung engine read as "no engine"). In
// the packages a run goes through, an `if err != nil` block must use err,
// and the error of a run-path call is never assigned to _ or thrown away.
// allowed lists the blocks that drop an error on purpose ("file:func:var").
func TestRunErrorsConsumed(t *testing.T) {
	allowed := map[string]string{
		"scan.go:scan:err":      "os.Stat only tells a path from a URL",
		"data.go:dataFor:err":   "a missing or unreadable stamp is said as \"data age unknown\"",
		"deps.go:Ask:err":       "the end of the person's input ends the question",
		"egress.go:tunnel:err":  "the tool's own connection failed: nothing was sent to the target",
		"egress.go:forward:err": "the tool's request ended while waiting for the rate limit: nothing was sent",
	}
	// Calls on the run's path whose error must be used (qualified names
	// for package functions, method names for the engine's own).
	runPath := []string{"sandbox.Detect", "newEngine", "deps.Plan", "deps.PlanGo", "deps.Install", "runner.Run", "runner.RunURL", "runner.RunTargetOnly", "runner.Update", "StartRelay", "StopRelay", "forceRemove", "isPodman", "Pull", "HasImage"}
	root := filepath.Join("..", "..")
	var files []string
	for _, dir := range []string{"cmd/siegekit", "internal/runner", "internal/sandbox", "internal/deps", "internal/egress"} {
		m, err := filepath.Glob(filepath.Join(root, dir, "*.go"))
		if err != nil || len(m) == 0 {
			t.Fatalf("%s: %v", dir, err)
		}
		for _, f := range m {
			if !strings.HasSuffix(f, "_test.go") {
				files = append(files, f)
			}
		}
	}
	declared := map[string]bool{}
	used := map[string]bool{}
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range droppedErrors(t, filepath.Base(f), src, runPath, declared) {
			if _, ok := allowed[d.key]; ok {
				used[d.key] = true
				continue
			}
			t.Errorf("%s: %s", f, d.what)
		}
	}
	for _, name := range runPath {
		if !declared[name[strings.LastIndex(name, ".")+1:]] {
			t.Errorf("%s is not declared: update runPath", name)
		}
	}
	for k := range allowed {
		if !used[k] {
			t.Errorf("allowed %s matches nothing: remove it", k)
		}
	}

	// The rule finds what it is for.
	probe := `package x
func f() error {
	e, err := sandbox.Detect()
	if err != nil {
		return nil
	}
	_, _ = deps.Plan(ctx, e)
	r.StopRelay(name)
	if werr != nil {
		return werr
	}
	return nil
}
`
	if d := droppedErrors(t, "x.go", []byte(probe), runPath, map[string]bool{}); len(d) != 3 {
		t.Errorf("found %d: %v, want 3", len(d), d)
	}
}

type dropped struct{ key, what string }

// droppedErrors lists the dropped errors in src, and adds the functions it
// declares to declared.
func droppedErrors(t *testing.T, name string, src []byte, runPath []string, declared map[string]bool) []dropped {
	t.Helper()
	fs := token.NewFileSet()
	file, err := parser.ParseFile(fs, name, src, 0)
	if err != nil {
		t.Fatal(err)
	}
	onPath := func(e ast.Expr) string {
		c, ok := e.(*ast.CallExpr)
		if !ok {
			return ""
		}
		var q, n string
		switch f := c.Fun.(type) {
		case *ast.Ident:
			n = f.Name
		case *ast.SelectorExpr:
			n = f.Sel.Name
			if x, ok := f.X.(*ast.Ident); ok {
				q = x.Name + "." + n
			}
		}
		for _, p := range runPath {
			if p == q || p == n && !strings.Contains(p, ".") {
				return p
			}
		}
		return ""
	}
	uses := func(n ast.Node, v string) bool {
		found := false
		ast.Inspect(n, func(x ast.Node) bool {
			if id, ok := x.(*ast.Ident); ok && id.Name == v {
				found = true
			}
			return !found
		})
		return found
	}
	var out []dropped
	for _, d := range file.Decls {
		fn := "(top level)"
		switch d := d.(type) {
		case *ast.FuncDecl:
			fn = d.Name.Name
			declared[fn] = true
		case *ast.GenDecl: // a replaceable function, such as newEngine
			for _, s := range d.Specs {
				if v, ok := s.(*ast.ValueSpec); ok {
					for _, id := range v.Names {
						declared[id.Name] = true
					}
				}
			}
		}
		ast.Inspect(d, func(n ast.Node) bool {
			add := func(key, what string) {
				out = append(out, dropped{name + ":" + fn + ":" + key, fmt.Sprintf("%s: %s in %s", fs.Position(n.Pos()), what, fn)})
			}
			switch n := n.(type) {
			case *ast.IfStmt:
				b, ok := n.Cond.(*ast.BinaryExpr)
				if !ok || b.Op != token.NEQ {
					return true
				}
				v, ok := b.X.(*ast.Ident)
				nilY, ok2 := b.Y.(*ast.Ident)
				if ok && ok2 && nilY.Name == "nil" && strings.HasSuffix(strings.ToLower(v.Name), "err") && !uses(n.Body, v.Name) {
					add(v.Name, v.Name+" is checked but not used")
				}
			case *ast.AssignStmt:
				if len(n.Rhs) == 1 {
					if p := onPath(n.Rhs[0]); p != "" {
						if l, ok := n.Lhs[len(n.Lhs)-1].(*ast.Ident); ok && l.Name == "_" {
							add(p, "the error of "+p+" is assigned to _")
						}
					}
				}
			case *ast.ExprStmt:
				if p := onPath(n.X); p != "" {
					add(p, "the error of "+p+" is thrown away")
				}
			}
			return true
		})
	}
	return out
}
