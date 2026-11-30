package errkind

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// Every outcome is reached from the facts a request ends with.
func TestOutcomeOf(t *testing.T) {
	reached := map[Outcome]bool{}
	for _, c := range []struct {
		r    Request
		want Outcome
	}{
		{Request{Status: 200}, Answered},
		{Request{Status: 404}, Answered},
		{Request{Status: 401}, Answered},
		{Request{Status: 302}, Answered},
		{Request{Status: 499}, Answered},
		{Request{Status: 500}, ServerError},
		{Request{Status: 503}, ServerError},
		{Request{Status: 408}, TryAgain},
		{Request{Status: 429}, TryAgain},
		{Request{Status: 200, Err: fmt.Errorf("%w 10 bytes", ErrTooLarge)}, TooLarge},
		{Request{Err: context.DeadlineExceeded}, Timeout},
		{Request{Err: fmt.Errorf("dial: %w", syscall.ECONNREFUSED)}, Refused},
		{Request{Err: fmt.Errorf("read: %w", syscall.ECONNRESET)}, Reset},
		{Request{Err: errors.New("EOF")}, NoAnswer},
		// A cancel is the tool's only when its side ended.
		{Request{Err: context.Canceled}, NoAnswer},
		{Request{Err: context.Canceled, ToolClosed: true}, ToolGaveUp},
		{Request{Err: fmt.Errorf("read: %w", syscall.ECONNRESET), ToolClosed: true}, Reset},
		{Request{Err: fmt.Errorf("read: %w", syscall.ECONNRESET), BodyFailed: true}, ToolGaveUp},
	} {
		if got := OutcomeOf(c.r); got != c.want {
			t.Errorf("%+v: %v, want %v", c.r, got, c.want)
		}
		reached[c.want] = true
	}
	for o := Outcome(0); o < NumOutcomes; o++ {
		if !reached[o] {
			t.Errorf("outcome %d has no case", o)
		}
	}
	// What each outcome means for its consumers.
	for o := Outcome(0); o < NumOutcomes; o++ {
		unanswered := o == Timeout || o == Refused || o == Reset || o == NoAnswer
		if o.Unanswered() != unanswered || o.TargetFailed() != (unanswered || o == ServerError) ||
			o.Inconclusive() != (o != Answered && o != ToolGaveUp) {
			t.Errorf("outcome %d: unanswered %v, target failed %v, inconclusive %v", o, o.Unanswered(), o.TargetFailed(), o.Inconclusive())
		}
	}
}

// TestOneOutcomeRule fails when a consumer of request outcomes (the proxy
// and its stop, public-maps, the report and the runner that copies the
// proxy's counts) decides one itself instead of calling OutcomeOf (fresh
// reviews of PR #102 found the same answer judged differently in three
// places): a status compared with a number from 100 to 599, an
// http.Status name or status/100; a switch case on those; an error kind
// read with errors.Is or errors.As on errkind's or syscall's errors, with
// errkind.Of, or with a Timeout method. allowed lists the functions that
// are the one place for their own decision.
func TestOneOutcomeRule(t *testing.T) {
	allowed := map[string]bool{
		"publicmaps.go:SpecPathAnswer": true, // what an answer at a spec path shows (ADR 0076 item 5)
	}
	root := filepath.Join("..", "..")
	var files []string
	for _, dir := range []string{"internal/egress", "internal/publicmaps", "internal/report"} {
		m, err := filepath.Glob(filepath.Join(root, dir, "*.go"))
		if err != nil || len(m) == 0 {
			t.Fatalf("%s: %v", dir, err)
		}
		files = append(files, m...)
	}
	files = append(files, filepath.Join(root, "internal/runner/url.go"), filepath.Join(root, "internal/runner/active.go"))
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		for _, d := range outcomeDecisions(t, filepath.Base(f), src, allowed) {
			t.Errorf("%s: %s decides a request outcome; use errkind.OutcomeOf", f, d)
		}
	}
	if checked < 5 {
		t.Fatalf("checked %d files", checked)
	}
	// The rule finds what it is for, and not comments or strings.
	probe := `package x
func f(s int, e error, ne interface{ Timeout() bool }) bool {
	_ = errkind.Of(e)
	_ = errors.Is(e, errkind.ErrTimeout)
	_ = errors.Is(e, syscall.ECONNRESET)
	_ = ne.Timeout()
	switch s {
	case 503:
	}
	return s >= 500 || s == http.StatusTooManyRequests || s >= http.StatusInternalServerError || s/100 == 5 || s == 503 || len(v) > 100 || s != http.StatusSwitchingProtocols
}
// 429 and >= 500 in a comment
var v = "408 or 500"
`
	if d := outcomeDecisions(t, "x.go", []byte(probe), nil); len(d) != 10 {
		t.Errorf("found %d: %v, want 10", len(d), d)
	}
}

// outcomeDecisions lists the outcome decisions in Go source outside the
// allowed functions ("file:func").
func outcomeDecisions(t *testing.T, name string, src []byte, allowed map[string]bool) []string {
	t.Helper()
	fs := token.NewFileSet()
	file, err := parser.ParseFile(fs, name, src, 0)
	if err != nil {
		t.Fatal(err)
	}
	isStatus := func(e ast.Expr) bool {
		switch e := e.(type) {
		case *ast.BasicLit:
			n, err := strconv.Atoi(e.Value)
			return e.Kind == token.INT && err == nil && n >= 100 && n <= 599
		case *ast.SelectorExpr:
			x, ok := e.X.(*ast.Ident)
			// A protocol upgrade is not an outcome: it has no answer to judge.
			return ok && x.Name == "http" && strings.HasPrefix(e.Sel.Name, "Status") && e.Sel.Name != "StatusSwitchingProtocols"
		case *ast.BinaryExpr:
			l, ok := e.Y.(*ast.BasicLit)
			return e.Op == token.QUO && ok && l.Value == "100"
		}
		return false
	}
	isKind := func(e ast.Expr) bool {
		s, ok := e.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		x, ok := s.X.(*ast.Ident)
		return ok && (x.Name == "errkind" && strings.HasPrefix(s.Sel.Name, "Err") || x.Name == "syscall")
	}
	isLen := func(e ast.Expr) bool { // a length, such as len(host) > 100
		c, ok := e.(*ast.CallExpr)
		if !ok {
			return false
		}
		id, ok := c.Fun.(*ast.Ident)
		return ok && id.Name == "len"
	}
	var out []string
	for _, d := range file.Decls {
		fn := "(top level)"
		if fd, ok := d.(*ast.FuncDecl); ok {
			fn = fd.Name.Name
		}
		if allowed[name+":"+fn] {
			continue
		}
		ast.Inspect(d, func(n ast.Node) bool {
			add := func(what string) { out = append(out, fmt.Sprintf("%s: %s in %s", fs.Position(n.Pos()), what, fn)) }
			switch n := n.(type) {
			case *ast.BinaryExpr:
				switch n.Op {
				case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
					if (isStatus(n.X) || isStatus(n.Y)) && !isLen(n.X) && !isLen(n.Y) {
						add("a status comparison")
					}
				}
			case *ast.CaseClause:
				for _, e := range n.List {
					if isStatus(e) {
						add("a status case")
					}
				}
			case *ast.CallExpr:
				switch f := n.Fun.(type) {
				case *ast.SelectorExpr:
					x, _ := f.X.(*ast.Ident)
					switch {
					case x != nil && x.Name == "errkind" && f.Sel.Name == "Of":
						add("errkind.Of")
					case x != nil && x.Name == "errors" && (f.Sel.Name == "Is" || f.Sel.Name == "As") && len(n.Args) == 2 && isKind(n.Args[1]):
						add("an error kind")
					case f.Sel.Name == "Timeout" && len(n.Args) == 0:
						add("a Timeout method")
					}
				}
			}
			return true
		})
	}
	return out
}
