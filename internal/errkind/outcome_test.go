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
		{Request{}, NoAnswer}, // nothing came back
		// A status with the error that ended its body: no answer.
		{Request{Status: 200, Err: fmt.Errorf("read: %w", syscall.ECONNRESET)}, Reset},
		// A cancel is the tool's only when its side ended.
		{Request{Err: context.Canceled}, NoAnswer},
		{Request{Err: context.Canceled, ToolClosed: true}, ToolGaveUp},
		{Request{NotSent: true}, ToolGaveUp},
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
			o.Inconclusive() != (o != Answered && o != ToolGaveUp) || o.Answer() != (!unanswered && o != ToolGaveUp) {
			t.Errorf("outcome %d: unanswered %v, target failed %v, inconclusive %v, answer %v", o, o.Unanswered(), o.TargetFailed(), o.Inconclusive(), o.Answer())
		}
	}
}

// TestOneOutcomeRule fails when a function that feeds what failures are
// counted into decides a request outcome itself instead of calling
// OutcomeOf (fresh reviews of PR #102 found the same answer judged
// differently in three places, and decisions in files a list of files left
// out): a status compared with a number from 100 to 599, an
// http.Status name or status/100; a switch case on those; an error kind
// read with errors.Is or errors.As on errkind's or syscall's errors, with
// errkind.Of, or with a Timeout method. allowed lists the functions that
// are the one place for their own decision.
func TestOneOutcomeRule(t *testing.T) {
	// The rule reads what feeds the counts, wherever it is (option c, PR
	// #102: round 5 found decisions in files a list left out): every
	// function that writes a failure count, a gap, the proxy's stop or the
	// spec result, and every function those call, in any package (a
	// method by name, in its own package and in those it imports).
	// allowed lists, by "dir/file.go:func", the functions in that reach
	// that are the one place for their own decision, or that read a status
	// for something else.
	allowed := map[string]string{
		"publicmaps/publicmaps.go:SpecPathAnswer": "what an answer at a spec path shows (ADR 0076 item 5)",
		"siegekit/urltarget.go:findSpec":          "a spec URL the person named must answer 200; anything else fails, as on main",
		"ffuf/ffuf.go:ToFindings":                 "a tool's own report, read for findings",
		"runner/gitleaks.go:readRepoConfig":       "a number that is not a status",
		"egress/watch.go:Matches":                 "the host-block watch compares an answer with the block page (ADR 0071), not an outcome",
		"sandbox/sandbox.go:Run":                  "container exit codes, not statuses",
		"waiter/waiter.go:ParseStatus":            "an exit code's range, not a status",
	}
	root := filepath.Join("..", "..")
	scope, files := feedsCounts(t, root)
	used := map[string]bool{}
	checked := 0
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		key := filepath.Base(filepath.Dir(f)) + "/" + filepath.Base(f)
		for _, d := range outcomeDecisions(t, filepath.Base(f), src, nil) {
			fn := d[strings.LastIndex(d, " in ")+4:]
			if !scope[filepath.Base(filepath.Dir(f))+":"+fn] {
				continue
			}
			if _, ok := allowed[key+":"+fn]; ok {
				used[key+":"+fn] = true
				continue
			}
			t.Errorf("%s: %s decides a request outcome; use errkind.OutcomeOf", f, d)
		}
	}
	if checked < 80 {
		t.Fatalf("checked %d files", checked)
	}
	for k := range allowed {
		if !used[k] {
			t.Errorf("allowed %s decides nothing in the reach: remove it", k)
		}
	}
	// The reach holds what each round's findings were in.
	for _, fn := range []string{"egress:record", "egress:forward", "publicmaps:ProbeSpecs", "publicmaps:Note", "report:failureSentence", "siegekit:findSpec"} {
		if !scope[fn] {
			t.Errorf("%s is not in the rule's reach", fn)
		}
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
	_ = errkind.OutcomeOf(errkind.Request{Status: s})
	_ = errkind.OutcomeOf(errkind.Request{Err: e})
	_ = status != 0 || r.StatusCode == 0 || n != 0
	return s >= 500 || s == http.StatusTooManyRequests || s >= http.StatusInternalServerError || s/100 == 5 || s == 503 || len(v) > 100 || s != http.StatusSwitchingProtocols
}
// 429 and >= 500 in a comment
var v = "408 or 500"
`
	if d := outcomeDecisions(t, "x.go", []byte(probe), nil); len(d) != 13 {
		t.Errorf("found %d: %v, want 13", len(d), d)
	}
	// The proxy records each request from one place (forward's deferred
	// decision), so no hook can count it a second time.
	var records int
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || !strings.Contains(f, "egress") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		records += strings.Count(string(src), "p.record(")
	}
	if records != 1 {
		t.Errorf("the proxy records requests from %d places, want 1 (forward)", records)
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
	// A status read by its name, such as status != 0 (fresh review round
	// 4, PR #102: that counted an answer that broke off as answered).
	isStatusName := func(e ast.Expr) bool {
		var n string
		switch e := e.(type) {
		case *ast.Ident:
			n = e.Name
		case *ast.SelectorExpr:
			n = e.Sel.Name
		}
		n = strings.ToLower(n)
		return n == "status" || n == "statuscode"
	}
	isInt := func(e ast.Expr) bool {
		l, ok := e.(*ast.BasicLit)
		return ok && l.Kind == token.INT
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
		decisions := 0
		ast.Inspect(d, func(n ast.Node) bool {
			add := func(what string) { out = append(out, fmt.Sprintf("%s: %s in %s", fs.Position(n.Pos()), what, fn)) }
			switch n := n.(type) {
			case *ast.BinaryExpr:
				switch n.Op {
				case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
					if (isStatus(n.X) || isStatus(n.Y)) && !isLen(n.X) && !isLen(n.Y) ||
						isStatusName(n.X) && isInt(n.Y) || isStatusName(n.Y) && isInt(n.X) {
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
					case x != nil && x.Name == "errkind" && f.Sel.Name == "OutcomeOf":
						// One request is decided once: a second call in
						// one function decides it again (round 4).
						if decisions++; decisions > 1 {
							add("a second errkind.OutcomeOf")
						}
					}
				}
			}
			return true
		})
	}
	return out
}

// feedsCounts returns, as "pkg:func", every function under root's cmd and
// internal folders (errkind aside) that writes what failures are counted
// into (report.Failures, a Gap, public-maps' Failed, the proxy's stats and
// stop, the spec result), and every function those call: in their own
// package by name, and in another package through its import name. A
// method called on a value of another package is not followed. It also
// returns the files it read.
func feedsCounts(t *testing.T, root string) (map[string]bool, []string) {
	t.Helper()
	calls := map[string]map[string]bool{}
	sinks := map[string]bool{}
	var files []string
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || strings.Contains(p, string(filepath.Separator)+"errkind"+string(filepath.Separator)) {
				return err
			}
			files = append(files, p)
			f, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
			if err != nil {
				return err
			}
			pkg := filepath.Base(filepath.Dir(p))
			imported := map[string]bool{}
			for _, im := range f.Imports {
				path := strings.Trim(im.Path.Value, `"`)
				imported[path[strings.LastIndex(path, "/")+1:]] = true
			}
			for _, d := range f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				me := pkg + ":" + fd.Name.Name
				cs := map[string]bool{}
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.CallExpr:
						switch fun := n.Fun.(type) {
						case *ast.Ident:
							cs[pkg+":"+fun.Name] = true
						case *ast.SelectorExpr:
							if x, ok := fun.X.(*ast.Ident); ok && imported[x.Name] {
								cs[x.Name+":"+fun.Sel.Name] = true
							} else {
								// A method, of a value whose type is this
								// package's or one it imports.
								cs[pkg+":"+fun.Sel.Name] = true
								for q := range imported {
									cs[q+":"+fun.Sel.Name] = true
								}
							}
						}
					case *ast.SelectorExpr:
						switch n.Sel.Name {
						case "Failures", "AddGap", "Unreached", "ServerErrors", "record", "consecutive":
							sinks[me] = true
						}
					case *ast.CompositeLit:
						var name string
						switch ty := n.Type.(type) {
						case *ast.Ident:
							name = ty.Name
						case *ast.SelectorExpr:
							name = ty.Sel.Name
						}
						switch name {
						case "Failures", "Gap", "Failed", "specResult":
							sinks[me] = true
						}
					}
					return true
				})
				for c := range cs {
					if calls[me] == nil {
						calls[me] = map[string]bool{}
					}
					calls[me][c] = true
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	in := map[string]bool{}
	var walk func(string)
	walk = func(n string) {
		if in[n] {
			return
		}
		in[n] = true
		for c := range calls[n] {
			walk(c)
		}
	}
	for s := range sinks {
		walk(s)
	}
	return in, files
}
