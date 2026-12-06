package errkind

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/cha"
	"golang.org/x/tools/go/callgraph/vta"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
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
		// Not sent, or a body the tool stopped sending, is the tool's.
		{Request{NotSent: true}, NotSent},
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
			o.Inconclusive() != (o != Answered && o != ToolGaveUp) || o.Answer() != (!unanswered && o != ToolGaveUp && o != NotSent) {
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
// errkind.Of, or with a Timeout method. allowed lists the decisions that
// are the one place for their own rule.
func TestOneOutcomeRule(t *testing.T) {
	// The rule reads what feeds the counts, wherever it is (option c, PR
	// #102: round 5 found decisions in files a list left out): every
	// function that writes a failure count, a gap, the proxy's stop or the
	// spec result, and every function those can call (feedsCounts).
	// allowed lists, by "dir/file.go:func: decision", the decisions in that
	// reach that are the one place for their own rule, or that read a
	// status for something else, such as what an answer shows once
	// OutcomeOf decided it was answered.
	allowed := map[string]string{
		"publicmaps/publicmaps.go:SpecPathAnswer: status == 200":                            "what an answer at a spec path shows (ADR 0076 item 5)",
		"publicmaps/publicmaps.go:SpecPathAnswer: status == 404":                            "what an answer at a spec path shows (ADR 0076 item 5)",
		"publicmaps/publicmaps.go:SpecPathAnswer: status == 410":                            "what an answer at a spec path shows (ADR 0076 item 5)",
		"siegekit/urltarget.go:findSpec: status != 200":                                     "a spec URL the person named must answer 200; anything else fails, as on main",
		"ffuf/ffuf.go:ToFindings: res.Status < 100":                                         "a tool's own report, read for findings",
		"ffuf/ffuf.go:ToFindings: res.Status > 599":                                         "a tool's own report, read for findings",
		"runner/gitleaks.go:readRepoConfig: errors.Is(err, syscall.ELOOP)":                  "a file that is a link, not a request",
		"egress/watch.go:Matches: b.Page.Status != 0":                                       "the host-block watch compares an answer with the block page (ADR 0071), not an outcome",
		"sandbox/sandbox.go:Run: res.ExitCode >= 125":                                       "container exit codes, not statuses",
		"sandbox/sandbox.go:Run: res.ExitCode <= 127":                                       "container exit codes, not statuses",
		"sandbox/sandbox.go:Run: res.ExitCode == 137":                                       "container exit codes, not statuses",
		"waiter/waiter.go:ParseStatus: st.Exit > 255":                                       "an exit code's range, not a status",
		"authz/write.go:answerIDs: status < 200":                                            "IDs are read only from a 2xx answer in the HAR file the person recorded, not a request SiegeKit sent",
		"authz/write.go:answerIDs: status >= 300":                                           "IDs are read only from a 2xx answer in the HAR file the person recorded, not a request SiegeKit sent",
		"backend/backend.go:Check: status == http.StatusOK":                                 "a too-large 200 holds data (what an answer shows, after OutcomeOf)",
		"backend/backend.go:Check: a.Status == http.StatusOK":                               "what an answered request for a name shows, after OutcomeOf",
		"backend/backend.go:Check: a.Status == http.StatusUnauthorized":                     "what an answered request for a name shows, after OutcomeOf",
		"backend/backend.go:Check: a.Status == http.StatusForbidden":                        "what an answered request for a name shows, after OutcomeOf",
		"backend/backend.go:Check: a.Status == http.StatusNotFound":                         "what an answered request for a name shows, after OutcomeOf",
		"manifest/manifest.go:Validate: c > 125":                                            "an exit code's range, not a status",
		"verify/verify.go:checkWellKnown: errkind.Status(resp.StatusCode) != http.StatusOK": "the ownership proof must answer 200; anything else fails it",
		"relay/relay.go:Serve: errors.Is(err, net.ErrClosed)":                               "the relay's own listener closing, not a request",
		"egress/egress.go:IsBlocked: errors.As(err, &b)":                                    "SiegeKit's own stop on a block page (ADR 0071), not how a request ended",
	}

	root := filepath.Join("..", "..")
	sinks, files := countSinks(t, root)
	scope, pkgs := feedsCounts(t, root, sinks)
	typed := typedDecisions(pkgs)
	used := map[string]bool{}
	checked := 0
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		dir := filepath.Base(filepath.Dir(f))
		abs, err := filepath.Abs(f)
		if err != nil {
			t.Fatal(err)
		}
		ds := outcomeDecisions(t, filepath.Base(f), src)
		seen := map[string]bool{}
		for _, d := range ds {
			seen[d.pos[strings.Index(d.pos, ":"):]] = true
		}
		for _, d := range typed[abs] {
			if !seen[d.pos[strings.Index(d.pos, ":"):]] {
				ds = append(ds, d)
			}
		}
		occurs := map[string]int{}
		for _, d := range ds {
			fn := d.fn
			if fn == "(top level)" {
				// A function literal in a package variable: the call
				// graph names it after the package's init (round 7).
				fn = "init"
			}
			if !scope[dir+":"+fn] {
				continue
			}
			// A decision is allowed, not its function, and each time it
			// is written: a second one in the same function, the same
			// text included, is checked (fresh review rounds 6 and 7, PR
			// #102: R2-1 could come back inside findSpec).
			k := dir + "/" + filepath.Base(f) + ":" + d.fn + ": " + d.text
			if occurs[k]++; occurs[k] > 1 {
				k += fmt.Sprintf(" #%d", occurs[k])
			}
			if allowed[k] != "" {
				used[k] = true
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
	// And what the reach must hold, none of them a sink: what static calls
	// alone miss (a method net/http calls, a function passed as a value;
	// with the backend's key check, which stood in Send's place, 5 of the
	// 7 failed with static calls only, measured in fresh review round 8),
	// the transport's facts, a sink's caller, RunURL, which fails without
	// the callers step (fresh review rounds 6 to 8, PR #102), and the
	// target session's Send, where every own check's request is decided
	// and tallied: the key check counts nothing itself since plan 03b, so
	// it left the reach, and a decision seeded in Send fails this test.
	for _, fn := range []string{"egress:RoundTrip", "egress:Read", "egress:facts", "runner:RunTargetOnly", "runner:finish", "egress:Send", "runner:RunURL"} {
		if sinks[fn] {
			t.Errorf("%s is a sink: name one that is reached, not one that counts", fn)
		}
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
	_ = errors.Is(e, context.DeadlineExceeded) || os.IsTimeout(e)
	return s >= 500 || s == http.StatusTooManyRequests || s >= http.StatusInternalServerError || s/100 == 5 || s == 503 || len(v) > 100 || s != http.StatusSwitchingProtocols
}
// 429 and >= 500 in a comment
var v = "408 or 500"
`
	if d := outcomeDecisions(t, "x.go", []byte(probe)); len(d) != 15 {
		t.Errorf("found %d: %v, want 15", len(d), d)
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

// decision is one outcome decision: where, what kind, the function it is
// in and its source text.
type decision struct{ pos, what, fn, text string }

func (d decision) String() string {
	return fmt.Sprintf("%s: %s in %s (%s)", d.pos, d.what, d.fn, d.text)
}

// outcomeDecisions lists the outcome decisions in Go source, by how they
// are written; typedDecisions adds those only types show.
func outcomeDecisions(t *testing.T, name string, src []byte) []decision {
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
		if !ok {
			return false
		}
		switch x.Name {
		case "errkind":
			return strings.HasPrefix(s.Sel.Name, "Err")
		case "syscall", "net":
			return true
		case "context", "os":
			// A deadline; a cancel is how a run ends, not a request.
			return strings.HasSuffix(s.Sel.Name, "DeadlineExceeded")
		}
		return false
	}
	isLen := func(e ast.Expr) bool { // a length, such as len(host) > 100
		c, ok := e.(*ast.CallExpr)
		if !ok {
			return false
		}
		id, ok := c.Fun.(*ast.Ident)
		return ok && id.Name == "len"
	}
	var out []decision
	for _, d := range file.Decls {
		fn := "(top level)"
		if fd, ok := d.(*ast.FuncDecl); ok {
			fn = fd.Name.Name
		}
		decisions := 0
		ast.Inspect(d, func(n ast.Node) bool {
			add := func(what string) {
				out = append(out, decision{fs.Position(n.Pos()).String(), what, fn, string(src[fs.Position(n.Pos()).Offset:fs.Position(n.End()).Offset])})
			}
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
					case x != nil && x.Name == "os" && f.Sel.Name == "IsTimeout":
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

// countSinks returns, as "pkg:func", every function under root's cmd and
// internal folders (errkind aside) that writes what failures are counted
// into: report.Failures, a Gap, public-maps' Failed, the proxy's stats and
// stop, or the spec result. It also returns the files it read.
func countSinks(t *testing.T, root string) (map[string]bool, []string) {
	t.Helper()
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
			for _, d := range f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				me := pkg + ":" + fd.Name.Name
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.SelectorExpr:
						switch n.Sel.Name {
						case "Failures", "AddGap", "AddFailure", "Unreached", "ServerErrors", "record", "consecutive":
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
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return sinks, files
}

// feedsCounts returns, as "pkg:func", the sinks and every function they
// call, by a typed call graph of the whole program, the standard library
// too (VTA, golang.org/x/tools): a call through an interface or a function
// value is followed to the functions it can reach, so a method net/http
// calls (a body's Read) or a function passed as a value (RunTargetOnly) is
// in the reach (fresh review round 6, PR #102: a reach by name missed
// both). A closure counts as the function it is written in.
func feedsCounts(t *testing.T, root string, sinks map[string]bool) (map[string]bool, []*packages.Package) {
	t.Helper()
	cfg := &packages.Config{Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedImports | packages.NeedDeps | packages.NeedTypes | packages.NeedSyntax | packages.NeedTypesInfo | packages.NeedTypesSizes, Dir: root}
	pkgs, err := packages.Load(cfg, "./cmd/...", "./internal/...")
	if err != nil {
		t.Fatal(err)
	}
	if packages.PrintErrors(pkgs) > 0 {
		t.Fatal("packages did not load")
	}
	prog, _ := ssautil.AllPackages(pkgs, ssa.InstantiateGenerics)
	prog.Build()
	cg := vta.CallGraph(ssautil.AllFunctions(prog), cha.CallGraph(prog))
	key := func(f *ssa.Function) string {
		for f.Parent() != nil {
			f = f.Parent()
		}
		if o := f.Origin(); o != nil {
			f = o
		}
		if f.Pkg == nil || !strings.HasPrefix(f.Pkg.Pkg.Path(), "github.com/Gobbuwu/SiegeKit/") {
			return ""
		}
		n := f.Name()
		if i := strings.IndexAny(n, "$["); i >= 0 {
			n = n[:i]
		}
		return path.Base(f.Pkg.Pkg.Path()) + ":" + n
	}
	in := maps.Clone(sinks)
	seen := map[*callgraph.Node]bool{}
	var stack []*callgraph.Node
	for f, n := range cg.Nodes {
		if f != nil && sinks[key(f)] {
			stack = append(stack, n)
			// A sink's direct callers decide what reaches it, such as
			// which names a check notes (fresh review round 7, PR #102).
			// Their other callees are not followed: that takes in the
			// own checks ADR 0076 item 4 lists as not counting yet.
			for _, e := range n.In {
				if k := key(e.Caller.Func); k != "" {
					in[k] = true
				}
			}
		}
	}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[n] {
			continue
		}
		seen[n] = true
		if k := key(n.Func); k != "" {
			in[k] = true
		}
		for _, e := range n.Out {
			stack = append(stack, e.Callee)
		}
	}
	return in, pkgs
}

// typedDecisions lists, by file, the outcome decisions only types show
// (fresh review round 7, PR #102): a constant from 100 to 599 however it is
// named, in a comparison, a case or a list of ints; and errors.Is or
// errors.As whose target is an error, or an error type, of a package whose
// errors say how a request ended.
func typedDecisions(pkgs []*packages.Package) map[string][]decision {
	errPkgs := map[string]bool{"io": true, "net": true, "os": true, "syscall": true, "context": true, "net/http": false,
		"github.com/Gobbuwu/SiegeKit/internal/errkind": true, "github.com/Gobbuwu/SiegeKit/internal/egress": true}
	notOutcome := map[string]bool{"context.Canceled": true, "os.ErrNotExist": true, "os.ErrExist": true, "os.ErrPermission": true, "io.EOF": true}
	out := map[string][]decision{}
	for _, pkg := range pkgs {
		info := pkg.TypesInfo
		status := func(e ast.Expr) bool {
			tv, ok := info.Types[e]
			if !ok || tv.Value == nil || tv.Value.Kind() != constant.Int {
				return false
			}
			// A byte or rune, such as '{', is a character, not a status.
			if b, ok := tv.Type.Underlying().(*types.Basic); ok && (b.Kind() == types.Uint8 || b.Kind() == types.Int32 || b.Kind() == types.UntypedRune) {
				return false
			}
			n, ok := constant.Int64Val(tv.Value)
			// A protocol upgrade is not an outcome: it has no answer to
			// judge (as outcomeDecisions).
			return ok && n >= 100 && n <= 599 && n != 101
		}
		fromErrPkg := func(o types.Object) bool {
			return o != nil && o.Pkg() != nil && errPkgs[o.Pkg().Path()] && !notOutcome[o.Pkg().Name()+"."+o.Name()]
		}
		for _, file := range pkg.Syntax {
			src, err := os.ReadFile(pkg.Fset.Position(file.Pos()).Filename)
			if err != nil {
				continue
			}
			for _, d := range file.Decls {
				fn := "(top level)"
				if fd, ok := d.(*ast.FuncDecl); ok {
					fn = fd.Name.Name
				}
				ast.Inspect(d, func(n ast.Node) bool {
					add := func(at ast.Node, what string) {
						p := pkg.Fset.Position(at.Pos())
						out[p.Filename] = append(out[p.Filename], decision{fmt.Sprintf("%s:%d:%d", filepath.Base(p.Filename), p.Line, p.Column), what, fn, string(src[p.Offset:pkg.Fset.Position(at.End()).Offset])})
					}
					switch n := n.(type) {
					case *ast.BinaryExpr:
						switch n.Op {
						case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
							if (status(n.X) || status(n.Y)) && !isLenCall(n.X) && !isLenCall(n.Y) {
								add(n, "a status comparison")
							}
						}
					case *ast.CaseClause:
						for _, e := range n.List {
							if status(e) {
								add(e, "a status case")
							}
						}
					case *ast.CompositeLit:
						for _, e := range n.Elts {
							if status(e) {
								add(n, "a list of statuses")
								break
							}
						}
					case *ast.CallExpr:
						f, ok := n.Fun.(*ast.SelectorExpr)
						if !ok || len(n.Args) != 2 {
							break
						}
						if x, ok := f.X.(*ast.Ident); !ok || x.Name != "errors" {
							break
						}
						switch f.Sel.Name {
						case "Is":
							var o types.Object
							switch a := n.Args[1].(type) {
							case *ast.Ident:
								o = info.Uses[a]
							case *ast.SelectorExpr:
								o = info.Uses[a.Sel]
							}
							if fromErrPkg(o) {
								add(n, "an error kind")
							}
						case "As":
							if u, ok := n.Args[1].(*ast.UnaryExpr); ok && u.Op == token.AND {
								t := info.TypeOf(u.X)
								for {
									p, ok := t.(*types.Pointer)
									if !ok {
										break
									}
									t = p.Elem()
								}
								if nt, ok := t.(*types.Named); ok && fromErrPkg(nt.Obj()) {
									add(n, "an error type")
								}
							}
						}
					}
					return true
				})
			}
		}
	}
	return out
}

func isLenCall(e ast.Expr) bool {
	c, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	id, ok := c.Fun.(*ast.Ident)
	return ok && id.Name == "len"
}

// A tally's answered requests are exactly the outcomes Answer counts.
func TestTallyAnswered(t *testing.T) {
	var tl Tally
	want := 0
	for o := Outcome(0); o < NumOutcomes; o++ {
		tl[o] = int(o) + 1
		if o.Answer() {
			want += int(o) + 1
		}
	}
	if got := tl.Answered(); got != want {
		t.Errorf("answered %d, want %d", got, want)
	}
}
