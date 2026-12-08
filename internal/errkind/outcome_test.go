package errkind

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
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
// out). It finds a decision by type, not by how it is written
// (typedDecisions, ADR 0085). allowed lists the decisions that are the one
// place for their own rule, or that read a status or an error for something
// other than how a request ended.
func TestOneOutcomeRule(t *testing.T) {
	// The rule reads what feeds the counts, wherever it is (option c, PR
	// #102: round 5 found decisions in files a list left out): every
	// function that writes a failure count, a gap, the proxy's stop or the
	// spec result, and every function those can call (feedsCounts).
	// allowed lists, by "dir/file.go:func: decision", the decisions in that
	// reach that are allowed.
	allowed := map[string]string{
		"publicmaps/publicmaps.go:SpecPathAnswer: status == 200":                                                                              "what an answer at a spec path shows (ADR 0076 item 5)",
		"publicmaps/publicmaps.go:SpecPathAnswer: status == 404":                                                                              "what an answer at a spec path shows (ADR 0076 item 5)",
		"publicmaps/publicmaps.go:SpecPathAnswer: status == 410":                                                                              "what an answer at a spec path shows (ADR 0076 item 5)",
		"siegekit/urltarget.go:findSpec: status != 200":                                                                                       "a spec URL the person named must answer 200; anything else fails, as on main",
		"backend/backend.go:Check: status == http.StatusOK":                                                                                   "a too-large 200 holds data (what an answer shows, after OutcomeOf)",
		"backend/backend.go:Check: a.Status == http.StatusOK":                                                                                 "what an answered request for a name shows, after OutcomeOf",
		"backend/backend.go:Check: a.Status == http.StatusUnauthorized":                                                                       "what an answered request for a name shows, after OutcomeOf",
		"backend/backend.go:Check: a.Status == http.StatusForbidden":                                                                          "what an answered request for a name shows, after OutcomeOf",
		"backend/backend.go:Check: a.Status == http.StatusNotFound":                                                                           "what an answered request for a name shows, after OutcomeOf",
		"served/served.go:Collect: a.Status != http.StatusOK":                                                                                 "the start page must answer 200 to be read; anything else fails the check, as on main",
		"served/served.go:Collect: errors.Is(err, errLimit)":                                                                                  "the fetch's own request cap (ADR 0032, 0087): no request was sent",
		"served/served.go:Collect: errors.Is(err, errAction)":                                                                                 "a linked page redirected to an action, not followed (ADR 0048, 0088): the redirect's answer was counted, the action never requested",
		"served/served.go:Collect: a.Status != http.StatusOK #2":                                                                              "what an answered request for a guessed source map shows, after OutcomeOf",
		"served/served.go:Collect: a.Status != http.StatusOK #3":                                                                              "what an answered request for a linked file shows, after OutcomeOf",
		"runner/origin.go:postForm: page.Status != http.StatusOK":                                                                             "the flagged form's page must answer 200 to be read; anything else is \"could not tell\" (ADR 0088), after OutcomeOf",
		"runner/origin.go:postForm: answers[0].Status < 400":                                                                                  "what an answered post with another site's Origin shows: accepted (ADR 0088), after OutcomeOf",
		"runner/origin.go:postForm: answers[2].Status < 400":                                                                                  "what an answered post with another site's Origin shows: accepted (ADR 0088), after OutcomeOf",
		"runner/origin.go:postForm: answers[k].Status >= 400":                                                                                 "what an answered post with another site's Origin shows: refused (ADR 0088), after OutcomeOf",
		"runner/origin.go:postForm: answers[1].Status >= 400":                                                                                 "what an answered post with the app's own Origin shows: refused (ADR 0088), after OutcomeOf",
		"verify/verify.go:checkWellKnown: errkind.Status(resp.StatusCode) != http.StatusOK":                                                   "the ownership proof must answer 200; anything else fails it",
		"ratelimit/form.go:differs: a.Status != page.Status":                                                                                  "an answer's shape against the form page's own (guard G1, ADR 0069), not how a request ended",
		"egress/watch.go:Like: a.Status != b.Status":                                                                                          "the host-block watch compares an answer's shape with the block page (ADR 0071), not an outcome",
		"egress/watch.go:Matches: b.Page.Status != 0":                                                                                         "the host-block watch compares an answer with the block page (ADR 0071), not an outcome",
		"egress/watch.go:Matches: status == b.Page.Status":                                                                                    "the host-block watch compares an answer with the block page (ADR 0071), not an outcome",
		"egress/watch.go:Begin: s.Status != w.base.Status":                                                                                    "the host-block watch compares the start page with its baseline (ADR 0071), not an outcome",
		"egress/watch.go:End: page.Status != base.Status":                                                                                     "the host-block watch compares the start page with its baseline (ADR 0071), not an outcome",
		"egress/watch.go:Read: err == io.EOF":                                                                                                 "the watch's count of a body read to its end (ADR 0071), not an outcome",
		"runner/runner.go:HostBlocked: slices.ContainsFunc(x.Answers, func(a findings.Answer) bool { return b.Matches(a.Status, a.Length) })": "a tool's answers against the block page (ADR 0071), not an outcome",
		"ffuf/ffuf.go:ToFindings: res.Status < 100":                                                                                           "ffuf's report line is read only with a real status (ADR 0085: its status is a Status since PR 2)",
		"ffuf/ffuf.go:ToFindings: res.Status > 599":                                                                                           "ffuf's report line is read only with a real status (ADR 0085: its status is a Status since PR 2)",
		"egress/egress.go:IsBlocked: errors.As(err, &b)":                                                                                      "SiegeKit's own stop on a block page (ADR 0071), not how a request ended",
		"egress/egress.go:forward: st != http.StatusSwitchingProtocols":                                                                       "a protocol switch has no answer to judge; whether ReverseProxy switched decides it (ADR 0076 item 11)",
		"egress/egress.go:RoundTrip: t.status == http.StatusSwitchingProtocols":                                                               "a protocol switch has no answer to judge; whether ReverseProxy switched decides it (ADR 0076 item 11)",
		"egress/egress.go:facts: t.status == http.StatusSwitchingProtocols":                                                                   "a protocol switch has no answer to judge; whether ReverseProxy switched decides it (ADR 0076 item 11)",
		"egress/egress.go:Read: err != io.EOF":                                                                                                "the tool's body ended, which is no failed read: a fact OutcomeOf decides on (ADR 0076 item 11)",
		"egress/egress.go:Read: errors.Is(err, http.ErrBodyReadAfterClose)":                                                                   "a read after the transport closed the tool's body is not the tool giving up: a fact (ADR 0076 item 11)",
		"egress/egress.go:Read: err != io.EOF #2":                                                                                             "the target's body ended, which is no failed read: a fact OutcomeOf decides on (ADR 0076 item 11)",
		"egress/egress.go:Read: errors.Is(err, http.ErrBodyReadAfterClose) #2":                                                                "a read after the proxy closed the target's body is not the target's failure: a fact (ADR 0076 item 11)",
		"relay/relay.go:Serve: errors.Is(err, net.ErrClosed)":                                                                                 "the relay's own listener closing, not a request",
		"runner/active.go:RunTargetOnly: errors.Is(err, http.ErrServerClosed)":                                                                "the proxy's own server closing, not a request",
		"runner/active.go:withoutCanceled: err.(interface{ Unwrap() []error })":                                                               "splits a joined error to drop the run's own cancel, not a request",
		"runner/runner.go:Run: errors.As(err, &na)":                                                                                           "a check that does not apply to the source, not a request",
		"runner/runner.go:Run: na.Reason":                                                                                                     "the not-applicable reason shown in the report, not a request",
		"runner/runner.go:Run: errors.Is(err, checks.ErrTooManyFiles)":                                                                        "the file cap (ADR 0067), not a request",
		"runner/runner.go:runPlugin: errors.Is(err, checks.ErrTooManyFiles)":                                                                  "the file cap (ADR 0067), not a request",
		"runner/runner.go:repoIgnores: errors.Is(err, checks.ErrTooManyFiles)":                                                                "the file cap (ADR 0067), not a request",
		"runner/gitleaks.go:readRepoConfig: errors.Is(err, syscall.ELOOP)":                                                                    "a file that is a link, not a request",
		"checks/checks.go:HasFile: errors.Is(err, errFound)":                                                                                  "the file walk's own stop when it finds a match, not a request",
		"sandbox/sandbox.go:Run: runCtx.Err() == context.DeadlineExceeded":                                                                    "a container's own time limit, not a request",
		"sandbox/sandbox.go:Run: errors.As(runErr, &exitErr)":                                                                                 "a container's exit code, not a request",
		"sandbox/sandbox.go:Run: exitErr.ExitCode":                                                                                            "a container's exit code, not a request",
		"sandbox/sandbox.go:failure: errors.Is(context.Cause(c.ctx), errEngineLimit)":                                                         "the engine command's own time limit (ADR 0076 item 7), not a request",
		"waiter/waiter.go:ParseStatus: errors.Is(err, io.EOF)":                                                                                "the end of the waiter's status file, not a request",
	}

	root := filepath.Join("..", "..")
	sinks, files := countSinks(t, root)
	if len(files) < 80 {
		t.Fatalf("read %d files", len(files))
	}
	pkgs, prog, all, cg := loadProgram(t, root)
	scope := feedsCounts(cg, sinks)
	ds := typedDecisions(prog, all, cg, pkgs, func(f *ssa.Function) bool { return scope[funcKey(f)] || pkgPath(f) == probePath })
	used := map[string]bool{}
	occurs := map[string]int{}
	probeLines := map[int][]string{}
	for _, d := range ds {
		if d.pkg == probePath {
			if d.file != "probe.go" {
				t.Errorf("%s: the probe is one file, probe.go", d)
			}
			probeLines[d.line] = append(probeLines[d.line], d.String())
			continue
		}
		// A decision is allowed, not its function, and each time it is
		// written: a second one in the same function, the same text
		// included, is checked (fresh review rounds 6 and 7, PR #102:
		// R2-1 could come back inside findSpec).
		k := d.dir + "/" + d.file + ":" + d.fn + ": " + d.text
		if occurs[k]++; occurs[k] > 1 {
			k += fmt.Sprintf(" #%d", occurs[k])
		}
		if allowed[k] != "" {
			used[k] = true
			continue
		}
		t.Errorf("%s decides a request outcome; use errkind.OutcomeOf (allow key %q)", d, k)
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
	// The rule finds what it is for, and nothing else: in the probe, the
	// lines marked "// decides" and no others.
	src, err := os.ReadFile(filepath.Join("testdata", "probe", "probe.go"))
	if err != nil {
		t.Fatal(err)
	}
	for i, l := range strings.Split(string(src), "\n") {
		want := 0
		if _, mark, ok := strings.Cut(l, "// decides"); ok {
			want = 1
			digits := strings.TrimSpace(mark)
			digits = digits[:len(digits)-len(strings.TrimLeft(digits, "0123456789"))]
			if n, err := strconv.Atoi(digits); err == nil {
				want = n
			}
		}
		if got := probeLines[i+1]; len(got) != want {
			t.Errorf("probe.go:%d is found %d times, want %d: %s %v", i+1, len(got), want, strings.TrimSpace(l), got)
		}
	}
	if got := probeLines[0]; got != nil {
		t.Errorf("found in the probe with no position: %v", got)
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
type decision struct {
	pos, pkg, what, dir, file, fn, text string
	line                                int
}

func (d decision) String() string {
	return fmt.Sprintf("%s: %s in %s (%s)", d.pos, d.what, d.fn, d.text)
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

// loadProgram builds the SSA of cmd, internal and the rule's probe, the
// standard library too, and its typed call graph (VTA, golang.org/x/tools):
// a call through an interface or a function value is followed to the
// functions it can reach, so a method net/http calls (a body's Read) or a
// function passed as a value (RunTargetOnly) is in the reach (fresh review
// round 6, PR #102: a reach by name missed both).
func loadProgram(t *testing.T, root string) ([]*packages.Package, *ssa.Program, map[*ssa.Function]bool, *callgraph.Graph) {
	t.Helper()
	cfg := &packages.Config{Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedImports | packages.NeedDeps | packages.NeedTypes | packages.NeedSyntax | packages.NeedTypesInfo | packages.NeedTypesSizes, Dir: root}
	pkgs, err := packages.Load(cfg, "./cmd/...", "./internal/...", "./"+strings.TrimPrefix(probePath, ownPath))
	if err != nil {
		t.Fatal(err)
	}
	if packages.PrintErrors(pkgs) > 0 {
		t.Fatal("packages did not load")
	}
	prog, _ := ssautil.AllPackages(pkgs, ssa.InstantiateGenerics)
	prog.Build()
	all := ssautil.AllFunctions(prog)
	return pkgs, prog, all, vta.CallGraph(all, cha.CallGraph(prog))
}

// funcKey names a SiegeKit function as "pkg:func", a closure by the
// function it is written in; anything else is "".
func funcKey(f *ssa.Function) string {
	p := pkgPath(f)
	if !strings.HasPrefix(p, ownPath) {
		return ""
	}
	return path.Base(p) + ":" + funcName(f)
}

// feedsCounts returns, as "pkg:func", the sinks and every function they
// call by the typed call graph, and the sinks' direct callers.
func feedsCounts(cg *callgraph.Graph, sinks map[string]bool) map[string]bool {
	in := maps.Clone(sinks)
	seen := map[*callgraph.Node]bool{}
	var stack []*callgraph.Node
	for f, n := range cg.Nodes {
		if f != nil && sinks[funcKey(f)] {
			stack = append(stack, n)
			// A sink's direct callers decide what reaches it, such as
			// which names a check notes (fresh review round 7, PR #102).
			// Their other callees are not followed: that takes in the
			// own checks ADR 0076 item 4 lists as not counting yet.
			for _, e := range n.In {
				if k := funcKey(e.Caller.Func); k != "" {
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
		if k := funcKey(n.Func); k != "" {
			in[k] = true
		}
		for _, e := range n.Out {
			stack = append(stack, e.Callee)
		}
	}
	return in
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
