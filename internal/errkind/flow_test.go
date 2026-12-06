package errkind

import (
	"go/ast"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"golang.org/x/tools/go/ast/astutil"
	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
)

// The outcome rule by data flow (ADR 0085, after fresh review round 8 of
// PR #102 found 12 spellings a rule that read how a decision is written let
// through). A status is any number that comes from net/http's
// Response.StatusCode, followed through variables, struct fields,
// parameters, results, closures, slices, maps, channels and any, to a
// fixed point over the typed call graph. An error is a value of an error
// type. Inside the reach, a decision is: a comparison or arithmetic on a
// status; a lookup keyed by a status; a type assertion on a status or an
// error; == or != between errors (nil aside); a call into code that is not
// SiegeKit's (or into errkind, OutcomeOf aside) that takes a status, an
// error or their text and returns a bool (errors.Is and As, os.IsTimeout,
// strings.Contains); and a second OutcomeOf in one function. OutcomeOf's
// result is the decision, so it carries no mark. A status's or an error's
// text (strconv.Itoa, http.StatusText, Response.Status, err.Error(),
// fmt.Sprint(err)) is followed only inside the function that makes it:
// following text everywhere marked most of the report (ADR 0085, Q4).

const (
	ownPath     = "github.com/Gobbuwu/SiegeKit/"
	errkindPath = ownPath + "internal/errkind"
	probePath   = errkindPath + "/testdata/probe"
)

var (
	errType  = types.Universe.Lookup("error").Type()
	errIface = errType.Underlying().(*types.Interface)
)

// top is the function a closure is written in, and a generic function's
// origin.
func top(f *ssa.Function) *ssa.Function {
	for f.Parent() != nil {
		f = f.Parent()
	}
	if o := f.Origin(); o != nil {
		f = o
	}
	return f
}

// funcName is the name of the function f is written in, without a
// closure's or an instance's suffix.
func funcName(f *ssa.Function) string {
	n := top(f).Name()
	if i := strings.IndexAny(n, "$["); i >= 0 {
		n = n[:i]
	}
	return n
}

func pkgPath(f *ssa.Function) string {
	if f = top(f); f.Pkg == nil {
		return ""
	}
	return f.Pkg.Pkg.Path()
}

// followed: SiegeKit's functions but errkind's, whose bodies the flow
// reads, and the wrappers the SSA makes for them.
func followed(f *ssa.Function) bool {
	if f == nil || f.Blocks == nil {
		return false
	}
	p := pkgPath(f)
	return strings.HasPrefix(p, ownPath) && p != errkindPath || p == "" && f.Synthetic != ""
}

func isOutcomeOf(f *ssa.Function) bool {
	return f != nil && pkgPath(f) == errkindPath && f.Name() == "OutcomeOf"
}

// numeric: what can hold a status: a number, or a pointer, slice, array,
// map or channel of numbers, or an any.
func numeric(t types.Type) bool {
	switch u := t.Underlying().(type) {
	case *types.Basic:
		return u.Info()&types.IsInteger != 0
	case *types.Pointer:
		n, ok := u.Elem().(*types.Named)
		return numeric(u.Elem()) || ok && n.Obj().Pkg() != nil && !strings.HasPrefix(n.Obj().Pkg().Path(), ownPath)
	case *types.Slice:
		return numeric(u.Elem())
	case *types.Array:
		return numeric(u.Elem())
	case *types.Map:
		return numeric(u.Elem()) || numeric(u.Key())
	case *types.Chan:
		return numeric(u.Elem())
	case *types.Interface:
		return u.Empty()
	}
	return false
}

func basic(t types.Type, info types.BasicInfo) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Info()&info != 0
}

func hasBool(t types.Type) bool {
	if tu, ok := t.(*types.Tuple); ok {
		for i := range tu.Len() {
			if hasBool(tu.At(i).Type()) {
				return true
			}
		}
		return false
	}
	return basic(t, types.IsBoolean)
}

func fieldOf(x ssa.Value, i int) *types.Var {
	t := x.Type().Underlying()
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem().Underlying()
	}
	return t.(*types.Struct).Field(i).Origin()
}

func isNil(v ssa.Value) bool {
	c, ok := v.(*ssa.Const)
	return ok && c.IsNil()
}

type flow struct {
	cg      *callgraph.Graph
	status  map[ssa.Value]bool
	tuple   map[ssa.Value]map[int]bool // results of a call, by index
	field   map[*types.Var]bool
	results map[*ssa.Function]map[int]bool
	text    *types.Var // net/http Response.Status
	changed bool
}

// marked: v holds a status.
func (fl *flow) marked(v ssa.Value) bool {
	switch v.(type) {
	case nil, *ssa.Const, *ssa.Function, *ssa.Builtin:
		return false
	}
	return fl.status[v]
}

func (fl *flow) mark(v ssa.Value) {
	if tu, ok := v.Type().(*types.Tuple); ok {
		for i := range tu.Len() {
			fl.markAt(v, i)
		}
		return
	}
	if numeric(v.Type()) && !fl.status[v] {
		fl.status[v] = true
		fl.changed = true
	}
}

func (fl *flow) markAt(v ssa.Value, i int) {
	if !numeric(v.Type().(*types.Tuple).At(i).Type()) || fl.tuple[v][i] {
		return
	}
	if fl.tuple[v] == nil {
		fl.tuple[v] = map[int]bool{}
	}
	fl.tuple[v][i] = true
	fl.changed = true
}

// store marks what a store of a status into addr reaches.
func (fl *flow) store(addr ssa.Value) {
	switch a := addr.(type) {
	case *ssa.FieldAddr:
		if f := fieldOf(a.X, a.Field); !fl.field[f] {
			fl.field[f] = true
			fl.changed = true
		}
	case *ssa.IndexAddr:
		fl.mark(a.X)
		fl.store(a.X)
	case *ssa.UnOp:
		if a.Op == token.MUL {
			fl.store(a.X)
		}
		fl.mark(a)
	default:
		fl.mark(addr)
	}
}

// isErr: v is a value of an error type.
func isErr(v ssa.Value) bool {
	switch v.Type().Underlying().(type) {
	case *types.Interface:
		return types.Identical(v.Type(), errType)
	case *types.Tuple:
		return false
	}
	return types.Implements(v.Type(), errIface)
}

// variadic returns what a call's ... argument holds: the values stored
// into the array it slices.
func variadic(a ssa.Value) []ssa.Value {
	sl, ok := a.(*ssa.Slice)
	if !ok {
		return nil
	}
	arr, ok := sl.X.(*ssa.Alloc)
	if !ok {
		return nil
	}
	var out []ssa.Value
	for _, r := range *arr.Referrers() {
		if ia, ok := r.(*ssa.IndexAddr); ok {
			for _, st := range *ia.Referrers() {
				if st, ok := st.(*ssa.Store); ok && st.Addr == ia {
					out = append(out, st.Val)
				}
			}
		}
	}
	return out
}

// isText: v is a status's or an error's text, in its function.
func (fl *flow) isText(v ssa.Value, seen map[ssa.Value]bool) bool {
	if v == nil || seen[v] {
		return false
	}
	seen[v] = true
	src := func(a ssa.Value) bool {
		if ci, ok := a.(*ssa.ChangeInterface); ok {
			a = ci.X // fmt.Sprint(err)
		}
		return fl.marked(a) || isErr(a) || fl.isText(a, seen)
	}
	switch v := v.(type) {
	case *ssa.Call:
		c := v.Common()
		if c.IsInvoke() && c.Method.Name() == "Error" && len(c.Args) == 0 {
			return true
		}
		if _, ok := c.Value.(*ssa.Builtin); ok || followed(c.StaticCallee()) {
			return false
		}
		for _, a := range c.Args {
			if src(a) || slices.ContainsFunc(variadic(a), src) {
				return true // strconv.Itoa(status), fmt.Sprint(err), a static Error()
			}
		}
	case *ssa.UnOp:
		if fa, ok := v.X.(*ssa.FieldAddr); ok && v.Op == token.MUL && fieldOf(fa.X, fa.Field) == fl.text {
			return true
		}
	case *ssa.Field:
		return fieldOf(v.X, v.Field) == fl.text
	case *ssa.Phi:
		return slices.ContainsFunc(v.Edges, func(e ssa.Value) bool { return fl.isText(e, seen) })
	case *ssa.Convert, *ssa.ChangeType, *ssa.Slice, *ssa.Index, *ssa.Extract, *ssa.MakeInterface, *ssa.ChangeInterface:
		return fl.isText(*v.(ssa.Instruction).Operands(nil)[0], seen)
	}
	return false
}

// reads: v is a status, an error or the text of one.
func (fl *flow) reads(v ssa.Value) bool {
	return fl.marked(v) || v != nil && isErr(v) || fl.isText(v, map[ssa.Value]bool{})
}

func (fl *flow) callees(caller *ssa.Function, site ssa.CallInstruction) []*ssa.Function {
	if f := site.Common().StaticCallee(); f != nil {
		return []*ssa.Function{f}
	}
	var out []*ssa.Function
	if n := fl.cg.Nodes[caller]; n != nil {
		for _, e := range n.Out {
			if e.Site == site {
				out = append(out, e.Callee.Func)
			}
		}
	}
	return out
}

// notRun: errors.Is with a target the SSA resolves to an error that says
// how a run or a file read ended, not a request, or os.IsNotExist or
// os.IsExist (ADR 0085, Q2).
func notRun(c *ssa.CallCommon) bool {
	f := c.StaticCallee()
	if f == nil || f.Pkg == nil {
		return false
	}
	switch f.Pkg.Pkg.Path() + "." + f.Name() {
	case "os.IsNotExist", "os.IsExist":
		return true
	}
	if f.Pkg.Pkg.Path() != "errors" || f.Name() != "Is" {
		return false
	}
	load, ok := c.Args[1].(*ssa.UnOp)
	if !ok {
		return false
	}
	g, ok := load.X.(*ssa.Global)
	if !ok {
		return false
	}
	switch g.Pkg.Pkg.Path() + "." + g.Name() {
	case "os.ErrNotExist", "io/fs.ErrNotExist", "os.ErrExist", "io/fs.ErrExist", "context.Canceled", "flag.ErrHelp":
		return true
	}
	return false
}

type found struct {
	fn   *ssa.Function
	pos  token.Pos
	what string
}

// instr follows one instruction; with out, it also lists the decisions.
func (fl *flow) instr(fn *ssa.Function, ins ssa.Instruction, out *[]found) {
	add := func(pos token.Pos, what string) {
		if out != nil {
			*out = append(*out, found{fn, pos, what})
		}
	}
	switch in := ins.(type) {
	case *ssa.FieldAddr:
		if fl.field[fieldOf(in.X, in.Field)] {
			fl.mark(in)
		}
	case *ssa.Field:
		if fl.field[fieldOf(in.X, in.Field)] {
			fl.mark(in)
		}
	case *ssa.Store:
		if fl.marked(in.Val) {
			fl.store(in.Addr)
		}
	case *ssa.MapUpdate:
		if fl.marked(in.Key) || fl.marked(in.Value) {
			fl.store(in.Map)
		}
		if fl.reads(in.Key) {
			add(in.Pos(), "a map keyed by a status or an error")
		}
	case *ssa.Send:
		if fl.marked(in.X) {
			fl.store(in.Chan)
		}
	case *ssa.BinOp:
		switch in.Op {
		case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
			if (fl.reads(in.X) || fl.reads(in.Y)) && !isNil(in.X) && !isNil(in.Y) {
				add(in.Pos(), "a comparison")
			}
		default:
			if !fl.marked(in.X) && !fl.marked(in.Y) {
				break
			}
			fl.mark(in)
			if !basic(in.Type(), types.IsString) {
				add(in.Pos(), "arithmetic on a status")
			}
		}
	case *ssa.IndexAddr, *ssa.Index:
		fl.propagate(ins)
		if fl.reads(*ins.Operands(nil)[1]) {
			add(ins.Pos(), "an index by a status")
		}
	case *ssa.Lookup:
		fl.propagate(ins)
		if fl.reads(in.Index) {
			add(in.Pos(), "a lookup by a status or an error")
		}
	case *ssa.TypeAssert:
		fl.propagate(ins)
		if fl.reads(in.X) {
			add(in.Pos(), "a type assertion on a status or an error")
		}
	case *ssa.Extract:
		if fl.status[in.Tuple] || fl.tuple[in.Tuple][in.Index] {
			fl.mark(in)
		}
	case *ssa.MakeClosure:
		cl := in.Fn.(*ssa.Function)
		for i, b := range in.Bindings {
			if fl.marked(b) {
				fl.mark(cl.FreeVars[i])
			}
			if fl.marked(cl.FreeVars[i]) {
				fl.store(b)
			}
		}
	case *ssa.Return:
		for i, r := range in.Results {
			if fl.marked(r) && !fl.results[fn][i] {
				if fl.results[fn] == nil {
					fl.results[fn] = map[int]bool{}
				}
				fl.results[fn][i] = true
				fl.changed = true
			}
		}
	case *ssa.Select:
		j := 0
		for _, st := range in.States {
			if st.Dir == types.SendOnly {
				if fl.marked(st.Send) {
					fl.store(st.Chan)
				}
				continue
			}
			if fl.marked(st.Chan) {
				fl.markAt(in, 2+j)
			}
			j++
		}
	case ssa.CallInstruction:
		fl.call(fn, in, add)
	default:
		fl.propagate(ins)
	}
}

// propagate: a value made from a status holds one.
func (fl *flow) propagate(ins ssa.Instruction) {
	v, ok := ins.(ssa.Value)
	if !ok {
		return
	}
	for _, op := range ins.Operands(nil) {
		if fl.marked(*op) {
			fl.mark(v)
			return
		}
	}
}

func (fl *flow) call(fn *ssa.Function, in ssa.CallInstruction, add func(token.Pos, string)) {
	c := in.Common()
	args := c.Args
	if c.IsInvoke() {
		args = append([]ssa.Value{c.Value}, c.Args...)
	}
	status, reads := false, false
	for _, a := range args {
		status = status || fl.marked(a)
		reads = reads || fl.reads(a)
	}
	res, _ := in.(*ssa.Call)
	if b, ok := c.Value.(*ssa.Builtin); ok {
		switch b.Name() {
		case "len", "cap": // a length is not a status
		default: // append, copy, max, min
			fl.storeArgs(args, status)
			if status && res != nil {
				fl.mark(res)
			}
		}
		return
	}
	out := false
	cs := fl.callees(fn, in)
	for _, callee := range cs {
		switch {
		case isOutcomeOf(callee):
			add(in.Pos(), "OutcomeOf")
		case followed(callee):
			for i, a := range args {
				if i >= len(callee.Params) {
					break
				}
				if fl.marked(a) {
					fl.mark(callee.Params[i])
				}
				if _, ok := a.Type().Underlying().(*types.Pointer); ok && fl.marked(callee.Params[i]) {
					fl.store(a) // a status written through a pointer
				}
			}
			if res != nil {
				for i := range fl.results[callee] {
					if _, ok := res.Type().(*types.Tuple); ok {
						fl.markAt(res, i)
					} else {
						fl.mark(res)
					}
				}
			}
		default:
			out = true
			// A status stored in outside state is in it: an
			// atomic.Int64 given one returns one (code review of PR
			// #122).
			fl.storeArgs(args, status)
		}
	}
	if res == nil || !out && len(cs) > 0 {
		return
	}
	// Code the flow does not read: what it returns is a status if a
	// status went in, and a number made from an error is one too.
	if status {
		fl.mark(res)
	} else if reads && !hasBool(res.Type()) {
		if tu, ok := res.Type().(*types.Tuple); ok {
			for i := range tu.Len() {
				if basic(tu.At(i).Type(), types.IsInteger) {
					fl.markAt(res, i)
				}
			}
		} else if basic(res.Type(), types.IsInteger) {
			fl.mark(res)
		}
	}
	if reads && hasBool(res.Type()) && !notRun(c) {
		add(in.Pos(), "a call that reads a status or an error")
	}
}

// flowDecisions lists the decisions in the functions inScope picks, sorted
// by position, each named by its package folder, file, top function and
// source text.
func flowDecisions(prog *ssa.Program, all map[*ssa.Function]bool, cg *callgraph.Graph, pkgs []*packages.Package, inScope func(*ssa.Function) bool) []decision {
	fl := &flow{cg: cg, status: map[ssa.Value]bool{}, tuple: map[ssa.Value]map[int]bool{}, field: map[*types.Var]bool{}, results: map[*ssa.Function]map[int]bool{}}
	resp := prog.ImportedPackage("net/http").Pkg.Scope().Lookup("Response").Type().Underlying().(*types.Struct)
	for i := range resp.NumFields() {
		switch f := resp.Field(i); f.Name() {
		case "StatusCode":
			fl.field[f] = true
		case "Status":
			fl.text = f
		}
	}
	// The other way net/http hands SiegeKit a status: the code it passes
	// to a ResponseWriter's WriteHeader (code review of PR #122).
	rw := prog.ImportedPackage("net/http").Pkg.Scope().Lookup("ResponseWriter").Type().Underlying().(*types.Interface)
	var fns []*ssa.Function
	for f := range all {
		if !followed(f) {
			continue
		}
		fns = append(fns, f)
		if r := f.Signature.Recv(); r != nil && f.Name() == "WriteHeader" && len(f.Params) == 2 && types.Implements(r.Type(), rw) {
			fl.mark(f.Params[1])
		}
	}
	walk := func(out *[]found) {
		for _, fn := range fns {
			for _, b := range fn.Blocks {
				for _, ins := range b.Instrs {
					fl.instr(fn, ins, out)
				}
			}
		}
	}
	for fl.changed = true; fl.changed; {
		fl.changed = false
		walk(nil)
	}
	var finds []found
	walk(&finds)

	files := map[string]*ast.File{}
	for _, p := range pkgs {
		for _, f := range p.Syntax {
			files[p.Fset.Position(f.Pos()).Filename] = f
		}
	}
	srcs := map[string][]byte{}
	seen := map[token.Pos]bool{}
	var out []decision
	outcomeOf := map[*ssa.Function]int{}
	sort.Slice(finds, func(i, j int) bool { return finds[i].pos < finds[j].pos })
	for _, d := range finds {
		if !strings.HasPrefix(pkgPath(d.fn), ownPath) || !inScope(top(d.fn)) || seen[d.pos] {
			continue
		}
		seen[d.pos] = true // a generic function's copies decide once
		if d.what == "OutcomeOf" {
			// One request is decided once: a second call in one function
			// decides it again (fresh review round 4, PR #102).
			if outcomeOf[top(d.fn)]++; outcomeOf[top(d.fn)] < 2 {
				continue
			}
			d.what = "a second OutcomeOf"
		}
		p := prog.Fset.Position(d.pos)
		text := "(no position)"
		src, ok := srcs[p.Filename]
		if !ok {
			src, _ = os.ReadFile(p.Filename) // unread: "(no position)", which no allow key matches
			srcs[p.Filename] = src
		}
		if f := files[p.Filename]; f != nil && len(src) > 0 {
			path, _ := astutil.PathEnclosingInterval(f, d.pos, d.pos)
			for _, n := range path {
				switch c := n.(type) {
				case *ast.CaseClause: // the case's value, not its body
					for _, e := range c.List {
						if e.Pos() <= d.pos && d.pos < e.End() {
							n = e
						}
					}
				case *ast.BinaryExpr, *ast.CallExpr, *ast.IndexExpr, *ast.TypeAssertExpr:
				default:
					continue
				}
				text = strings.Join(strings.Fields(string(src[prog.Fset.Position(n.Pos()).Offset:prog.Fset.Position(n.End()).Offset])), " ")
				break
			}
		}
		out = append(out, decision{pos: p.String(), pkg: pkgPath(d.fn), what: d.what, dir: filepath.Base(filepath.Dir(p.Filename)), file: filepath.Base(p.Filename), line: p.Line, fn: funcName(d.fn), text: text})
	}
	return out
}

// storeArgs: code the flow does not read, given a status, may keep it in
// any number store or outside state it is given.
func (fl *flow) storeArgs(args []ssa.Value, status bool) {
	if !status {
		return
	}
	for _, a := range args {
		if _, ok := a.Type().Underlying().(*types.Basic); !ok && numeric(a.Type()) {
			fl.store(a)
		}
	}
}
