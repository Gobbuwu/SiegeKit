package errkind

import (
	"cmp"
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/tools/go/ast/astutil"
	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/types/typeutil"
)

// The outcome rule by type (ADR 0085). A request's status has its own
// type, Status, so the type checker follows it through variables, fields,
// parameters, results, closures, containers and generic code: PR #122
// followed it by a hand-built data flow, and two review rounds found 9
// flows that flow missed. Two parts:
//
// The boundary, over all of SiegeKit's code: a status enters as a Status
// and stays one. A read of net/http's Response.StatusCode, or the code
// net/http hands an own ResponseWriter's WriteHeader, is converted to
// Status at once; a value that holds a Status is converted to none that
// does not, and a bare Status (a pointer to one, a container of them) goes
// in no interface but as a fmt, log or slog argument.
//
// The decisions, inside the reach: a comparison of values that hold a
// Status or an error (two interfaces when both sides can hold one; nil
// aside); arithmetic on a Status; a built-in min or max of statuses; a
// lookup, index, map write or slice bound by one; a type assertion to
// Status, to an error type or on an error; outside code instantiated with
// a Status that compares, orders or keys by it (slices.Max, slices.Sort);
// a call into code that is not SiegeKit's (or into errkind, OutcomeOf
// aside), or a method of an error type, that reads a status or an error
// and returns a bool, or a number that is used (errors.Is and As,
// os.IsTimeout); and a second OutcomeOf in one function. A status's or an
// error's text (fmt.Sprint, Response.Status, Error()) is not followed: a
// decision on it is a gap (ADR 0085), as on main.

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

// ownPkg: a package of SiegeKit's.
func ownPkg(p *types.Package) bool { return p != nil && strings.HasPrefix(p.Path(), ownPath) }

// own: SiegeKit's code, errkind's aside.
func own(f *ssa.Function) bool {
	if f == nil {
		return false
	}
	p := pkgPath(f)
	return strings.HasPrefix(p, ownPath) && p != errkindPath
}

func isOutcomeOf(f *ssa.Function) bool {
	return f != nil && pkgPath(f) == errkindPath && f.Name() == "OutcomeOf"
}

func basic(t types.Type, info types.BasicInfo) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Info()&info != 0
}

func isNil(v ssa.Value) bool {
	c, ok := v.(*ssa.Const)
	return ok && c.IsNil()
}

func isErr(t types.Type) bool {
	if _, ok := t.(*types.Tuple); ok {
		return false
	}
	return types.Implements(t, errIface)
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

type rule struct {
	cg     *callgraph.Graph
	status types.Type // errkind.Status
	code   *types.Var // net/http Response.StatusCode
	rw     *types.Interface
	out    []found
	inside map[*ssa.Function]bool
}

type found struct {
	fn   *ssa.Function
	pos  token.Pos
	what string
}

func (r *rule) isStatus(t types.Type) bool { return types.Identical(t, r.status) }

// look says what a type walk follows.
type look struct {
	err      bool // an error counts as well as a Status
	ptr      bool // through pointers
	fields   int  // struct fields: noFields, ownFields (SiegeKit's types and unnamed ones) or allFields
	typeArgs bool // through a named type's type arguments (atomic.Pointer[Status])
	anyTop   bool // an empty interface at the top may hold either
}

const (
	noFields = iota
	ownFields
	allFields
)

// has: a value of type t holds what l looks for, through containers and
// what l follows. One walk, so the three uses cannot drift (/simplify of
// PR #122: a named container of statuses slipped one of three walkers).
func (r *rule) has(t types.Type, l look, top bool, seen map[types.Type]bool) bool {
	if r.isStatus(t) || l.err && isErr(t) {
		return true
	}
	if seen[t] {
		return false
	}
	seen[t] = true
	n, named := t.(*types.Named)
	in := func(e types.Type) bool { return r.has(e, l, false, seen) }
	if named && l.typeArgs {
		for a := range n.TypeArgs().Types() {
			if in(a) {
				return true
			}
		}
	}
	switch u := t.Underlying().(type) {
	case *types.Interface:
		// An any may hold either; one inside a container or a struct is
		// decoded data (a ZAP plan's jobs), not followed.
		return l.anyTop && top && u.Empty()
	case *types.Pointer:
		return l.ptr && in(u.Elem())
	case *types.Slice:
		return in(u.Elem())
	case *types.Array:
		return in(u.Elem())
	case *types.Map:
		return in(u.Key()) || in(u.Elem())
	case *types.Chan:
		return in(u.Elem())
	case *types.Struct:
		// An outside type's fields are its own business (a bufio.Scanner
		// keeps an error).
		if l.fields == noFields || l.fields == ownFields && named && !ownPkg(n.Obj().Pkg()) {
			return false
		}
		for i := range u.NumFields() {
			if in(u.Field(i).Type()) {
				return true
			}
		}
	}
	return false
}

// holds: a value of type t holds a Status or an error, its pointers
// followed when ptr is set.
func (r *rule) holds(t types.Type, ptr bool) bool {
	return r.has(t, look{err: true, ptr: ptr, fields: ownFields, anyTop: true}, true, map[types.Type]bool{})
}

// hasStatus: a value of type t holds a Status, through pointers,
// containers, struct fields and type arguments.
func (r *rule) hasStatus(t types.Type) bool {
	return r.has(t, look{ptr: true, fields: allFields, typeArgs: true}, true, map[types.Type]bool{})
}

// bareStatus: a Status, or a pointer to, or a container of, bare ones.
func (r *rule) bareStatus(t types.Type) bool {
	return r.has(t, look{ptr: true}, true, map[types.Type]bool{})
}

// decidesIn: decidesInside, once for each function. A walk that finds
// nothing found nothing in every function it saw, so later walks stop
// there.
func (r *rule) decidesIn(f *ssa.Function) bool {
	if d, ok := r.inside[f]; ok {
		return d
	}
	seen := map[*ssa.Function]bool{}
	d := r.decidesInside(f, seen)
	if !d {
		for g := range seen {
			r.inside[g] = false
		}
	}
	r.inside[f] = d
	return d
}

// decidesInside: code that is not SiegeKit's, instantiated with a Status
// (slices.Max, slices.Sort, slices.Contains, maps with Status keys),
// compares, orders, indexes or keys by one in its own body or in what it
// calls.
func (r *rule) decidesInside(f *ssa.Function, seen map[*ssa.Function]bool) bool {
	if f == nil || own(f) || isOutcomeOf(f) || seen[f] {
		return false
	}
	if d, ok := r.inside[f]; ok {
		return d
	}
	seen[f] = true
	for _, b := range f.Blocks {
		for _, ins := range b.Instrs {
			if r.byStatus(ins) != "" {
				return true
			}
			if c, ok := ins.(ssa.CallInstruction); ok && r.decidesInside(c.Common().StaticCallee(), seen) {
				return true
			}
		}
	}
	return false
}

// byStatus names what an instruction does by a value of type Status:
// compares, computes, looks up, keys, indexes, slices, asserts, or takes
// a built-in min or max. Outside code and SiegeKit's alike.
func (r *rule) byStatus(ins ssa.Instruction) string {
	st := func(v ssa.Value) bool {
		_, isConst := v.(*ssa.Const)
		return v != nil && !isConst && r.isStatus(v.Type())
	}
	switch in := ins.(type) {
	case *ssa.BinOp:
		if !st(in.X) && !st(in.Y) {
			return ""
		}
		switch in.Op {
		case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
			return "a comparison"
		}
		return "arithmetic on a status"
	case *ssa.Lookup:
		if st(in.Index) {
			return "a lookup by a status or an error"
		}
	case *ssa.MapUpdate:
		if st(in.Key) {
			return "a map keyed by a status or an error"
		}
	case *ssa.Index:
		if st(in.Index) {
			return "an index by a status"
		}
	case *ssa.IndexAddr:
		if st(in.Index) {
			return "an index by a status"
		}
	case *ssa.Slice:
		if st(in.Low) || st(in.High) || st(in.Max) {
			return "a slice bound by a status"
		}
	case *ssa.TypeAssert:
		if r.isStatus(in.AssertedType) {
			return "a type assertion to a status or on an error"
		}
	case ssa.CallInstruction:
		c := in.Common()
		if b, ok := c.Value.(*ssa.Builtin); ok && (b.Name() == "min" || b.Name() == "max") && slices.ContainsFunc(c.Args, st) {
			return "a built-in min or max of statuses"
		}
	}
	return ""
}

// reads: v is, holds or wraps a status or an error.
func (r *rule) reads(v ssa.Value, ptr bool) bool {
	if v == nil || isNil(v) {
		return false
	}
	switch w := v.(type) {
	case *ssa.Const, *ssa.Function, *ssa.Builtin:
		return false
	case *ssa.MakeInterface: // an any made from a value holds what it holds
		return r.reads(w.X, ptr)
	case *ssa.ChangeInterface:
		return r.reads(w.X, ptr)
	}
	return r.holds(v.Type(), ptr) || slices.ContainsFunc(variadic(v), func(e ssa.Value) bool { return r.reads(e, ptr) })
}

func (r *rule) callees(caller *ssa.Function, site ssa.CallInstruction) []*ssa.Function {
	if f := site.Common().StaticCallee(); f != nil {
		return []*ssa.Function{f}
	}
	var out []*ssa.Function
	if n := r.cg.Nodes[caller]; n != nil {
		for _, e := range n.Out {
			if e.Site == site {
				out = append(out, e.Callee.Func)
			}
		}
	}
	return out
}

// outside: a call into code whose body the rule does not read: not
// SiegeKit's, errkind's, a method called on an error (its type decides),
// or a call through a value with no known callee.
func outside(site ssa.CallInstruction, cs []*ssa.Function) bool {
	c := site.Common()
	if _, ok := c.Value.(*ssa.Builtin); ok {
		return false
	}
	if c.IsInvoke() && isErr(c.Value.Type()) {
		return true
	}
	// A method of an error type, SiegeKit's own included, decides by the
	// error's type (Error() is its text, below).
	if f := c.StaticCallee(); f != nil && f.Signature.Recv() != nil && f.Name() != "Error" && isErr(f.Signature.Recv().Type()) {
		return true
	}
	return len(cs) == 0 || slices.ContainsFunc(cs, func(f *ssa.Function) bool { return !own(f) && !isOutcomeOf(f) })
}

// printing: a call into fmt, log or log/slog, which makes text of its
// ...any arguments and keeps none (code review: slices.Insert takes ...any
// too, and keeps it).
func (r *rule) printing(fn *ssa.Function, site ssa.CallInstruction) bool {
	cs := r.callees(fn, site)
	return len(cs) > 0 && !slices.ContainsFunc(cs, func(f *ssa.Function) bool {
		switch pkgPath(f) {
		case "fmt", "log", "log/slog":
			return false
		}
		return true
	})
}

// callArgs: a call's arguments, an interface method's receiver first.
func callArgs(c *ssa.CallCommon) []ssa.Value {
	if c.IsInvoke() {
		return append([]ssa.Value{c.Value}, c.Args...)
	}
	return c.Args
}

func fieldOf(x ssa.Value, i int) *types.Var {
	t := x.Type().Underlying()
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem().Underlying()
	}
	return t.(*types.Struct).Field(i).Origin()
}

// answers: a call returns a bool, or a number that is used (a count
// written, such as fmt.Fprint's, is not an answer).
func answers(c *ssa.Call) bool {
	ok := func(t types.Type, refs *[]ssa.Instruction) bool {
		return basic(t, types.IsBoolean) || basic(t, types.IsInteger) && len(*refs) > 0
	}
	if tu, isTuple := c.Type().(*types.Tuple); isTuple {
		for i := range tu.Len() {
			if basic(tu.At(i).Type(), types.IsBoolean) {
				return true
			}
		}
		for _, ref := range *c.Referrers() {
			if ex, isEx := ref.(*ssa.Extract); isEx && ok(tu.At(ex.Index).Type(), ex.Referrers()) {
				return true
			}
		}
		return false
	}
	return ok(c.Type(), c.Referrers())
}

// notRun: errors.Is with a target the SSA resolves to an error that says
// how a run or a file read ended, not a request, or os.IsNotExist or
// os.IsExist (ADR 0085, Q2).
func notRun(c *ssa.CallCommon) bool {
	f := c.StaticCallee()
	if f == nil {
		return false
	}
	switch pkgPath(f) + "." + f.Name() {
	case "os.IsNotExist", "os.IsExist":
		return true
	case "errors.Is":
	default:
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

func (r *rule) add(fn *ssa.Function, pos token.Pos, what string) {
	r.out = append(r.out, found{fn, pos, what})
}

// posOf: an instruction's position, or that of the first instruction that
// uses it (an implicit conversion has none).
func posOf(v ssa.Value) token.Pos {
	if p := v.Pos(); p.IsValid() {
		return p
	}
	for _, ref := range *v.Referrers() {
		if p := ref.Pos(); p.IsValid() {
			return p
		}
	}
	return token.NoPos
}

// isRW: a value of type t, or a pointer to one, is a ResponseWriter.
func (r *rule) isRW(t types.Type) bool {
	return types.Implements(t, r.rw) || !types.IsInterface(t) && types.Implements(types.NewPointer(t), r.rw)
}

// onlyToStatus: every use of v converts it to Status, or, with header,
// hands it on to a ResponseWriter's WriteHeader (/simplify of PR #122: a
// method by that name on any other type kept the int).
func (r *rule) onlyToStatus(v ssa.Value, header bool) bool {
	for _, ref := range *v.Referrers() {
		if cv, ok := ref.(*ssa.ChangeType); ok && r.isStatus(cv.Type()) {
			continue
		}
		if call, ok := ref.(ssa.CallInstruction); ok && header {
			c := call.Common()
			if c.IsInvoke() && c.Method.Name() == "WriteHeader" && r.isRW(c.Value.Type()) {
				continue
			}
			if f := c.StaticCallee(); f != nil && f.Name() == "WriteHeader" && f.Signature.Recv() != nil && r.isRW(f.Signature.Recv().Type()) {
				continue
			}
		}
		return false
	}
	return true
}

// boundary checks one instruction of SiegeKit's code against the boundary.
func (r *rule) boundary(fn *ssa.Function, ins ssa.Instruction, toText map[ssa.Value]bool) {
	switch in := ins.(type) {
	case *ssa.FieldAddr:
		if fieldOf(in.X, in.Field) != r.code {
			return
		}
		for _, ref := range *in.Referrers() {
			if st, ok := ref.(*ssa.Store); ok && st.Addr == in {
				continue // a status SiegeKit writes
			}
			if ld, ok := ref.(*ssa.UnOp); ok && ld.Op == token.MUL && r.onlyToStatus(ld, false) {
				continue
			}
			r.add(fn, in.Pos(), "a StatusCode read not converted to errkind.Status at once")
			return
		}
	case *ssa.Field:
		if fieldOf(in.X, in.Field) == r.code && !r.onlyToStatus(in, false) {
			r.add(fn, in.Pos(), "a StatusCode read not converted to errkind.Status at once")
		}
	case *ssa.Convert, *ssa.ChangeType:
		// (*int)(&st) and unsafe.Pointer(&st) too.
		v := ins.(ssa.Value)
		if x := *ins.Operands(nil)[0]; r.hasStatus(x.Type()) && !r.hasStatus(v.Type()) {
			r.add(fn, posOf(v), "a Status converted to another type")
		}
	case *ssa.MakeInterface:
		// A struct that holds a status keeps its type in an interface: a
		// type assertion gives back a Status field. A bare one (or a
		// pointer to one, or a container of them) could leave its type by
		// reflection, so it goes in none.
		if r.bareStatus(in.X.Type()) && !toText[in] {
			r.add(fn, posOf(in), "a Status put in an interface")
		}
	}
}

// decide checks one instruction in the reach for a decision.
func (r *rule) decide(fn *ssa.Function, ins ssa.Instruction) {
	if what := r.byStatus(ins); what != "" {
		r.add(fn, ins.Pos(), what)
		return
	}
	switch in := ins.(type) {
	case *ssa.BinOp:
		switch in.Op {
		case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
			// Interfaces are equal only with the same dynamic type, so
			// both sides must be able to hold a status or an error.
			x, y := r.reads(in.X, false), r.reads(in.Y, false)
			iface := types.IsInterface(in.X.Type())
			if !isNil(in.X) && !isNil(in.Y) && (!iface && (x || y) || iface && x && y) {
				r.add(fn, in.Pos(), "a comparison")
			}
		}
	case *ssa.Lookup:
		if _, onString := in.X.Type().Underlying().(*types.Basic); !onString && r.reads(in.Index, false) {
			r.add(fn, in.Pos(), "a lookup by a status or an error")
		}
	case *ssa.MapUpdate: // a set of statuses counts the distinct ones
		if r.reads(in.Key, false) {
			r.add(fn, in.Pos(), "a map keyed by a status or an error")
		}
	case *ssa.TypeAssert:
		if isErr(in.AssertedType) || isErr(in.X.Type()) {
			r.add(fn, in.Pos(), "a type assertion to a status or on an error")
		}
	case ssa.CallInstruction:
		c := in.Common()
		if _, ok := c.Value.(*ssa.Builtin); ok {
			return
		}
		cs := r.callees(fn, in)
		if slices.ContainsFunc(cs, isOutcomeOf) {
			r.add(fn, in.Pos(), "OutcomeOf")
			return
		}
		if !outside(in, cs) {
			return
		}
		// Outside code instantiated with a status may compare, order or
		// key by it whatever it returns (slices.Max, slices.Sort).
		if slices.ContainsFunc(cs, r.decidesIn) {
			r.add(fn, in.Pos(), "a call that reads a status or an error")
			return
		}
		call, ok := in.(*ssa.Call)
		if ok && answers(call) && !notRun(c) && slices.ContainsFunc(callArgs(c), func(a ssa.Value) bool { return r.reads(a, true) }) {
			r.add(fn, in.Pos(), "a call that reads a status or an error")
		}
	}
}

// typedDecisions lists the boundary failures in SiegeKit's code and the
// decisions in the functions inScope picks, sorted by position, each named
// by its package folder, file, top function and source text.
func typedDecisions(prog *ssa.Program, all map[*ssa.Function]bool, cg *callgraph.Graph, pkgs []*packages.Package, inScope func(*ssa.Function) bool) []decision {
	http := prog.ImportedPackage("net/http").Pkg.Scope()
	r := &rule{cg: cg, inside: map[*ssa.Function]bool{}, status: prog.ImportedPackage(errkindPath).Pkg.Scope().Lookup("Status").Type(), rw: http.Lookup("ResponseWriter").Type().Underlying().(*types.Interface)}
	code, _, _ := types.LookupFieldOrMethod(http.Lookup("Response").Type(), false, nil, "StatusCode")
	r.code = code.(*types.Var)
	// Every method of SiegeKit's types, used or not: AllFunctions leaves
	// out a method no code reaches, and a WriteHeader net/http calls may
	// be one (injection of PR #122's WriteHeader form).
	all = maps.Clone(all)
	var addFn func(*ssa.Function)
	addFn = func(f *ssa.Function) {
		if f != nil && !all[f] {
			all[f] = true
			for _, a := range f.AnonFuncs {
				addFn(a)
			}
		}
	}
	for _, p := range prog.AllPackages() {
		if !ownPkg(p.Pkg) {
			continue
		}
		for _, m := range p.Members {
			if ty, ok := m.(*ssa.Type); ok && !types.IsInterface(ty.Type()) && ty.Type().(*types.Named).TypeParams() == nil {
				for _, sel := range typeutil.IntuitiveMethodSet(ty.Type(), &prog.MethodSets) {
					addFn(prog.MethodValue(sel))
				}
			}
		}
	}
	var fns []*ssa.Function
	toText := map[ssa.Value]bool{} // a Status as a printing call's ...any argument
	for f := range all {
		if !own(f) || f.Blocks == nil {
			continue
		}
		fns = append(fns, f)
		// The code net/http hands an own ResponseWriter's WriteHeader is a
		// status (code review of PR #122).
		if rc := f.Signature.Recv(); rc != nil && f.Name() == "WriteHeader" && len(f.Params) == 2 && r.isRW(rc.Type()) && !r.onlyToStatus(f.Params[1], true) {
			r.add(f, f.Params[1].Pos(), "a WriteHeader code not converted to errkind.Status at once")
		}
		for _, b := range f.Blocks {
			for _, ins := range b.Instrs {
				if call, ok := ins.(ssa.CallInstruction); ok && call.Common().Signature().Variadic() && r.printing(f, call) {
					for _, e := range variadic(call.Common().Args[len(call.Common().Args)-1]) {
						toText[e] = true
					}
				}
			}
		}
	}
	for _, f := range fns {
		reach := inScope(top(f))
		for _, b := range f.Blocks {
			for _, ins := range b.Instrs {
				r.boundary(f, ins, toText)
				if reach {
					r.decide(f, ins)
				}
			}
		}
	}

	files := map[string]*ast.File{}
	for _, p := range pkgs {
		for _, f := range p.Syntax {
			files[p.Fset.Position(f.Pos()).Filename] = f
		}
	}
	srcs := map[string][]byte{}
	type at struct {
		pos  token.Pos
		what string
		fn   *ssa.Function // two findings with no position are two
	}
	seen := map[at]bool{}
	var out []decision
	outcomeOf := map[*ssa.Function]int{}
	finds := r.out
	slices.SortStableFunc(finds, func(a, b found) int { return cmp.Compare(a.pos, b.pos) })
	for _, d := range finds {
		k := at{d.pos, d.what, nil}
		if !d.pos.IsValid() {
			k.fn = top(d.fn)
		}
		if seen[k] {
			continue
		}
		seen[k] = true // a generic function's copies decide once
		if d.what == "OutcomeOf" {
			// One request is decided once: a second call in one function
			// decides it again (fresh review round 4, PR #102).
			if outcomeOf[top(d.fn)]++; outcomeOf[top(d.fn)] < 2 {
				continue
			}
			d.what = "a second OutcomeOf"
		}
		p := prog.Fset.Position(d.pos)
		text := sourceText(prog.Fset, files[p.Filename], srcs, d.pos)
		out = append(out, decision{pos: p.String(), pkg: pkgPath(d.fn), what: d.what, dir: filepath.Base(filepath.Dir(p.Filename)), file: filepath.Base(p.Filename), line: p.Line, fn: funcName(d.fn), text: text})
	}
	return out
}

// sourceText is the source of the expression at pos, on one line, or "(no
// position)", which no allow key matches.
func sourceText(fset *token.FileSet, f *ast.File, srcs map[string][]byte, pos token.Pos) string {
	p := fset.Position(pos)
	src, ok := srcs[p.Filename]
	if !ok {
		src, _ = os.ReadFile(p.Filename)
		srcs[p.Filename] = src
	}
	if f == nil || len(src) == 0 {
		return "(no position)"
	}
	path, _ := astutil.PathEnclosingInterval(f, pos, pos)
	for _, n := range path {
		switch c := n.(type) {
		case *ast.CaseClause: // the case's value, not its body
			for _, e := range c.List {
				if e.Pos() <= pos && pos < e.End() {
					n = e
				}
			}
		case *ast.BinaryExpr, *ast.CallExpr, *ast.IndexExpr, *ast.SliceExpr, *ast.TypeAssertExpr, *ast.SelectorExpr, *ast.Field, *ast.KeyValueExpr, *ast.CompositeLit, *ast.UnaryExpr, *ast.StarExpr:
		default:
			continue
		}
		return strings.Join(strings.Fields(string(src[fset.Position(n.Pos()).Offset:fset.Position(n.End()).Offset])), " ")
	}
	return "(no position)"
}
