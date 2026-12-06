package errkind

import (
	"go/ast"
	"go/token"
	"go/types"
	"maps"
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

// The outcome rule by type (ADR 0085). A request's status has its own
// type, Status, so the type checker follows it through variables, fields,
// parameters, results, closures, containers and generic code: PR #122
// followed it by a hand-built data flow, and two review rounds found 9
// flows that flow missed. Two parts:
//
// The boundary, over all of SiegeKit's code: a status enters as a Status
// and stays one. A read of net/http's Response.StatusCode, or the code
// net/http hands an own ResponseWriter's WriteHeader, is converted to
// Status at once; a Status is converted to no other type and put in no
// any, except as an argument of an outside ...any call (fmt, slog), which
// makes text.
//
// The decisions, inside the reach: a comparison of values that hold a
// Status or an error (two interfaces when both sides can hold one; nil
// aside); arithmetic on a Status; a built-in min or max of statuses; a
// lookup or index keyed by one; a type assertion to Status, to an error
// type or on an error; a call into code that is not SiegeKit's (or into
// errkind, OutcomeOf aside), or a method called on an error, that reads a
// status or an error and returns a bool, or a number that is used
// (errors.Is and As, os.IsTimeout, slices.Index); and a second OutcomeOf
// in one function. A status's or an error's text (fmt.Sprint,
// http.StatusText, Response.Status, Error()) is followed only inside the
// function that makes it, through its values and local variables (ADR
// 0085, Q4).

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
	text   *types.Var // net/http Response.Status
	rw     *types.Interface
	out    []found
	textOf map[*ssa.Function]map[ssa.Value]bool
	inside map[*ssa.Function]bool
}

type found struct {
	fn   *ssa.Function
	pos  token.Pos
	what string
}

func (r *rule) isStatus(t types.Type) bool { return types.Identical(t, r.status) }

// holds: a value of type t holds a Status or an error, its pointers
// followed when ptr is set. A struct's fields are read in SiegeKit's own
// types and unnamed ones: an outside type's are its own business (a
// bufio.Scanner keeps an error).
func (r *rule) holds(t types.Type, ptr bool, seen map[types.Type]bool) bool {
	if r.isStatus(t) || isErr(t) || seen[t] {
		return r.isStatus(t) || isErr(t)
	}
	seen[t] = true
	if n, ok := t.(*types.Named); ok && (n.Obj().Pkg() == nil || !strings.HasPrefix(n.Obj().Pkg().Path(), ownPath)) {
		if _, isStruct := t.Underlying().(*types.Struct); isStruct {
			return false
		}
	}
	switch u := t.Underlying().(type) {
	case *types.Interface:
		// An any may hold either; one inside a container or a struct is
		// decoded data (a ZAP plan's jobs), not followed.
		return u.Empty() && len(seen) == 1
	case *types.Pointer:
		return ptr && r.holds(u.Elem(), ptr, seen)
	case *types.Slice:
		return r.holds(u.Elem(), ptr, seen)
	case *types.Array:
		return r.holds(u.Elem(), ptr, seen)
	case *types.Map:
		return r.holds(u.Key(), ptr, seen) || r.holds(u.Elem(), ptr, seen)
	case *types.Chan:
		return r.holds(u.Elem(), ptr, seen)
	case *types.Struct:
		for i := range u.NumFields() {
			if r.holds(u.Field(i).Type(), ptr, seen) {
				return true
			}
		}
	}
	return false
}

// holdsStatus: a value of type t holds a Status, through pointers,
// containers, struct fields and type arguments (atomic.Pointer[Status]).
func (r *rule) holdsStatus(t types.Type, seen map[types.Type]bool) bool {
	if r.isStatus(t) {
		return true
	}
	if seen[t] {
		return false
	}
	seen[t] = true
	if n, ok := t.(*types.Named); ok {
		for a := range n.TypeArgs().Types() {
			if r.holdsStatus(a, seen) {
				return true
			}
		}
	}
	switch u := t.Underlying().(type) {
	case *types.Pointer:
		return r.holdsStatus(u.Elem(), seen)
	case *types.Slice:
		return r.holdsStatus(u.Elem(), seen)
	case *types.Array:
		return r.holdsStatus(u.Elem(), seen)
	case *types.Map:
		return r.holdsStatus(u.Key(), seen) || r.holdsStatus(u.Elem(), seen)
	case *types.Chan:
		return r.holdsStatus(u.Elem(), seen)
	case *types.Struct:
		for i := range u.NumFields() {
			if r.holdsStatus(u.Field(i).Type(), seen) {
				return true
			}
		}
	}
	return false
}

func (r *rule) hasStatus(t types.Type) bool { return r.holdsStatus(t, map[types.Type]bool{}) }

// bareStatus: a Status, or a pointer to, or a container of, bare ones.
func (r *rule) bareStatus(t types.Type) bool {
	if r.isStatus(t) {
		return true
	}
	switch u := t.(type) {
	case *types.Pointer:
		return r.bareStatus(u.Elem())
	case *types.Slice:
		return r.bareStatus(u.Elem())
	case *types.Array:
		return r.bareStatus(u.Elem())
	case *types.Map:
		return r.bareStatus(u.Key()) || r.bareStatus(u.Elem())
	case *types.Chan:
		return r.bareStatus(u.Elem())
	}
	return false
}

// decidesIn: decidesInside, once for each function.
func (r *rule) decidesIn(f *ssa.Function) bool {
	d, ok := r.inside[f]
	if !ok {
		d = r.decidesInside(f, map[*ssa.Function]bool{})
		r.inside[f] = d
	}
	return d
}

// decidesInside: code that is not SiegeKit's, instantiated with a Status
// (slices.Max, slices.Sort, slices.Contains, maps with Status keys),
// compares, orders or keys by one in its own body or in what it calls.
func (r *rule) decidesInside(f *ssa.Function, seen map[*ssa.Function]bool) bool {
	if f == nil || own(f) || isOutcomeOf(f) || seen[f] {
		return false
	}
	seen[f] = true
	for _, b := range f.Blocks {
		for _, ins := range b.Instrs {
			switch in := ins.(type) {
			case *ssa.BinOp:
				if r.isStatus(in.X.Type()) || r.isStatus(in.Y.Type()) {
					return true
				}
			case *ssa.Lookup:
				if r.isStatus(in.Index.Type()) {
					return true
				}
			case *ssa.MapUpdate:
				if r.isStatus(in.Key.Type()) {
					return true
				}
			case ssa.CallInstruction:
				c := in.Common()
				if bi, ok := c.Value.(*ssa.Builtin); ok {
					if (bi.Name() == "min" || bi.Name() == "max") && slices.ContainsFunc(c.Args, func(a ssa.Value) bool { return r.isStatus(a.Type()) }) {
						return true
					}
				} else if r.decidesInside(c.StaticCallee(), seen) {
					return true
				}
			}
		}
	}
	return false
}

// reads: v is, holds or wraps a status or an error, or is the text of
// one, in its function.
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
	return r.holds(v.Type(), ptr, map[types.Type]bool{}) || r.isText(v) || slices.ContainsFunc(variadic(v), func(e ssa.Value) bool { return r.reads(e, ptr) })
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
func (r *rule) outside(fn *ssa.Function, site ssa.CallInstruction) bool {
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
	cs := r.callees(fn, site)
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

// errorText: c is an Error() method call, any error type's.
func errorText(c *ssa.CallCommon) bool {
	if c.IsInvoke() {
		return c.Method.Name() == "Error" && len(c.Args) == 0 && isErr(c.Value.Type())
	}
	f := c.StaticCallee()
	return f != nil && f.Name() == "Error" && f.Signature.Recv() != nil && len(c.Args) == 1 && isErr(c.Args[0].Type())
}

// isText: v is a status's or an error's text, or made from one, in its
// function.
func (r *rule) isText(v ssa.Value) bool {
	return v != nil && v.Parent() != nil && r.texts(v.Parent())[v]
}

// texts returns fn's values that are a status's or an error's text, or
// made from one, to a fixed point: an error's Error(), what an outside
// call makes from a status, an error or a text, Response.Status, the
// values made from those, and what is loaded from a local variable that
// one is written into, any part of it, or whose address an outside call
// that reads a text is given (fmt.Sscan, json.Unmarshal).
func (r *rule) texts(fn *ssa.Function) map[ssa.Value]bool {
	if t, ok := r.textOf[fn]; ok {
		return t
	}
	t := map[ssa.Value]bool{}
	written := map[*ssa.Alloc]bool{}
	for changed := true; changed; {
		changed = false
		mark := func(v ssa.Value) {
			if !t[v] {
				t[v] = true
				changed = true
			}
		}
		for _, b := range fn.Blocks {
			for _, ins := range b.Instrs {
				switch in := ins.(type) {
				case *ssa.Call:
					c := in.Common()
					if bi, ok := c.Value.(*ssa.Builtin); ok {
						// len(err.Error()) tells EOF from other errors.
						if (bi.Name() == "len" || bi.Name() == "append") && slices.ContainsFunc(c.Args, func(a ssa.Value) bool { return t[a] }) {
							mark(in)
						}
					} else if errorText(c) || r.outside(fn, in) && slices.ContainsFunc(callArgs(c), func(a ssa.Value) bool { return r.textArg(a, t) }) {
						mark(in)
					}
				case *ssa.Store:
					if al := root(in.Addr); al != nil && t[in.Val] && !written[al] {
						written[al] = true
						changed = true
					}
				case *ssa.UnOp:
					fa, isField := in.X.(*ssa.FieldAddr)
					if in.Op == token.MUL && (isField && r.fieldOf(fa.X, fa.Field) == r.text || written[root(in.X)]) || t[in.X] {
						mark(in)
					}
				case *ssa.Field:
					if r.fieldOf(in.X, in.Field) == r.text || t[in.X] {
						mark(in)
					}
				case *ssa.Phi:
					if slices.ContainsFunc(in.Edges, func(e ssa.Value) bool { return t[e] }) {
						mark(in)
					}
				case *ssa.BinOp:
					if t[in.X] || t[in.Y] {
						mark(in)
					}
				case *ssa.Convert, *ssa.ChangeType, *ssa.Slice, *ssa.Index, *ssa.Lookup, *ssa.Extract, *ssa.MakeInterface, *ssa.ChangeInterface:
					if t[*ins.Operands(nil)[0]] {
						mark(ins.(ssa.Value))
					}
				}
				// An outside call given a text and a local's address
				// writes the text into it.
				call, ok := ins.(ssa.CallInstruction)
				if !ok || !r.outside(fn, call) {
					continue
				}
				var into []*ssa.Alloc
				text := false
				for _, a := range callArgs(call.Common()) {
					for _, e := range append([]ssa.Value{a}, variadic(a)...) {
						x := e
						if mi, ok := e.(*ssa.MakeInterface); ok {
							x = mi.X
						}
						if al := root(x); al != nil {
							into = append(into, al)
						} else if r.textArg(e, t) {
							text = true
						}
					}
				}
				for _, al := range into {
					if text && !written[al] {
						written[al] = true
						changed = true
					}
				}
			}
		}
	}
	r.textOf[fn] = t
	return t
}

// callArgs: a call's arguments, an interface method's receiver first.
func callArgs(c *ssa.CallCommon) []ssa.Value {
	if c.IsInvoke() {
		return append([]ssa.Value{c.Value}, c.Args...)
	}
	return c.Args
}

// root: the local variable an address is in, or nil.
func root(a ssa.Value) *ssa.Alloc {
	for {
		switch x := a.(type) {
		case *ssa.Alloc:
			return x
		case *ssa.FieldAddr:
			a = x.X
		case *ssa.IndexAddr:
			a = x.X
		default:
			return nil
		}
	}
}

// textArg: an argument that makes an outside call's result text, given
// the texts t of its function.
func (r *rule) textArg(a ssa.Value, t map[ssa.Value]bool) bool {
	switch w := a.(type) {
	case *ssa.MakeInterface:
		a = w.X
	case *ssa.ChangeInterface:
		a = w.X
	}
	if !isNil(a) && (r.hasStatus(a.Type()) || isErr(a.Type())) || t[a] {
		return true
	}
	return slices.ContainsFunc(variadic(a), func(e ssa.Value) bool { return r.textArg(e, t) })
}

func (r *rule) fieldOf(x ssa.Value, i int) *types.Var {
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

// onlyToStatus: every use of v converts it to Status, or, with header,
// hands it on to a WriteHeader.
func (r *rule) onlyToStatus(v ssa.Value, header bool) bool {
	for _, ref := range *v.Referrers() {
		if cv, ok := ref.(*ssa.ChangeType); ok && r.isStatus(cv.Type()) {
			continue
		}
		if call, ok := ref.(ssa.CallInstruction); ok && header {
			if c := call.Common(); c.IsInvoke() && c.Method.Name() == "WriteHeader" || c.StaticCallee() != nil && c.StaticCallee().Name() == "WriteHeader" {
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
		if r.fieldOf(in.X, in.Field) != r.code {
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
		if r.fieldOf(in.X, in.Field) == r.code && !r.onlyToStatus(in, false) {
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
	switch in := ins.(type) {
	case *ssa.BinOp:
		switch in.Op {
		case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
			// Interfaces are equal only with the same dynamic type, so
			// both sides must be able to hold a status or an error.
			// A text in an any is matched against any value.
			x, y := r.reads(in.X, false), r.reads(in.Y, false)
			iface := types.IsInterface(in.X.Type())
			if !isNil(in.X) && !isNil(in.Y) && (!iface && (x || y) || iface && (x && y || r.isText(in.X) || r.isText(in.Y))) {
				r.add(fn, in.Pos(), "a comparison")
			}
		default:
			if r.isStatus(in.X.Type()) || r.isStatus(in.Y.Type()) {
				r.add(fn, in.Pos(), "arithmetic on a status")
			}
		}
	case *ssa.Lookup:
		if _, onString := in.X.Type().Underlying().(*types.Basic); !onString && r.reads(in.Index, false) {
			r.add(fn, in.Pos(), "a lookup by a status or an error")
		}
	case *ssa.Index:
		if r.isStatus(in.Index.Type()) {
			r.add(fn, in.Pos(), "an index by a status")
		}
	case *ssa.IndexAddr:
		if r.isStatus(in.Index.Type()) {
			r.add(fn, in.Pos(), "an index by a status")
		}
	case *ssa.MapUpdate: // a set of statuses counts the distinct ones
		if r.reads(in.Key, false) {
			r.add(fn, in.Pos(), "a map keyed by a status or an error")
		}
	case *ssa.Slice:
		if slices.ContainsFunc([]ssa.Value{in.Low, in.High, in.Max}, func(b ssa.Value) bool { return b != nil && r.isStatus(b.Type()) }) {
			r.add(fn, in.Pos(), "a slice bound by a status")
		}
	case *ssa.TypeAssert:
		if r.isStatus(in.AssertedType) || isErr(in.AssertedType) || isErr(in.X.Type()) {
			r.add(fn, in.Pos(), "a type assertion to a status or on an error")
		}
	case ssa.CallInstruction:
		c := in.Common()
		if b, ok := c.Value.(*ssa.Builtin); ok {
			if (b.Name() == "min" || b.Name() == "max") && slices.ContainsFunc(c.Args, func(a ssa.Value) bool { return r.isStatus(a.Type()) }) {
				r.add(fn, in.Pos(), "a built-in min or max of statuses")
			}
			return
		}
		if slices.ContainsFunc(r.callees(fn, in), isOutcomeOf) {
			r.add(fn, in.Pos(), "OutcomeOf")
			return
		}
		if !r.outside(fn, in) {
			return
		}
		args := c.Args
		if c.IsInvoke() {
			args = append([]ssa.Value{c.Value}, args...)
		}
		// Outside code instantiated with a status may compare, order or
		// key by it whatever it returns (slices.Max, slices.Sort).
		if slices.ContainsFunc(r.callees(fn, in), r.decidesIn) {
			r.add(fn, in.Pos(), "a call that reads a status or an error")
			return
		}
		call, ok := in.(*ssa.Call)
		if ok && answers(call) && !notRun(c) && slices.ContainsFunc(args, func(a ssa.Value) bool { return r.reads(a, true) }) {
			r.add(fn, in.Pos(), "a call that reads a status or an error")
		}
	}
}

// typedDecisions lists the boundary failures in SiegeKit's code and the
// decisions in the functions inScope picks, sorted by position, each named
// by its package folder, file, top function and source text.
func typedDecisions(prog *ssa.Program, all map[*ssa.Function]bool, cg *callgraph.Graph, pkgs []*packages.Package, inScope func(*ssa.Function) bool) []decision {
	http := prog.ImportedPackage("net/http").Pkg.Scope()
	r := &rule{cg: cg, textOf: map[*ssa.Function]map[ssa.Value]bool{}, inside: map[*ssa.Function]bool{}, status: prog.ImportedPackage(errkindPath).Pkg.Scope().Lookup("Status").Type(), rw: http.Lookup("ResponseWriter").Type().Underlying().(*types.Interface)}
	resp := http.Lookup("Response").Type().Underlying().(*types.Struct)
	for i := range resp.NumFields() {
		switch f := resp.Field(i); f.Name() {
		case "StatusCode":
			r.code = f
		case "Status":
			r.text = f
		}
	}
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
		if !strings.HasPrefix(p.Pkg.Path(), ownPath) {
			continue
		}
		for _, m := range p.Members {
			if ty, ok := m.(*ssa.Type); ok && !types.IsInterface(ty.Type()) && ty.Type().(*types.Named).TypeParams() == nil {
				for _, t := range []types.Type{ty.Type(), types.NewPointer(ty.Type())} {
					ms := prog.MethodSets.MethodSet(t)
					for i := range ms.Len() {
						addFn(prog.MethodValue(ms.At(i)))
					}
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
		if rc := f.Signature.Recv(); rc != nil && f.Name() == "WriteHeader" && len(f.Params) == 2 && (types.Implements(rc.Type(), r.rw) || types.Implements(types.NewPointer(rc.Type()), r.rw)) && !r.onlyToStatus(f.Params[1], true) {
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
	sort.SliceStable(finds, func(i, j int) bool { return finds[i].pos < finds[j].pos })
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
				case *ast.BinaryExpr, *ast.CallExpr, *ast.IndexExpr, *ast.SliceExpr, *ast.TypeAssertExpr, *ast.SelectorExpr, *ast.Field, *ast.KeyValueExpr, *ast.CompositeLit, *ast.UnaryExpr, *ast.StarExpr:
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
