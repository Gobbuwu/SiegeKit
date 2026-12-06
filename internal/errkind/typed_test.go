package errkind

import (
	"cmp"
	"fmt"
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
// flows that flow missed. Both parts are allow lists of uses: a first
// version listed the uses that decide, and each review found one more
// (fresh review 3 of PR #122: delete, a sentinel compared as a constant,
// a comparator handed on, slog.Group, a size).
//
// The boundary, over all of SiegeKit's code (statusUse): a status enters
// as a Status and stays one. A read of net/http's Response.StatusCode, or
// the code net/http hands an own ResponseWriter's WriteHeader, is
// converted to Status at once, and a value that holds a Status is used
// only as the list says: carried, compared, handed on, converted to a
// type that still holds one, or, bare, put in an interface only as a
// print's argument and nowhere else.
//
// The decisions, inside the reach (use): every use of a value that holds
// a status or an error, other than a sentinel (a constant or another
// package's variable, such as io.EOF), is carried, handed to SiegeKit's
// own code, OutcomeOf or a print, an error's Error(), a counting
// built-in, or one of the run errors (notRun); any other use decides, a
// kind of use the list does not know included. Outside generic code
// instantiated with such a type is held to the same list (decidesInside),
// and a second OutcomeOf in one function decides. A status's or an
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

func isAlias(ty *ssa.Type) bool {
	_, ok := ty.Type().(*types.Alias)
	return ok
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
	cg      *callgraph.Graph
	status  types.Type // errkind.Status
	code    *types.Var // net/http Response.StatusCode
	rw      *types.Interface
	out     []found
	inside  map[*ssa.Function]bool
	printer map[*ssa.Function]bool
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
	onlyErr  bool // a Status does not count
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
	if !l.onlyErr && r.isStatus(t) || l.err && isErr(t) {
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

// decidesInside: code that is not SiegeKit's and is instantiated with a
// type that holds a Status or an error (slices.Max, slices.Sort,
// slices.Compact, maps.Copy, cmp.Compare) uses one in its own body, or in
// what it calls, other than as a listed use. Other outside code cannot
// hold a Status, and its own errors are not a request's.
func (r *rule) decidesInside(f *ssa.Function, seen map[*ssa.Function]bool) bool {
	if f == nil || own(f) || isOutcomeOf(f) || seen[f] {
		return false
	}
	if d, ok := r.inside[f]; ok {
		return d
	}
	if len(f.TypeArgs()) == 0 && pkgPath(f) != errkindPath {
		return false
	}
	seen[f] = true
	errs := slices.ContainsFunc(f.TypeArgs(), func(t types.Type) bool {
		return r.has(t, look{err: true, onlyErr: true, ptr: true, fields: allFields, typeArgs: true}, true, map[types.Type]bool{})
	})
	held := func(v ssa.Value) bool {
		return !r.sentinel(v) && (r.hasStatus(v.Type()) || errs && r.holds(v.Type(), true))
	}
	found := false
	r.values(f, func(v ssa.Value) {
		if found || !held(v) {
			return
		}
		for _, ref := range *v.Referrers() {
			if _, call := ref.(ssa.CallInstruction); call {
				continue // followed below
			}
			if r.use(f, v, ref) != "" {
				found = true
				return
			}
		}
	})
	if found {
		return true
	}
	for _, b := range f.Blocks {
		for _, ins := range b.Instrs {
			if c, ok := ins.(ssa.CallInstruction); ok {
				if r.decidesInside(c.Common().StaticCallee(), seen) || r.builtinUse(c.Common(), held) != "" {
					return true
				}
			}
		}
	}
	return false
}

// values calls each for every value a function defines.
func (r *rule) values(f *ssa.Function, each func(ssa.Value)) {
	for _, p := range f.Params {
		each(p)
	}
	for _, fv := range f.FreeVars {
		each(fv)
	}
	for _, b := range f.Blocks {
		for _, ins := range b.Instrs {
			if v, ok := ins.(ssa.Value); ok {
				each(v)
			}
		}
	}
}

// sentinel: a constant, or a value read from another package's variable
// (io.EOF, syscall.ECONNRESET): it says nothing about a request until a
// request's value is compared with it, which is the request value's use.
// A table of such errors is not a decision (fresh review 3 of PR #122).
func (r *rule) sentinel(v ssa.Value) bool {
	switch w := v.(type) {
	case *ssa.Const, *ssa.Function, *ssa.Builtin:
		return true
	case *ssa.Global:
		return !ownPkg(w.Pkg.Pkg)
	case *ssa.UnOp:
		if g, ok := w.X.(*ssa.Global); ok && w.Op == token.MUL {
			return !ownPkg(g.Pkg.Pkg)
		}
	case *ssa.MakeInterface:
		return r.sentinel(w.X)
	case *ssa.ChangeInterface:
		return r.sentinel(w.X)
	}
	return false
}

// tracked: a value in the reach that holds a status or an error (its
// pointers followed) and is not a sentinel.
func (r *rule) tracked(v ssa.Value) bool {
	return !r.sentinel(v) && r.holds(v.Type(), true)
}

// keyed: v, as a comparison side, key or index, holds a status or an error
// itself: a pointer's identity is not its value.
func (r *rule) keyed(v ssa.Value) bool { return r.holds(v.Type(), false) }

// canHold: an interface comparison's other side can hold a status or an
// error: interfaces are equal only with the same dynamic type, so a text
// in an any is matched against anything (a gap, ADR 0085).
func (r *rule) canHold(v ssa.Value) bool {
	if mi, ok := v.(*ssa.MakeInterface); ok {
		return r.holds(mi.X.Type(), false)
	}
	return r.holds(v.Type(), false)
}

// use is the allow list of the decisions rule (ADR 0085 item 7): how code
// in the reach may use a value that holds a status or an error without
// deciding on it. It names any other use; a kind of use it does not know
// is named too.
func (r *rule) use(fn *ssa.Function, v ssa.Value, ref ssa.Instruction) string {
	switch in := ref.(type) {
	case *ssa.Field, *ssa.FieldAddr:
		// An error's fields are its content: one read into a value that
		// holds no status or error decides (fresh review 4 of PR #122:
		// ke.timeout). Another field of a struct that holds a status
		// (an answer's Length) is not the status.
		// Inside the error's own methods the call is the use (Error() is
		// its text), and a field written (a literal) is not read.
		if isErr(v.Type()) && !r.tracked(ref.(ssa.Value)) && !receiver(fn, v) && !written(ref.(ssa.Value)) {
			return "a field of an error read"
		}
		return ""
	case *ssa.Phi, *ssa.Store, *ssa.UnOp, *ssa.Extract, *ssa.Return, *ssa.Send, *ssa.Select,
		*ssa.MakeClosure, *ssa.DebugRef, *ssa.ChangeInterface, *ssa.MakeInterface, *ssa.ChangeType, *ssa.Convert,
		*ssa.MultiConvert, *ssa.Next, *ssa.Range, *ssa.SliceToArrayPointer, *ssa.Panic:
		return "" // carried on; a conversion or an interface is the boundary's
	case *ssa.BinOp:
		other := in.X
		if other == v {
			other = in.Y
		}
		if isNil(other) || !r.keyed(v) {
			return ""
		}
		switch in.Op {
		case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
			if types.IsInterface(v.Type()) && !r.canHold(other) {
				return ""
			}
			return "a comparison"
		}
		return "arithmetic on a status"
	case *ssa.Lookup:
		if in.Index == v && r.keyed(v) {
			return "a lookup by a status or an error"
		}
		return ""
	case *ssa.MapUpdate:
		if in.Key == v && r.keyed(v) {
			return "a map keyed by a status or an error"
		}
		return ""
	case *ssa.Index:
		if in.Index == v {
			return "an index by a status"
		}
		return ""
	case *ssa.IndexAddr:
		if in.Index == v {
			return "an index by a status"
		}
		return ""
	case *ssa.Slice:
		if in.X == v {
			return ""
		}
		return "a slice bound by a status"
	case *ssa.MakeSlice, *ssa.MakeChan, *ssa.MakeMap:
		return "a size from a status"
	case *ssa.TypeAssert:
		// On an error, any assertion picks by its type (E3). On an any,
		// one to a status, an error or an interface an error may have
		// (Timeout) does; one to decoded data (string, []any) does not.
		if isErr(v.Type()) || r.hasStatus(in.AssertedType) || types.IsInterface(in.AssertedType) || isErr(in.AssertedType) {
			return "a type assertion to a status or on an error"
		}
		return ""
	case ssa.CallInstruction:
		return r.callUse(fn, v, in)
	}
	return fmt.Sprintf("a use the rule does not list (%T)", ref)
}

// builtinUse: a built-in call that decides by a value held reports:
// min or max, or delete by such a key. Other built-ins (len, cap, append,
// copy, close, clear, panic, print) carry or count.
func (r *rule) builtinUse(c *ssa.CallCommon, held func(ssa.Value) bool) string {
	b, ok := c.Value.(*ssa.Builtin)
	if !ok {
		return ""
	}
	switch b.Name() {
	case "min", "max":
		if slices.ContainsFunc(c.Args, held) {
			return "a built-in min or max of statuses"
		}
	case "delete":
		if held(c.Args[1]) && r.keyed(c.Args[1]) {
			return "a delete keyed by a status or an error"
		}
	}
	return ""
}

// callUse: a call that takes a value holding a status or an error. Passing
// it to SiegeKit's own code, OutcomeOf or a print is allowed, and so is an
// error's Error() (text, ADR 0085). Code that is not SiegeKit's, or an
// error's other methods, decide when they answer anything but such a value
// or text (a bool always counts: "_ =" drops its uses), or when their body
// decides (decidesIn).
func (r *rule) callUse(fn *ssa.Function, v ssa.Value, call ssa.CallInstruction) string {
	c := call.Common()
	if _, ok := c.Value.(*ssa.Builtin); ok {
		return r.builtinUse(c, func(a ssa.Value) bool { return a == v })
	}
	cs := r.callees(fn, call)
	if slices.ContainsFunc(cs, isOutcomeOf) {
		return "" // a second OutcomeOf is found on its own
	}
	errMethod := c.IsInvoke() && c.Value == v && isErr(v.Type())
	if f := c.StaticCallee(); f != nil && f.Signature.Recv() != nil && len(c.Args) > 0 && c.Args[0] == v && isErr(f.Signature.Recv().Type()) {
		errMethod = true
	}
	if errMethod && (c.IsInvoke() && c.Method.Name() == "Error" || c.StaticCallee() != nil && c.StaticCallee().Name() == "Error") {
		return "" // its text, a gap (ADR 0085)
	}
	if errMethod {
		// What an error's method gives back is the error's content unless
		// it is still a status or an error (Unwrap): a string compared
		// decides as a bool does (fresh review 4: ke.Kind() == "timeout").
		if r.answers(call, true) {
			return "a method that reads an error"
		}
		return ""
	}
	if len(cs) > 0 && !slices.ContainsFunc(cs, func(f *ssa.Function) bool { return !own(f) || r.prints(f) && !own(f) }) {
		return "" // handed on to SiegeKit's code
	}
	if len(cs) > 0 && !slices.ContainsFunc(cs, func(f *ssa.Function) bool { return !r.prints(f) }) {
		return ""
	}
	if notRun(c) {
		return ""
	}
	if slices.ContainsFunc(cs, r.decidesIn) {
		return "a call that reads a status or an error"
	}
	if r.answers(call, false) {
		return "a call that reads a status or an error"
	}
	return ""
}

// answers: a call returns a bool, or a number that is used (a count
// written, such as fmt.Fprint's, is not an answer); with all, anything
// used that holds no status or error.
func (r *rule) answers(call ssa.CallInstruction, all bool) bool {
	res := call.Common().Signature().Results()
	c, isCall := call.(*ssa.Call)
	for i := range res.Len() {
		t := res.At(i).Type()
		if basic(t, types.IsBoolean) {
			return true
		}
		if !isCall || all && r.holds(t, true) || !all && !basic(t, types.IsNumeric) {
			continue
		}
		var refs []ssa.Instruction
		if res.Len() == 1 {
			refs = *c.Referrers()
		} else {
			for _, ref := range *c.Referrers() {
				if ex, ok := ref.(*ssa.Extract); ok && ex.Index == i {
					refs = append(refs, *ex.Referrers()...)
				}
			}
		}
		if len(refs) > 0 {
			return true
		}
	}
	return false
}

// printFn: a call into fmt, log or log/slog that only makes text of its
// arguments: fmt's Print, Sprint, Fprint, Append and Errorf families, log's
// Print, Fatal and Panic, and slog's logging calls. slog.Group, With and
// Record.Add keep theirs (fresh review 3 of PR #122); fmt's Scan family
// writes into them.
func printFn(f *ssa.Function) bool {
	n := f.Name()
	switch pkgPath(f) {
	case "fmt":
		return strings.HasPrefix(n, "Print") || strings.HasPrefix(n, "Sprint") || strings.HasPrefix(n, "Fprint") || strings.HasPrefix(n, "Append") || n == "Errorf"
	case "log":
		return strings.HasPrefix(n, "Print") || strings.HasPrefix(n, "Fatal") || strings.HasPrefix(n, "Panic")
	case "log/slog":
		switch n {
		case "Debug", "Info", "Warn", "Error", "Log", "DebugContext", "InfoContext", "WarnContext", "ErrorContext":
			return true
		}
	}
	return false
}

// prints: printFn, or SiegeKit's own helper whose ...any only reaches a
// print, handed on whole (urlcheck's failed, runner's fail: fresh review
// 4 of PR #122).
func (r *rule) prints(f *ssa.Function) bool {
	if printFn(f) {
		return true
	}
	if !own(f) || !f.Signature.Variadic() || len(f.Params) == 0 {
		return false
	}
	if d, ok := r.printer[f]; ok {
		return d
	}
	r.printer[f] = false // a cycle prints nothing more
	p := f.Params[len(f.Params)-1]
	ok := len(*p.Referrers()) > 0
	for _, ref := range *p.Referrers() {
		if _, dbg := ref.(*ssa.DebugRef); dbg {
			continue
		}
		call, isCall := ref.(ssa.CallInstruction)
		if !isCall || !call.Common().Signature().Variadic() || call.Common().Args[len(call.Common().Args)-1] != p {
			ok = false
			break
		}
		if cs := r.callees(f, call); len(cs) == 0 || slices.ContainsFunc(cs, func(g *ssa.Function) bool { return !r.prints(g) }) {
			ok = false
			break
		}
	}
	r.printer[f] = ok
	return ok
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

func fieldOf(x ssa.Value, i int) *types.Var {
	t := x.Type().Underlying()
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem().Underlying()
	}
	return t.(*types.Struct).Field(i).Origin()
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

// boundary checks one instruction of SiegeKit's code against the
// boundary's StatusCode reads.
func (r *rule) boundary(fn *ssa.Function, ins ssa.Instruction) {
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
	}
}

// statusUse is the boundary's allow list (ADR 0085 item 6): how any of
// SiegeKit's code may use a value that holds a Status. Any other use takes
// the status out of its type: a conversion to a type that holds none, a
// bare one in an interface but as a print's argument (toText), a size
// (len(make([]byte, st))), a built-in not listed, or a kind of use the
// rule does not know.
func (r *rule) statusUse(v ssa.Value, ref ssa.Instruction, toText map[ssa.Value]bool) string {
	switch in := ref.(type) {
	case *ssa.MakeInterface:
		if r.bareStatus(v.Type()) && !toText[in] {
			return "a Status put in an interface"
		}
		return ""
	case *ssa.ChangeType, *ssa.Convert, *ssa.MultiConvert:
		if !r.hasStatus(ref.(ssa.Value).Type()) {
			return "a Status converted to another type" // (*int)(&st) and unsafe.Pointer(&st) too
		}
		return ""
	case *ssa.MakeSlice, *ssa.MakeChan, *ssa.MakeMap:
		return "a size from a status"
	case ssa.CallInstruction:
		if b, ok := in.Common().Value.(*ssa.Builtin); ok {
			switch b.Name() {
			case "len", "cap", "append", "copy", "delete", "close", "clear", "min", "max", "ssa:wrapnilchk":
				return ""
			}
			return "a Status handed to the built-in " + b.Name()
		}
		return ""
	case *ssa.Phi, *ssa.Store, *ssa.UnOp, *ssa.BinOp, *ssa.Field, *ssa.FieldAddr, *ssa.Index, *ssa.IndexAddr, *ssa.Lookup,
		*ssa.Slice, *ssa.Extract, *ssa.Return, *ssa.Send, *ssa.Select, *ssa.MapUpdate, *ssa.MakeClosure, *ssa.DebugRef,
		*ssa.ChangeInterface, *ssa.Next, *ssa.Range, *ssa.SliceToArrayPointer, *ssa.Panic, *ssa.TypeAssert, *ssa.If:
		return ""
	}
	return fmt.Sprintf("a use of a Status the boundary does not list (%T)", ref)
}

// decide checks one function in the reach: every use of a value that holds
// a status or an error against use's list, a second OutcomeOf, and an
// outside function handed on as a value that decides (cmp.Compare[Status]
// to slices.SortFunc).
func (r *rule) decide(fn *ssa.Function) {
	r.values(fn, func(v ssa.Value) {
		if !r.tracked(v) {
			return
		}
		for _, ref := range *v.Referrers() {
			if what := r.use(fn, v, ref); what != "" {
				r.add(fn, refPos(v, ref), what)
			}
		}
	})
	for _, b := range fn.Blocks {
		for _, ins := range b.Instrs {
			call, ok := ins.(ssa.CallInstruction)
			if !ok {
				continue
			}
			cs := r.callees(fn, call)
			if slices.ContainsFunc(cs, isOutcomeOf) {
				r.add(fn, call.Pos(), "OutcomeOf")
			}
			// Outside generic code instantiated with a status or an error
			// decides whatever it is handed (slices.Sorted over
			// maps.Keys's iterator: fresh review 4).
			if slices.ContainsFunc(cs, func(f *ssa.Function) bool { return len(f.TypeArgs()) > 0 && r.decidesIn(f) }) {
				r.add(fn, call.Pos(), "a call that reads a status or an error")
			}
			// Main's rule matched these names on any value; a Timeout or
			// Temporary that answers a bool is a timeout's verdict
			// whatever its receiver (fresh review 4).
			if m := methodName(call.Common()); (m == "Timeout" || m == "Temporary") && r.answers(call, false) {
				r.add(fn, call.Pos(), "a method that reads an error")
			}
			for _, a := range call.Common().Args {
				if f, ok := a.(*ssa.Function); ok && r.decidesIn(f) {
					r.add(fn, call.Pos(), "an outside function that decides, handed on")
				}
			}
		}
	}
}

// receiver: v is fn's receiver, or the local it is copied into.
func receiver(fn *ssa.Function, v ssa.Value) bool {
	if fn.Signature.Recv() == nil || len(fn.Params) == 0 {
		return false
	}
	if v == fn.Params[0] {
		return true
	}
	if a, ok := v.(*ssa.Alloc); ok {
		for _, ref := range *a.Referrers() {
			if st, ok := ref.(*ssa.Store); ok && st.Addr == a && st.Val == fn.Params[0] {
				return true
			}
		}
	}
	return false
}

// written: a field's address only stored to.
func written(fa ssa.Value) bool {
	if _, ok := fa.(*ssa.FieldAddr); !ok {
		return false
	}
	for _, ref := range *fa.Referrers() {
		if st, ok := ref.(*ssa.Store); !ok || st.Addr != fa {
			return false
		}
	}
	return true
}

// methodName: the method a call calls, or "".
func methodName(c *ssa.CallCommon) string {
	if c.IsInvoke() {
		return c.Method.Name()
	}
	if f := c.StaticCallee(); f != nil && f.Signature.Recv() != nil {
		return f.Name()
	}
	return ""
}

// refPos: where v is used by ref, or where v is, if ref has no position.
func refPos(v ssa.Value, ref ssa.Instruction) token.Pos {
	if p := ref.Pos(); p.IsValid() {
		return p
	}
	if rv, ok := ref.(ssa.Value); ok {
		if p := posOf(rv); p.IsValid() {
			return p
		}
	}
	return posOf(v)
}

// typedDecisions lists the boundary failures in SiegeKit's code and the
// decisions in the functions inScope picks, sorted by position, each named
// by its package folder, file, top function and source text.
func typedDecisions(prog *ssa.Program, all map[*ssa.Function]bool, cg *callgraph.Graph, pkgs []*packages.Package, inScope func(*ssa.Function) bool) []decision {
	http := prog.ImportedPackage("net/http").Pkg.Scope()
	r := &rule{cg: cg, inside: map[*ssa.Function]bool{}, printer: map[*ssa.Function]bool{}, status: prog.ImportedPackage(errkindPath).Pkg.Scope().Lookup("Status").Type(), rw: http.Lookup("ResponseWriter").Type().Underlying().(*types.Interface)}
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
			// An alias is no type of its own (fresh review 4: it panicked).
			if ty, ok := m.(*ssa.Type); ok && !types.IsInterface(ty.Type()) && !isAlias(ty) && ty.Type().(*types.Named).TypeParams() == nil {
				for _, sel := range typeutil.IntuitiveMethodSet(ty.Type(), &prog.MethodSets) {
					addFn(prog.MethodValue(sel))
				}
			}
		}
	}
	var fns []*ssa.Function
	toText := map[ssa.Value]bool{} // a bare Status whose only use is a print's ...any argument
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
				call, ok := ins.(ssa.CallInstruction)
				if !ok || !call.Common().Signature().Variadic() {
					continue
				}
				cs := r.callees(f, call)
				if len(cs) == 0 || slices.ContainsFunc(cs, func(g *ssa.Function) bool { return !r.prints(g) }) {
					continue
				}
				for _, e := range variadic(call.Common().Args[len(call.Common().Args)-1]) {
					// Kept anywhere else too, it is not only text (fresh
					// review 3 of PR #122).
					if mi, ok := e.(*ssa.MakeInterface); ok && len(*mi.Referrers()) == 1 {
						toText[mi] = true
					}
				}
			}
		}
	}
	for _, f := range fns {
		for _, b := range f.Blocks {
			for _, ins := range b.Instrs {
				r.boundary(f, ins)
			}
		}
		r.values(f, func(v ssa.Value) {
			if r.sentinel(v) || !r.hasStatus(v.Type()) {
				return
			}
			for _, ref := range *v.Referrers() {
				if what := r.statusUse(v, ref, toText); what != "" {
					r.add(f, refPos(v, ref), what)
				}
			}
		})
		if inScope(top(f)) {
			r.decide(f)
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
