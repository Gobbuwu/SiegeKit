// Package probe holds the ways TestOneOutcomeRule must find a request's
// outcome decided, or a status leaving its type, and code it must not
// flag. A line marked "decides" in a line comment is found once, "decides
// N" N times; no other line may be found. Lines marked "a gap" decide on
// a status's or an error's text, which the rule does not follow (ADR
// 0085), as on main. Fresh review round 8 of PR #102
// named the forms K1 to K10, E3 and J10; the two code reviews of PR #122
// found the others.
package probe

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/Gobbuwu/SiegeKit/internal/errkind"
)

var (
	tooMany  errkind.Status = 429
	tryAgain                = map[errkind.Status]bool{408: true}
	refused  error          = syscall.ECONNREFUSED
)

type answer struct {
	code errkind.Status
	note string
}

type code errkind.Status

type wire struct{ Code errkind.Status }

type statuses []errkind.Status

// Status decides by a status, however it is held.
func Status(resp *http.Response) {
	status := errkind.Status(resp.StatusCode)
	_ = status != 0                                            // decides: round 4's answer that broke off
	_ = status/100 == 5                                        // decides 2: arithmetic and a comparison
	_ = status == 503                                          // decides
	_ = status == tooMany                                      // decides K1: a var, not a const
	_ = map[errkind.Status]bool{408: true}[status]             // decides K2: a map keyed by status
	_ = tryAgain[status]                                       // decides K2b: the same map in a package var
	_ = status-500 >= 0                                        // decides 2 K3: arithmetic
	_ = http.StatusText(int(status)) == "Gateway Timeout"      // decides K9: a conversion out of Status
	_ = strconv.Itoa(int(status))[0] == '5'                    // decides K10: a conversion out of Status
	_ = fmt.Sprint(status) == "503"                            // a gap, text: the status's text
	_ = strings.HasPrefix(resp.Status, "5")                    // a gap, text: the status line's text
	_ = slices.Contains([]errkind.Status{500, 503}, status)    // decides
	if slices.Index([]errkind.Status{500, 503}, status) >= 0 { // decides: a number made from statuses
	}
	switch status {
	case http.StatusTooManyRequests: // decides
	}
	_ = busy(status)
	_ = later(answer{code: status})
	_ = answer{code: status} == answer{code: 503} // decides: a struct that holds a status
	_ = same(status, 503)
	_ = code(status) == 503    // decides: a conversion to another named type
	boxed := any(status)       // decides: a status in an any
	_ = boxed.(errkind.Status) // decides: a status out of an any
	ch := make(chan errkind.Status, 1)
	ch <- status
	_ = <-ch > 499 // decides: through a channel
	over := func() bool {
		return status >= 500 // decides: in a closure
	}
	_ = over()
	var held errkind.Status
	setStatus(&held, resp)
	_ = held == 429           // decides: written through a pointer
	_ = max(status, 0) == 503 // decides 2: through a built-in
	var cnt atomic.Int64
	cnt.Store(int64(status)) // decides: kept in outside state
	var m sync.Map
	m.Store("s", status) // decides: through a sync.Map
	arr := [2]errkind.Status{status}
	_ = arr[:][0] == 503 // decides: through arr[:]
	got := map[string]errkind.Status{}
	put(got, status)
	_ = got["s"] == 503 // decides: written into a map inside a helper
	sl := make([]errkind.Status, 1)
	fill(sl, status)
	_ = sl[0] == 503 // decides: written into a slice inside a helper
	sent := make(chan errkind.Status, 1)
	send(sent, status)
	_ = <-sent == 503 // decides: sent on a channel inside a helper
	codes := []errkind.Status{status, 404}
	slices.SortFunc(codes, func(a, b errkind.Status) int {
		return int(a - b) // decides 2: a standard-library callback
	})
	_ = slices.ContainsFunc(codes, func(s errkind.Status) bool { // decides
		return s == 503 // decides
	})
	_ = []string{"a"}[status] // decides: an index by a status
	// Forms /code-review found in the typed rule's first version.
	ip := (*int)(&status) // decides: a pointer conversion out of Status
	_ = *ip > 499
	_ = reflect.ValueOf(&status).Elem().Int() // decides: a pointer to a status in an interface
	_ = slices.Max(codes)                     // decides: outside code orders statuses
	slices.Sort(codes)                        // decides
	distinct := map[errkind.Status]bool{}
	distinct[status] = true // decides: a set of statuses
	_ = len(distinct) > 1
	_ = codes[:status]                            // decides: a slice bound by a status
	_ = any(statuses{status}) != nil              // decides: a named container of statuses in an any (/simplify)
	_ = slices.Insert([]any(nil), 0, any(status)) // decides: a bare status kept in an ...any that is not printing
	raw, _ := json.Marshal(wire{status})
	var pl struct{ Code int }
	_ = json.Unmarshal(raw, &pl)
	_ = pl.Code == 503 // a gap, text: a status's text decoded back
	// Not decisions: a status shown, logged, kept or counted, and an
	// outcome compared once OutcomeOf decided it.
	_ = fmt.Sprintf("answered %d", status)
	slog.Info("answered", "status", status)
	_ = len(codes) > 0
	_ = len(resp.Header) > 100
	o := errkind.OutcomeOf(errkind.Request{Status: status})
	_ = o == errkind.ServerError
	_ = errkind.OutcomeOf(errkind.Request{Status: status}) // decides: a second OutcomeOf
}

func sameAny(a, b any) bool { return a == b } // decides

func busy(s errkind.Status) bool { return s == 503 } // decides: a parameter

func later(a answer) bool { return a.code >= 500 } // decides: a struct field

func same[T comparable](a, b T) bool { return a == b } // decides: generic code

func setStatus(p *errkind.Status, resp *http.Response) { *p = errkind.Status(resp.StatusCode) }

func put(m map[string]errkind.Status, s errkind.Status) { m["s"] = s }

func fill(sl []errkind.Status, s errkind.Status) { sl[0] = s }

func send(ch chan<- errkind.Status, s errkind.Status) { ch <- s }

// Raw reads a status without its type.
func Raw(resp *http.Response, r http.Response) {
	_ = resp.StatusCode == 503 // decides: a StatusCode read as an int
	_ = r.StatusCode > 499     // decides: from a Response value
	p := &resp.StatusCode      // decides: its address
	_ = *p > 0
	resp.StatusCode = 200 // a status SiegeKit writes
}

// Writer wraps a ResponseWriter, as the proxy does.
type Writer struct{ http.ResponseWriter }

// WriteHeader gets a status from net/http, not from a Response.
func (w Writer) WriteHeader(code int) { // decides: a status net/http hands to WriteHeader
	_ = code >= 500
	w.ResponseWriter.WriteHeader(code)
}

// half implements ResponseWriter only as a pointer; net/http still calls
// its WriteHeader.
type half struct{}

func (*half) Header() http.Header         { return nil }
func (*half) Write(b []byte) (int, error) { return len(b), nil }

// WriteHeader has a value receiver.
func (half) WriteHeader(code int) { // decides
	_ = code >= 500
}

// Passer hands the code on and converts it: not a failure.
type Passer struct{ http.ResponseWriter }

// WriteHeader passes the code on.
func (w Passer) WriteHeader(code int) {
	w.ResponseWriter.WriteHeader(code)
	_ = busy(errkind.Status(code))
}

// notRW has a WriteHeader but is no ResponseWriter.
type notRW struct{}

func (notRW) WriteHeader(int) {}

// Fake hands net/http's code to a method that only shares the name.
type Fake struct{ http.ResponseWriter }

// WriteHeader keeps the code as an int (/simplify).
func (w Fake) WriteHeader(code int) { // decides
	notRW{}.WriteHeader(code)
}

type probeErr struct{ late bool }

func (probeErr) Error() string { return "busy" }

// Timeout is an own error type's method.
func (e probeErr) Timeout() bool { return e.late }

// Errors decides by an error, however it is matched.
func Errors(err error) {
	_ = err == context.DeadlineExceeded               // decides K4
	_ = errors.Is(err, syscall.ECONNRESET)            // decides
	if t := syscall.ECONNREFUSED; errors.Is(err, t) { // decides K6: a local target
	}
	_ = errors.Is(err, refused)           // decides K6b: a package var target
	_ = errors.As(err, new(*net.OpError)) // decides K7: no &
	var te interface{ Temporary() bool }
	_ = errors.As(err, &te)   // decides K8: an unnamed interface
	_, _ = err.(*net.OpError) // decides E3: a type assertion
	for e := err; e != nil; e = errors.Unwrap(e) {
		if _, ok := e.(*net.OpError); ok { // decides K5: a manual unwrap
			break
		}
	}
	var ne net.Error
	if errors.As(err, &ne) { // decides
		_ = ne.Timeout() // decides: a net.Error's method
	}
	pe := probeErr{late: err != nil}
	_ = pe.Timeout()                                   // decides: an own error type's method
	_ = len(err.Error()) == 3                          // a gap, text: the length of an error's text
	_ = strings.Contains(pe.Error(), "busy")           // a gap, text: an own error's text
	_ = errors.Is(errkind.Of(err), errkind.ErrTimeout) // decides
	_ = os.IsTimeout(err)                              // decides
	_ = strings.Contains(err.Error(), "refused")       // a gap, text: J10: the error's text
	_ = strings.Contains(fmt.Sprint(err), "reset")     // a gap, text: matched
	_ = strings.Contains(fmt.Sprint(pe), "busy")       // a gap, text: a concrete error's text
	var x any = err
	_ = x == any(io.EOF)     // decides: an error in an any
	_ = sameAny(err, io.EOF) // an error in an any, compared in sameAny
	switch x.(type) {
	case *net.OpError: // decides: an any's error type
	}
	// Not decisions: whether there is an error, errors that say how a run
	// or a file read ended (ADR 0085), and an error shown.
	_ = err != nil
	_ = errors.Is(err, context.Canceled)
	_ = errors.Is(err, os.ErrNotExist)
	_ = os.IsNotExist(err)
	_ = fmt.Errorf("probe: %w", err)
	fmt.Fprintln(os.Stderr, err)
}

// Slips is what the rule does not follow (ADR 0085): a status's or an
// error's text, here kept and matched in another function.
func Slips(resp *http.Response, err error) {
	a := answer{note: fmt.Sprint(errkind.Status(resp.StatusCode))}
	_ = matched(a)
	_ = matched(answer{note: err.Error()})
}

func matched(a answer) bool {
	return strings.HasPrefix(a.note, "5") || strings.Contains(a.note, "refused")
}

// Gaps holds forms found in the reviews of PR #122: a select, an atomic
// function, a pointer field to outside state and copy.
func Gaps(resp *http.Response) {
	st := errkind.Status(resp.StatusCode)
	sc := make(chan errkind.Status, 1)
	select {
	case sc <- st:
	case <-resp.Request.Context().Done():
	}
	_ = <-sc == 503 // decides: a select's send
	var n int64
	atomic.StoreInt64(&n, int64(st)) // decides: an atomic function
	select {
	case v := <-sc:
		_ = v == 503 // decides: a select's receive
	case <-resp.Request.Context().Done():
	}
	h := &holder{cnt: new(atomic.Int64)}
	h.cnt.Store(int64(st)) // decides: a pointer field to outside state
	codes := make([]errkind.Status, 1)
	copy(codes, []errkind.Status{st})
	_ = codes[0] == 503 // decides: copy
}

type holder struct{ cnt *atomic.Int64 }

// Drift holds text forms, all gaps (ADR 0085): an error's text indexed, a
// status's text in an any, and a number read back from a status's text.
func Drift(resp *http.Response, err error) {
	st := errkind.Status(resp.StatusCode)
	_ = err.Error()[0] == 'd' // a gap, text: an error's text indexed
	var x any = fmt.Sprint(st)
	_ = x == "503"                       // a gap, text: a status's text in an any
	n, _ := strconv.Atoi(fmt.Sprint(st)) // a gap, text: a number from a status's text
	_ = n == 503                         // a gap, text: matched
	var m int
	_, _ = fmt.Sscan(fmt.Sprint(st), &m)
	_ = m == 503 // a gap, text: a number scanned from a status's text
	var a answer
	a.note = err.Error()
	_ = a.note == "EOF" // a gap, text: an error's text in a local struct
}

// Round3 holds the forms fresh review 3 of PR #122 found the deny-list
// version missed, and its false flag.
func Round3(resp *http.Response, err error, errs []error) {
	st := errkind.Status(resp.StatusCode)
	_ = err == syscall.ECONNRESET // decides: a typed constant error (main caught it)
	switch err {
	case syscall.ECONNREFUSED: // decides
	}
	pending := map[errkind.Status]bool{500: true, 503: true}
	delete(pending, st) // decides: a delete keyed by a status
	_ = len(pending) < 2
	kinds := map[error]bool{io.EOF: true}                                   // a table of sentinels decides nothing
	delete(kinds, err)                                                      // decides
	_ = len(slices.Compact([]answer{{code: st}, {code: 503}})) > 1          // decides: outside code compares answers
	_ = len(slices.Compact(errs)) > 1                                       // decides: outside code compares errors
	maps.Copy(pending, map[errkind.Status]bool{st: true})                   // decides 2: a map keyed by a status, outside code keying by it
	slices.SortFunc([]errkind.Status{st, 404}, cmp.Compare[errkind.Status]) // decides: an outside comparator handed on
	x := any(st)                                                            // decides: printed, and kept
	fmt.Println(x)
	var m sync.Map
	m.Store("s", x)
	g := slog.Group("g", "status", st) // decides: slog.Group keeps it
	_ = g
	var y any = err
	if t, ok := y.(interface{ Timeout() bool }); ok && t.Timeout() { // decides 2: an any's error asserted to an interface, and its Timeout
	}
	_ = len(make([]byte, st)) > 499 // decides: a size from a status
}

// Round 4: what fresh review 4 of PR #122 found in the allow-list version.
type aliasAnswer = answer // an alias made the test panic

type kindErr struct {
	timeout bool
	kind    string
}

func (e *kindErr) Error() string { return e.kind }

// Kind is an own error's method that answers text.
func (e *kindErr) Kind() string { return e.kind }

func timedOut(t interface{ Timeout() bool }) bool { return t.Timeout() } // decides: a Timeout on any value (main's name rule)

func logf(format string, a ...any) { fmt.Printf(format, a...) }

type shown struct{ code errkind.Status }

func (s shown) String() string { return "shown" }

// Round4 holds the forms fresh review 4 found: those fixed are found, the
// rest are named gaps (ADR 0085), and two false flags are not found.
func Round4(resp *http.Response, ke *kindErr, byName map[string]errkind.Status, counts map[errkind.Status]int) {
	st := errkind.Status(resp.StatusCode)
	if ke != nil && ke.timeout { // decides: an own error's field
	}
	_ = ke.Kind() == "timeout"           // decides: an own error's method that answers text
	_ = slices.Sorted(maps.Keys(counts)) // decides: outside code sorting statuses from an iterator
	_ = maps.Clone(byName)               // a map of statuses copied decides nothing
	logf("answered %d", st)              // an own print helper
	var a aliasAnswer
	_ = a.note
	pe := probeErr{late: true}
	late := pe.Timeout
	_ = late() // a gap: a method value of an error
	s := struct{ f func(x, y errkind.Status) int }{cmp.Compare[errkind.Status]}
	slices.SortFunc([]errkind.Status{st, 404}, s.f) // a gap: a comparator kept in a struct
	var sh fmt.Stringer = shown{code: st}
	_ = sh == fmt.Stringer(shown{code: 503}) // a gap: a non-empty interface holding a status
	_ = uint64(1) << st                      // decides: a shift by a status (outside the reach, a gap)
}
