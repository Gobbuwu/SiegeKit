package report

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
	"unsafe"
)

// TestHideEveryField fills every string of a run, in every field exported
// or not, with a secret, and checks that none is left after Hide, in the
// run itself or in any report format. A field added later is filled too,
// so it cannot escape masking (ADR 0070, ADR 0077, threat model T9).
func TestHideEveryField(t *testing.T) {
	const secret = "s3cr3t-every-field-0123456789"
	r := &Run{}
	fill(reflect.ValueOf(r).Elem(), secret, 0)
	// The facts behind a report line are reached through its pointer.
	if r.Plugins[0].f == nil || r.Plugins[0].s.Reason == "" || r.Plugins[0].f.Ended == "" {
		t.Fatal("the run was not filled")
	}
	if n := count(reflect.ValueOf(r).Elem(), secret, 0); n < 30 {
		t.Fatalf("only %d strings filled", n)
	}
	r.Hide([]string{secret}, "[hidden]")
	if n := count(reflect.ValueOf(r).Elem(), secret, 0); n > 0 {
		t.Errorf("%d field(s) still hold the secret after Hide", n)
	}
	// What a report line renders from facts after Hide holds no secret
	// either.
	if f, ok := r.Plugins[0].Reopen(); !ok || strings.Contains(f.Done().Reason(), secret) {
		t.Error("the facts still hold the secret")
	}
	for name, write := range map[string]func(*bytes.Buffer, *Run) error{
		"json":   func(b *bytes.Buffer, r *Run) error { return WriteJSON(b, r) },
		"sarif":  func(b *bytes.Buffer, r *Run) error { return WriteSARIF(b, r) },
		"html":   func(b *bytes.Buffer, r *Run) error { return WriteHTML(b, r) },
		"ledger": func(b *bytes.Buffer, r *Run) error { return WriteLedger(b, r) },
		"sbom":   func(b *bytes.Buffer, r *Run) error { return WriteSBOM(b, r) },
	} {
		var b bytes.Buffer
		if err := write(&b, r); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(b.String(), secret) {
			t.Errorf("%s report holds the secret", name)
		}
	}
}

// settable is v made settable even when it is an unexported field.
func settable(v reflect.Value) reflect.Value {
	if v.CanSet() || !v.CanAddr() {
		return v
	}
	return reflect.NewAt(v.Type(), unsafe.Pointer(v.UnsafeAddr())).Elem() // #nosec G103 -- test only: reaches unexported fields
}

// fill sets every string under v to secret, giving each nil pointer, slice
// and map one element. time.Time and other types from outside SiegeKit
// hold no report text and are left as they are.
func fill(v reflect.Value, secret string, depth int) {
	if depth > 12 {
		return
	}
	v = settable(v)
	switch v.Kind() {
	case reflect.String:
		v.SetString(secret)
	case reflect.Pointer:
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		fill(v.Elem(), secret, depth+1)
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			v.SetBytes([]byte(secret))
			return
		}
		if v.Len() == 0 {
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		}
		for i := range v.Len() {
			fill(v.Index(i), secret, depth+1)
		}
	case reflect.Map:
		if v.IsNil() {
			v.Set(reflect.MakeMap(v.Type()))
		}
		k, e := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fill(k, secret, depth+1)
		fill(e, secret, depth+1)
		v.SetMapIndex(k, e)
	case reflect.Struct:
		if !inSiegeKit(v.Type()) {
			return
		}
		for i := range v.NumField() {
			fill(v.Field(i), secret, depth+1)
		}
	}
}

// count counts the strings under v that hold secret.
func count(v reflect.Value, secret string, depth int) int {
	if depth > 12 {
		return 0
	}
	n := 0
	switch v.Kind() {
	case reflect.String:
		if strings.Contains(v.String(), secret) {
			n++
		}
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			n += count(v.Elem(), secret, depth+1)
		}
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
			if bytes.Contains(v.Bytes(), []byte(secret)) {
				n++
			}
			return n
		}
		for i := range v.Len() {
			n += count(v.Index(i), secret, depth+1)
		}
	case reflect.Map:
		it := v.MapRange()
		for it.Next() {
			n += count(it.Key(), secret, depth+1) + count(it.Value(), secret, depth+1)
		}
	case reflect.Struct:
		if !inSiegeKit(v.Type()) {
			return 0
		}
		for i := range v.NumField() {
			n += count(v.Field(i), secret, depth+1)
		}
	}
	return n
}

func inSiegeKit(t reflect.Type) bool {
	return t.PkgPath() == "" || strings.HasPrefix(t.PkgPath(), "github.com/Gobbuwu/SiegeKit/")
}

// TestHideOnce checks that Hide replaces each value once in a line made by
// Done: the report line and the facts behind it must not share memory, or
// a label that holds the value is hidden again inside itself (fresh
// review, PR #113).
func TestHideOnce(t *testing.T) {
	const v, label = "tok", "hidden(tok)"
	f := NewFinish("a", "", "", "")
	f.SetInput("in " + v)
	f.Refused(1, []string{"GET /" + v})
	f.AddGap(Gap{Cause: GapTooLarge, Path: "/" + v, Detail: v})
	f.AddRepoSetting(v + ".toml")
	f.Problem("p " + v)
	f.Note("n " + v)
	f.Ran(0)
	r := &Run{Plugins: []PluginResult{f.Done()}}
	r.Hide([]string{v}, label)
	var b bytes.Buffer
	if err := WriteJSON(&b, r); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "hidden(hidden(") {
		t.Errorf("a value was hidden twice:\n%s", b.String())
	}
	if !strings.Contains(b.String(), "/hidden(tok)") {
		t.Errorf("the gap was not hidden:\n%s", b.String())
	}
}
