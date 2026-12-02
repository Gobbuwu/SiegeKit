package report

import (
	"bytes"
	"cmp"
	"reflect"
	"slices"
	"strings"
)

// Hide replaces every occurrence of each value in the run's text with
// label: every string and byte slice, in every exported field, so the
// JSON, SARIF and HTML reports, the terminal summary and the saved run all
// leave it out. SiegeKit uses it for the values of SIEGEKIT_EXTRA_HEADERS
// (ADR 0070), which reach tool output when the target echoes request
// headers. Empty values are ignored. A type whose text is in unexported
// fields hides it itself (hider); TestHideEveryField walks every field of
// a run, exported or not, so a new one cannot escape.
func (r *Run) Hide(values []string, label string) {
	var pairs []string
	vs := slices.Clone(values)
	// Longer values first, so one that contains another is hidden whole.
	slices.SortFunc(vs, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	for _, v := range vs {
		if v != "" {
			pairs = append(pairs, v, label)
		}
	}
	if len(pairs) == 0 {
		return
	}
	hide(reflect.ValueOf(r).Elem(), strings.NewReplacer(pairs...), pairs)
}

// hider is a type whose unexported fields hold report text, which
// reflection cannot set from outside it.
type hider interface {
	hideUnexported(r *strings.Replacer, pairs []string)
}

// hideUnexported hides p's report line and the facts it was made from.
func (p *PluginResult) hideUnexported(r *strings.Replacer, pairs []string) {
	hide(reflect.ValueOf(&p.s).Elem(), r, pairs)
	if p.f != nil {
		hide(reflect.ValueOf(p.f).Elem(), r, pairs)
	}
}

func hide(v reflect.Value, r *strings.Replacer, pairs []string) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			hide(v.Elem(), r, pairs)
		}
	case reflect.Interface:
		if !v.IsNil() && v.CanSet() {
			e := reflect.New(v.Elem().Type()).Elem()
			e.Set(v.Elem())
			hide(e, r, pairs)
			v.Set(e)
		}
	case reflect.Struct:
		// A type with unexported text hides it itself; its exported fields
		// are walked as usual.
		if v.CanAddr() && v.Addr().CanInterface() {
			if h, ok := v.Addr().Interface().(hider); ok {
				h.hideUnexported(r, pairs)
			}
		}
		for i := range v.NumField() {
			if f := v.Field(i); f.CanSet() {
				hide(f, r, pairs)
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			if v.CanSet() && !v.IsNil() {
				b := v.Bytes()
				for i := 0; i < len(pairs); i += 2 {
					b = bytes.ReplaceAll(b, []byte(pairs[i]), []byte(pairs[i+1]))
				}
				v.SetBytes(b)
			}
			return
		}
		for i := range v.Len() {
			hide(v.Index(i), r, pairs)
		}
	case reflect.Array:
		for i := range v.Len() {
			hide(v.Index(i), r, pairs)
		}
	case reflect.Map:
		if v.IsNil() {
			return
		}
		keys := v.MapKeys()
		for _, k := range keys {
			val := reflect.New(v.Type().Elem()).Elem()
			val.Set(v.MapIndex(k))
			hide(val, r, pairs)
			nk := reflect.New(k.Type()).Elem()
			nk.Set(k)
			hide(nk, r, pairs)
			v.SetMapIndex(k, reflect.Value{})
			v.SetMapIndex(nk, val)
		}
	case reflect.String:
		if v.CanSet() {
			v.SetString(r.Replace(v.String()))
		}
	}
}
