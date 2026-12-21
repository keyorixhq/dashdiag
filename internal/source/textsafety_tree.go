package source

import (
	"fmt"
	"reflect"
	"strings"
	"unicode/utf8"
)

// SanitizeText is SanitizeControl for text that may legitimately span lines: it
// removes the same control and bidirectional-formatting runes and replaces
// invalid UTF-8, but keeps '\n' and '\t'. Carriage return is removed (it can
// overwrite earlier text on the same line), as are ESC and the C1 introducers.
func SanitizeText(s string) string {
	if utf8.ValidString(s) && !strings.ContainsFunc(s, unsafeInText) {
		return s
	}
	return strings.Map(func(r rune) rune {
		if unsafeInText(r) {
			return -1
		}
		return r
	}, s)
}

func unsafeInText(r rune) bool {
	if r == '\n' || r == '\t' {
		return false
	}
	return unsafeForTerminal(r)
}

// maxSanitizeDepth bounds the walk through nested values. No collector result is
// nested anywhere near this deep; a value that is fails the walk (and so is
// dropped by the caller) instead of being passed on partly unsanitized.
const maxSanitizeDepth = 64

// SanitizeTree returns v with SanitizeText applied to every string it holds:
// struct fields, slice and array elements, map keys and values, pointers and
// interfaces. It is the single ingestion boundary for collector results, so a
// field added to a model later is covered without touching this function.
//
// A pointer argument is updated in place and returned; any other value is copied
// at the top level first. Slices, maps and pointers inside it are shared with the
// original and are updated in place too. Unexported fields are not
// reachable through reflection and are skipped. If the walk fails, the error is
// returned and the caller must not use the value (fail closed).
func SanitizeTree(v any) (out any, err error) {
	if v == nil {
		return nil, nil
	}
	defer func() {
		if r := recover(); r != nil {
			out, err = nil, fmt.Errorf("sanitize walk failed: %v", r)
		}
	}()
	w := &treeWalker{seen: map[treeVisit]bool{}, memo: map[reflect.Type]bool{}}
	rv := reflect.ValueOf(v)
	if !w.holdsString(rv.Type()) {
		return v, nil
	}
	if rv.Kind() == reflect.Pointer {
		w.walk(rv, 0)
		return v, nil
	}
	cp := reflect.New(rv.Type()).Elem()
	cp.Set(rv)
	w.walk(cp, 0)
	return cp.Interface(), nil
}

type treeVisit struct {
	p uintptr
	t reflect.Type
}

type treeWalker struct {
	seen map[treeVisit]bool
	memo map[reflect.Type]bool
}

// holdsString reports whether a value of type t can contain a string that the
// walk could change. Interfaces are assumed to, since their contents are unknown.
func (w *treeWalker) holdsString(t reflect.Type) bool {
	if r, ok := w.memo[t]; ok {
		return r
	}
	w.memo[t] = false // in progress: a cycle contributes nothing by itself
	r := false
	switch t.Kind() {
	case reflect.String, reflect.Interface:
		r = true
	case reflect.Pointer, reflect.Slice, reflect.Array:
		r = w.holdsString(t.Elem())
	case reflect.Map:
		r = w.holdsString(t.Key()) || w.holdsString(t.Elem())
	case reflect.Struct:
		for i := 0; i < t.NumField(); i++ {
			if f := t.Field(i); f.PkgPath == "" && w.holdsString(f.Type) {
				r = true
				break
			}
		}
	}
	w.memo[t] = r
	return r
}

func (w *treeWalker) walk(v reflect.Value, depth int) {
	if depth > maxSanitizeDepth {
		panic("value nested deeper than the sanitize limit") // recovered by SanitizeTree: fail closed
	}
	if !v.IsValid() {
		return
	}
	switch v.Kind() {
	case reflect.String:
		if v.CanSet() {
			if s := v.String(); SanitizeText(s) != s {
				v.SetString(SanitizeText(s))
			}
		}
	case reflect.Pointer:
		if v.IsNil() || !w.holdsString(v.Type().Elem()) {
			return
		}
		k := treeVisit{v.Pointer(), v.Type()}
		if w.seen[k] {
			return
		}
		w.seen[k] = true
		w.walk(v.Elem(), depth+1)
	case reflect.Interface:
		if v.IsNil() {
			return
		}
		e := v.Elem()
		if !w.holdsString(e.Type()) {
			return
		}
		if e.Kind() == reflect.Pointer {
			w.walk(e, depth+1)
			return
		}
		if !v.CanSet() {
			return
		}
		cp := reflect.New(e.Type()).Elem()
		cp.Set(e)
		w.walk(cp, depth+1)
		v.Set(cp)
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if f := v.Field(i); f.CanSet() && w.holdsString(f.Type()) {
				w.walk(f, depth+1)
			}
		}
	case reflect.Slice, reflect.Array:
		if !w.holdsString(v.Type().Elem()) {
			return
		}
		for i := 0; i < v.Len(); i++ {
			w.walk(v.Index(i), depth+1)
		}
	case reflect.Map:
		w.walkMap(v, depth)
	}
}

func (w *treeWalker) walkMap(v reflect.Value, depth int) {
	t := v.Type()
	if v.IsNil() || !v.CanInterface() || (!w.holdsString(t.Key()) && !w.holdsString(t.Elem())) {
		return
	}
	type entry struct{ k, v reflect.Value }
	var entries []entry
	for it := v.MapRange(); it.Next(); {
		k := reflect.New(t.Key()).Elem()
		k.Set(it.Key())
		e := reflect.New(t.Elem()).Elem()
		e.Set(it.Value())
		w.walk(k, depth+1)
		w.walk(e, depth+1)
		entries = append(entries, entry{k, e})
	}
	// Rebuild after the walk so a sanitized key that collides with another does not
	// disturb the iteration; on a collision the later entry wins.
	for _, k := range v.MapKeys() {
		v.SetMapIndex(k, reflect.Value{})
	}
	for _, e := range entries {
		v.SetMapIndex(e.k, e.v)
	}
}
