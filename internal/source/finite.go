package source

import (
	"math"
	"reflect"
	"strings"
)

// FirstNonFinite walks v the way encoding/json does (exported struct fields not
// tagged `json:"-"`, slice and array elements, map values, pointers and
// interfaces) and returns the path of the first NaN or +/-Inf float it holds.
// JSON cannot encode such a value, and one of them fails the whole report, so
// the ingestion boundary refuses a result that carries one.
//
// The walk is bounded by maxSanitizeDepth and by a visited set; a value nested
// deeper than the limit is reported as non-finite at the point it was cut
// (fail closed). A nil or float-free value returns "", false.
func FirstNonFinite(v any) (path string, found bool) {
	if v == nil {
		return "", false
	}
	w := &finiteWalker{seen: map[treeVisit]bool{}, memo: map[reflect.Type]bool{}}
	return w.walk(reflect.ValueOf(v), "", 0)
}

type finiteWalker struct {
	seen map[treeVisit]bool
	memo map[reflect.Type]bool
}

// holdsFloat reports whether a value of type t can contain a float. Interfaces
// are assumed to, since their contents are unknown.
func (w *finiteWalker) holdsFloat(t reflect.Type) bool {
	if r, ok := w.memo[t]; ok {
		return r
	}
	w.memo[t] = false // in progress: a cycle contributes nothing by itself
	r := false
	switch t.Kind() {
	case reflect.Float32, reflect.Float64, reflect.Interface:
		r = true
	case reflect.Pointer, reflect.Slice, reflect.Array:
		r = w.holdsFloat(t.Elem())
	case reflect.Map:
		r = w.holdsFloat(t.Elem())
	case reflect.Struct:
		for i := 0; i < t.NumField(); i++ {
			if f := t.Field(i); jsonVisible(f) && w.holdsFloat(f.Type) {
				r = true
				break
			}
		}
	}
	w.memo[t] = r
	return r
}

func jsonVisible(f reflect.StructField) bool {
	if f.PkgPath != "" && !f.Anonymous {
		return false
	}
	return f.Tag.Get("json") != "-"
}

func (w *finiteWalker) walk(v reflect.Value, path string, depth int) (string, bool) {
	if depth > maxSanitizeDepth {
		return path + " (nested deeper than the limit)", true
	}
	if !v.IsValid() {
		return "", false
	}
	switch v.Kind() {
	case reflect.Float32, reflect.Float64:
		if f := v.Float(); math.IsNaN(f) || math.IsInf(f, 0) {
			return path, true
		}
	case reflect.Pointer:
		if v.IsNil() || !w.holdsFloat(v.Type().Elem()) {
			return "", false
		}
		k := treeVisit{v.Pointer(), v.Type()}
		if w.seen[k] {
			return "", false
		}
		w.seen[k] = true
		return w.walk(v.Elem(), path, depth+1)
	case reflect.Interface:
		if v.IsNil() {
			return "", false
		}
		return w.walk(v.Elem(), path, depth+1)
	case reflect.Struct:
		t := v.Type()
		for i := 0; i < v.NumField(); i++ {
			f := t.Field(i)
			if !jsonVisible(f) || !w.holdsFloat(f.Type) {
				continue
			}
			if p, ok := w.walk(v.Field(i), join(path, f.Name), depth+1); ok {
				return p, true
			}
		}
	case reflect.Slice, reflect.Array:
		if !w.holdsFloat(v.Type().Elem()) {
			return "", false
		}
		for i := 0; i < v.Len(); i++ {
			if p, ok := w.walk(v.Index(i), path+"[]", depth+1); ok {
				return p, true
			}
		}
	case reflect.Map:
		if v.IsNil() || !w.holdsFloat(v.Type().Elem()) {
			return "", false
		}
		for it := v.MapRange(); it.Next(); {
			if p, ok := w.walk(it.Value(), path+"{}", depth+1); ok {
				return p, true
			}
		}
	}
	return "", false
}

func join(path, name string) string {
	if path == "" {
		return name
	}
	return strings.TrimSuffix(path, ".") + "." + name
}
