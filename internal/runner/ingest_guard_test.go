package runner

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// Guard for the ingestion boundary (INVARIANTS.md, invariant 11).
//
// sanitizeResult relies on source.SanitizeTree reaching every string a
// collector can return. That holds only while the model types stay plain data:
// exported fields, no byte slices that hide text, and every type walkable.
// These tests fail the moment a model type breaks that, so the guarantee does
// not depend on someone remembering it.

const guardHostile = "a\x1b]0;T\x07\u202e\u009b\rb"

// unsafeRunes are the characters no value may keep after sanitizing.
const unsafeRunes = "\x1b\x07\u202e\u009b\r"

// modelsDir is the models package relative to this one.
const modelsDir = "../models"

func parseModels(t *testing.T) map[string]*ast.StructType {
	t.Helper()
	entries, err := os.ReadDir(modelsDir)
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	out := map[string]*ast.StructType{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(modelsDir, name), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			ts, ok := n.(*ast.TypeSpec)
			if !ok {
				return true
			}
			if st, ok := ts.Type.(*ast.StructType); ok {
				out[ts.Name.Name] = st
			}
			return true
		})
	}
	return out
}

func exprText(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return "*" + exprText(t.X)
	case *ast.ArrayType:
		return "[]" + exprText(t.Elt)
	case *ast.MapType:
		return "map[" + exprText(t.Key) + "]" + exprText(t.Value)
	case *ast.SelectorExpr:
		return exprText(t.X) + "." + t.Sel.Name
	}
	return ""
}

// TestModels_FieldsReachableBySanitizer: a field the reflection walk cannot
// set (unexported) or cannot read as text (bytes) would carry text past it.
func TestModels_FieldsReachableBySanitizer(t *testing.T) {
	for name, st := range parseModels(t) {
		for _, f := range st.Fields.List {
			ty := exprText(f.Type)
			if strings.Contains(ty, "[]byte") || strings.Contains(ty, "[]uint8") || strings.Contains(ty, "RawMessage") {
				t.Errorf("models.%s has a byte-slice field (%s): its text is not reachable by source.SanitizeTree; use string", name, ty)
			}
			for _, n := range f.Names {
				if !ast.IsExported(n.Name) {
					t.Errorf("models.%s.%s is unexported: source.SanitizeTree cannot reach it", name, n.Name)
				}
			}
		}
	}
}

// TestModelRegistry_ListsEveryModelType keeps modelRegistry complete.
func TestModelRegistry_ListsEveryModelType(t *testing.T) {
	listed := map[string]bool{}
	for _, v := range modelRegistry {
		listed[reflect.TypeOf(v).Name()] = true
	}
	var missing []string
	for name := range parseModels(t) {
		if ast.IsExported(name) && !listed[name] {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("add these types to modelRegistry in ingest_guard_registry_test.go: %s", strings.Join(missing, ", "))
	}
}

// fillStrings sets every string reachable from v (fields, slice and array
// elements, map keys and values, pointees) to guardHostile.
func fillStrings(v reflect.Value, depth int) {
	if depth > 6 {
		return
	}
	switch v.Kind() {
	case reflect.String:
		if v.CanSet() {
			v.SetString(guardHostile)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				fillStrings(v.Field(i), depth+1)
			}
		}
	case reflect.Pointer:
		if v.CanSet() {
			p := reflect.New(v.Type().Elem())
			fillStrings(p.Elem(), depth+1)
			v.Set(p)
		}
	case reflect.Slice:
		if v.CanSet() {
			s := reflect.MakeSlice(v.Type(), 1, 1)
			fillStrings(s.Index(0), depth+1)
			v.Set(s)
		}
	case reflect.Array:
		for i := range v.Len() {
			fillStrings(v.Index(i), depth+1)
		}
	case reflect.Map:
		if v.CanSet() {
			m := reflect.MakeMap(v.Type())
			k := reflect.New(v.Type().Key()).Elem()
			fillStrings(k, depth+1)
			e := reflect.New(v.Type().Elem()).Elem()
			fillStrings(e, depth+1)
			m.SetMapIndex(k, e)
			v.Set(m)
		}
	}
}

// findUnsafe returns the path of the first string under v holding an unsafe rune.
func findUnsafe(v reflect.Value, path string, depth int) string {
	if depth > 8 {
		return ""
	}
	switch v.Kind() {
	case reflect.String:
		if strings.ContainsAny(v.String(), unsafeRunes) {
			return path
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				if p := findUnsafe(v.Field(i), path+"."+v.Type().Field(i).Name, depth+1); p != "" {
					return p
				}
			}
		}
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			return findUnsafe(v.Elem(), path, depth+1)
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			if p := findUnsafe(v.Index(i), path+"[]", depth+1); p != "" {
				return p
			}
		}
	case reflect.Map:
		for _, k := range v.MapKeys() {
			if p := findUnsafe(k, path+"{key}", depth+1); p != "" {
				return p
			}
			if p := findUnsafe(v.MapIndex(k), path+"{}", depth+1); p != "" {
				return p
			}
		}
	}
	return ""
}

// TestIngestion_EveryModelTypeIsSanitized fills every string of every model
// type with hostile text, runs it through the ingestion boundary and checks
// that nothing unsafe is left anywhere.
func TestIngestion_EveryModelTypeIsSanitized(t *testing.T) {
	for _, sample := range modelRegistry {
		typ := reflect.TypeOf(sample)
		t.Run(typ.Name(), func(t *testing.T) {
			ptr := reflect.New(typ)
			fillStrings(ptr.Elem(), 0)
			if findUnsafe(ptr, typ.Name(), 0) == "" {
				return // no string field to exercise (e.g. numbers only)
			}
			res := sanitizeResult(Result{Name: "guard", Data: ptr.Interface()})
			if res.Err != nil {
				t.Fatalf("sanitizeResult failed: %v", res.Err)
			}
			if p := findUnsafe(reflect.ValueOf(res.Data), typ.Name(), 0); p != "" {
				t.Fatalf("unsafe text left at %s", p)
			}
		})
	}
}
