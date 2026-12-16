package analysis

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/explain"
)

// checkTopicExemptionsFile lists the insight check names that have no
// `dsd explain` topic yet: a plain file, one name per line, sorted. It only
// ever shrinks: TestEveryCheckHasExplainTopic fails when a listed name gains a
// topic, or stops existing, so nobody has to remember to prune it.
const checkTopicExemptionsFile = "testdata/check_topic_exemptions.txt"

// TestEveryCheckHasExplainTopic is a ratchet (F11): every insight check name
// the analysis package can emit must resolve to a `dsd explain` topic
// (explain.ForCheck, the same lookup `dsd health --explain` uses) or be listed
// in checkTopicExemptionsFile. A NEW check name without a topic fails the build.
//
// The names are not a second hand-kept list: they are read from the sources of
// this package on every run (checkNamesInSources), so the set cannot drift.
func TestEveryCheckHasExplainTopic(t *testing.T) {
	names := checkNamesInSources(t)
	if len(names) < 90 { // 107 at the time of writing
		t.Fatalf("only found %d check names in the analysis sources — the scan is broken, "+
			"this test would silently police nothing", len(names))
	}
	exempt := readCheckTopicExemptions(t)

	var missing, gained, gone []string
	for name := range names {
		hasTopic := explain.ForCheck(name) != nil
		_, isExempt := exempt[name]
		switch {
		case !hasTopic && !isExempt:
			missing = append(missing, name)
		case hasTopic && isExempt:
			gained = append(gained, name)
		}
	}
	for name := range exempt {
		if _, ok := names[name]; !ok {
			gone = append(gone, name)
		}
	}
	sort.Strings(missing)
	sort.Strings(gained)
	sort.Strings(gone)

	if len(missing) > 0 {
		t.Errorf("%d check name(s) have no `dsd explain` topic and are not exempted: %q\n"+
			"Do ONE of:\n"+
			"  1. add a topic for each to internal/explain/topics.go (key or alias that explain.ForCheck resolves), then regenerate docs/CHECKS.md:\n"+
			"       dsd explain --markdown > docs/CHECKS.md\n"+
			"  2. add the exact name to internal/analysis/%s (one name per line, keep it sorted) and give the reason in one line in the PR description.",
			len(missing), missing, checkTopicExemptionsFile)
	}
	if len(gained) > 0 {
		t.Errorf("%d exempted check name(s) now HAVE a topic: %q\n"+
			"Remove them from internal/analysis/%s (the exemption list only shrinks).",
			len(gained), gained, checkTopicExemptionsFile)
	}
	if len(gone) > 0 {
		t.Errorf("%d exempted name(s) are no longer emitted by any check: %q\n"+
			"Remove them from internal/analysis/%s.", len(gone), gone, checkTopicExemptionsFile)
	}
}

func readCheckTopicExemptions(t *testing.T) map[string]struct{} {
	t.Helper()
	raw, err := os.ReadFile(checkTopicExemptionsFile)
	if err != nil {
		t.Fatalf("read %s: %v", checkTopicExemptionsFile, err)
	}
	var lines []string
	set := map[string]struct{}{}
	body := strings.TrimRight(string(raw), "\n")
	if body == "" {
		return set
	}
	for _, l := range strings.Split(body, "\n") {
		if strings.TrimSpace(l) != l || l == "" {
			t.Fatalf("%s: line %q is empty or has surrounding whitespace; one bare name per line", checkTopicExemptionsFile, l)
		}
		if _, dup := set[l]; dup {
			t.Fatalf("%s: duplicate entry %q", checkTopicExemptionsFile, l)
		}
		set[l] = struct{}{}
		lines = append(lines, l)
	}
	if !sort.StringsAreSorted(lines) {
		t.Fatalf("%s must be sorted (byte order, `LC_ALL=C sort`)", checkTopicExemptionsFile)
	}
	return set
}

// checkNameDynamicExprs are the only non-constant check-name expressions the
// scan accepts: the collector-failure insights, whose name is the collector's
// own name at run time (the collector registry owns those names).
var checkNameDynamicExprs = map[string]bool{"r.Name": true}

// checkNamesInSources returns every insight check name the non-test sources of
// this package pass to insight()/unverifiedInsight() or to any helper that
// returns insights and takes the name in a parameter called `check`
// (needsRootInsight, eccInsights, zfsVdevErrorInsight, webConfigVerdict...).
// A name is a string literal or a package-level string constant. Anything else
// fails the test, so a new dynamic name cannot slip past the ratchet unseen.
func checkNamesInSources(t *testing.T) map[string]struct{} {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read internal/analysis: %v", err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	consts := map[string]string{}
	// helper function name -> index of its `check` parameter.
	nameParam := map[string]int{}
	for _, e := range entries {
		fn := e.Name()
		if !strings.HasSuffix(fn, ".go") || strings.HasSuffix(fn, "_test.go") {
			continue
		}
		f, perr := parser.ParseFile(fset, fn, nil, 0)
		if perr != nil {
			t.Fatalf("parse %s: %v", fn, perr)
		}
		files = append(files, f)
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.GenDecl:
				collectStringConsts(d, consts)
			case *ast.FuncDecl:
				if idx := checkParamIndex(d); idx >= 0 {
					nameParam[d.Name.Name] = idx
				}
			}
		}
	}
	for _, must := range []string{"insight", "unverifiedInsight", "needsRootInsight"} {
		if _, ok := nameParam[must]; !ok {
			t.Fatalf("helper %s() no longer has a string parameter named `check` returning an Insight; "+
				"update checkNamesInSources", must)
		}
	}

	names := map[string]struct{}{}
	var unresolved []string
	for _, f := range files {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			own := ownCheckParam(fd)
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				id, ok := call.Fun.(*ast.Ident)
				if !ok {
					return true
				}
				idx, ok := nameParam[id.Name]
				if !ok || len(call.Args) <= idx {
					return true
				}
				switch a := call.Args[idx].(type) {
				case *ast.BasicLit:
					if s, err := strconv.Unquote(a.Value); err == nil {
						names[s] = struct{}{}
						return true
					}
				case *ast.Ident:
					if s, ok := consts[a.Name]; ok {
						names[s] = struct{}{}
						return true
					}
					if own != "" && a.Name == own { // helper forwarding its own name
						return true
					}
				case *ast.SelectorExpr:
					if x, ok := a.X.(*ast.Ident); ok && checkNameDynamicExprs[x.Name+"."+a.Sel.Name] {
						return true
					}
				}
				unresolved = append(unresolved, fset.Position(call.Pos()).String())
				return true
			})
		}
	}
	if len(unresolved) > 0 {
		sort.Strings(unresolved)
		t.Fatalf("check name at %s is not a string literal or a package-level string constant "+
			"(and not a helper's own `check` parameter), so the topic ratchet cannot see it. "+
			"Pass a literal/constant, or take the name as a parameter called `check` and pass the literal at the call site.",
			strings.Join(unresolved, ", "))
	}
	return names
}

func collectStringConsts(d *ast.GenDecl, out map[string]string) {
	if d.Tok != token.CONST {
		return
	}
	for _, s := range d.Specs {
		vs := s.(*ast.ValueSpec)
		for i, id := range vs.Names {
			if i >= len(vs.Values) {
				continue
			}
			if bl, ok := vs.Values[i].(*ast.BasicLit); ok && bl.Kind == token.STRING {
				if u, err := strconv.Unquote(bl.Value); err == nil {
					out[id.Name] = u
				}
			}
		}
	}
}

// checkParamIndex returns the argument position of a string parameter named
// `check` when fd returns an Insight (or a slice of them), else -1.
func checkParamIndex(fd *ast.FuncDecl) int {
	if fd.Recv != nil || fd.Type.Results == nil {
		return -1
	}
	returnsInsight := false
	for _, r := range fd.Type.Results.List {
		if strings.Contains(exprString(r.Type), "Insight") {
			returnsInsight = true
		}
	}
	if !returnsInsight {
		return -1
	}
	idx := 0
	for _, p := range fd.Type.Params.List {
		if len(p.Names) == 0 {
			idx++
			continue
		}
		for _, n := range p.Names {
			if n.Name == "check" && exprString(p.Type) == "string" {
				return idx
			}
			idx++
		}
	}
	return -1
}

func ownCheckParam(fd *ast.FuncDecl) string {
	if checkParamIndex(fd) >= 0 {
		return "check"
	}
	return ""
}

func exprString(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return exprString(v.X) + "." + v.Sel.Name
	case *ast.ArrayType:
		return "[]" + exprString(v.Elt)
	case *ast.StarExpr:
		return "*" + exprString(v.X)
	}
	return ""
}
