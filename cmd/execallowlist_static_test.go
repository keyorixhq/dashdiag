package cmd_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// execCallSite is one static call that names a binary with a string literal.
type execCallSite struct {
	pos     string
	binary  string
	leading []string // literal args up to the first non-literal one
	more    bool     // a non-literal arg (or a spread) follows the literals
}

// scanExecCallSites parses every non-test Go file under root and returns the
// call sites whose binary name is a string literal. A "helper" is any function
// whose signature ends in `name string, args ...string` (runCmd, runCmdOutput,
// localeSafeCmd, runCmdTimeout, ...), found structurally so a new helper is
// covered without editing this test; exec.Command/CommandContext are added
// explicitly. Call sites whose binary is not a literal are counted, not judged.
func scanExecCallSites(t *testing.T, roots ...string) (sites []execCallSite, nonLiteral int, helpers []string) {
	t.Helper()
	fset := token.NewFileSet()
	var files []*ast.File
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "readonly" || d.Name() == "fleet" || d.Name() == "testdata" {
					return fs.SkipDir // fleet: ssh/scp only (see the contract file header)
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			f, perr := parser.ParseFile(fset, path, nil, 0)
			if perr != nil {
				t.Fatalf("parse %s: %v", path, perr)
			}
			files = append(files, f)
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}

	// helper name -> index of the binary-name parameter
	nameIdx := map[string]int{"Command": 0, "CommandContext": 1}
	for _, f := range files {
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Type.Params == nil {
				continue
			}
			var kinds []string // one entry per parameter
			for _, fld := range fd.Type.Params.List {
				k := ""
				switch tt := fld.Type.(type) {
				case *ast.Ident:
					k = tt.Name
				case *ast.Ellipsis:
					if id, ok := tt.Elt.(*ast.Ident); ok {
						k = "..." + id.Name
					}
				}
				n := len(fld.Names)
				if n == 0 {
					n = 1
				}
				for i := 0; i < n; i++ {
					kinds = append(kinds, k)
				}
			}
			if notExecHelpers[fd.Name.Name] {
				continue
			}
			if n := len(kinds); n >= 2 && kinds[n-1] == "...string" && kinds[n-2] == "string" {
				nameIdx[fd.Name.Name] = n - 2
			}
		}
	}
	for h := range nameIdx {
		helpers = append(helpers, h)
	}
	sort.Strings(helpers)

	lit := func(e ast.Expr) (string, bool) {
		bl, ok := e.(*ast.BasicLit)
		if !ok || bl.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(bl.Value)
		return s, err == nil
	}
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			var fname string
			switch fn := call.Fun.(type) {
			case *ast.Ident:
				fname = fn.Name
			case *ast.SelectorExpr:
				fname = fn.Sel.Name
				// only exec.Command*, never an unrelated method with that name
				if (fname == "Command" || fname == "CommandContext") && !isExecPkg(fn.X) {
					return true
				}
			default:
				return true
			}
			idx, ok := nameIdx[fname]
			if !ok || idx >= len(call.Args) {
				return true
			}
			bin, ok := lit(call.Args[idx])
			if !ok {
				nonLiteral++
				return true
			}
			s := execCallSite{pos: fset.Position(call.Pos()).String(), binary: bin}
			for _, a := range call.Args[idx+1:] {
				v, ok := lit(a)
				if !ok {
					s.more = true
					break
				}
				s.leading = append(s.leading, v)
			}
			if call.Ellipsis.IsValid() {
				s.more = true
			}
			sites = append(sites, s)
			return true
		})
	}
	return sites, nonLiteral, helpers
}

// notExecHelpers have the (string, ...string) shape but never execute anything
// (they read /proc or compare strings), so their first argument is not a binary.
var notExecHelpers = map[string]bool{
	"anyProcessNamedIn": true, "hasAnyPrefix": true, "hasAnySubstr": true, "idMatchesAny": true,
}

func isExecPkg(x ast.Expr) bool {
	id, ok := x.(*ast.Ident)
	return ok && id.Name == "exec"
}

// TestExecAllowlistCoversEveryStaticCallSite closes the gap the dynamic
// contract leaves (F13): FuzzCommandAllowlist only judges binaries that a fuzz
// run on that host actually executed, so a binary missing on the fuzz host was
// never checked. Here every literal binary a collector, drilldown or command
// names must be a key of execAllowlistContract, and its leading literal args
// must start with one of that binary's read-only prefixes.
func TestExecAllowlistCoversEveryStaticCallSite(t *testing.T) {
	sites, nonLiteral, helpers := scanExecCallSites(t, "../internal", ".")
	t.Logf("helpers=%v literal sites=%d non-literal binary sites=%d", helpers, len(sites), nonLiteral)
	if len(sites) < 150 {
		t.Fatalf("only %d literal call sites found: the scanner has rotted (helpers=%v)", len(sites), helpers)
	}
	missing := map[string][]string{}
	for _, s := range sites {
		rule, ok := execAllowlistContract[filepath.Base(s.binary)]
		if !ok {
			missing[filepath.Base(s.binary)] = append(missing[filepath.Base(s.binary)], s.pos)
			continue
		}
		if !staticArgsMatchRule(s, rule) {
			t.Errorf("%s: %s %q is not under any allowlisted prefix of %s", s.pos, s.binary, s.leading, filepath.Base(s.binary))
		}
	}
	names := make([]string, 0, len(missing))
	for n := range missing {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		t.Errorf("binary %q is executed but not in execAllowlistContract: %v", n, missing[n])
	}
}

// staticArgsMatchRule reports whether a call whose first literal args are
// s.leading can match one of the rule's prefixes. A prefix longer than the known
// literals is accepted when the call has dynamic args after them (more) and the
// known part agrees.
func staticArgsMatchRule(s execCallSite, rule toolRule) bool {
	for _, p := range rule.prefixes {
		ok := true
		for i, tok := range p {
			if i >= len(s.leading) {
				ok = s.more // dynamic tail may supply the rest
				break
			}
			if tok != wildcardToken && tok != s.leading[i] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}
