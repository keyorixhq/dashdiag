package cmd_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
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
	viaVar  bool     // the binary name came from a variable (strResolver), not a literal
}

// scanExecCallSites parses every non-test Go file under root and returns the
// call sites whose binary name is a string literal. A "helper" is any function
// whose signature ends in `name string, args ...string` (runCmd, runCmdOutput,
// localeSafeCmd, runCmdTimeout, ...), found structurally so a new helper is
// covered without editing this test; exec.Command/CommandContext are added
// explicitly. Call sites whose binary is not a literal are counted, not judged.
func scanExecCallSites(t *testing.T, roots ...string) (sites []execCallSite, nonLiteral int, helpers []string) {
	t.Helper()
	r := scanExecCallSitesFull(t, roots...)
	return r.sites, len(r.unresolved), r.helpers
}

// execScan is the full result of a scan: sites whose binary is known (a literal, or a name
// resolved through resolveStrings), and the positions where it could not be determined.
type execScan struct {
	sites      []execCallSite
	unresolved []string            // "pos: expression" of every call whose binary could not be resolved
	resolved   int                 // how many of sites came through a variable rather than a literal
	gaps       map[string][]string // variableNamedGaps key -> call-site positions (judged elsewhere, see below)
	helpers    []string
}

// scanFile is one parsed non-test file and the package directory it belongs to.
type scanFile struct {
	dir string
	f   *ast.File
}

func scanExecCallSitesFull(t *testing.T, roots ...string) (res execScan) {
	t.Helper()
	fset := token.NewFileSet()
	var files []scanFile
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
			files = append(files, scanFile{filepath.Dir(path), f})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
	rv := newStrResolver(files)

	// helper name -> index of the binary-name parameter
	nameIdx := map[string]int{"Command": 0, "CommandContext": 1}
	for _, sf := range files {
		for _, decl := range sf.f.Decls {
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
		res.helpers = append(res.helpers, h)
	}
	sort.Strings(res.helpers)

	lit := func(e ast.Expr) (string, bool) {
		bl, ok := e.(*ast.BasicLit)
		if !ok || bl.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(bl.Value)
		return s, err == nil
	}
	for _, sf := range files {
		for _, decl := range sf.f.Decls {
			var enclosing *ast.FuncDecl
			if fd, ok := decl.(*ast.FuncDecl); ok {
				enclosing = fd
			}
			ast.Inspect(decl, func(n ast.Node) bool {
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
				if enclosing != nil && forwardsOwnName(enclosing, nameIdx, call.Args[idx]) {
					return true // a helper passing its own name parameter on: judged at its callers
				}
				pos := fset.Position(call.Pos()).String()
				var bins []string
				viaVar := false
				if b, ok := lit(call.Args[idx]); ok {
					bins = []string{b}
				} else if vals, ok := rv.resolve(sf.dir, call.Args[idx], enclosing, 0); ok {
					bins, viaVar = vals, true
				} else {
					res.unresolved = append(res.unresolved, pos+": "+types.ExprString(call.Args[idx]))
					return true
				}
				for _, bin := range bins {
					if bin == "" {
						continue // a "no binary found" value; the call site guards it
					}
					s := execCallSite{pos: pos, binary: bin, viaVar: viaVar}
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
					res.sites = append(res.sites, s)
					if viaVar {
						res.resolved++
					}
				}
				return true
			})
		}
	}
	kept := res.sites[:0]
	res.gaps = map[string][]string{}
	for _, st := range res.sites {
		if k, ok := variableNamedGap(st); ok {
			res.gaps[k] = append(res.gaps[k], st.pos)
			continue
		}
		kept = append(kept, st)
	}
	res.sites = kept
	return res
}

// variableNamedGaps are call sites whose binary name sits in a variable. strResolver made them
// visible for the first time (DD-FUZZ-SPEED-1, found while adding ctr): none of them is in
// execAllowlistContract, so none has been reviewed as read-only. They are NOT allowlisted here:
// adding a row is a per-tool review (and a row in both copies of the contract), which is its own
// change. Until then the entry keeps the scan from failing on what it newly sees while failing
// on any NEW variable-named binary. An entry is stale (and the test says so) once the contract
// covers it. Key: the binary base name, or "<binary> <leading literal args>" for a prefix gap.
var variableNamedGaps = map[string]string{
	"hpssacli": "hwraid_linux.go: ctrl all show config",
	"ssacli":   "hwraid_linux.go: ctrl all show config",
	"storcli":  "hwraid_linux.go: /cALL show all J", "storcli64": "hwraid_linux.go: /cALL show all J",
	"perccli": "hwraid_linux.go: /cALL show all J", "perccli64": "hwraid_linux.go: /cALL show all J",
	"kafka-topics": "kafka_linux.go: --bootstrap-server <s> --describe ...", "kafka-topics.sh": "kafka_linux.go: same",
	"rabbitmqctl": "rabbitmq_linux.go: -q ping|server_version|alarms", "rabbitmq-diagnostics": "rabbitmq_linux.go: same",
	"rauc":            "steamos_linux.go: status [--output-format=json]",
	"tuned-adm":       "maintenance_linux.go: active, recommend",
	"nft list tables": "k8s.go: kube-forward probe (the contract has nft list ruleset only)",
}

func variableNamedGap(s execCallSite) (string, bool) {
	if !s.viaVar {
		return "", false
	}
	for _, k := range []string{filepath.Base(s.binary), filepath.Base(s.binary) + " " + strings.Join(s.leading, " ")} {
		if _, ok := variableNamedGaps[k]; ok {
			return k, true
		}
	}
	return "", false
}

// strResolver finds the string literals an expression can hold, within one package
// directory: package-level const/var values, range variables, assignments, function
// parameters (through every same-package call of that function) and function results.
// It exists because a binary name held in a variable (ctrBinaries -> findCtr -> ctrBin)
// used to count as "non-literal" and was never judged against the allowlist.
//
// It does NOT follow: methods, closures stored in variables, values built with
// concatenation or fmt, struct fields, maps, values from another package, or anything
// deeper than resolveDepth. Those calls are returned as unresolved and listed by the test.
type strResolver struct {
	pkgVals map[string]map[string][]ast.Expr
	funcs   map[string]map[string]*ast.FuncDecl
	calls   map[string]map[string][]resolverCall
}

type resolverCall struct {
	call *ast.CallExpr
	fn   *ast.FuncDecl
}

const resolveDepth = 8

func newStrResolver(files []scanFile) *strResolver {
	rv := &strResolver{
		pkgVals: map[string]map[string][]ast.Expr{},
		funcs:   map[string]map[string]*ast.FuncDecl{},
		calls:   map[string]map[string][]resolverCall{},
	}
	for _, sf := range files {
		if rv.pkgVals[sf.dir] == nil {
			rv.pkgVals[sf.dir] = map[string][]ast.Expr{}
			rv.funcs[sf.dir] = map[string]*ast.FuncDecl{}
			rv.calls[sf.dir] = map[string][]resolverCall{}
		}
		for _, decl := range sf.f.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				for _, sp := range d.Specs {
					vs, ok := sp.(*ast.ValueSpec)
					if !ok || len(vs.Names) != len(vs.Values) {
						continue
					}
					for i, n := range vs.Names {
						rv.pkgVals[sf.dir][n.Name] = append(rv.pkgVals[sf.dir][n.Name], vs.Values[i])
					}
				}
			case *ast.FuncDecl:
				if d.Recv == nil {
					rv.funcs[sf.dir][d.Name.Name] = d
				}
				if d.Body == nil {
					continue
				}
				ast.Inspect(d.Body, func(n ast.Node) bool {
					if c, ok := n.(*ast.CallExpr); ok {
						if id, ok := c.Fun.(*ast.Ident); ok {
							rv.calls[sf.dir][id.Name] = append(rv.calls[sf.dir][id.Name], resolverCall{c, d})
						}
					}
					return true
				})
			}
		}
	}
	return rv
}

func (rv *strResolver) resolve(dir string, e ast.Expr, fn *ast.FuncDecl, depth int) ([]string, bool) {
	vals, ok := rv.resolveIdx(dir, e, fn, 0, depth)
	return vals, ok && len(vals) > 0 // a chain that ends at an uncalled parameter proves nothing
}

// forwardsOwnName reports whether arg is the binary-name parameter of the helper fn itself.
func forwardsOwnName(fn *ast.FuncDecl, nameIdx map[string]int, arg ast.Expr) bool {
	id, ok := arg.(*ast.Ident)
	idx, isHelper := nameIdx[fn.Name.Name]
	if !ok || !isHelper || fn.Type.Params == nil {
		return false
	}
	i := 0
	for _, fld := range fn.Type.Params.List {
		for _, n := range fld.Names {
			if i == idx {
				return n.Name == id.Name
			}
			i++
		}
	}
	return false
}

// resolveIdx resolves result number idx of e (idx > 0 only for multi-value calls).
func (rv *strResolver) resolveIdx(dir string, e ast.Expr, fn *ast.FuncDecl, idx, depth int) ([]string, bool) {
	if depth > resolveDepth {
		return nil, false
	}
	union := func(es []ast.Expr) ([]string, bool) {
		var out []string
		for _, x := range es {
			v, ok := rv.resolveIdx(dir, x, fn, 0, depth+1)
			if !ok {
				return nil, false
			}
			out = append(out, v...)
		}
		return out, len(es) > 0
	}
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind != token.STRING || idx != 0 {
			return nil, false
		}
		v, err := strconv.Unquote(x.Value)
		return []string{v}, err == nil
	case *ast.ParenExpr:
		return rv.resolveIdx(dir, x.X, fn, idx, depth+1)
	case *ast.CompositeLit:
		return union(x.Elts)
	case *ast.IndexExpr:
		return nil, false // c[0] of a [][]string would pull in the args too; listed as a blind spot
	case *ast.CallExpr:
		id, ok := x.Fun.(*ast.Ident)
		if !ok {
			return nil, false
		}
		g := rv.funcs[dir][id.Name]
		if g == nil || g.Body == nil {
			return nil, false
		}
		var out []string
		found := false
		okAll := true
		ast.Inspect(g.Body, func(n ast.Node) bool {
			if _, isLit := n.(*ast.FuncLit); isLit {
				return false
			}
			ret, ok := n.(*ast.ReturnStmt)
			if !ok {
				return true
			}
			if idx >= len(ret.Results) {
				okAll = false
				return true
			}
			v, ok := rv.resolveIdx(dir, ret.Results[idx], g, 0, depth+1)
			if !ok {
				okAll = false
				return true
			}
			found = true
			out = append(out, v...)
			return true
		})
		return out, found && okAll
	case *ast.Ident:
		if idx != 0 {
			return nil, false
		}
		if fn != nil {
			if vals, ok, isLocal := rv.resolveLocal(dir, x.Name, fn, depth); isLocal {
				return vals, ok
			}
		}
		if defs := rv.pkgVals[dir][x.Name]; len(defs) > 0 {
			return rv.unionAt(dir, defs, nil, depth)
		}
	}
	return nil, false
}

func (rv *strResolver) unionAt(dir string, es []ast.Expr, fn *ast.FuncDecl, depth int) ([]string, bool) {
	var out []string
	for _, x := range es {
		v, ok := rv.resolveIdx(dir, x, fn, 0, depth+1)
		if !ok {
			return nil, false
		}
		out = append(out, v...)
	}
	return out, len(es) > 0
}

// resolveLocal resolves identifier name inside fn. isLocal reports whether name is a
// parameter or is defined in fn's body at all (so a package-level fallback must not run).
func (rv *strResolver) resolveLocal(dir, name string, fn *ast.FuncDecl, depth int) (vals []string, ok, isLocal bool) {
	// parameter?
	pi := 0
	if fn.Type.Params != nil {
		for _, fld := range fn.Type.Params.List {
			for _, n := range fld.Names {
				if n.Name == name {
					for _, c := range rv.calls[dir][fn.Name.Name] {
						if c.call.Ellipsis.IsValid() || pi >= len(c.call.Args) {
							return nil, false, true
						}
						v, ok := rv.resolveIdx(dir, c.call.Args[pi], c.fn, 0, depth+1)
						if !ok {
							return nil, false, true
						}
						vals = append(vals, v...)
					}
					return vals, true, true // no callers (dead outside tests): contributes nothing
				}
				pi++
			}
			if len(fld.Names) == 0 {
				pi++
			}
		}
	}
	if fn.Body == nil {
		return nil, false, false
	}
	defined, okAll := false, true
	add := func(v []string, ok bool) {
		defined = true
		if !ok {
			okAll = false
			return
		}
		vals = append(vals, v...)
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch st := n.(type) {
		case *ast.RangeStmt:
			if id, ok := st.Value.(*ast.Ident); ok && id.Name == name {
				add(rv.resolveIdx(dir, st.X, fn, 0, depth+1))
			}
			if id, ok := st.Key.(*ast.Ident); ok && id.Name == name {
				defined, okAll = true, false // an index/key, not a string value
			}
		case *ast.AssignStmt:
			for i, l := range st.Lhs {
				id, ok := l.(*ast.Ident)
				if !ok || id.Name != name {
					continue
				}
				switch {
				case len(st.Rhs) == len(st.Lhs):
					add(rv.resolveIdx(dir, st.Rhs[i], fn, 0, depth+1))
				case len(st.Rhs) == 1:
					add(rv.resolveIdx(dir, st.Rhs[0], fn, i, depth+1))
				default:
					defined, okAll = true, false
				}
			}
		case *ast.ValueSpec:
			for i, id := range st.Names {
				if id.Name != name {
					continue
				}
				if len(st.Values) == len(st.Names) {
					add(rv.resolveIdx(dir, st.Values[i], fn, 0, depth+1))
				} else {
					defined, okAll = true, false
				}
			}
		}
		return true
	})
	return vals, defined && okAll, defined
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

// maxUnresolvedExecSites is the number of exec calls whose binary name the scanner cannot
// determine today (see strResolver for what it follows). Measured, not estimated. The calls
// are logged by the test: k8s.go and rancher (a looked-up kubectl/k3s path), c[0] / parts[0] /
// args[0] (an element of a command slice), resolveRPM / resolveDpkgQuery (a function of a
// literal), toolbox, brewPath, rpmPath, drilldown, trusted-exec, fleet and the MCP transport.
const maxUnresolvedExecSites = 24

// TestExecAllowlistCoversEveryStaticCallSite closes the gap the dynamic
// contract leaves (F13): FuzzCommandAllowlist only judges binaries that a fuzz
// run on that host actually executed, so a binary missing on the fuzz host was
// never checked. Here every literal binary a collector, drilldown or command
// names must be a key of execAllowlistContract, and its leading literal args
// must start with one of that binary's read-only prefixes.
func TestExecAllowlistCoversEveryStaticCallSite(t *testing.T) {
	scan := scanExecCallSitesFull(t, "../internal", ".")
	sites, helpers := scan.sites, scan.helpers
	t.Logf("helpers=%v judged sites=%d (of which %d via a variable) known gaps=%d unresolved binary sites=%d",
		helpers, len(sites), scan.resolved, len(scan.gaps), len(scan.unresolved))
	if len(sites) < 150 {
		t.Fatalf("only %d call sites found: the scanner has rotted (helpers=%v)", len(sites), helpers)
	}
	// Blind spots: calls whose binary the scanner cannot determine. They are listed, and the
	// count may not grow, so a new unresolvable call must be reviewed instead of slipping by.
	for _, u := range scan.unresolved {
		t.Logf("unresolved binary: %s", u)
	}
	if len(scan.unresolved) > maxUnresolvedExecSites {
		t.Errorf("%d calls with an unresolvable binary name (budget %d): make the name a literal or a package-level list the scanner follows, or review the new call by hand and raise the budget",
			len(scan.unresolved), maxUnresolvedExecSites)
	}
	for k := range variableNamedGaps {
		bin, _, _ := strings.Cut(k, " ")
		rule, covered := execAllowlistContract[bin]
		switch {
		case len(scan.gaps[k]) == 0:
			t.Errorf("variableNamedGaps[%q] matches no call site any more: delete the entry", k)
		case k == bin && covered:
			t.Errorf("variableNamedGaps[%q] is now in execAllowlistContract: delete the entry", k)
		case k != bin && covered && staticArgsMatchRule(execCallSite{binary: bin, leading: strings.Fields(k)[1:]}, rule):
			t.Errorf("variableNamedGaps[%q] is now covered by execAllowlistContract: delete the entry", k)
		}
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

// TestScanExecCallSitesSeesVariableNames is the red proof for strResolver: the shape that hid
// `ctr` (a package-level list of names, a loop over it, the result passed on as a parameter)
// must yield one site per name with the literal args; before strResolver every one of these
// calls was counted as "non-literal" and never judged.
func TestScanExecCallSitesSeesVariableNames(t *testing.T) {
	dir := t.TempDir()
	src := `package p

import "context"

func runCmd(ctx context.Context, name string, args ...string) (string, error) { return "", nil }

var toolBins = []string{"tool", "/usr/local/bin/tool", "alt-tool"}

func find(ctx context.Context) string {
	for _, bin := range toolBins {
		if out, err := runCmd(ctx, bin, "version"); err == nil && out != "" {
			return bin
		}
	}
	return ""
}

func list(ctx context.Context, bin, ns string) { runCmd(ctx, bin, "-n", ns, "remove") }

func Run(ctx context.Context) {
	b := find(ctx)
	list(ctx, b, "x")
	name := dynamic()
	runCmd(ctx, name, "boom")
}
`
	if err := os.WriteFile(filepath.Join(dir, "p.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	scan := scanExecCallSitesFull(t, dir)
	got := map[string]bool{}
	for _, s := range scan.sites {
		got[filepath.Base(s.binary)+" "+strings.Join(s.leading, " ")] = true
		if !s.viaVar {
			t.Errorf("site %+v should be marked viaVar", s)
		}
	}
	for _, want := range []string{"tool version", "alt-tool version", "tool -n", "alt-tool -n"} {
		if !got[want] {
			t.Errorf("scanner did not see %q (sites: %v)", want, got)
		}
	}
	if len(scan.unresolved) != 1 || !strings.Contains(scan.unresolved[0], "name") {
		t.Errorf("want exactly the dynamic() call unresolved, got %v", scan.unresolved)
	}
	// and the judge rejects the planted mutating verb on a name found only through the variable
	rule := toolRule{prefixes: [][]string{{"version"}}}
	for _, s := range scan.sites {
		if len(s.leading) > 0 && s.leading[0] == "-n" && staticArgsMatchRule(s, rule) {
			t.Errorf("planted %q call matched a read-only prefix", s.leading)
		}
	}
}
