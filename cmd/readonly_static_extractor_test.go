package cmd_test

// readonly_static_extractor_test.go — DDRO-1, static half of the observed
// read-only check. It lists every command and every file path the code can
// request from the system and compares the two sets with what is allowed.
//
//   - Commands: literal binaries found by scanExecCallSites, compared with
//     execAllowlistContract (the reviewed command allowlist).
//   - Files: literal absolute paths passed to read-type helpers (readFile,
//     ReadDir, Glob, Readlink, Stat, Statfs, os.Open, ...). There is no
//     per-path allowlist in the code base, so the policy applied here is the
//     list of read roots below.
//   - Replay fixtures: every command argv and file path recorded in the
//     committed bundles is checked against the same two policies.
//
// Output classes: REQUESTED-NOT-ALLOWED (would be refused / is outside the
// policy) and ALLOWED-NEVER-REQUESTED (allowlist rows no literal call site
// uses). Set DSD_READONLY_STATIC_OUT=<file> to write the full lists.
//
// NOT verified here: binaries or paths built at run time (counted, not
// judged), paths that only appear inside shell snippets, and whether a
// listed call is actually reached on a given host.

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// readRoots is the file read policy: a requested absolute path must sit under
// one of these roots. Anything else is REQUESTED-NOT-ALLOWED.
var readRoots = []string{"/proc", "/sys", "/etc", "/var", "/run", "/dev", "/usr", "/boot", "/lib", "/lib64", "/opt", "/sbin", "/bin", "/srv", "/mnt", "/media", "/snap"}

// readCalleePrefixes are lower-cased callee-name prefixes treated as reads.
var readCalleePrefixes = []string{"readfile", "readdir", "glob", "readlink", "stat", "statfs", "lstat", "open", "readtrimmed"}

// pathExceptions are reviewed paths outside readRoots: statfs of a mount
// point and a macOS per-user directory listing. Neither reads file contents.
var pathExceptions = map[string]string{
	"/home":                         "statfs of the mount point only (steamos_linux.go)",
	"/Users/*/Library/LaunchAgents": "macOS directory listing of LaunchAgents plists (security_darwin.go)",
}

// staleFixtureCommands are commands recorded in the committed bundles by an
// older dsd that the current code no longer runs (the current allowlist
// refuses them on purpose). ARTIFACT of the fixture age, not a request the
// current code makes; the entry list is pinned so a new one fails.
var staleFixtureCommands = map[string]string{
	"apt-get check":    "recorded by an older build; now refused by the allowlist (rebuilds the package cache)",
	"ldd /bin/ls":      "recorded by an older build; current code never runs ldd (packages_linux.go comment)",
	"ldd /usr/bin/ssh": "recorded by an older build; current code never runs ldd",
}

type fileSite struct{ pos, path string }

func pathAllowed(p string) bool {
	if _, ok := pathExceptions[p]; ok {
		return true
	}
	if !strings.HasPrefix(p, "/") {
		return false
	}
	for _, r := range readRoots {
		if p == r || strings.HasPrefix(p, r+"/") {
			return true
		}
	}
	return false
}

// leftLiteral returns the leading string literal of e (a literal, or the
// leftmost operand of a + chain) and whether e is exactly that literal.
func leftLiteral(e ast.Expr) (string, bool, bool) {
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind == token.STRING {
			s, err := strconv.Unquote(v.Value)
			return s, true, err == nil
		}
	case *ast.BinaryExpr:
		if v.Op == token.ADD {
			s, _, ok := leftLiteral(v.X)
			return s, false, ok
		}
	}
	return "", false, false
}

func scanFileSites(t *testing.T, roots ...string) []fileSite {
	t.Helper()
	fset := token.NewFileSet()
	var out []fileSite
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "readonly" || d.Name() == "testdata" {
					return fs.SkipDir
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
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) == 0 {
					return true
				}
				var name string
				switch fn := call.Fun.(type) {
				case *ast.Ident:
					name = fn.Name
				case *ast.SelectorExpr:
					name = fn.Sel.Name
				default:
					return true
				}
				lname := strings.ToLower(name)
				match := false
				for _, p := range readCalleePrefixes {
					if strings.HasPrefix(lname, p) {
						match = true
						break
					}
				}
				if !match {
					return true
				}
				s, _, ok := leftLiteral(call.Args[0])
				if !ok || !strings.HasPrefix(s, "/") {
					return true
				}
				out = append(out, fileSite{fset.Position(call.Pos()).String(), s})
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
	return out
}

// diffExec returns the REQUESTED-NOT-ALLOWED and ALLOWED-NEVER-REQUESTED sets
// for a list of call sites and an allowlist.
func diffExec(sites []execCallSite, allow map[string]toolRule) (notAllowed, neverRequested []string) {
	seen := map[string]bool{}
	bad := map[string]bool{}
	for _, s := range sites {
		b := filepath.Base(s.binary)
		seen[b] = true
		rule, ok := allow[b]
		if !ok {
			bad[fmt.Sprintf("%s (binary not allowlisted) at %s", b, s.pos)] = true
		} else if !staticArgsMatchRule(s, rule) {
			bad[fmt.Sprintf("%s %q (no allowlisted prefix) at %s", b, s.leading, s.pos)] = true
		}
	}
	for k := range bad {
		notAllowed = append(notAllowed, k)
	}
	for k := range allow {
		if !seen[k] {
			neverRequested = append(neverRequested, k)
		}
	}
	sort.Strings(notAllowed)
	sort.Strings(neverRequested)
	return
}

// diffFiles returns the paths outside the read policy.
func diffFiles(sites []fileSite) (notAllowed []string) {
	bad := map[string]bool{}
	for _, s := range sites {
		if !pathAllowed(s.path) {
			bad[fmt.Sprintf("%s at %s", s.path, s.pos)] = true
		}
	}
	for k := range bad {
		notAllowed = append(notAllowed, k)
	}
	sort.Strings(notAllowed)
	return
}

// bundleRequests reads the command argvs and file/dir/glob keys recorded in a
// raw-v1 bundle tarball without extracting it to disk.
func bundleRequests(t *testing.T, tgz string) (argvs [][]string, paths []string) {
	t.Helper()
	f, err := os.Open(tgz)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("%s: %v", tgz, err)
		}
		name := strings.TrimPrefix(h.Name, "./")
		if strings.HasPrefix(filepath.Base(name), "._") {
			continue
		}
		switch {
		case name == "commands/index.json":
			var idx []struct {
				Argv []string `json:"argv"`
			}
			b, _ := io.ReadAll(io.LimitReader(tr, 8<<20))
			if err := json.Unmarshal(b, &idx); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			for _, e := range idx {
				argvs = append(argvs, e.Argv)
			}
		case name == "links.json" || name == "dirs.json" || name == "stats.json" || name == "statfs.json" || name == "globs.json":
			var m map[string]json.RawMessage
			b, _ := io.ReadAll(io.LimitReader(tr, 8<<20))
			if json.Unmarshal(b, &m) == nil {
				for k := range m {
					paths = append(paths, k)
				}
			}
		}
	}
	return
}

func TestReadonlyStaticExtractor(t *testing.T) {
	sites, nonLiteral, _ := scanExecCallSites(t, "../internal", ".")
	notAllowed, never := diffExec(sites, execAllowlistContract)
	fsites := scanFileSites(t, "../internal", ".")
	badFiles := diffFiles(fsites)

	var rep strings.Builder
	fmt.Fprintf(&rep, "exec literal sites=%d non-literal=%d allowlist rows=%d\n", len(sites), nonLiteral, len(execAllowlistContract))
	fmt.Fprintf(&rep, "file literal sites=%d\n", len(fsites))
	fmt.Fprintf(&rep, "REQUESTED-NOT-ALLOWED (exec): %d\n", len(notAllowed))
	for _, s := range notAllowed {
		fmt.Fprintf(&rep, "  %s\n", s)
	}
	fmt.Fprintf(&rep, "REQUESTED-NOT-ALLOWED (file, outside read roots): %d\n", len(badFiles))
	for _, s := range badFiles {
		fmt.Fprintf(&rep, "  %s\n", s)
	}
	fmt.Fprintf(&rep, "ALLOWED-NEVER-REQUESTED (exec rows with no literal call site): %d\n", len(never))
	for _, s := range never {
		fmt.Fprintf(&rep, "  %s\n", s)
	}

	// Replay fixtures: what the committed bundles recorded.
	tgzs, _ := filepath.Glob("../fixtures/replay-fidelity/*.tar.gz")
	if len(tgzs) == 0 {
		t.Fatal("no replay-fidelity bundles found: fixture path rotted")
	}
	for _, tgz := range tgzs {
		argvs, paths := bundleRequests(t, tgz)
		if len(argvs) == 0 || len(paths) == 0 {
			t.Errorf("%s: parsed no commands/paths: parser rotted", tgz)
		}
		var cmdBad, pathBad []string
		for _, a := range argvs {
			if len(a) == 0 {
				continue
			}
			rule, ok := execAllowlistContract[filepath.Base(a[0])]
			if !ok {
				cmdBad = append(cmdBad, strings.Join(a, " "))
				continue
			}
			matched := false
			for _, p := range rule.prefixes {
				if argsHavePrefix(a[1:], p) {
					matched = true
				}
			}
			if !matched || argsContainAny(a[1:], rule.denyAnywhere) != "" {
				cmdBad = append(cmdBad, strings.Join(a, " "))
			}
		}
		for _, p := range paths {
			if strings.HasPrefix(p, "\x00") {
				continue // Cached() key, not a path
			}
			if !pathAllowed(p) {
				pathBad = append(pathBad, p)
			}
		}
		fmt.Fprintf(&rep, "fixture %s: commands=%d paths=%d REQUESTED-NOT-ALLOWED cmds=%d paths=%d\n",
			filepath.Base(tgz), len(argvs), len(paths), len(cmdBad), len(pathBad))
		for _, s := range cmdBad {
			fmt.Fprintf(&rep, "  cmd: %s\n", s)
		}
		for _, s := range pathBad {
			fmt.Fprintf(&rep, "  path: %s\n", s)
		}
		for _, s := range cmdBad {
			if _, stale := staleFixtureCommands[s]; !stale {
				t.Errorf("fixture %s: recorded command not allowed: %s", filepath.Base(tgz), s)
			}
		}
	}
	if out := os.Getenv("DSD_READONLY_STATIC_OUT"); out != "" {
		if err := os.WriteFile(out, []byte(rep.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Log("\n" + rep.String())
	if len(sites) < 150 || len(fsites) < 50 {
		t.Fatalf("extractor rotted: exec sites=%d file sites=%d", len(sites), len(fsites))
	}
	for _, s := range notAllowed {
		t.Errorf("REQUESTED-NOT-ALLOWED exec: %s", s)
	}
	for _, s := range badFiles {
		t.Errorf("REQUESTED-NOT-ALLOWED file: %s", s)
	}
}

// Red proof: a planted call site (unknown binary, mutating verb, path outside
// the read roots) and a planted dead row are all flagged by the diff.
func TestReadonlyStaticExtractor_RedProof(t *testing.T) {
	allow := map[string]toolRule{
		"ls":   {prefixes: [][]string{{"/boot"}}},
		"dead": {prefixes: [][]string{{"x"}}},
	}
	sites := []execCallSite{
		{pos: "ok.go:1", binary: "ls", leading: []string{"/boot"}},
		{pos: "planted1.go:1", binary: "rm", leading: []string{"-rf"}},
		{pos: "planted2.go:1", binary: "ls", leading: []string{"-d", "/x"}},
	}
	na, nr := diffExec(sites, allow)
	if len(na) != 2 || !strings.Contains(na[0]+na[1], "rm") {
		t.Fatalf("planted exec sites not flagged: %v", na)
	}
	if len(nr) != 1 || nr[0] != "dead" {
		t.Fatalf("dead row not reported: %v", nr)
	}
	bad := diffFiles([]fileSite{{"a.go:1", "/proc/meminfo"}, {"b.go:2", "/home/u/.ssh/id_rsa"}, {"c.go:3", "/procfoo"}})
	if len(bad) != 2 {
		t.Fatalf("planted path outside roots not flagged exactly: %v", bad)
	}
}
