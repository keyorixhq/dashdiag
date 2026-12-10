package collectors

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/testutil/srcpath"
)

// TestZypperCallSitesUseNoRefresh and TestTDNFCallSitesUseCacheOnly are the
// zypper and tdnf siblings of TestDNFCallSitesUseCacheOnly (finding F04 of
// the 2026-12-09 consistency audit). PRIVACY.md promises that package-manager
// reads stay local-cache-only; dnf honoured that through --cacheonly, but
// zypper and tdnf were called bare, so a stale cache let either one refresh
// repository metadata (a write outside dsd's own state dir plus a network
// fetch).
//
// Like the dnf test they parse the sources (not grep) and check the argv
// shape: every runCmd/runCmdOutput/runCmdCombined call under
// internal/collectors whose target binary is the literal "zypper" / "tdnf"
// either is the `--version` detection probe or passes the cache-only flag as
// the very next argument. A new call site without the flag fails the test.
func TestZypperCallSitesUseNoRefresh(t *testing.T) {
	assertPkgMgrCallSitesCacheOnly(t, "zypper", "--no-refresh", "zypperNoRefresh")
}

func TestTDNFCallSitesUseCacheOnly(t *testing.T) {
	assertPkgMgrCallSitesCacheOnly(t, "tdnf", "-C", "tdnfCacheOnly")
}

func assertPkgMgrCallSitesCacheOnly(t *testing.T, binary, flagLit, flagIdent string) {
	t.Helper()
	dir := filepath.Join(srcpath.RepoRoot(), "internal", "collectors")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("reading %s: %v", dir, err)
	}

	fset := token.NewFileSet()
	var bad []string
	scannedFiles, callSites := 0, 0

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		file, perr := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, 0)
		if perr != nil {
			t.Fatalf("parse %s: %v", e.Name(), perr)
		}
		scannedFiles++

		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			fn, ok := call.Fun.(*ast.Ident)
			if !ok || (fn.Name != "runCmd" && fn.Name != "runCmdOutput" && fn.Name != "runCmdCombined") {
				return true
			}
			// Signature is (ctx, name, args...).
			if len(call.Args) < 2 || !isStringLit(call.Args[1], binary) {
				return true
			}
			callSites++
			pos := fmt.Sprintf("%s:%d", e.Name(), fset.Position(call.Pos()).Line)
			if len(call.Args) < 3 {
				bad = append(bad, pos+" — "+binary+" call with no trailing args at all")
				return true
			}
			next := call.Args[2]
			switch {
			case isStringLit(next, "--version") || isIdent(next, "pkgFlagVersion"):
				// detectPackageManager's version probe — never touches metadata.
			case isStringLit(next, flagLit) || isIdent(next, flagIdent):
				// read-only, never refreshes, never touches the network.
			default:
				bad = append(bad, pos+" — "+binary+" call site's first argument is neither "+
					flagLit+"/"+flagIdent+" nor --version/pkgFlagVersion")
			}
			return true
		})
	}

	t.Logf("scanned %d files, %d %s call sites", scannedFiles, callSites, binary)
	if scannedFiles < 100 {
		t.Fatalf("scanned only %d files in %s — the walk is broken, this test would silently police nothing", scannedFiles, dir)
	}
	if callSites == 0 {
		t.Fatalf("found no %s call sites — the matcher is broken, this test would silently police nothing", binary)
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Errorf("%s call site(s) not using %s (PRIVACY.md: package-manager reads stay local-cache-only; "+
			"every %s read query must answer from the existing cache, never refresh it or touch the network):\n  %s",
			binary, flagLit, binary, strings.Join(bad, "\n  "))
	}
}
