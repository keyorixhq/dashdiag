package installscript

// docrefs_test.go guards against documentation citing files and tests that do
// not exist (DD-CONSISTENCY-1 F33: seven doc-cited test names and eleven
// doc-cited paths had rotted). It reads the top-level and docs/ Markdown,
// takes every inline-code token that looks like a repo path or a Go test name,
// and requires it to exist in the tree.
//
// Scope, deliberately narrow so the test stays quiet on prose:
//   - paths: a backticked token with a known top directory (internal/, cmd/,
//     scripts/, docs/, schema/, ...) and a file extension, optionally with a
//     :line or :line-line suffix; tokens with glob characters or <placeholders>
//     are skipped. A bare ALL-CAPS root file such as `CLAUDE.md` also counts.
//   - tests: a backticked TestXxx / FuzzXxx / BenchmarkXxx identifier (an
//     optional trailing "()" or "/subtest" is dropped) must be declared as a
//     func in some *_test.go file of the module.
//
// Not scanned: CHANGELOG.md and bug-reports/ (history that names things that
// were later removed), docs/findings/ and docs/adr/ (dated records), and the
// nested modules' own docs. docRefExempt lists the few tokens that are
// intentionally not in the tree, each with a reason.

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/testutil/srcpath"
)

// docRefExempt maps "<doc>: <token>" to why the token is allowed to be absent.
var docRefExempt = map[string]string{
	"DEFECT-CLASSES.md: scripts/check-health.sh":                                    "written by `dsd hook install` into the operator's own repo, not a path in this tree",
	"DEFECT-CLASSES.md: .github/workflows/dsd-health.yml":                           "written by `dsd hook install` into the operator's own repo, not a path in this tree",
	"TRIAGE.md: CLAUDE.md":                                                          "maintainer working-copy file, deliberately not tracked in this repo",
	"TRIAGE.md: VERIFICATION-2026-08.md":                                            "lives in the private dashdiag-private repo",
	"docs/CLOUD_VALIDATION.md: testdata/captures/azure-d2plsv6-20260624.tar.gz":     "capture fixture is gitignored; the doc says so",
	"docs/CLOUD_VALIDATION.md: testdata/captures/azure-d2asv6-nvme-20260624.tar.gz": "capture fixture is gitignored; the doc says so",
	"docs/COMPETITIVE.md: docs/research/COMPETITOR_PAIN_NOTES.md":                   "lives in the private unpackops repo",
	"docs/COMPETITIVE.md: COMPETITOR_PAIN_NOTES.md":                                 "lives in the private unpackops repo",
	"docs/CONTINUOUS_FUZZING.md: scripts/fuzz-continuous.sh":                        "historical note: the script was removed on purpose",
	"docs/CONTINUOUS_FUZZING.md: scripts/fuzz-runlog.sh":                            "historical note: the script was removed on purpose",
}

var (
	docInlineCode = regexp.MustCompile("`([^`\n]+)`")
	docPathToken  = regexp.MustCompile(`^((?:internal|cmd|scripts|docs|schema|packaging|fixtures|testdata|hack|skills|commands|INVARIANTS\.d|\.github|\.semgrep)/[A-Za-z0-9_./-]+\.(?:go|sh|md|ya?ml|json|tsv|toml|txt|tar\.gz))(?::[0-9]+(?:-[0-9]+)?)?$`)
	docRootDoc    = regexp.MustCompile(`^[A-Z][A-Z0-9_-]*\.md$`)
	docTestToken  = regexp.MustCompile(`^((?:Test|Fuzz|Benchmark)[A-Za-z0-9_]+)(?:\(\))?(?:/.*)?$`)
	testFuncDecl  = regexp.MustCompile(`(?m)^func ((?:Test|Fuzz|Benchmark)[A-Za-z0-9_]*)\(`)
)

func docFilesToScan(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	for _, pattern := range []string{"*.md", "docs/*.md"} {
		m, err := filepath.Glob(filepath.Join(root, pattern))
		if err != nil {
			t.Fatalf("glob %s: %v", pattern, err)
		}
		files = append(files, m...)
	}
	var out []string
	for _, f := range files {
		if filepath.Base(f) == "CHANGELOG.md" {
			continue
		}
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

func declaredTestFuncs(t *testing.T, root string) map[string]bool {
	t.Helper()
	names := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "bug-reports":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, rerr := os.ReadFile(path) // #nosec G304 G122 -- walking the repo's own tree
		if rerr != nil {
			return rerr
		}
		for _, m := range testFuncDecl.FindAllStringSubmatch(string(b), -1) {
			names[m[1]] = true
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return names
}

func TestDocsCiteExistingFilesAndTests(t *testing.T) {
	root := srcpath.RepoRoot()
	tests := declaredTestFuncs(t, root)
	var missing []string
	usedExempt := map[string]bool{}
	scanned := 0

	for _, doc := range docFilesToScan(t, root) {
		b, err := os.ReadFile(doc) // #nosec G304 -- repo doc files
		if err != nil {
			t.Fatalf("read %s: %v", doc, err)
		}
		rel, _ := filepath.Rel(root, doc)
		scanned++
		seen := map[string]bool{}
		for _, m := range docInlineCode.FindAllStringSubmatch(string(b), -1) {
			tok := strings.TrimSpace(m[1])
			if seen[tok] || strings.ContainsAny(tok, "*<>{}$ ") {
				continue
			}
			seen[tok] = true
			key := rel + ": " + tok
			if _, ok := docRefExempt[key]; ok {
				usedExempt[key] = true
				continue
			}
			if pm := docPathToken.FindStringSubmatch(tok); pm != nil {
				if _, err := os.Stat(filepath.Join(root, pm[1])); err != nil {
					missing = append(missing, key+" (path does not exist)")
				}
				continue
			}
			if docRootDoc.MatchString(tok) {
				_, errRoot := os.Stat(filepath.Join(root, tok))
				_, errSibling := os.Stat(filepath.Join(filepath.Dir(doc), tok))
				if errRoot != nil && errSibling != nil {
					missing = append(missing, key+" (file does not exist at the root or next to the doc)")
				}
				continue
			}
			if tm := docTestToken.FindStringSubmatch(tok); tm != nil && !tests[tm[1]] && !strings.HasSuffix(tm[1], "Xxx") {
				missing = append(missing, key+" (no such test/fuzz/benchmark func)")
			}
		}
	}

	for key := range docRefExempt {
		if !usedExempt[key] {
			t.Errorf("docRefExempt entry %q matches nothing in the docs any more; delete it", key)
		}
	}
	if scanned == 0 {
		t.Fatal("scanned no Markdown files: the doc glob is wrong")
	}
	if len(missing) > 0 {
		t.Errorf("%d doc reference(s) point at something that does not exist; fix the doc, or add a reasoned docRefExempt entry:\n  %s",
			len(missing), strings.Join(missing, "\n  "))
	}
}

// TestDocRefPatternsMatchWhatTheyShould pins the scanner itself, so a regexp
// edit cannot turn the guard into a no-op.
func TestDocRefPatternsMatchWhatTheyShould(t *testing.T) {
	for _, tok := range []string{"internal/render/nagios.go", "cmd/health.go:549-580", "docs/CHECKS.md", ".github/workflows/release.yml"} {
		if docPathToken.FindStringSubmatch(tok) == nil {
			t.Errorf("path token %q should match", tok)
		}
	}
	for _, tok := range []string{"dsd health", "internal/render/", "go.mod", "README.md"} {
		if docPathToken.FindStringSubmatch(tok) != nil {
			t.Errorf("token %q should not be a path ref", tok)
		}
	}
	for _, tok := range []string{"TestFoo", "TestFoo()", "FuzzBar/sub", "BenchmarkBaz"} {
		if docTestToken.FindStringSubmatch(tok) == nil {
			t.Errorf("test token %q should match", tok)
		}
	}
	if !docRootDoc.MatchString("CLAUDE.md") || docRootDoc.MatchString("readme.md") {
		t.Error("root doc pattern wrong")
	}
	if !testFuncDecl.MatchString("func TestDocsCiteExistingFilesAndTests(t *testing.T) {") {
		t.Error("func declaration pattern wrong")
	}
}
