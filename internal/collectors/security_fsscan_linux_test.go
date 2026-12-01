//go:build linux

package collectors

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

func writeMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// TestScanSystemSUIDs: a planted SUID file in a system bin dir is reported; a
// standard distro SUID tool (sudo) and a plain file are not.
func TestScanSystemSUIDs(t *testing.T) {
	dir := t.TempDir()
	writeMode(t, filepath.Join(dir, "sudo"), os.ModeSetuid|0o755)
	writeMode(t, filepath.Join(dir, "rootshell"), os.ModeSetuid|0o755)
	writeMode(t, filepath.Join(dir, "ls"), 0o755)

	orig := SystemSUIDScanDirs
	SystemSUIDScanDirs = []string{dir}
	defer func() { SystemSUIDScanDirs = orig }()

	var info models.SecurityInfo
	budget := fsScanEntryBudget
	scanSystemSUIDs(&budget, &info)
	want := filepath.Join(dir, "rootshell")
	if len(info.SUIDBinaries) != 1 || info.SUIDBinaries[0] != want {
		t.Fatalf("SUIDBinaries = %v, want [%s]", info.SUIDBinaries, want)
	}
}

// TestFindWorldWritableFiles: a 0666 file (also nested) is reported; a 0644 file,
// a world-writable directory and a symlink to a world-writable file are not.
func TestFindWorldWritableFiles(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "conf.d")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(root, "app.conf")
	nested := filepath.Join(sub, "x.conf")
	writeMode(t, bad, 0o666)
	writeMode(t, nested, 0o666)
	writeMode(t, filepath.Join(root, "ok.conf"), 0o644)
	if err := os.Chmod(sub, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bad, filepath.Join(root, "link.conf")); err != nil {
		t.Fatal(err)
	}

	orig := WorldWritableScanRoots
	WorldWritableScanRoots = []string{root}
	defer func() { WorldWritableScanRoots = orig }()

	var info models.SecurityInfo
	budget := fsScanEntryBudget
	findWorldWritableFiles(&budget, &info)
	got := map[string]bool{}
	for _, p := range info.WorldWritableFiles {
		got[p] = true
	}
	if len(got) != 2 || !got[bad] || !got[nested] {
		t.Fatalf("WorldWritableFiles = %v, want exactly %s and %s", info.WorldWritableFiles, bad, nested)
	}
}

// TestFSScanBudgetBounds: an exhausted budget stops the walk (bounded in time).
func TestFSScanBudgetBounds(t *testing.T) {
	root := t.TempDir()
	for _, n := range []string{"a", "b", "c"} {
		writeMode(t, filepath.Join(root, n), os.ModeSetuid|0o755)
	}
	var info models.SecurityInfo
	budget := 1
	walkSUIDDirBudget(root, 0, &budget, &info)
	if len(info.SUIDBinaries) != 1 {
		t.Fatalf("budget 1 should stop after one entry, got %v", info.SUIDBinaries)
	}
}
