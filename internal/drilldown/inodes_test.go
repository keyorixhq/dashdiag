package drilldown

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// mkFiles creates n empty files in dir (created if missing).
func mkFiles(t *testing.T, dir string, n int) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		f, err := os.Create(filepath.Join(dir, "f"+string(rune('a'+i%26))+string(rune('a'+i/26))))
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	}
}

// swapInodeStats fixes the filesystem inode counts the walk reports shares of.
func swapInodeStats(t *testing.T, used, total uint64, ok bool) {
	t.Helper()
	old := inodeStats
	inodeStats = func(string) (uint64, uint64, bool) { return used, total, ok }
	t.Cleanup(func() { inodeStats = old })
}

func swapIdentity(t *testing.T, f func(fs.FileInfo) (uint64, uint64, uint64, bool)) {
	t.Helper()
	old := identityOf
	identityOf = f
	t.Cleanup(func() { identityOf = old })
}

func swapInodeBounds(t *testing.T, entries int64) {
	t.Helper()
	old := maxInodeWalkEntries
	maxInodeWalkEntries = entries
	t.Cleanup(func() { maxInodeWalkEntries = old })
}

func swapGeteuid(t *testing.T, uid int) {
	t.Helper()
	old := geteuid
	geteuid = func() int { return uid }
	t.Cleanup(func() { geteuid = old })
}

func rowPaths(d *models.Details) []string {
	out := make([]string, 0, len(d.Rows))
	for _, r := range d.Rows {
		out = append(out, r[2])
	}
	return out
}

// bigTree: /small (3), /etc (5) and /home/u/progress (200 files, the culprit)
// next to /home/u/other (10).
func bigTree(t *testing.T) string {
	root := t.TempDir()
	mkFiles(t, filepath.Join(root, "small"), 3)
	mkFiles(t, filepath.Join(root, "etc"), 5)
	mkFiles(t, filepath.Join(root, "home", "u", "progress"), 200)
	mkFiles(t, filepath.Join(root, "home", "u", "other"), 10)
	return root
}

func TestInodeConsumersDescendsToTheCulprit(t *testing.T) {
	root := bigTree(t)
	swapInodeStats(t, 240, 1000, true)
	d, err := InodeConsumers(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if d.Type != "directory_inodes" || d.Columns[0] != "FILES" || d.Columns[1] != "SHARE" {
		t.Fatalf("unexpected table shape: %+v", d)
	}
	paths := rowPaths(d)
	if len(paths) < 4 || paths[0] != filepath.Join(root, "home") {
		t.Fatalf("home must lead the table, got %v", paths)
	}
	for _, want := range []string{"home/u", "home/u/progress"} {
		if !strings.Contains(strings.Join(paths, "\n"), filepath.Join(root, want)) {
			t.Errorf("descent must reach %s, got %v", want, paths)
		}
	}
	// progress: 200 files + the directory itself = 201 of 240 used inodes (84%).
	var progress []string
	for _, r := range d.Rows {
		if r[2] == filepath.Join(root, "home", "u", "progress") {
			progress = r
		}
	}
	if progress == nil || progress[0] != "201" || progress[1] != "84%" {
		t.Errorf("progress row = %v, want 201 files, 84%%", progress)
	}
	if !strings.Contains(d.Note, "progress holds 84% of the used inodes") {
		t.Errorf("note must name the explaining directory: %q", d.Note)
	}
}

// TestInodeConsumersDispatchedForInodeFinding: an inode finding gets the file
// count table, a size finding keeps the size table (does-not-fire).
func TestInodeConsumersDispatchedForInodeFinding(t *testing.T) {
	root := bigTree(t)
	swapInodeStats(t, 240, 1000, true)
	swapRunCmd(t, func(_ context.Context, _ string, args ...string) (string, error) {
		return "4.0K\t" + args[len(args)-1] + "\n", nil
	})
	inode := dispatchLive(context.Background(), models.Insight{Check: "Disk", Message: "inode usage at 100% on " + root}, nil)
	if inode == nil || inode.Type != "directory_inodes" {
		t.Fatalf("inode finding must get the file-count table, got %+v", inode)
	}
	size := dispatchLive(context.Background(), models.Insight{Check: "Disk", Message: "disk usage at 95% on " + root + " (/dev/x)"}, nil)
	if size == nil || size.Type != "directory_sizes" || size.Columns[0] != "SIZE" {
		t.Fatalf("size finding must keep the size table, got %+v", size)
	}
}

// TestInodeConsumersBoundShowsMoreThan: a count that hit the bound is shown as
// "more than N", first, never dropped.
func TestInodeConsumersBoundShowsMoreThan(t *testing.T) {
	root := t.TempDir()
	mkFiles(t, filepath.Join(root, "tiny"), 2)
	mkFiles(t, filepath.Join(root, "huge"), 400)
	swapInodeStats(t, 1000, 2000, true)
	swapInodeBounds(t, 300)
	d, err := InodeConsumers(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Rows) == 0 || !strings.HasPrefix(d.Rows[0][0], "more than ") || d.Rows[0][2] != filepath.Join(root, "huge") {
		t.Fatalf("the directory that hit the bound must lead as 'more than N', got %v", d.Rows)
	}
	if !strings.HasPrefix(d.Rows[0][1], "more than ") {
		t.Errorf("share of a lower bound must say so: %v", d.Rows[0])
	}
	if !strings.Contains(d.Note, "lower bounds") {
		t.Errorf("note must say counts are lower bounds: %q", d.Note)
	}
}

func TestInodeConsumersCountsHardLinkOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("hard links")
	}
	root := t.TempDir()
	dir := filepath.Join(root, "d")
	mkFiles(t, dir, 1)
	if err := os.Link(filepath.Join(dir, "faa"), filepath.Join(dir, "link1")); err != nil {
		t.Skip("hard links unsupported here:", err)
	}
	if err := os.Link(filepath.Join(dir, "faa"), filepath.Join(dir, "link2")); err != nil {
		t.Fatal(err)
	}
	swapInodeStats(t, 10, 100, true)
	d, err := InodeConsumers(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	// d itself + one inode behind three names.
	if d.Rows[0][0] != "2" {
		t.Errorf("three names of one inode must count once: %v", d.Rows[0])
	}
}

// TestInodeConsumersStaysOnTheFilesystem: a mount below the scanned directory is
// not entered (the -x of du).
func TestInodeConsumersStaysOnTheFilesystem(t *testing.T) {
	root := t.TempDir()
	mkFiles(t, filepath.Join(root, "local"), 5)
	mkFiles(t, filepath.Join(root, "mnt", "other"), 500)
	swapInodeStats(t, 100, 1000, true)
	real := identityOf
	swapIdentity(t, func(i fs.FileInfo) (uint64, uint64, uint64, bool) {
		dev, ino, nlink, ok := real(i)
		if ok && i.Name() == "mnt" {
			dev++ // another device
		}
		return dev, ino, nlink, ok
	})
	if _, _, _, ok := real(mustStat(t, root)); !ok {
		t.Skip("no device identity on this platform")
	}
	d, err := InodeConsumers(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range d.Rows {
		if strings.Contains(r[2], "other") {
			t.Errorf("walked into another filesystem: %v", r)
		}
		if r[2] == filepath.Join(root, "mnt") {
			t.Errorf("mountpoint must not be a row of its own content: %v", r)
		}
	}
	if d.Rows[0][2] != filepath.Join(root, "local") {
		t.Errorf("local must lead, got %v", rowPaths(d))
	}
}

func mustStat(t *testing.T, p string) fs.FileInfo {
	t.Helper()
	i, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

// TestInodeConsumersNoFixedInodeCount: btrfs reports 0 inodes; no division, no
// alarm, no table.
func TestInodeConsumersNoFixedInodeCount(t *testing.T) {
	root := bigTree(t)
	swapInodeStats(t, 0, 0, true)
	d, err := InodeConsumers(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Rows) != 0 || !strings.Contains(d.Note, "does not report a fixed inode count") {
		t.Errorf("want an explanatory note and no rows, got %+v", d)
	}
}

func TestInodeConsumersUnknownTotalsStillWork(t *testing.T) {
	root := bigTree(t)
	swapInodeStats(t, 0, 0, false)
	d, err := InodeConsumers(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Rows) == 0 || d.Rows[0][1] != "-" {
		t.Errorf("without inode totals the share is '-', rows still listed: %v", d.Rows)
	}
}

func TestInodeConsumersCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if d, err := InodeConsumers(ctx, bigTree(t)); err == nil || d != nil {
		t.Errorf("a cancelled context must return its error, got %v, %v", d, err)
	}
}

// TestInodeConsumersExpiredDeadline: an expired deadline returns its error and
// does not start a walk.
func TestInodeConsumersExpiredDeadline(t *testing.T) {
	root := bigTree(t)
	swapInodeStats(t, 240, 1000, true)
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	time.Sleep(time.Millisecond)
	if _, err := InodeConsumers(ctx, root); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("expired deadline: got %v", err)
	}
}

func TestInodeConsumersSanitisesNames(t *testing.T) {
	root := t.TempDir()
	evil := "x\x1b[31mred\x07"
	if err := os.MkdirAll(filepath.Join(root, evil), 0o755); err != nil {
		t.Skip("name not allowed here:", err)
	}
	mkFiles(t, filepath.Join(root, evil), 3)
	swapInodeStats(t, 10, 100, true)
	d, err := InodeConsumers(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range d.Rows {
		if strings.ContainsAny(r[2], "\x1b\x07") {
			t.Errorf("control bytes reached the table: %q", r[2])
		}
	}
}

// TestInodeConsumersUnreadableChild: a child the user cannot read is counted and
// worded as permission denied, with the root hint (not root).
func TestInodeConsumersUnreadableChild(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("needs a non-root user and permission bits")
	}
	root := t.TempDir()
	mkFiles(t, filepath.Join(root, "ok"), 3)
	locked := filepath.Join(root, "locked")
	if err := os.MkdirAll(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	swapInodeStats(t, 10, 100, true)
	d, err := InodeConsumers(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(d.Note, "permission denied") || !strings.Contains(d.Note, "run as root") {
		t.Errorf("non-root unreadable child: note = %q", d.Note)
	}
	if d.Rows[0][2] != filepath.Join(root, "ok") && d.Rows[1][2] != filepath.Join(root, "ok") {
		t.Errorf("readable child missing: %v", rowPaths(d))
	}
}

func TestInodeShare(t *testing.T) {
	t.Parallel()
	cases := []struct {
		count   int64
		used    uint64
		partial bool
		want    string
	}{
		{50, 100, false, "50%"}, {1, 1000, false, "<1%"}, {500, 100, false, "100%"}, {5, 0, false, "-"}, {40, 100, true, "more than 40%"},
	}
	for _, c := range cases {
		if got := inodeShare(c.count, c.used, c.partial); got != c.want {
			t.Errorf("inodeShare(%d,%d,%v) = %q, want %q", c.count, c.used, c.partial, got, c.want)
		}
	}
}
