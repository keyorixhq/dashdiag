package analysis

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

func inodeInsight(t *testing.T, fs models.FilesystemInfo) *models.Insight {
	t.Helper()
	got := checkDisk(models.DiskInfo{Filesystems: []models.FilesystemInfo{fs}}, defaultThresh)
	for i := range got {
		if strings.HasPrefix(got[i].Message, "inode usage") {
			return &got[i]
		}
	}
	return nil
}

func joinHints(ins *models.Insight) string { return strings.Join(ins.Hints, "\n") }

func TestInodeCritHintsExplainSymptomConsumersAndFSLimits(t *testing.T) {
	t.Parallel()
	ext4 := inodeInsight(t, models.FilesystemInfo{Mount: "/", Device: "/dev/sda1", FSType: "ext4", TotalGB: 100, UsedPct: 10, InodesUsedPct: 100})
	if ext4 == nil || ext4.Level != "CRIT" {
		t.Fatalf("want an inode CRIT, got %+v", ext4)
	}
	h := joinHints(ext4)
	for _, want := range []string{"No space left on device", "inodes ran out", "df -i", "find / -xdev", "cannot get more inodes", "recreating"} {
		if !strings.Contains(h, want) {
			t.Errorf("ext4 CRIT hints lack %q:\n%s", want, h)
		}
	}
	xfs := inodeInsight(t, models.FilesystemInfo{Mount: "/", Device: "/dev/sda1", FSType: "xfs", TotalGB: 100, UsedPct: 10, InodesUsedPct: 100})
	hx := joinHints(xfs)
	if !strings.Contains(hx, "allocate inodes dynamically") || strings.Contains(hx, "cannot get more inodes") {
		t.Errorf("xfs hints must describe dynamic allocation, not the ext4 limit:\n%s", hx)
	}
}

// TestInodeWarnKeepsShortHints: the symptom/ext4 notes are for a CRIT only.
func TestInodeWarnKeepsShortHints(t *testing.T) {
	t.Parallel()
	w := inodeInsight(t, models.FilesystemInfo{Mount: "/", Device: "/dev/sda1", FSType: "ext4", TotalGB: 100, UsedPct: 10, InodesUsedPct: 85})
	if w == nil || w.Level != "WARN" {
		t.Fatalf("want an inode WARN, got %+v", w)
	}
	if strings.Contains(joinHints(w), "cannot get more inodes") {
		t.Errorf("WARN hints must stay short:\n%s", joinHints(w))
	}
}

// TestNoInodeFindingWithoutInodeCount: a filesystem that reports no inode count
// (btrfs: 0 total) has InodesUsedPct 0 and must not alarm.
func TestNoInodeFindingWithoutInodeCount(t *testing.T) {
	t.Parallel()
	if ins := inodeInsight(t, models.FilesystemInfo{Mount: "/", Device: "/dev/sda1", FSType: "btrfs", TotalGB: 100, UsedPct: 10}); ins != nil {
		t.Errorf("btrfs with no inode count raised %+v", ins)
	}
}

func TestDiskPctLevel(t *testing.T) {
	t.Parallel()
	for pct, want := range map[float64]string{0: "", 79.9: "", 80: "WARN", 89.9: "WARN", 90: "CRIT", 100: "CRIT"} {
		if got := DiskPctLevel(pct); got != want {
			t.Errorf("DiskPctLevel(%v) = %q, want %q", pct, got, want)
		}
	}
}
