package analysis

import (
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// bigFS is a 10 TB data volume at usedPct, with a fixed inode table.
func bigFS(mount string, usedPct float64) models.FilesystemInfo {
	return models.FilesystemInfo{
		Mount: mount, Device: "/dev/sdb1", FSType: "xfs",
		TotalGB: 10000, UsedGB: 10000 * usedPct / 100, FreeGB: 10000 * (100 - usedPct) / 100, UsedPct: usedPct,
		InodesTotal: 100_000_000, InodesFree: 90_000_000, InodesUsedPct: 10,
	}
}

// spaceInsight runs checkDisk on one filesystem and returns its space finding.
func spaceInsight(t *testing.T, fs models.FilesystemInfo, judged bool, th Thresholds) models.Insight {
	t.Helper()
	for _, ins := range checkDisk(models.DiskInfo{Filesystems: []models.FilesystemInfo{fs}, RoomJudged: judged}, th) {
		if ins.Check == "Disk" && strings.HasPrefix(ins.Message, "disk usage") {
			return ins
		}
	}
	t.Fatalf("no disk usage finding for %+v", fs)
	return models.Insight{}
}

func TestDiskRoomLowersLargeVolumeWithRoom(t *testing.T) {
	got := spaceInsight(t, bigFS("/data", 90), true, defaultThresh)
	if got.Level != "WARN" || got.UseLevel != "CRIT" || !got.ShowConsumers {
		t.Fatalf("10 TB at 90%% with 1 TB free: want WARN (use CRIT, consumers), got %s use=%q show=%v", got.Level, got.UseLevel, got.ShowConsumers)
	}
	for _, want := range []string{"1000 GB available of 10000 GB", "no earlier run"} {
		if !strings.Contains(got.Message, want) {
			t.Errorf("message %q lacks %q", got.Message, want)
		}
	}
	if got := spaceInsight(t, bigFS("/data", 85), true, defaultThresh); got.Level != "INFO" {
		t.Errorf("10 TB at 85%%: want INFO, got %s", got.Level)
	}
}

// Every case here keeps today's level: no evidence, a strict mount, a small
// filesystem, little room in absolute or relative terms, a policy threshold,
// or a volume that fills within a day.
func TestDiskRoomKeepsStrictLevel(t *testing.T) {
	small := bigFS("/data", 90)
	small.TotalGB = 500
	full := bigFS("/data", 96)
	policy := defaultThresh
	policy.DiskSetByPolicy = true
	filling := bigFS("/data", 90)
	filling.Prev = &models.FSPrevSample{UsedPct: 85, Age: time.Hour}
	cases := []struct {
		name   string
		fs     models.FilesystemInfo
		judged bool
		th     Thresholds
	}{
		{"not judged (macOS, older dsd)", bigFS("/data", 90), false, defaultThresh},
		{"root", bigFS("/", 90), true, defaultThresh},
		{"boot", bigFS("/boot", 90), true, defaultThresh},
		{"boot efi", bigFS("/boot/efi", 90), true, defaultThresh},
		{"small filesystem", small, true, defaultThresh},
		{"under 5% available", full, true, defaultThresh},
		{"policy threshold", bigFS("/data", 90), true, policy},
		{"fills within 24h", filling, true, defaultThresh},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := spaceInsight(t, c.fs, c.judged, c.th)
			if got.Level != "CRIT" || got.UseLevel != "" || strings.Contains(got.Message, "room left") {
				t.Errorf("want strict CRIT, got %s use=%q msg=%q", got.Level, got.UseLevel, got.Message)
			}
		})
	}
}

func TestDiskRoomGrowth(t *testing.T) {
	slow := bigFS("/data", 90)
	slow.Prev = &models.FSPrevSample{UsedPct: 89.9, Age: 24 * time.Hour}
	got := spaceInsight(t, slow, true, defaultThresh)
	if got.Level != "WARN" || !strings.Contains(got.Message, "grew 0.1 points in 24 h, full in about 100 days") {
		t.Errorf("slow growth: want WARN with the rate, got %s %q", got.Level, got.Message)
	}
	flat := bigFS("/data", 90)
	flat.Prev = &models.FSPrevSample{UsedPct: 91, Age: 3 * time.Hour}
	if got := spaceInsight(t, flat, true, defaultThresh); got.Level != "WARN" || !strings.Contains(got.Message, "not growing since the run 3 h ago") {
		t.Errorf("shrinking: want WARN not growing, got %s %q", got.Level, got.Message)
	}
	// A near-zero rate must not overflow into a negative time to full.
	tiny := bigFS("/data", 90)
	tiny.Prev = &models.FSPrevSample{UsedPct: 90 - 1e-12, Age: time.Hour}
	if got := spaceInsight(t, tiny, true, defaultThresh); got.Level != "WARN" {
		t.Errorf("tiny growth: want WARN, got %s %q", got.Level, got.Message)
	}
}

// Writers are named, comm and pid only and sanitized, and never change the level.
func TestDiskRoomNamesWritersWithoutChangingLevel(t *testing.T) {
	fs := bigFS("/data", 90)
	fs.BusyProcesses = []models.FSBusyProcess{
		{PID: 7, Command: "postgres", Write: true},
		{PID: 8, Command: "reader", Write: false},
		{PID: 9, Command: "x\x1b[31m$(rm)", Write: true},
	}
	got := spaceInsight(t, fs, true, defaultThresh)
	if got.Level != "WARN" {
		t.Fatalf("writers changed the level: %s", got.Level)
	}
	if !strings.Contains(got.Message, "open for writing: postgres (pid 7), x??31m??rm? (pid 9)") || strings.Contains(got.Message, "reader") {
		t.Errorf("writers wrong in %q", got.Message)
	}
	for _, bad := range []string{"\x1b", "$"} {
		if strings.Contains(got.Message, bad) {
			t.Errorf("message %q contains %q", got.Message, bad)
		}
	}
}

func TestDiskRoomInodes(t *testing.T) {
	inodeIns := func(fs models.FilesystemInfo) models.Insight {
		t.Helper()
		for _, ins := range checkDisk(models.DiskInfo{Filesystems: []models.FilesystemInfo{fs}, RoomJudged: true}, defaultThresh) {
			if strings.HasPrefix(ins.Message, "inode usage") {
				return ins
			}
		}
		t.Fatalf("no inode finding for %+v", fs)
		return models.Insight{}
	}
	fs := bigFS("/data", 10)
	fs.InodesUsedPct, fs.InodesFree = 92, 8_000_000
	if got := inodeIns(fs); got.Level != "WARN" || got.UseLevel != "CRIT" || !strings.Contains(got.Message, "8.0 million inodes free of 100.0 million") {
		t.Errorf("8M free inodes: want WARN, got %s %q", got.Level, got.Message)
	}
	few := fs
	few.InodesTotal, few.InodesFree = 10_000_000, 800_000
	unknown := fs
	unknown.InodesTotal, unknown.InodesFree = 0, 0
	filling := fs
	filling.Prev = &models.FSPrevSample{InodesUsedPct: 80, Age: time.Hour}
	for name, f := range map[string]models.FilesystemInfo{"under a million free": few, "counts unknown": unknown, "filling": filling} {
		if got := inodeIns(f); got.Level != "CRIT" {
			t.Errorf("%s: want strict CRIT, got %s %q", name, got.Level, got.Message)
		}
	}
}

// dsd disk rates each row by DiskFSLevels; it must match dsd health.
func TestDiskFSLevelsMatchesCheckDisk(t *testing.T) {
	for _, fs := range []models.FilesystemInfo{bigFS("/data", 90), bigFS("/data", 85), bigFS("/", 90), bigFS("/data", 50)} {
		for _, judged := range []bool{true, false} {
			space, _ := DiskFSLevels(fs, judged)
			want := ""
			for _, ins := range checkDisk(models.DiskInfo{Filesystems: []models.FilesystemInfo{fs}, RoomJudged: judged}, defaultThresh) {
				if strings.HasPrefix(ins.Message, "disk usage") {
					want = ins.Level
				}
			}
			if space != want {
				t.Errorf("%s at %.0f%% judged=%v: dsd disk %q, dsd health %q", fs.Mount, fs.UsedPct, judged, space, want)
			}
		}
	}
}

// The correlation that needs a full disk sees a lowered finding at its use level.
func TestDiskRoomCorrelationStillFires(t *testing.T) {
	disk := spaceInsight(t, bigFS("/data", 90), true, defaultThresh)
	fires := Correlate([]models.Insight{disk, ins("CRIT", "Systemd", "unit nginx.service has failed")})
	if c := corrByName(fires, "Disk-Full Service Failure"); c == nil {
		t.Fatalf("Disk-Full Service Failure went silent with a lowered disk finding: %+v", fires)
	}
}
