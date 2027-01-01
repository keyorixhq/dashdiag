package cmd

import (
	"os"
	"testing"
	"time"

	"github.com/keyorixhq/dashdiag/internal/baseline"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

func historyDisk(dev string, totalGB, usedPct float64) *models.DiskInfo {
	return &models.DiskInfo{Filesystems: []models.FilesystemInfo{
		{Mount: "/data", Device: dev, FSType: "xfs", TotalGB: totalGB, UsedPct: usedPct, InodesUsedPct: 40},
	}}
}

func TestAttachDiskHistoryFromSavedBaseline(t *testing.T) {
	t0 := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	now := t0.Add(6 * time.Hour)
	prev := func(host string, raw any) *baseline.Snapshot {
		return &baseline.Snapshot{Hostname: host, Timestamp: t0,
			Checks: []baseline.CheckResult{{Name: "Disk", Status: "WARN", Raw: raw}}}
	}
	attach := func() *models.FilesystemInfo {
		cur := historyDisk("/dev/sdb1", 10000, 90)
		attachDiskHistory([]runner.Result{{Name: "Disk", Data: cur}}, now)
		return &cur.Filesystems[0]
	}

	t.Run("same filesystem", func(t *testing.T) {
		usePrevBaseline(t, prev(platform.Hostname(), historyDisk("/dev/sdb1", 10000.5, 88)))
		got := attach().Prev
		if got == nil || got.UsedPct != 88 || got.InodesUsedPct != 40 || got.Age != 6*time.Hour {
			t.Fatalf("Prev = %+v, want used 88, inodes 40, age 6h", got)
		}
	})
	noHistory := map[string]func(t *testing.T){
		"no previous snapshot": func(t *testing.T) {
			old := loadPrevBaseline
			loadPrevBaseline = func() (*baseline.Snapshot, error) { return nil, os.ErrNotExist }
			t.Cleanup(func() { loadPrevBaseline = old })
		},
		"another host": func(t *testing.T) {
			usePrevBaseline(t, prev("not-"+platform.Hostname(), historyDisk("/dev/sdb1", 10000, 88)))
		},
		"another device on the mount": func(t *testing.T) {
			usePrevBaseline(t, prev(platform.Hostname(), historyDisk("/dev/sdc1", 10000, 88)))
		},
		"resized filesystem": func(t *testing.T) {
			usePrevBaseline(t, prev(platform.Hostname(), historyDisk("/dev/sdb1", 8000, 88)))
		},
		"snapshot newer than this run": func(t *testing.T) {
			s := prev(platform.Hostname(), historyDisk("/dev/sdb1", 10000, 88))
			s.Timestamp = now.Add(time.Minute)
			usePrevBaseline(t, s)
		},
		"snapshot without a Disk check": func(t *testing.T) {
			usePrevBaseline(t, &baseline.Snapshot{Hostname: platform.Hostname(), Timestamp: t0})
		},
	}
	for name, setup := range noHistory {
		t.Run(name, func(t *testing.T) {
			setup(t)
			if got := attach().Prev; got != nil {
				t.Errorf("Prev = %+v, want nil", got)
			}
		})
	}
}
