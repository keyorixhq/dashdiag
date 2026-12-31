package cmd

import (
	"encoding/json"
	"math"
	"time"

	"github.com/keyorixhq/dashdiag/internal/baseline"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

// diskPrevMaxResize: a filesystem whose size changed by more than this fraction
// since the previous run was resized, so its used percentage cannot be compared.
const diskPrevMaxResize = 0.01

// attachDiskHistory gives each filesystem in results the measurement the
// previous `dsd health` on this host saved (FilesystemInfo.Prev), so the disk
// check can tell a full volume that is filling from one that is not.
//
// Only live `dsd health` and `dsd disk` call it, before the analysis (and before
// `dsd health` saves this run). Replay, share, capture and watch do not, so a
// bundle is never compared with this machine's history. No previous snapshot,
// an unreadable one, another host's, one from the future, or a filesystem that
// moved to another device or was resized leaves Prev nil: the disk check then
// judges without growth, and growth can only keep a level, never lower one.
func attachDiskHistory(results []runner.Result, now time.Time) {
	info := resultData[*models.DiskInfo](results)
	if info == nil || len(info.Filesystems) == 0 {
		return
	}
	prevSnap, err := loadPrevBaseline()
	if err != nil || prevSnap == nil || prevSnap.Hostname != platform.Hostname() {
		return
	}
	age := now.Sub(prevSnap.Timestamp)
	prev := savedDisk(prevSnap)
	if age <= 0 || prev == nil {
		return
	}
	byMount := make(map[string]models.FilesystemInfo, len(prev.Filesystems))
	for _, fs := range prev.Filesystems {
		byMount[fs.Mount] = fs
	}
	for i := range info.Filesystems {
		fs := &info.Filesystems[i]
		p, ok := byMount[fs.Mount]
		if !ok || p.Device != fs.Device || fs.TotalGB <= 0 || math.Abs(p.TotalGB-fs.TotalGB) > diskPrevMaxResize*fs.TotalGB {
			continue
		}
		fs.Prev = &models.FSPrevSample{UsedPct: p.UsedPct, InodesUsedPct: p.InodesUsedPct, Age: age}
	}
}

// savedDisk decodes the Disk check of a saved snapshot (see savedProcesses).
func savedDisk(s *baseline.Snapshot) *models.DiskInfo {
	for _, c := range s.Checks {
		if c.Name != "Disk" || c.Raw == nil {
			continue
		}
		data, err := json.Marshal(c.Raw)
		if err != nil {
			return nil
		}
		var d models.DiskInfo
		if err := json.Unmarshal(data, &d); err != nil {
			return nil
		}
		return &d
	}
	return nil
}
