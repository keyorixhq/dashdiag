package analysis

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// Free space judged in absolute terms (DD-NOISE-RESOURCE-1). The percentage
// thresholds (80/90) were chosen for ordinary disks: 10% of a 50 GB root is
// 5 GB, a day of logs. 10% of a 10 TB data volume is 1 TB. A large filesystem
// that still has a lot of room, and is not filling fast, is lowered one step;
// everything else keeps the percentage level.
//
// A level is only ever lowered, never raised, and never because of who writes:
// the writers are named, they do not change the level.
const (
	// diskRoomMinTotalGB: only filesystems of at least 1 TB (decimal, as TotalGB)
	// qualify. Smaller ones keep the strict percentage, as the brief requires.
	diskRoomMinTotalGB = 1000
	// diskRoomMinFreeGB: at least 100 GB available to unprivileged writers. The
	// smallest qualifying filesystem (1 TB) at the default CRIT (90%) has exactly
	// this much, so a lowered CRIT always leaves at least 100 GB.
	diskRoomMinFreeGB = 100
	// diskRoomMinFreePct: under 5% available is never lowered, whatever the size.
	// Source: node-exporter mixin, NodeFilesystemAlmostOutOfSpace and
	// NodeFilesystemAlmostOutOfFiles warn under 5% available
	// (prometheus/node_exporter docs/node-mixin/alerts/alerts.libsonnet).
	diskRoomMinFreePct = 5
	// diskRoomFillHorizon: a filesystem that would fill within 24 hours at the
	// rate measured since the previous run keeps the strict level. Source: the
	// same mixin's NodeFilesystemSpaceFillingUp / FilesFillingUp warning
	// (predict_linear over 24h).
	diskRoomFillHorizon = 24 * time.Hour
	// diskRoomMinFreeInodes: at least one million free inodes, room for one more
	// complete system tree. Measured 2026-12-31: the root of a Debian 13 lab VM
	// with Docker and a Go toolchain uses 1.06 million inodes (df -i /).
	diskRoomMinFreeInodes = 1_000_000
	// diskWritersMax caps how many writers a message names.
	diskWritersMax = 3
)

// diskRoomLevel lowers the percentage level l of one filesystem (space when
// inode is false, inodes when true) by one step when the room left is large in
// absolute terms and not filling fast. It returns the level and the note that
// explains a lowering ("" when the level stays; the caller keeps l as the
// level the correlation rules use).
func diskRoomLevel(fs models.FilesystemInfo, l string, inode, judged bool, thresh Thresholds) (level, note string) {
	if l == "" || !judged || thresh.DiskSetByPolicy || diskStrictMount(fs.Mount) || fs.TotalGB < diskRoomMinTotalGB {
		return l, ""
	}
	var free string
	used, prevUsed := fs.UsedPct, -1.0
	if fs.Prev != nil {
		prevUsed = fs.Prev.UsedPct
	}
	if inode {
		if fs.InodesTotal == 0 || fs.InodesFree < diskRoomMinFreeInodes {
			return l, ""
		}
		used = fs.InodesUsedPct
		if fs.Prev != nil {
			prevUsed = fs.Prev.InodesUsedPct
		}
		free = fmt.Sprintf("%.1f million inodes free of %.1f million", float64(fs.InodesFree)/1e6, float64(fs.InodesTotal)/1e6)
	} else {
		avail := fs.TotalGB * (100 - fs.UsedPct) / 100
		if avail < diskRoomMinFreeGB {
			return l, ""
		}
		free = fmt.Sprintf("%.0f GB available of %.0f GB", avail, fs.TotalGB)
	}
	if 100-used < diskRoomMinFreePct {
		return l, ""
	}
	trend := "no earlier run to measure growth"
	if prevUsed >= 0 && fs.Prev.Age > 0 {
		grew := used - prevUsed
		if grew > 0 {
			hours := (100 - used) / grew * fs.Prev.Age.Hours()
			if hours < diskRoomFillHorizon.Hours() {
				return l, ""
			}
			full := time.Duration(math.Min(hours, 1e5) * float64(time.Hour))
			trend = fmt.Sprintf("grew %.1f points in %s, full in about %s at that rate", grew, roundAge(fs.Prev.Age), roundAge(full))
		} else {
			trend = fmt.Sprintf("not growing since the run %s ago", roundAge(fs.Prev.Age))
		}
	}
	note = fmt.Sprintf("%s, %s: room left, not an emergency", free, trend)
	if w := diskWriters(fs); w != "" {
		note += "; open for writing: " + w
	}
	return lowerOne(l), note
}

// diskStrictMount reports the mounts that always keep the percentage level: /
// (a full root stops the system) and /boot (kernel updates fail).
func diskStrictMount(m string) bool {
	return m == "/" || m == "/boot" || strings.HasPrefix(m, "/boot/")
}

// diskWriters names up to diskWritersMax processes holding files open for
// writing on fs (comm and pid only, sanitized). The collector records them for
// near-full mounts; empty when none were seen.
func diskWriters(fs models.FilesystemInfo) string {
	var names []string
	for _, p := range fs.BusyProcesses {
		if !p.Write {
			continue
		}
		if len(names) == diskWritersMax {
			break
		}
		names = append(names, fmt.Sprintf("%s (pid %d)", safeProcName(p.Command), p.PID))
	}
	return strings.Join(names, ", ")
}

// roundAge renders d as minutes, hours or days.
func roundAge(d time.Duration) string {
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%.0f min", math.Max(1, d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%.0f h", d.Hours())
	default:
		return fmt.Sprintf("%.0f days", d.Hours()/24)
	}
}

// DiskFSLevels is the space and inode level dsd health gives fs ("CRIT", "WARN",
// "INFO" or ""), by the default thresholds, so dsd disk shows the same level.
func DiskFSLevels(fs models.FilesystemInfo, judged bool) (space, inodes string) {
	th := Thresholds{DiskWarnPct: DefaultDiskWarnPct, DiskCritPct: DefaultDiskCritPct}
	space, _ = diskRoomLevel(fs, levelPct(fs.UsedPct, th.DiskWarnPct, th.DiskCritPct), false, judged, th)
	inodes, _ = diskRoomLevel(fs, levelPct(fs.InodesUsedPct, th.DiskWarnPct, th.DiskCritPct), true, judged, th)
	return space, inodes
}
