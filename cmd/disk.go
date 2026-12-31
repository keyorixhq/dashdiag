package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/dashdiag/internal/analysis"
	"github.com/keyorixhq/dashdiag/internal/collectors"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/render"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

func init() {
	rootCmd.AddCommand(diskCmd)
	diskCmd.Flags().Bool("deep", false, "deep mode: I/O rate sampling (adds ~2s)")
}

var diskCmd = &cobra.Command{
	Use:   "disk",
	Short: "Disk health — physical drives, SMART, filesystems, ZFS pools",
	RunE:  runDisk,
}

func runDisk(cmd *cobra.Command, _ []string) error {
	deep, _ := cmd.Flags().GetBool("deep")

	ctrCtx := platform.DetectContainerContext()
	col := collectors.NewDiskCollector(ctrCtx)
	if deep {
		col = collectors.NewDiskDeepCollector()
		col.ContainerCtx = ctrCtx
	}
	cols := []runner.Collector{col}
	if collectors.IsLVMPresent() {
		cols = append(cols, collectors.NewLVMCollector())
	}

	return runDiagnostic(cmd, diagnostic{
		label:   "Disk health",
		timeout: 12 * time.Second,
		cols:    cols,
		// Same history dsd health reads, so both judge a filling volume alike.
		prepare: func(r []runner.Result) { attachDiskHistory(r, time.Now()) },
		jsonValue: func(r []runner.Result) (any, error) {
			info := resultData[*models.DiskInfo](r)
			if info == nil {
				return nil, firstErr(r)
			}
			return info, nil
		},
		render: func(r []runner.Result, mode output.OutputMode, elapsed time.Duration) error {
			info := resultData[*models.DiskInfo](r)
			if info == nil {
				return firstErr(r)
			}
			printDiskReport(info, resultData[*models.LVMInfo](r), mode, elapsed, deep, subcommandVerdict(r))
			return nil
		},
	})
}

func printDiskReport(info *models.DiskInfo, lvmInfo *models.LVMInfo, mode output.OutputMode, elapsed time.Duration, _ bool, v render.VerdictInfo) {
	sep := strings.Repeat("─", 56)
	timing := fmt.Sprintf(" in %.1fs", elapsed.Seconds())

	printDiskDrives(info, mode)
	printDiskZFS(info, mode)
	printDiskFilesystems(info, mode)
	printDiskBtrfs(info, mode)
	printDiskIO(info)
	printDiskLVM(lvmInfo, mode)
	printDiskSteamOS(info, mode)

	fmt.Println()
	fmt.Println(sep)
	issues := countDiskIssues(info, lvmInfo)
	switch {
	case issues > 0:
		crit := ""
		if v.Crit > 0 {
			crit = fmt.Sprintf(" (%d critical)", v.Crit)
		}
		fmt.Println(render.StyleWarn.Render(fmt.Sprintf("%s%d disk concern(s) found%s%s", asciiOr("warn", "⚠️  ", mode), issues, crit, timing)))
	case diskHasUnverifiedReads(info, lvmInfo):
		// Reads failed (ZFS/LVM, commonly non-root) — the checks that DID run found
		// nothing, but some couldn't run. Never worded as healthy (the false-OK dsd
		// health avoids with an INFO); say so explicitly instead.
		fmt.Println(render.StyleInfo.Render(fmt.Sprintf("%sDisk: no finding, but some state could not be verified — %s%s", asciiOr("info", "ℹ️  ", mode), diskUnverifiedHint(info, lvmInfo), timing)))
	default:
		fmt.Println(subcommandSummary(v, "Disk", asciiOr("ok", iconOKSp, mode), asciiOr("warn", iconWarnSp, mode), timing))
	}
}

// diskHasUnverifiedReads reports whether any ZFS/LVM read or per-drive SMART read
// failed (so the summary must not claim a clean "healthy" — the reads that failed
// were never checked). Keyed on the same *ReadFailed flags and SMART.Error dsd
// health folds to INFO, so the two agree non-root.
func diskHasUnverifiedReads(info *models.DiskInfo, lvmInfo *models.LVMInfo) bool {
	if info != nil {
		if info.ZFSListReadFailed {
			return true
		}
		for _, p := range info.ZFSPools {
			if p.StatusReadFailed {
				return true
			}
		}
		// SMART.Error is set only for a physical drive where smartctl/nvme-cli
		// was actually attempted and failed (e.g. permission-denied non-root) —
		// countDiskIssues correctly skips it as "couldn't measure" rather than a
		// fault, but nothing else routed that fact here, so the summary fell
		// through to "healthy" even though the primary per-drive signal was
		// never verified. A nil SMART (virtual disk / container — not
		// applicable) must NOT trigger this.
		for _, d := range info.Drives {
			if d.SMART != nil && d.SMART.Error != "" {
				return true
			}
		}
	}
	if lvmInfo != nil && (lvmInfo.VGReadFailed || lvmInfo.PVReadFailed || lvmInfo.LVReadFailed || lvmInfo.RaidReadFailed || lvmInfo.PresenceReadFailed) {
		return true
	}
	return false
}

func printDiskDrives(info *models.DiskInfo, mode output.OutputMode) {
	if len(info.Drives) == 0 {
		return
	}
	fmt.Printf("\nPhysical Drives — %d found\n", len(info.Drives))
	for _, d := range info.Drives {
		// Mounts are mountpoint paths read from /proc/mounts — attacker-
		// influenced on a hostile USB drive or virtualization backend that
		// controls where it gets mounted (cmd-04-02, same class as
		// internal-collectors-24-02's d.Model handling below).
		sanitizedMounts := make([]string, 0, len(d.Mounts))
		for _, m := range d.Mounts {
			sanitizedMounts = append(sanitizedMounts, output.SanitizeControl(m))
		}
		mountStr := strings.Join(sanitizedMounts, "  ")
		sizeStr := diskFmtGB(d.SizeGB)
		modelStr := ""
		if d.Model != "" {
			// Model is drive-reported (sysfs `model` file / smartctl JSON) —
			// a hostile device, USB drive, or virtualization backend can
			// embed control/escape bytes in it (Finding:
			// internal-collectors-24-02).
			modelStr = "  [" + output.SanitizeControl(d.Model) + "]"
		}
		fmt.Printf("  %-12s %-6s %-5s %s%s\n",
			d.Name, sizeStr, string(d.Type), mountStr, modelStr)
		if d.SMART != nil {
			printSMARTLine(d.SMART, mode)
		}
	}
}

func printDiskBtrfs(info *models.DiskInfo, mode output.OutputMode) {
	if len(info.BtrfsVolumes) == 0 {
		return
	}
	fmt.Printf("\nBtrfs volumes (%d)\n", len(info.BtrfsVolumes))
	for _, v := range info.BtrfsVolumes {
		icon := asciiOr("ok", iconOK, mode)
		statusStr := ""
		if v.Status == "degraded" || v.MissingDevs > 0 {
			icon = asciiOr("fail", iconFail, mode)
			statusStr = fmt.Sprintf("  DEGRADED — %d missing device(s)", v.MissingDevs)
		} else if v.Status == "errors" {
			icon = asciiOr("warn", iconWarnSp, mode)
			statusStr = "  device errors detected"
		}
		devStr := fmt.Sprintf("%d device(s)", v.TotalDevices)
		if v.MissingDevs > 0 {
			devStr = fmt.Sprintf("%d/%d device(s)", v.TotalDevices-v.MissingDevs, v.TotalDevices)
		}
		fmt.Printf("  %s  %-30s  %s%s\n", icon, v.MountPoint, devStr, statusStr)
		for _, d := range v.Devices {
			devIcon := "  "
			label := output.SanitizeControl(d.Path)
			if d.Missing {
				devIcon = "  " + asciiOr("fail", iconFail, mode)
				label = "<missing disk>"
			}
			errStr := ""
			if d.ReadErrs+d.WriteErrs+d.CorruptErrs+d.GenErrs+d.FlushErrs > 0 {
				errStr = fmt.Sprintf("  read:%d write:%d corrupt:%d gen:%d flush:%d",
					d.ReadErrs, d.WriteErrs, d.CorruptErrs, d.GenErrs, d.FlushErrs)
			}
			fmt.Printf("    %s  devid %d  %s%s\n", devIcon, d.DevID, label, errStr)
		}
	}
}

func printDiskZFS(info *models.DiskInfo, mode output.OutputMode) {
	if len(info.ZFSPools) == 0 {
		// A live ZFS mount exists but `zpool list` errored (commonly non-root: /dev/zfs
		// needs privilege) → no pools parsed. Surface "could not verify" so the summary
		// can't read green, mirroring dsd health's INFO. Silent otherwise (no ZFS).
		if info.ZFSListReadFailed {
			fmt.Printf("\nZFS Pools\n  %s  pools could not be listed — run as root (zpool needs /dev/zfs)\n",
				asciiOr("info", "ℹ️", mode))
		}
		return
	}
	fmt.Printf("\nZFS Pools (%d)\n", len(info.ZFSPools))
	for _, p := range info.ZFSPools {
		icon := asciiOr("ok", iconOK, mode)
		switch p.State {
		case "DEGRADED", "FAULTED", "OFFLINE":
			icon = asciiOr("fail", iconFail, mode)
		case "ONLINE":
			if p.UsedPct >= analysis.DefaultDiskCritPct {
				icon = asciiOr("fail", iconFail, mode)
			} else if p.UsedPct >= analysis.DefaultDiskWarnPct {
				icon = asciiOr("warn", iconWarnSp, mode)
			}
		}
		errStr := ""
		if p.ReadErrors+p.WriteErrors+p.CksumErrors > 0 {
			errStr = fmt.Sprintf("  %s R:%d W:%d C:%d", asciiOr("warn", iconWarnSp, mode), p.ReadErrors, p.WriteErrors, p.CksumErrors)
		}
		scrubStr := ""
		if p.ScrubAgeDays > 30 {
			// health treats an overdue scrub as INFO, not WARN — show it as a plain
			// note so the row severity matches the verdict.
			scrubStr = fmt.Sprintf("  last scrub %dd ago", p.ScrubAgeDays)
		} else if p.ScrubAgeDays < 0 {
			scrubStr = "  " + asciiOr("warn", iconWarnSp, mode) + " never scrubbed"
		}
		fmt.Printf("  %s  %-20s %s  %.0f%%  %.1fGB%s%s\n",
			icon, output.SanitizeControl(p.Name), p.State, p.UsedPct, p.SizeGB, errStr, scrubStr)
	}
}

func printDiskFilesystems(info *models.DiskInfo, mode output.OutputMode) {
	fmt.Printf("\nFilesystems (%d)\n", len(info.Filesystems))
	for _, fs := range info.Filesystems {
		if fs.TotalGB == 0 {
			continue
		}
		// Inherently read-only image fs (iso9660/squashfs/erofs/cramfs) are 100%-full by
		// design — show the row (transparent) but never a fault icon, matching the
		// verdict (#382). Otherwise the usage/inode thresholds apply.
		imageFS := analysis.IsInherentlyReadOnlyFS(fs.FSType)
		// One verdict per filesystem: the row follows the worse of the space and
		// the inode level, by the same thresholds dsd health scores both with.
		spaceLvl, inodeLvl := "", ""
		if !imageFS {
			spaceLvl, inodeLvl = analysis.DiskFSLevels(fs, info.RoomJudged)
		}
		icon := diskLevelIcon(worseLevel(spaceLvl, inodeLvl), mode)
		roNote := ""
		if fs.ReadOnly {
			roNote = " [ro]"
		}
		fmt.Printf("  %s  %-22s %-6s %.1fG / %.1fG  (%.0f%%)%s\n",
			icon, output.SanitizeControl(fs.Mount), fs.FSType, fs.UsedGB, fs.TotalGB, fs.UsedPct, roNote)
		if inodeLvl != "" {
			fmt.Printf("       %s  inodes at %.0f%% (%s)\n", diskLevelIcon(inodeLvl, mode), fs.InodesUsedPct, inodeLvl)
		}
	}
}

// worseLevel returns the more severe of two "CRIT"/"WARN"/"" levels.
func worseLevel(a, b string) string {
	if a == "CRIT" || b == "CRIT" {
		return "CRIT"
	}
	if a == "WARN" || b == "WARN" {
		return "WARN"
	}
	return ""
}

// diskLevelIcon is the row icon for a "CRIT"/"WARN"/"" level.
func diskLevelIcon(level string, mode output.OutputMode) string {
	switch level {
	case "CRIT":
		return asciiOr("fail", iconFail, mode)
	case "WARN":
		return asciiOr("warn", iconWarnSp, mode)
	}
	return asciiOr("ok", iconOK, mode)
}

func printDiskIO(info *models.DiskInfo) {
	if len(info.IOStats) == 0 {
		return
	}
	fmt.Printf("\nI/O rates (1s sample)\n")
	for _, io := range info.IOStats {
		fmt.Printf("  %-12s  read: %6.1f MB/s  write: %6.1f MB/s\n",
			io.Device, io.ReadMBs, io.WriteMBs)
	}
}

func countDiskIssues(info *models.DiskInfo, lvmInfo *models.LVMInfo) int {
	n := 0
	for _, fs := range info.Filesystems {
		// Inherently read-only image filesystems (iso9660/squashfs/erofs/cramfs) are
		// packed to 100% at build time — normal, not a fault, and no admin action frees
		// space. Skip them, mirroring checkDisk (#382) so `dsd disk` and `dsd health`
		// agree (a full /cdrom or snap squashfs must not concern either).
		if analysis.IsInherentlyReadOnlyFS(fs.FSType) {
			continue
		}
		// Same levels as the row and dsd health: a large volume with room left
		// that dsd health lowers to INFO is not a concern here either.
		space, inodes := analysis.DiskFSLevels(fs, info.RoomJudged)
		if isConcernLevel(space) || isConcernLevel(inodes) {
			n++
		}
	}
	for _, v := range info.BtrfsVolumes {
		if v.Status != "healthy" {
			n++
		}
	}
	for _, p := range info.ZFSPools {
		if p.State != "ONLINE" || p.UsedPct >= analysis.DefaultDiskWarnPct || p.ReadErrors+p.WriteErrors+p.CksumErrors > 0 {
			n++
		}
	}
	for _, d := range info.Drives {
		// A drive whose SMART could not be read (smartctl/nvme-cli absent, permission,
		// EBS/virtual disk) carries Error set and Healthy defaulting to false — that is
		// "couldn't measure", NOT a fault. Counting it raises a false WARN where dsd
		// health correctly reports INFO. Skip it, mirroring printSMARTLine's early
		// return on Error. (Found live on EC2 RHEL/EBS with nvme-cli absent.)
		if d.SMART == nil || d.SMART.Error != "" {
			continue
		}
		// Count wear/media-error drives too, matching the SMART row icon and
		// checkNVMe — a still-"PASSED" drive with media errors or 90%+ wear must
		// not let the summary read "healthy".
		if !d.SMART.Healthy || d.SMART.MediaErrors > 0 || d.SMART.PercentUsed >= 90 {
			n++
		}
	}
	// LVM: degraded RAID. A fully-allocated VG is NOT a concern — it's the normal
	// default-install layout (root+swap take the whole VG); filesystem fill is the
	// real signal, scored elsewhere. Matches dsd health, which emits only INFO for
	// it (§O.1 widened — found live on CentOS Stream 8).
	if lvmInfo != nil {
		for _, r := range lvmInfo.RaidLVs {
			if r.Degraded {
				n++
			}
		}
	}
	n += countSteamOSDiskIssues(info.SteamOS)
	return n
}

// countSteamOSDiskIssues counts SteamOS partition-layout concerns (Spec 19) for
// the disk summary line.
func countSteamOSDiskIssues(d *models.SteamOSDisk) int {
	if d == nil {
		return 0
	}
	n := 0
	if d.ShaderCacheGB > 10 {
		n++
	}
	for _, bm := range d.BindMounts {
		if !bm.OK {
			n++
		}
	}
	return n
}

// printDiskSteamOS renders the SteamOS-only partition layout section (Spec 19).
func printDiskSteamOS(info *models.DiskInfo, mode output.OutputMode) {
	d := info.SteamOS
	if d == nil {
		return
	}
	// btrfs root errors appear in the Btrfs section above; /var + /home in the
	// Filesystems section. This section covers only the SteamOS-specific extras.
	fmt.Printf("\n[SteamOS storage]\n")

	if d.ShaderCacheGB > 0 {
		icon := asciiOr("ok", iconOK, mode)
		if d.ShaderCacheGB > 30 {
			icon = asciiOr("fail", iconFail, mode)
		} else if d.ShaderCacheGB > 10 {
			icon = asciiOr("warn", iconWarnSp, mode)
		}
		fmt.Printf("  %s Shader cache: %.1f GB at ~/.steam/steam/shadercache/\n", icon, d.ShaderCacheGB)
	}

	for _, bm := range d.BindMounts {
		// Path/Target are mountpoint paths read from the filesystem —
		// untrusted per this review's threat model (cmd-04-02).
		path := output.SanitizeControl(bm.Path)
		target := output.SanitizeControl(bm.Target)
		if bm.OK {
			fmt.Printf("  %s Bind mount %s → %s — intact\n", asciiOr("ok", iconOK, mode), path, target)
		} else {
			fmt.Printf("  %s Bind mount %s → %s — broken\n", asciiOr("warn", iconWarnSp, mode), path, target)
		}
	}
}

// printSMARTLine renders a compact SMART summary line indented under the drive.
func printSMARTLine(s *models.SMARTInfo, mode output.OutputMode) {
	if s.Error != "" {
		// s.Error is built from smartctl's JSON open_error field / OpenError —
		// drive-reported text (Finding: internal-collectors-24-02).
		fmt.Printf("             SMART: %s\n", output.SanitizeControl(s.Error))
		return
	}
	// A virtual/cloud volume (e.g. AWS EBS) answers the SMART health query with
	// PASSED but passes through no real telemetry — don't render it as a confident
	// "PASSED". Mirrors `dsd health`, which already flags this (NVMeNoRealData).
	if s.NoRealTelemetry() {
		fmt.Printf("             %s SMART: no real telemetry — virtual/cloud volume (e.g. AWS EBS); on-device health not measurable\n",
			asciiOr("info", "ℹ️ ", mode))
		return
	}
	icon := asciiOr("ok", iconOK, mode)
	if !s.Healthy {
		icon = asciiOr("fail", iconFail, mode)
	} else if s.PercentUsed >= 90 {
		icon = asciiOr("warn", iconWarnSp, mode)
	} else if s.MediaErrors > 0 {
		icon = asciiOr("warn", iconWarnSp, mode)
	}
	health := "PASSED"
	if !s.Healthy {
		health = "FAILED"
	}
	details := ""
	if s.PercentUsed > 0 || s.AvailableSpare > 0 {
		details = fmt.Sprintf("  wear:%d%%  spare:%d%%", s.PercentUsed, s.AvailableSpare)
	}
	tempStr := ""
	if s.Temperature > 0 {
		tempStr = fmt.Sprintf("  temp:%d°C", s.Temperature)
	}
	errStr := ""
	if s.MediaErrors > 0 {
		errStr = fmt.Sprintf("  errors:%d", s.MediaErrors)
	}
	fmt.Printf("             %s SMART: %s%s%s%s\n", icon, health, details, tempStr, errStr)
	if s.PowerOnHours > 0 {
		days := s.PowerOnHours / 24
		fmt.Printf("               power-on: %dh (%d days)  shutdowns: %d  cycles: %d\n",
			s.PowerOnHours, days, s.UnsafeShutdowns, s.PowerCycles)
	}
}

// diskFmtGB formats a float64 GB value into a compact string.
func diskFmtGB(gb float64) string {
	if gb >= 1000 {
		return fmt.Sprintf("%.0fTB", gb/1000)
	}
	return fmt.Sprintf("%.0fGB", gb)
}

// outputJSON writes v as indented JSON to w.
func outputJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return encodeOrFail(enc, v)
}

func printDiskLVM(lvm *models.LVMInfo, mode output.OutputMode) {
	if lvm == nil {
		return
	}
	if lvm.PresenceReadFailed {
		// The outer presence gate itself (`lvs --version`) couldn't confirm lvm2 is
		// absent — nothing below was ever queried. Must not fall through to the
		// silent "no LVM" return below.
		fmt.Printf("\nLVM\n  %s  could not confirm whether LVM is installed — `lvs --version` failed unexpectedly\n",
			asciiOr("info", "ℹ️", mode))
		return
	}
	if len(lvm.VGs) == 0 && len(lvm.ThinPools) == 0 && len(lvm.Snapshots) == 0 && len(lvm.RaidLVs) == 0 {
		// vgs/pvs/lvs errored (commonly non-root: LVM metadata locks) → nothing parsed.
		// Surface "could not verify" so the summary can't read green (mirrors dsd
		// health's INFO). Silent when there's genuinely no LVM (no error).
		if lvm.VGReadFailed || lvm.PVReadFailed || lvm.LVReadFailed || lvm.RaidReadFailed {
			fmt.Printf("\nLVM\n  %s  LVM state could not be read — run as root (vgs/pvs/lvs need metadata access)\n",
				asciiOr("info", "ℹ️", mode))
		}
		return
	}

	fmt.Printf("\nLVM (%d VG(s))\n", len(lvm.VGs))

	// Volume groups
	for _, vg := range lvm.VGs {
		icon := asciiOr("ok", iconOK, mode)
		note := ""
		// A fully-allocated VG is the normal default-install layout (root+swap take
		// the whole VG), NOT a near-full disk — so it stays OK here, matching dsd
		// health, which emits only an INFO note for it. Real pressure is the
		// filesystem fill, scored elsewhere. Thin-pool-backed VGs are allocation-by-
		// design too; their data%/meta% rows carry the verdict (§O.1 widened — found
		// live on CentOS Stream 8 where VG `cs` was 100% allocated, root FS at 38%).
		if analysis.VGBacksThinPool(lvm.ThinPools, vg.Name) {
			note = "  (thin-pool backed — allocation by design)"
		} else if analysis.LVMVGFullLevel(vg.FreePct) != "" {
			note = "  (fully allocated — normal; see filesystem usage)"
		}
		fmt.Printf("  %s  %-20s %.1fGB total  %.1fGB free  (%.0f%%)%s\n",
			icon, output.SanitizeControl(vg.Name), vg.SizeGB, vg.FreeGB, vg.FreePct, note)
		if vg.MissingPVs > 0 {
			fmt.Printf("       %s %d missing PV(s) — data at risk\n", asciiOr("fail", iconFail, mode), vg.MissingPVs)
		}
	}

	// Thin pools
	if len(lvm.ThinPools) > 0 {
		fmt.Printf("\n  Thin pools (%d):\n", len(lvm.ThinPools))
		for _, p := range lvm.ThinPools {
			dIcon := asciiOr("ok", iconOK, mode)
			switch analysis.LVMThinPoolLevel(p.DataPct) {
			case "CRIT":
				dIcon = asciiOr("fail", iconFail, mode)
			case "WARN":
				dIcon = asciiOr("warn", iconWarnSp, mode)
			}
			fmt.Printf("  %s  %-20s Data: %.0f%%  Meta: %.0f%%\n",
				dIcon, fmt.Sprintf("%s/%s", output.SanitizeControl(p.VG), output.SanitizeControl(p.Name)), p.DataPct, p.MetaPct)
		}
	}

	// Snapshots
	if len(lvm.Snapshots) > 0 {
		fmt.Printf("\n  Snapshots (%d):\n", len(lvm.Snapshots))
		for _, s := range lvm.Snapshots {
			sIcon := asciiOr("ok", iconOK, mode)
			switch analysis.LVMSnapshotLevel(s.DataPct) {
			case "CRIT":
				sIcon = asciiOr("fail", iconFail, mode)
			case "WARN":
				sIcon = asciiOr("warn", iconWarnSp, mode)
			}
			fmt.Printf("  %s  %-20s → %-20s  Snap%%: %.0f%%\n",
				sIcon, fmt.Sprintf("%s/%s", output.SanitizeControl(s.VG), output.SanitizeControl(s.Name)), output.SanitizeControl(s.Origin), s.DataPct)
		}
	}

	// RAID/mirror LVs
	if len(lvm.RaidLVs) > 0 {
		fmt.Printf("\n  RAID/mirror LVs (%d):\n", len(lvm.RaidLVs))
		for _, r := range lvm.RaidLVs {
			rIcon := asciiOr("ok", iconOK, mode)
			status := fmt.Sprintf("sync: %.0f%%", r.SyncPct)
			if r.Degraded {
				rIcon = asciiOr("fail", iconFail, mode)
				status = "DEGRADED"
			} else if r.Resyncing {
				rIcon = asciiOr("warn", iconWarnSp, mode)
				status = fmt.Sprintf("resyncing %.0f%%", r.SyncPct)
			} else if r.SyncPct >= 100 {
				status = "in sync"
			}
			fmt.Printf("  %s  %-20s  %s  %s\n",
				rIcon, fmt.Sprintf("%s/%s", output.SanitizeControl(r.VG), output.SanitizeControl(r.Name)), r.Type, status)
		}
	}
}

// diskUnverifiedHint says what would let the unverified reads run. When the only
// gap is a missing smartctl, "run as root" is wrong advice (root does not install
// it), so name the package instead.
func diskUnverifiedHint(info *models.DiskInfo, lvmInfo *models.LVMInfo) string {
	missing := false
	for _, d := range info.Drives {
		if d.SMART == nil || d.SMART.Error == "" {
			continue
		}
		if !strings.Contains(d.SMART.Error, "not installed") {
			return "run as root"
		}
		missing = true
	}
	zfsFailed := info.ZFSListReadFailed
	for _, p := range info.ZFSPools {
		zfsFailed = zfsFailed || p.StatusReadFailed
	}
	lvmFailed := lvmInfo != nil && (lvmInfo.VGReadFailed || lvmInfo.PVReadFailed || lvmInfo.LVReadFailed || lvmInfo.RaidReadFailed || lvmInfo.PresenceReadFailed)
	if missing && !zfsFailed && !lvmFailed {
		return "install smartmontools (smartctl) to read drive health"
	}
	return "run as root"
}

// isConcernLevel reports whether a disk row level counts as a concern.
func isConcernLevel(l string) bool { return l == "WARN" || l == "CRIT" }
