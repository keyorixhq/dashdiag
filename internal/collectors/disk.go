package collectors

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"
	"time"

	gopsutildisk "github.com/shirou/gopsutil/v4/disk"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/platform"
)

var skipFSTypes = map[string]bool{
	"tmpfs": true, "devtmpfs": true, "overlay": true, "squashfs": true,
	"proc": true, "sysfs": true, "cgroup": true, "cgroup2": true,
	"devpts": true, "pstore": true, "securityfs": true, "debugfs": true,
	"hugetlbfs": true, "mqueue": true, "fusectl": true,
	"devfs": true, "efivarfs": true, "bpf": true, "tracefs": true,
}

type mountEntry struct {
	device, mountPoint, fsType string
	readOnly                   bool
}

type DiskCollector struct {
	mountsPath   string
	Deep         bool
	ContainerCtx platform.ContainerContext
}

func NewDiskCollector(ctx platform.ContainerContext) *DiskCollector {
	return &DiskCollector{mountsPath: "/proc/mounts", ContainerCtx: ctx}
}

func NewDiskDeepCollector() *DiskCollector {
	return &DiskCollector{mountsPath: "/proc/mounts", Deep: true}
}

func (c *DiskCollector) Name() string { return "Disk" }
func (c *DiskCollector) Timeout() time.Duration {
	if c.Deep {
		return 12 * time.Second // extra time for smartctl + I/O sample
	}
	return 5 * time.Second
}

func readMounts(r io.Reader) ([]mountEntry, error) {
	var entries []mountEntry
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			continue
		}
		ro := len(fields) >= 4 && strings.Contains(","+fields[3]+",", ",ro,")
		entries = append(entries, mountEntry{
			device:     fields[0],
			mountPoint: fields[1],
			fsType:     fields[2],
			readOnly:   ro,
		})
	}
	return entries, scanner.Err()
}

// statfsTimeout bounds a single Statfs call. A stale NFS/CIFS/FUSE mount makes
// Statfs block forever in uninterruptible D-state; without this bound one such
// mount would hang the whole DiskCollector (and thus all of dsd health) — the
// exact scenario this tool is run in. Mirrors the non-blocking pattern in
// nfs_linux.go.
const statfsTimeout = 2 * time.Second

func statfsToFS(e mountEntry) (models.FilesystemInfo, error) {
	type result struct {
		fs  models.FilesystemInfo
		err error
	}
	// NFL1 in-flight guard: the goroutine below runs statFs, which parks forever
	// in D-state on a stale NFS/CIFS/FUSE mount — it cannot be joined, so on the
	// timeout path it is abandoned and leaks. In the long-running `dsd mcp` server
	// every re-probe of the same still-wedged mount would abandon another goroutine
	// (unbounded). Cap outstanding probes at one per mount: if this mount's
	// previous probe is still parked, do not spawn a second — report it as a
	// timeout (same error this function already returns when statfs exceeds the
	// deadline, which collectMountTable records as an UnreachableMount). Shared
	// with nfsCheckMount via statfs_inflight.go.
	probe, ok := statfsProbeBegin(nsDisk, e.mountPoint)
	if !ok {
		return models.FilesystemInfo{}, fmt.Errorf("statfs %s skipped — previous probe still blocked (stale mount?)", e.mountPoint)
	}
	// stat is goroutine-local so an abandoned (timed-out) call can't race the
	// caller; the buffered channel lets that goroutine finish and exit cleanly.
	ch := make(chan result, 1)
	go func() {
		defer probe.end() // clears the in-flight slot if/when statfs returns
		stat, err := statFs(e.mountPoint)
		if err != nil {
			ch <- result{err: err}
			return
		}
		fs := models.FilesystemInfo{
			Device:   e.device,
			Mount:    e.mountPoint,
			FSType:   e.fsType,
			ReadOnly: e.readOnly,
			TotalGB:  float64(stat.Blocks) * float64(stat.Bsize) / 1e9,
			FreeGB:   float64(stat.Bfree) * float64(stat.Bsize) / 1e9,
		}
		fs.UsedGB = fs.TotalGB - fs.FreeGB
		if stat.Blocks > 0 {
			fs.UsedPct = (1 - float64(stat.Bavail)/float64(stat.Blocks)) * 100
		}
		if stat.Files > 0 {
			fs.InodesUsedPct = (1 - float64(stat.Ffree)/float64(stat.Files)) * 100
			fs.InodesTotal, fs.InodesFree = stat.Files, stat.Ffree
		}
		ch <- result{fs: fs}
	}()
	select {
	case r := <-ch:
		return r.fs, r.err
	case <-time.After(statfsTimeout):
		probe.abandon()
		return models.FilesystemInfo{}, fmt.Errorf("statfs %s timed out (stale mount?)", e.mountPoint)
	}
}

// collectMountTable stats every mount in entries. A mount whose statfs hangs or
// fails is recorded in UnreachableMounts, never dropped.
func collectMountTable(ctx context.Context, entries []mountEntry) (*models.DiskInfo, error) {
	seen := make(map[string]bool)
	result := &models.DiskInfo{}
	for _, e := range entries {
		// Each iteration can cost up to statfsTimeout (2s, for a stale mount);
		// with no bound on /proc/mounts entries a large/adversarial mount table
		// (e.g. many black-holed FUSE mounts) can run this loop far past the
		// collector's own Timeout(). statfsToFS has no ctx of its own to check,
		// so bail between iterations instead.
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if skipFSTypes[e.fsType] || seen[e.mountPoint] {
			continue
		}
		if strings.HasPrefix(e.mountPoint, "/mnt/lima-") ||
			strings.HasPrefix(e.mountPoint, "/sys/") ||
			strings.HasPrefix(e.mountPoint, "/proc/") {
			continue
		}
		seen[e.mountPoint] = true
		fs, err := statfsToFS(e)
		if err != nil {
			// Reported as unreachable, never dropped as if the mount did not exist.
			result.UnreachableMounts = append(result.UnreachableMounts, models.UnreachableMount{
				Mount: e.mountPoint, Device: e.device, FSType: e.fsType, Error: err.Error(),
			})
			continue
		}
		result.Filesystems = append(result.Filesystems, fs)
	}
	return result, nil
}

func (c *DiskCollector) Collect(ctx context.Context) (any, error) {
	if runtime.GOOS == "darwin" {
		return c.collectDarwin(ctx)
	}
	f, err := openFile(c.mountsPath)
	if err != nil {
		return nil, fmt.Errorf("opening mounts: %w", err)
	}
	defer func() { _ = f.Close() }()

	entries, err := readMounts(f)
	if err != nil {
		return nil, fmt.Errorf("parsing mounts: %w", err)
	}

	result, err := collectMountTable(ctx, entries)
	if err != nil {
		return result, err
	}

	if runtime.GOOS == "linux" {
		c.collectLinuxExtras(ctx, result)
		result.ImmutableRootFS = hostRootImmutable()
		result.RoomJudged = true
	}

	return result, nil
}

var skipMacFSTypes = map[string]bool{
	"devfs": true, "autofs": true, "synthfs": true, "bindfs": true,
}

func skipMacOSMount(fstype, mountpoint string) bool {
	if skipMacFSTypes[fstype] {
		return true
	}
	if mountpoint == "/dev" {
		return true
	}
	// Skip all /System/Volumes/* synthetic volumes except Data (the real user volume).
	if strings.HasPrefix(mountpoint, "/System/Volumes/") && mountpoint != "/System/Volumes/Data" {
		return true
	}
	return false
}

func (c *DiskCollector) collectDarwinBase(ctx context.Context) (*models.DiskInfo, error) {
	var parts []gopsutildisk.PartitionStat
	if err := cachedJSON("gopsutil/disk/partitions", func() (any, error) {
		return gopsutildisk.PartitionsWithContext(ctx, false)
	}, &parts); err != nil {
		return nil, fmt.Errorf("disk partitions: %w", err)
	}
	result := &models.DiskInfo{}
	for _, p := range parts {
		if skipMacOSMount(p.Fstype, p.Mountpoint) {
			continue
		}
		var usage gopsutildisk.UsageStat
		if err := cachedJSON("gopsutil/disk/usage/"+p.Mountpoint, func() (any, error) {
			return gopsutildisk.UsageWithContext(ctx, p.Mountpoint)
		}, &usage); err != nil {
			continue
		}
		ro := slices.Contains(p.Opts, "ro")
		if ro {
			continue
		}
		result.Filesystems = append(result.Filesystems, models.FilesystemInfo{
			Device:        p.Device,
			Mount:         p.Mountpoint,
			FSType:        p.Fstype,
			ReadOnly:      ro,
			TotalGB:       float64(usage.Total) / 1e9,
			UsedGB:        float64(usage.Used) / 1e9,
			FreeGB:        float64(usage.Free) / 1e9,
			UsedPct:       usage.UsedPercent,
			InodesUsedPct: usage.InodesUsedPercent,
		})
	}
	return result, nil
}
