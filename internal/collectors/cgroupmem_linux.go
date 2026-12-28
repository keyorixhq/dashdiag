//go:build linux

package collectors

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// CgroupMemoryCollector reads the memory state of the host's memory-limited
// workload cgroups (LXC containers, VM scopes, systemd services, Docker/Podman
// containers) so analysis can tell a limit full of reclaimable page cache
// (healthy) from one where nothing is left to reclaim and the group stalls
// re-reading its own programs. Unprivileged: cgroupfs memory files are
// world-readable; an unreadable file leaves its Known flag false.
type CgroupMemoryCollector struct{}

func NewCgroupMemoryCollector() *CgroupMemoryCollector  { return &CgroupMemoryCollector{} }
func (c *CgroupMemoryCollector) Name() string           { return "CgroupMemory" }
func (c *CgroupMemoryCollector) Timeout() time.Duration { return 3 * time.Second }
func (c *CgroupMemoryCollector) Collect(ctx context.Context) (any, error) {
	// The refault rate is a two-sample delta, so the derived result is what a
	// capture records and a replay returns (same as the HealthDeep samplers).
	// A bundle captured before this collector existed has no entry: the zero
	// value (Available=false) gives no finding, not an error.
	info := &models.CgroupMemoryInfo{}
	_ = cachedJSON("cgroupmem/groups", func() (any, error) {
		return sampleCgroupMemory(ctx), nil
	}, info)
	return info, nil
}

// cgroupMemPatterns are the workload cgroups walked, relative to cgroupRoot.
// Each is one level deep (a container's or service's own group, not its
// children), so the walk stays bounded on a host with many guests.
var cgroupMemPatterns = []string{
	"lxc/*",              // Proxmox VE containers: lxc/<vmid>
	"lxc.payload.*",      // LXC 4+: lxc.payload.<name>
	"qemu.slice/*.scope", // Proxmox VE VMs: qemu.slice/<vmid>.scope
	"machine.slice/*",    // libvirt, systemd-nspawn, Docker/Podman (systemd driver)
	"system.slice/*.service",
	"system.slice/*.scope", // docker-<id>.scope (systemd driver)
	"docker/*",             // Docker (cgroupfs driver)
}

const (
	cgroupMemMaxCandidates = 4096 // directories looked at (glob also returns files; they fail the memory.max read)
	cgroupMemMaxLimited    = 512  // memory-limited groups sampled
	cgroupMemMaxReported   = 32   // groups reported
	cgroupMemReportPct     = 80   // a group is reported from this share of its limit up
)

// cgroupMemSample is one limited group's raw readings between the two samples.
type cgroupMemSample struct {
	rel         string
	limit, high int64
	before      cgroupMemStat
}

func sampleCgroupMemory(ctx context.Context) *models.CgroupMemoryInfo {
	info := &models.CgroupMemoryInfo{}
	if _, err := readFile(cgroupRoot + "/cgroup.controllers"); err != nil { // #nosec G304
		return info // cgroup v1 or no cgroupfs
	}

	var limited []cgroupMemSample
	seen := 0
walk:
	for _, pattern := range cgroupMemPatterns {
		matches, err := glob(cgroupRoot + "/" + pattern)
		if err != nil {
			continue
		}
		for _, dir := range matches {
			if seen++; seen > cgroupMemMaxCandidates || len(limited) >= cgroupMemMaxLimited {
				info.Truncated = true
				break walk
			}
			limit, high, ok := readCgroupMemLimit(dir)
			if !ok {
				continue
			}
			rel := strings.TrimPrefix(dir, cgroupRoot+"/")
			limited = append(limited, cgroupMemSample{rel: rel, limit: limit, high: high, before: readCgroupMemStat(dir)})
		}
	}
	if len(limited) == 0 {
		return info
	}
	info.Available = true

	start := time.Now()
	rateOK := sampleGapWait(ctx, 500*time.Millisecond) == nil
	elapsed := time.Since(start).Seconds()
	if rateOK && elapsed > 0 {
		info.SampleSec = elapsed
	}
	pageSize := float64(os.Getpagesize())

	for _, s := range limited {
		dir := cgroupRoot + "/" + s.rel
		g := readCgroupMemGroup(dir, s.rel, s.limit, s.high)
		after := readCgroupMemStat(dir)
		if after.known {
			g.StatKnown = true
			g.AnonBytes, g.FileBytes, g.RefaultsTotal = after.anon, after.file, after.refaults
		}
		if info.SampleSec > 0 && s.before.known && after.known && after.refaults >= s.before.refaults {
			g.RefaultRateKnown = true
			g.RefaultBytesPerSec = float64(after.refaults-s.before.refaults) * pageSize / info.SampleSec
		}
		if g.CurrentBytes*100 >= g.LimitBytes*cgroupMemReportPct {
			info.Groups = append(info.Groups, g)
		}
	}
	sort.SliceStable(info.Groups, func(i, j int) bool {
		return memFill(info.Groups[i]) > memFill(info.Groups[j])
	})
	if len(info.Groups) > cgroupMemMaxReported {
		info.Groups = info.Groups[:cgroupMemMaxReported]
		info.Truncated = true
	}
	return info
}

func memFill(g models.CgroupMemGroup) float64 {
	return float64(g.CurrentBytes) / float64(g.LimitBytes)
}

// readCgroupMemLimit returns the effective limit of dir — the lower of
// memory.max and memory.high, whichever are set — and memory.high alone.
// ok is false for an unlimited group, a file, or an unreadable directory.
func readCgroupMemLimit(dir string) (limit, high int64, ok bool) {
	maxB := readCgroupBytes(dir + "/memory.max")
	high = readCgroupBytes(dir + "/memory.high")
	switch {
	case maxB > 0 && high > 0:
		limit = min(maxB, high)
	case maxB > 0:
		limit = maxB
	case high > 0:
		limit = high
	default:
		return 0, 0, false
	}
	return limit, high, true
}

// readCgroupBytes parses a single-value cgroup file; "max", unreadable or
// malformed reads as -1.
func readCgroupBytes(path string) int64 {
	data, err := readFile(path) // #nosec G304 -- path is under the fixed cgroupRoot
	if err != nil {
		return -1
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return -1
	}
	return n
}

// readCgroupMemGroup reads everything but memory.stat for one limited group.
func readCgroupMemGroup(dir, rel string, limit, high int64) models.CgroupMemGroup {
	kind, id := classifyCgroupMemPath(rel)
	g := models.CgroupMemGroup{Path: rel, Kind: kind, ID: id, LimitBytes: limit, CurrentBytes: max(readCgroupBytes(dir+"/memory.current"), 0)}
	if high > 0 {
		g.HighBytes = high
	}
	if data, err := readFile(dir + "/memory.swap.max"); err == nil { // #nosec G304
		g.SwapKnown = true
		g.SwapMaxBytes = -1
		if v := strings.TrimSpace(string(data)); v != "max" {
			g.SwapMaxBytes, _ = strconv.ParseInt(v, 10, 64)
		}
		g.SwapCurrentBytes = max(readCgroupBytes(dir+"/memory.swap.current"), 0)
	}
	if lines, err := readPSIFile(dir + "/memory.pressure"); err == nil && len(lines) > 1 {
		g.PressureKnown = true
		g.MemFullAvg10, g.MemFullAvg60 = lines[1].Avg10, lines[1].Avg60
		if io, err := readPSIFile(dir + "/io.pressure"); err == nil && len(io) > 1 {
			g.IOFullAvg60 = io[1].Avg60
		}
	}
	if data, err := readFile(dir + "/memory.events"); err == nil { // #nosec G304
		g.OOMKills = cgroupKeyedValue(string(data), "oom_kill")
	}
	return g
}

// cgroupMemStat is the part of memory.stat the verdict needs.
type cgroupMemStat struct {
	known      bool
	anon, file int64
	refaults   uint64 // workingset_refault_anon + _file (5.9+), or workingset_refault
}

func readCgroupMemStat(dir string) cgroupMemStat {
	data, err := readFile(dir + "/memory.stat") // #nosec G304
	if err != nil {
		return cgroupMemStat{}
	}
	return parseCgroupMemStat(string(data))
}

func parseCgroupMemStat(content string) cgroupMemStat {
	var s cgroupMemStat
	var seenAnon, seenFile bool
	for _, line := range strings.Split(content, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		switch f[0] {
		case "anon", "file":
			n, err := strconv.ParseInt(f[1], 10, 64)
			if err != nil || n < 0 {
				continue
			}
			if f[0] == "anon" {
				s.anon, seenAnon = n, true
			} else {
				s.file, seenFile = n, true
			}
		case "workingset_refault", "workingset_refault_anon", "workingset_refault_file":
			if n, err := strconv.ParseUint(f[1], 10, 64); err == nil {
				s.refaults += n
			}
		}
	}
	s.known = seenAnon && seenFile
	return s
}

// classifyCgroupMemPath names the workload behind a cgroup path from
// cgroupMemPatterns: kind and the id an operator types (VMID, unit, short
// container id). Anything else is "other" with the base name as id.
func classifyCgroupMemPath(rel string) (kind, id string) {
	parent, base := filepath.Dir(rel), filepath.Base(rel)
	switch {
	case parent == "lxc":
		return "lxc", base
	case parent == "." && strings.HasPrefix(base, "lxc.payload."):
		return "lxc", strings.TrimPrefix(base, "lxc.payload.")
	case parent == "qemu.slice":
		return "vm", strings.TrimSuffix(base, ".scope")
	case parent == "docker":
		return "docker", shortContainerID(base)
	case strings.HasPrefix(base, hdDockerPrefix):
		return "docker", shortContainerID(strings.TrimSuffix(strings.TrimPrefix(base, hdDockerPrefix), ".scope"))
	case strings.HasPrefix(base, hdLibpodPrefix):
		return "podman", shortContainerID(strings.TrimSuffix(strings.TrimPrefix(base, hdLibpodPrefix), ".scope"))
	case strings.HasPrefix(base, "machine-qemu"):
		return "vm", base
	case strings.HasSuffix(base, ".service"):
		return "service", base
	}
	return "other", base
}

func shortContainerID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
