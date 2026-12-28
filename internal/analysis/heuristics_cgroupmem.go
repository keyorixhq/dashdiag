package analysis

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// A memory-limited cgroup at its limit is not a problem by itself: page cache
// fills any limit and is reclaimed first. It hurts when the limit is reached,
// almost nothing reclaimable (file cache) is left, AND the group is stalling
// now — memory "full" pressure, or a refault rate (program pages dropped and
// read back) measured over this run's sample interval. The lifetime refault
// and memory.events counters alone are not evidence of a present problem.
const (
	cgMemLimitReachedPct = 95   // memory.current share of the effective limit
	cgMemFileLowPct      = 10   // page cache below this share of the limit = nothing left to reclaim
	cgMemFullCrit60      = 5.0  // % of the last minute with every task of the group stalled on memory
	cgMemFullCrit10      = 10.0 // same over the last 10 s
	cgMemFullWarn60      = 1.0
	cgMemFullWarn10      = 2.0
	cgMemRefaultCritBps  = 10 << 20 // 10 MiB/s of pages read back
	cgMemRefaultWarnBps  = 1 << 20
)

// cgroupMemCacheNote corrects the old "at 100% the kernel will OOM-kill" note
// of the usage-only cgroup checks, which cannot see how much is page cache.
const cgroupMemCacheNote = "note: the usage includes page cache, which the kernel reclaims first — a full limit alone is not a problem; the CgroupMemory check reports a limit that actually stalls its processes"

// cgroupMemThrashLevel returns CRIT/WARN for a group that is out of memory and
// stalling, "" otherwise. CRIT: a whole-group stall on 5% of the last minute
// (or 10% of the last 10 s), or 10 MiB/s of program pages re-read from disk,
// is user-visible slowness of everything in that container or service.
func cgroupMemThrashLevel(g models.CgroupMemGroup) string {
	if g.LimitBytes <= 0 || !g.StatKnown {
		return ""
	}
	if g.CurrentBytes*100 < g.LimitBytes*cgMemLimitReachedPct || g.FileBytes*100 >= g.LimitBytes*cgMemFileLowPct {
		return ""
	}
	full60, full10, refault := 0.0, 0.0, 0.0
	if g.PressureKnown {
		full60, full10 = g.MemFullAvg60, g.MemFullAvg10
	}
	if g.RefaultRateKnown {
		refault = g.RefaultBytesPerSec
	}
	switch {
	case full60 >= cgMemFullCrit60 || full10 >= cgMemFullCrit10 || refault >= cgMemRefaultCritBps:
		return "CRIT"
	case full60 >= cgMemFullWarn60 || full10 >= cgMemFullWarn10 || refault >= cgMemRefaultWarnBps:
		return "WARN"
	}
	return ""
}

// checkCgroupMemory reports every memory-limited group that is out of memory
// and stalling, naming the workload and — from the run's other collectors — the
// PVE guest name and how many of the host's hung processes are inside it.
func checkCgroupMemory(info models.CgroupMemoryInfo) []models.Insight {
	var out []models.Insight
	for _, g := range info.Groups {
		level := cgroupMemThrashLevel(g)
		if level == "" {
			continue
		}
		out = append(out, insight(level, "CgroupMemory", cgroupMemMessage(g, info.Context), cgroupMemHints(g)))
	}
	return out
}

func cgroupMemMessage(g models.CgroupMemGroup, ctx models.CgroupMemContext) string {
	const gib = 1 << 30
	var b strings.Builder
	fmt.Fprintf(&b, "%s is out of memory (%.1f of %.1f GB", cgroupMemLabel(g, ctx.GuestNames),
		float64(g.CurrentBytes)/gib, float64(g.LimitBytes)/gib)
	if g.SwapKnown {
		switch {
		case g.SwapMaxBytes == 0:
			b.WriteString(", no swap")
		case g.SwapMaxBytes > 0 && g.SwapCurrentBytes*100 >= g.SwapMaxBytes*95:
			b.WriteString(", swap full")
		}
	}
	b.WriteString(")")
	if g.RefaultRateKnown && g.RefaultBytesPerSec >= cgMemRefaultWarnBps {
		fmt.Fprintf(&b, " and keeps re-reading its programs from disk (%.0f MB/s)", g.RefaultBytesPerSec/(1<<20))
	} else {
		b.WriteString(" and its processes stall waiting for memory")
	}
	if g.PressureKnown && g.MemFullAvg60 > 0 {
		fmt.Fprintf(&b, ", fully stalled %.0f%% of the last minute", g.MemFullAvg60)
	}
	if n := hungInCgroup(ctx.HungCgroups, g.Path); n > 0 && ctx.HungTotal > 0 {
		fmt.Fprintf(&b, "; %d of %d hung processes are in it", n, ctx.HungTotal)
	}
	return b.String()
}

// cgroupMemLabel names the workload the way an operator refers to it. Ids and
// guest names come from cgroup directory names and PVE config; anything that
// is not a plain token is replaced, never echoed.
func cgroupMemLabel(g models.CgroupMemGroup, names map[string]string) string {
	id := "<id>"
	if looksLikeSafeToken(g.ID) {
		id = g.ID
	}
	name := ""
	if n := names[g.ID]; n != "" && looksLikeSafeToken(n) {
		name = " (" + n + ")"
	}
	switch g.Kind {
	case "lxc":
		return "container " + id + name
	case "vm":
		return "VM " + id + name
	case "service":
		return "service " + id
	case "docker":
		return "Docker container " + id
	case "podman":
		return "Podman container " + id
	}
	return "cgroup " + safeCgroupPath(g.Path)
}

func safeCgroupPath(p string) string {
	if looksLikeSafeToken(p) && !strings.Contains(p, "..") {
		return p
	}
	return "<cgroup>"
}

func cgroupMemHints(g models.CgroupMemGroup) []string {
	path := safeCgroupPath(g.Path)
	id := "<id>"
	if looksLikeSafeToken(g.ID) {
		id = g.ID
	}
	limitMB := g.LimitBytes >> 20
	var fix, find string
	switch {
	case g.Kind == "lxc" && strings.HasPrefix(g.Path, "lxc/"):
		fix = fmt.Sprintf("to fix: pct set %s --memory <MB>  (now %d MB; --swap <MB> sets its swap)", id, limitMB)
		find = fmt.Sprintf("to inspect: pct exec %s -- ps aux --sort=-rss | head  (what takes the memory)", id)
	case g.Kind == "vm" && strings.HasPrefix(g.Path, "qemu.slice/"):
		fix = fmt.Sprintf("to fix: qm set %s --memory <MB>  (now %d MB)", id, limitMB)
	case g.Kind == "service":
		fix = fmt.Sprintf("to fix: systemctl set-property %s MemoryMax=<size>  (now %d MB; check MemoryHigh too)", id, limitMB)
		find = fmt.Sprintf("to inspect: systemctl status %s  (its processes)", id)
	case g.Kind == "docker":
		fix = fmt.Sprintf("to fix: docker update --memory <size> --memory-swap <size> %s  (now %d MB)", id, limitMB)
		find = fmt.Sprintf("to inspect: docker top %s -o pid,rss,args", id)
	case g.Kind == "podman":
		fix = fmt.Sprintf("to fix: podman update --memory <size> %s  (now %d MB)", id, limitMB)
		find = fmt.Sprintf("to inspect: podman top %s pid,rss,args", id)
	default:
		fix = fmt.Sprintf("to fix: raise memory.max of /sys/fs/cgroup/%s  (now %d MB)", path, limitMB)
	}
	if find == "" {
		find = fmt.Sprintf("to inspect: ps -eo rss,pid,cgroup:60,args --sort=-rss | grep '%s' | head  (what takes the memory)", path)
	}
	return []string{
		fix,
		find,
		fmt.Sprintf("to inspect: cat /sys/fs/cgroup/%s/memory.stat /sys/fs/cgroup/%s/memory.pressure", path, path),
		"note: programs that size themselves from the host's RAM instead of this limit (a JVM without -Xmx or MaxRAMPercentage, database buffer pools) outgrow it",
		"note: no OOM kill and nothing logged — the kernel keeps dropping and re-reading the group's program pages instead, and the host's own memory looks fine",
	}
}

// workloadCgroup reduces a process's cgroup v2 path to the container, VM or
// service group it belongs to: "/lxc/123/ns/init.scope" → "lxc/123",
// "/system.slice/nginx.service" → "system.slice/nginx.service". "" for the
// root cgroup.
func workloadCgroup(p string) string {
	p = strings.Trim(p, "/")
	if p == "" {
		return ""
	}
	parts := strings.SplitN(p, "/", 3)
	if len(parts) >= 2 && (strings.HasSuffix(parts[0], ".slice") || parts[0] == "lxc" || parts[0] == "docker") {
		return parts[0] + "/" + parts[1]
	}
	return parts[0]
}

func hungInCgroup(paths []string, group string) int {
	n := 0
	for _, p := range paths {
		if p != "" && workloadCgroup(p) == group {
			n++
		}
	}
	return n
}

// dominantHungCgroup returns the workload cgroup holding more than half of the
// hung processes and how many it holds; "" when none does or the name is not a
// plain token.
func dominantHungCgroup(procs []models.ProcessState) (string, int) {
	counts := map[string]int{}
	for _, p := range procs {
		if w := workloadCgroup(p.Cgroup); w != "" {
			counts[w]++
		}
	}
	for w, n := range counts {
		if n*2 > len(procs) && safeCgroupPath(w) == w {
			return w, n
		}
	}
	return "", 0
}

// prescanCgroupMemContext gathers, from one collector result, what
// checkCgroupMemory joins onto CgroupMemoryInfo: the hung processes' cgroups and
// the PVE guest names.
func prescanCgroupMemContext(ctx *models.CgroupMemContext, data any) {
	var proc *models.ProcessInfo
	var pve *models.PVEInfo
	switch d := data.(type) {
	case models.ProcessInfo:
		proc = &d
	case *models.ProcessInfo:
		proc = d
	case models.PVEInfo:
		pve = &d
	case *models.PVEInfo:
		pve = d
	}
	if proc != nil {
		ctx.HungTotal = proc.HungCount
		for _, p := range proc.HungProcs {
			ctx.HungCgroups = append(ctx.HungCgroups, p.Cgroup)
		}
	}
	if pve != nil {
		for _, g := range pve.Guests {
			if ctx.GuestNames == nil {
				ctx.GuestNames = map[string]string{}
			}
			ctx.GuestNames[strconv.Itoa(g.VMID)] = g.Name
		}
	}
}
