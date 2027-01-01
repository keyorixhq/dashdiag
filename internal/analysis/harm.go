package analysis

import (
	"fmt"
	"strings"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/platform"
)

// Harm-based levels for CPU, memory and swap.
//
// A high share of a resource in use is not by itself a fault: a build farm runs
// its CPUs flat out, a database keeps its RAM full, an old idle process keeps
// pages parked in swap. What hurts is tasks waiting: for a CPU (PSI cpu some),
// for memory (PSI memory some/full), for pages coming back from swap (paging),
// or a process killed by the OOM killer.
//
// The rule these helpers follow: a level is lowered only when dsd READ the
// evidence that nothing suffers. When PSI is off or unreadable, a read failed,
// an old bundle lacks the file, the run is inside a container (the host's
// /proc/pressure is not the container's), or the user set that resource's
// threshold in the policy file, the level stays exactly as it was. The new
// level is never higher than the old one: the use-based thresholds still decide
// whether there is a finding at all, the evidence only decides how serious it is.
//
// macOS has no PSI, so these never apply there.

const (
	// cpuNoWaitPct: when runnable tasks waited for a CPU less than this share of
	// time over both the last minute and the last five minutes (PSI cpu some
	// avg60 and avg300), a busy CPU is in use, not short. Source: measured. In
	// the 65-host capture set, idle hosts read avg60 0-3 % and idle Kubernetes
	// nodes (control plane, kubelet, CNI) 7-15 % avg60 / 3-7 % avg300; a 7-vCPU
	// rig with 8 fuzz workers running flat out (one more worker than CPUs) read
	// 14.5 / 18.6. 10 % sits under the oversubscribed rig and over idle hosts.
	cpuNoWaitPct = 10.0

	// cpuLongWaitPct: CRIT needs tasks waiting at least this share of time over
	// both the last minute AND the last five minutes. Source: the Pressure check
	// already WARNs at cpu some avg60 30 % (CPUPressureWarnPct); CRIT asks for
	// that level held, not a spike. avg300 is an exponential average with a
	// 300 s time constant, so it reaches 30 % only after about 110 s of tasks
	// waiting all the time, or about 275 s of waiting half the time.
	cpuLongWaitPct = CPUPressureWarnPct

	// memNoStallPct: memory PSI some avg60, some avg300 and full avg60 all under
	// this share of time means no task spent measurable time waiting for memory.
	// Source: measured. Across the 65 captures memory PSI read 0, and on a fuzz
	// rig at 77 % RAM use (by MemAvailable) with 19 % swap used it read some 0.1,
	// full 0.11 / 0.14. The Pressure check WARNs at some avg60 20 % and CRITs at
	// full avg60 10 %; 1 % keeps a wide margin under both.
	memNoStallPct = 1.0
)

// harmEvidence reports whether a check may consult HarmContext at all: Linux
// semantics (PSI only exists there), not in a container, and the threshold
// not chosen by the user.
func harmEvidence(ctrCtx platform.ContainerContext, setByPolicy bool) bool {
	return !ctrCtx.InContainer && !setByPolicy
}

// cpuUsageMsg follows the percentage in the busy-CPU finding's message;
// CPUUsageLevel finds that finding by it.
const cpuUsageMsg = "% CPU (user+sys)"

// lowered marks ins as shown below the level the use thresholds gave (useLevel)
// when harm evidence lowered it (note is set): the drill-down still names the
// consumers, and correlation still sees the use level.
func lowered(ins *models.Insight, useLevel, note string) {
	if note == "" || ins.Level == useLevel {
		return
	}
	ins.ShowConsumers = true
	ins.UseLevel = useLevel
}

// CPUUsageLevel is the level of the corroborated busy-CPU finding among
// insights ("" when there is none), so `dsd cpu` rates its Usage row and
// closing line exactly as `dsd health` rates the same reading.
func CPUUsageLevel(insights []models.Insight) string {
	for _, ins := range insights {
		if ins.Check == corrCatCPULoad && !ins.Unverified && strings.Contains(ins.Message, cpuUsageMsg) {
			return ins.Level
		}
	}
	return ""
}

// lowerOne returns the level one step below l (CRIT→WARN, WARN→INFO).
func lowerOne(l string) string {
	switch l {
	case "CRIT":
		return "WARN"
	case "WARN":
		return "INFO"
	}
	return l
}

// cpuHarmLevel decides the level of a corroborated busy-CPU finding from PSI
// cpu some. l is the level the use thresholds gave; the result is never above
// it. note is appended to the message when the level was lowered.
func cpuHarmLevel(l string, h models.HarmContext, thresh Thresholds, ctrCtx platform.ContainerContext) (level, note string) {
	if !harmEvidence(ctrCtx, thresh.CPUSetByPolicy) || !h.CPUPSIKnown {
		return l, ""
	}
	w60, w300 := h.CPUSome.Avg60, h.CPUSome.Avg300
	waits := fmt.Sprintf("tasks waited for a CPU %.1f%% of the last minute, %.1f%% of five minutes", w60, w300)
	switch {
	case w60 < cpuNoWaitPct && w300 < cpuNoWaitPct:
		return "INFO", "; " + waits + ": the CPU is in use, not short"
	case l == "CRIT" && (w60 < cpuLongWaitPct || w300 < cpuLongWaitPct):
		return "WARN", "; " + waits + ": short of CPU, but not for long"
	}
	return l, ""
}

// memNoHarm reports whether HarmContext shows that nothing suffers from memory
// use: no task waited for memory, nothing was paged in or out in the sample, and
// no OOM kill in 24 h. why is the human summary of that evidence.
func memNoHarm(h models.HarmContext) (ok bool, why string) {
	if !h.MemPSIKnown || !h.OOMKnown || !h.PagingKnown {
		return false, ""
	}
	if h.MemSome.Avg60 >= memNoStallPct || h.MemSome.Avg300 >= memNoStallPct || h.MemFull.Avg60 >= memNoStallPct {
		return false, ""
	}
	if h.PagesPerSec > 0 || h.OOMLast24h > 0 {
		return false, ""
	}
	return true, fmt.Sprintf("no task waited for memory (PSI some %.1f%%), no swap paging, no OOM kill in 24h", h.MemSome.Avg60)
}

// memHarmLevel decides the level of a high-RAM-use finding. Usage is
// (MemTotal - MemAvailable) / MemTotal, so page cache the kernel can drop is
// already not counted. With evidence that nothing suffers the level drops one
// step: CRIT (≥ ram_crit_pct) → WARN, because under 5 % available memory one
// allocation burst goes straight to reclaim and PSI only shows harm after it
// happened; WARN → INFO. Any stall, paging or OOM kill keeps today's level.
func memHarmLevel(l string, h models.HarmContext, thresh Thresholds, ctrCtx platform.ContainerContext) (level, note string) {
	if !harmEvidence(ctrCtx, thresh.RAMSetByPolicy) {
		return l, ""
	}
	ok, why := memNoHarm(h)
	if !ok {
		return l, ""
	}
	note = "; " + why
	if top := topRSSHolders(h.TopRSS, 3); top != "" {
		note += "; largest: " + top
	}
	return lowerOne(l), note
}

// swapFullHarmLevel decides the level of a nearly full swap (≥ swap_crit_pct).
// Pages parked in swap by an idle process cost nothing while they stay there.
// Full swap is CRIT when pages are moving (paging in the sample), when little
// memory is available (MemAvailable under ram_warn_pct's headroom), or when
// tasks wait for memory; with evidence of none of these it is WARN — the
// headroom is gone, but nothing suffers yet.
func swapFullHarmLevel(h models.HarmContext, thresh Thresholds, ctrCtx platform.ContainerContext) (level, note string) {
	if !harmEvidence(ctrCtx, thresh.SwapSetByPolicy) || !h.MemKnown {
		return "CRIT", ""
	}
	ok, _ := memNoHarm(h)
	if !ok || h.MemUsedPct >= thresh.RAMWarnPct {
		return "CRIT", ""
	}
	return "WARN", fmt.Sprintf(" — but nothing is paging, %.0f%% of RAM is available and no task waits for memory: parked pages, not a shortage", 100-h.MemUsedPct)
}

// procNameMax caps a process name in a message: the kernel's comm is at most
// 15 bytes (TASK_COMM_LEN 16 with the NUL), so anything longer is not a comm.
const procNameMax = 15

// safeProcName makes an untrusted process name safe to print: characters
// outside a conservative set become '?', and it is cut to procNameMax runes.
func safeProcName(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == procNameMax {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune(".-_:/@+ ", r):
		default:
			r = '?'
		}
		b.WriteRune(r)
		n++
	}
	if b.Len() == 0 {
		return "?"
	}
	return b.String()
}

// topRSSHolders formats up to n processes as "name (pid N) X GB, ...".
func topRSSHolders(procs []models.TrackedProcess, n int) string {
	var parts []string
	for _, p := range procs {
		if len(parts) == n {
			break
		}
		if p.RSSBytes == 0 {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s (pid %d) %s", safeProcName(p.Name), p.PID, memGB(p.RSSBytes)))
	}
	return strings.Join(parts, ", ")
}

// prescanHarm collects HarmContext from one collector result. Values and
// pointers are both accepted, as everywhere in the pre-scan.
func prescanHarm(h *models.HarmContext, data any) { //nolint:cyclop // flat type switch over the five evidence sources
	switch d := data.(type) {
	case *models.PressureInfo:
		if d != nil {
			prescanHarm(h, *d)
		}
	case models.PressureInfo:
		if !d.Available {
			return
		}
		unreadable := strings.Join(d.UnreadableMetrics, ",")
		if !strings.Contains(unreadable, "cpu") {
			h.CPUPSIKnown, h.CPUSome = true, d.CPUSome
		}
		if !strings.Contains(unreadable, "memory") {
			h.MemPSIKnown, h.MemSome, h.MemFull = true, d.MemorySome, d.MemoryFull
		}
	case *models.OOMInfo:
		if d != nil {
			prescanHarm(h, *d)
		}
	case models.OOMInfo:
		if d.Available && d.StatusReason == "" && !d.EventsCountUnverified {
			h.OOMKnown, h.OOMLast24h = true, d.EventsLast24h
		}
	case *models.SwapInfo:
		if d != nil {
			prescanHarm(h, *d)
		}
	case models.SwapInfo:
		// -1 is the collector's "not measured" sentinel; macOS always reports it.
		if d.PagesInPerSec >= 0 && d.PagesOutPerSec >= 0 {
			h.PagingKnown, h.PagesPerSec = true, max(d.PagesInPerSec, d.PagesOutPerSec)
		}
	case *models.MemoryInfo:
		if d != nil {
			prescanHarm(h, *d)
		}
	case models.MemoryInfo:
		if !d.MeminfoUnreadable && d.TotalGB > 0 {
			h.MemKnown, h.MemUsedPct = true, d.UsedPct
		}
	case *models.ProcessInfo:
		if d != nil {
			prescanHarm(h, *d)
		}
	case models.ProcessInfo:
		if d.Tracked != nil {
			h.TopRSS = d.Tracked.Procs
		}
	}
}
