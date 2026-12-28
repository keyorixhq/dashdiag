package analysis

import (
	"fmt"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// largestProcessShareMin is the share of RAM a process's anonymous memory must
// reach, together with models.LargestProcessMinBytes (32 GiB), before `dsd
// health` mentions it.
//
// Both limits must hold. The absolute one keeps small and mid-size machines
// quiet: a 16 GB VM whose one service uses 12 GB is normal sizing, not news,
// and 32 GiB is above the largest compressed-oops JVM heap, so a typical Java
// service stays below it. The share keeps big hosts quiet: 32 GiB on a 1 TB
// host is 3%. Measuring RssAnon (not RSS) leaves out shared memory and file
// cache, so a PostgreSQL server with 40 GB of shared_buffers is not reported.
// A dedicated MySQL/InnoDB or JVM host with a large private heap still is: one
// INFO line on such a host is the cost of seeing an unexpected one elsewhere.
const largestProcessShareMin = 0.20

// LargestProcessLine is the sentence `dsd health` (as an INFO finding) and
// `dsd processes` print about the largest process, so the two always agree.
// ok is false when there is nothing to say: no measurement, below either limit,
// or a restricted process list (hidepid), where "largest" would only mean
// "largest this user can see" (that restriction is its own finding).
func LargestProcessLine(p models.ProcessInfo) (line string, pid int, ok bool) {
	l := p.Largest
	if l == nil || p.ListRestricted || l.MemTotalBytes == 0 || l.RssAnonBytes < models.LargestProcessMinBytes {
		return "", 0, false
	}
	share := float64(l.RssAnonBytes) / float64(l.MemTotalBytes)
	if share < largestProcessShareMin {
		return "", 0, false
	}
	return fmt.Sprintf("largest process: %s (pid %d) holds %s of private memory, %.0f%% of RAM",
		l.Name, l.PID, memGB(l.RssAnonBytes), share*100), l.PID, true
}

func largestProcessInsight(p models.ProcessInfo) (models.Insight, bool) {
	line, pid, ok := LargestProcessLine(p)
	if !ok {
		return models.Insight{}, false
	}
	return insight("INFO", "Processes", line, []string{
		fmt.Sprintf("to inspect: ps -o pid,rss,etime,args -p %d", pid),
		fmt.Sprintf("to inspect: grep -E 'RssAnon|RssFile|RssShmem' /proc/%d/status", pid),
		"note: one large process is often by design (database cache, JVM heap, VM); compare runs to see whether it keeps growing",
	}), true
}

// memGB renders a byte count in GB (GiB) with one decimal: "59.0 GB".
func memGB(b uint64) string {
	return fmt.Sprintf("%.1f GB", float64(b)/(1<<30))
}
