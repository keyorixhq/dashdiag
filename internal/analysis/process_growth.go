package analysis

import (
	"fmt"
	"sort"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// Limits for ProcessGrowth. All five must hold before a process's growth since
// the previous run is mentioned.
const (
	// growthMinInterval: two runs a few minutes apart (a person re-running
	// dsd health, a 5-minute monitoring check) see an allocation burst or a GC
	// cycle, not a trend.
	growthMinInterval = 10 * time.Minute
	// growthMinBytes: below 4 GiB, growth is everyday heap resizing and cache
	// filling of ordinary services.
	growthMinBytes = 4 << 30
	// growthMinRatio: growth must be at least a quarter of the earlier size. A
	// 200 GB database cache moving by 5 GB (2.5%) is noise; 59 GB to 83 GB
	// (+41%) is not.
	growthMinRatio = 0.25
	// growthMinShare: the process must now hold at least a tenth of RAM. Below
	// that, it is not yet a threat to the host, whatever its growth rate.
	growthMinShare = 0.10
	// growthMinAge: the process must have been running for an hour at the
	// previous run. A database or JVM fills its cache or heap in the first
	// period after start; without this, a restarted database would report on
	// each run until warm. A cache that takes longer to fill can still report
	// during warm-up, and stops when it is full.
	growthMinAge = time.Hour
)

// ProcessGrowth compares this run's tracked processes with the previous run's
// and returns one INFO Processes insight per process that grew past every limit
// above: "core.test (pid 123) grew from 59.0 GB to 83.1 GB in 32 min".
//
// A process is compared only with itself: same boot id, same pid and same start
// time. Nothing is returned (and nothing is an error) when either run lacks the
// data (older snapshot, macOS, restricted list), when the boot ids differ (a
// reboot, or another host), or when the wall clock did not move forward
// (wallElapsed <= 0). Memory is RssAnon when both runs have it, otherwise RSS.
// The interval is the uptime difference, which the wall clock cannot skew.
func ProcessGrowth(prev, cur *models.ProcessInfo, wallElapsed time.Duration) []models.Insight {
	if prev == nil || cur == nil || prev.Tracked == nil || cur.Tracked == nil ||
		prev.ListRestricted || cur.ListRestricted || wallElapsed <= 0 {
		return nil
	}
	p, c := prev.Tracked, cur.Tracked
	if p.BootID == "" || p.BootID != c.BootID || c.MemTotalBytes == 0 {
		return nil
	}
	interval := time.Duration(c.UptimeSec-p.UptimeSec) * time.Second
	if interval < growthMinInterval {
		return nil
	}
	type grown struct {
		proc          models.TrackedProcess
		before, after uint64
	}
	var found []grown
	for _, cp := range c.Procs {
		for _, pp := range p.Procs {
			if pp.PID != cp.PID || pp.StartSec != cp.StartSec {
				continue
			}
			if time.Duration(p.UptimeSec-pp.StartSec)*time.Second < growthMinAge {
				break
			}
			before, after := pp.RSSBytes, cp.RSSBytes
			if pp.RssAnonBytes > 0 && cp.RssAnonBytes > 0 {
				before, after = pp.RssAnonBytes, cp.RssAnonBytes
			}
			if after <= before || before == 0 {
				break
			}
			growth := after - before
			if growth < growthMinBytes || float64(growth) < growthMinRatio*float64(before) ||
				float64(after) < growthMinShare*float64(c.MemTotalBytes) {
				break
			}
			found = append(found, grown{cp, before, after})
			break
		}
	}
	sort.SliceStable(found, func(i, j int) bool {
		return found[i].after-found[i].before > found[j].after-found[j].before
	})
	out := make([]models.Insight, 0, len(found))
	for _, g := range found {
		out = append(out, insight("INFO", "Processes",
			fmt.Sprintf("%s (pid %d) grew from %s to %s in %s",
				g.proc.Name, g.proc.PID, memGB(g.before), memGB(g.after), growthInterval(interval)),
			[]string{
				fmt.Sprintf("to inspect: ps -o pid,rss,etime,args -p %d", g.proc.PID),
				"note: growth between two runs alone is not a leak; steady growth over several runs suggests one",
			}))
	}
	return out
}

// growthInterval renders an interval as "32 min", "5 h" or "3 days".
func growthInterval(d time.Duration) string {
	switch {
	case d < 2*time.Hour:
		return fmt.Sprintf("%d min", int(d.Round(time.Minute)/time.Minute))
	case d < 72*time.Hour:
		return fmt.Sprintf("%d h", int(d.Round(time.Hour)/time.Hour))
	default:
		return fmt.Sprintf("%d days", int(d.Round(24*time.Hour)/(24*time.Hour)))
	}
}
