package analysis

import (
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
)

const bootA = "6f1c2a9e-0b4d-4c7e-9a51-3d2e8f7b1c04"

func tracked(boot string, uptime int64, procs ...models.TrackedProcess) *models.ProcessInfo {
	return &models.ProcessInfo{Total: 300, Tracked: &models.ProcessSnapshot{
		BootID: boot, UptimeSec: uptime, MemTotalBytes: 128 * gib, Procs: procs}}
}

func tp(pid int, start int64, rss, anon uint64) models.TrackedProcess {
	return models.TrackedProcess{PID: pid, Name: "core.test", StartSec: start, RSSBytes: rss, RssAnonBytes: anon}
}

func gb(f float64) uint64 { return uint64(f * float64(gib)) }

const (
	t0   = int64(20_000) // uptime at the previous run: the process is 5.5 h old
	t32  = t0 + 32*60    // 32 minutes later
	wall = 32 * time.Minute
)

func TestProcessGrowthReported(t *testing.T) {
	prev := tracked(bootA, t0, tp(123, 100, gb(60), gb(59)))
	cur := tracked(bootA, t32, tp(123, 100, gb(84), gb(83.1)))
	got := ProcessGrowth(prev, cur, wall)
	if len(got) != 1 {
		t.Fatalf("got %+v", got)
	}
	want := "core.test (pid 123) grew from 59.0 GB to 83.1 GB in 32 min"
	if got[0].Level != "INFO" || got[0].Check != "Processes" || got[0].Message != want {
		t.Errorf("got %s %s %q, want INFO Processes %q", got[0].Level, got[0].Check, got[0].Message, want)
	}
	for _, s := range append([]string{got[0].Message}, got[0].Hints...) {
		if strings.Contains(s, "leak") && !strings.Contains(s, "suggests one") {
			t.Errorf("claims a leak: %q", s)
		}
	}
}

// Without RssAnon on either side, RSS is compared.
func TestProcessGrowthFallsBackToRSS(t *testing.T) {
	prev := tracked(bootA, t0, tp(123, 100, gb(40), 0))
	cur := tracked(bootA, t32, tp(123, 100, gb(60), gb(59)))
	got := ProcessGrowth(prev, cur, wall)
	if len(got) != 1 || !strings.Contains(got[0].Message, "from 40.0 GB to 60.0 GB") {
		t.Errorf("got %+v", got)
	}
}

func TestProcessGrowthNoFinding(t *testing.T) {
	grownCur := tracked(bootA, t32, tp(123, 100, gb(84), gb(83)))
	restricted := tracked(bootA, t32, tp(123, 100, gb(84), gb(83)))
	restricted.ListRestricted = true
	cases := []struct {
		name      string
		prev, cur *models.ProcessInfo
		wall      time.Duration
	}{
		{"previous snapshot predates tracking", &models.ProcessInfo{Total: 300}, grownCur, wall},
		{"both snapshots predate tracking", &models.ProcessInfo{}, &models.ProcessInfo{}, wall},
		{"no previous snapshot", nil, grownCur, wall},
		{"rebooted, or another host (boot id differs)",
			tracked("0d9e8c7b-6a5f-4e3d-2c1b-0a9f8e7d6c5b", t0, tp(123, 100, gb(60), gb(59))), grownCur, wall},
		{"clock went backwards", tracked(bootA, t0, tp(123, 100, gb(60), gb(59))), grownCur, -5 * time.Minute},
		{"restricted run (cannot see all processes)", tracked(bootA, t0, tp(123, 100, gb(60), gb(59))), restricted, wall},
		{"pid reused by a new process (start time differs)",
			tracked(bootA, t0, tp(123, 100, gb(60), gb(59))), tracked(bootA, t32, tp(123, 21_000, gb(84), gb(83))), wall},
		{"process shrank", tracked(bootA, t0, tp(123, 100, gb(84), gb(83))), tracked(bootA, t32, tp(123, 100, gb(60), gb(59))), wall},
		{"runs only 9 minutes apart", tracked(bootA, t0, tp(123, 100, gb(60), gb(59))),
			tracked(bootA, t0+9*60, tp(123, 100, gb(84), gb(83))), 9 * time.Minute},
		{"growth under 4 GiB", tracked(bootA, t0, tp(123, 100, gb(14), gb(13))), tracked(bootA, t32, tp(123, 100, gb(17.5), gb(16.5))), wall},
		{"growth under 25% of a large process", tracked(bootA, t0, tp(123, 100, gb(81), gb(80))),
			tracked(bootA, t32, tp(123, 100, gb(96), gb(95))), wall},
		{"still under 10% of RAM", tracked(bootA, t0, tp(123, 100, gb(5), gb(4))), tracked(bootA, t32, tp(123, 100, gb(11), gb(10))), wall},
		// A database restarted 10 minutes before the previous run, filling its cache.
		{"warming up after start", tracked(bootA, t0, tp(123, t0-600, gb(20), gb(19))),
			tracked(bootA, t32, tp(123, t0-600, gb(60), gb(59))), wall},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ProcessGrowth(c.prev, c.cur, c.wall); len(got) != 0 {
				t.Errorf("got %q", got[0].Message)
			}
		})
	}
}

func TestGrowthInterval(t *testing.T) {
	for d, want := range map[time.Duration]string{
		32 * time.Minute: "32 min", 119 * time.Minute: "119 min",
		5 * time.Hour: "5 h", 80 * time.Hour: "3 days",
	} {
		if got := growthInterval(d); got != want {
			t.Errorf("growthInterval(%v) = %q, want %q", d, got, want)
		}
	}
}
