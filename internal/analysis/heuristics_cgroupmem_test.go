package analysis

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

// thrashingLXC is the reported case (synthetic id): 4.0 of 4.0 GB, almost all
// anonymous memory, swap full, the whole group stalled 9% of the last minute
// and reading its program pages back from disk.
func thrashingLXC() models.CgroupMemGroup {
	return models.CgroupMemGroup{
		Path: "lxc/123", Kind: "lxc", ID: "123",
		LimitBytes: 4261412864, HighBytes: 4261412864, CurrentBytes: 4287217664,
		StatKnown: true, AnonBytes: 4164861952, FileBytes: 50532352,
		SwapKnown: true, SwapMaxBytes: 536870912, SwapCurrentBytes: 536801280,
		PressureKnown: true, MemFullAvg10: 11, MemFullAvg60: 9, IOFullAvg60: 90,
		RefaultRateKnown: true, RefaultBytesPerSec: 40 << 20,
		RefaultsTotal: 1482143467,
	}
}

func hungIn(n int, cgroup string) []models.ProcessState {
	out := make([]models.ProcessState, n)
	for i := range out {
		out[i] = models.ProcessState{PID: 1000 + i, Name: "worker", State: "D", Cgroup: cgroup}
	}
	return out
}

// thrashHost is the whole reported picture through ApplyThresholds: hungs all
// inside lxc/123, a host IO stall, the PVE guest name, and the group itself.
func thrashHost(g models.CgroupMemGroup) []runner.Result {
	return []runner.Result{
		{Name: "Processes", Data: models.ProcessInfo{Total: 900, HungCount: 57, HungProcs: hungIn(57, "/lxc/123/ns/system.slice/app.service")}},
		{Name: "PVE", Data: &models.PVEInfo{Guests: []models.PVEGuest{{VMID: 123, Name: "app-ct", Type: "lxc"}}}},
		{Name: "Pressure", Data: models.PressureInfo{Available: true, IOFull: models.PSILine{Avg10: 50, Avg60: 52}}},
		{Name: "CgroupMemory", Data: &models.CgroupMemoryInfo{Available: true, SampleSec: 0.5, Groups: []models.CgroupMemGroup{g}}},
	}
}

func cgMemInsights(in []models.Insight) []models.Insight {
	var out []models.Insight
	for _, i := range in {
		if i.Check == "CgroupMemory" {
			out = append(out, i)
		}
	}
	return out
}

// TestCgroupMemory_ReportedCaseIsCrit is the item-2 regression: on the base
// nothing names the container; with the fix one CRIT names it, its PVE name,
// the limit, full swap, the re-reads and that all hung processes are in it.
func TestCgroupMemory_ReportedCaseIsCrit(t *testing.T) {
	all := ApplyThresholds(thrashHost(thrashingLXC()), defaultThresh, platform.EnvBareMetal, platform.ContainerContext{})
	got := cgMemInsights(all)
	if len(got) != 1 || got[0].Level != "CRIT" {
		t.Fatalf("want one CgroupMemory CRIT, got %+v", got)
	}
	msg := got[0].Message
	for _, want := range []string{"container 123 (app-ct) is out of memory", "4.0 of 4.0 GB", "swap full", "keeps re-reading its programs from disk (40 MB/s)", "57 of 57 hung processes are in it"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message %q lacks %q", msg, want)
		}
	}
	hints := strings.Join(got[0].Hints, "\n")
	for _, want := range []string{"pct set 123 --memory", "pct exec 123 -- ps aux --sort=-rss", "MaxRAMPercentage", "no OOM kill"} {
		if !strings.Contains(hints, want) {
			t.Errorf("hints lack %q:\n%s", want, hints)
		}
	}
}

func TestCgroupMemory_DoesNotFire(t *testing.T) {
	mod := func(f func(*models.CgroupMemGroup)) models.CgroupMemGroup {
		g := thrashingLXC()
		f(&g)
		return g
	}
	cases := []struct {
		name string
		g    models.CgroupMemGroup
	}{
		{"limit full of page cache", mod(func(g *models.CgroupMemGroup) {
			g.AnonBytes, g.FileBytes = 1<<30, 3<<30
		})},
		{"high lifetime refault count, no current pressure or refaults", mod(func(g *models.CgroupMemGroup) {
			g.MemFullAvg10, g.MemFullAvg60, g.RefaultBytesPerSec = 0, 0, 0
		})},
		{"below the limit", mod(func(g *models.CgroupMemGroup) { g.CurrentBytes = 3 << 30 })},
		{"no limit", mod(func(g *models.CgroupMemGroup) { g.LimitBytes = 0 })},
		{"memory.stat unreadable", mod(func(g *models.CgroupMemGroup) {
			g.StatKnown, g.AnonBytes, g.FileBytes = false, 0, 0
		})},
		{"pressure and rate unknown (non-root / missing files)", mod(func(g *models.CgroupMemGroup) {
			g.PressureKnown, g.RefaultRateKnown = false, false
		})},
	}
	for _, c := range cases {
		if got := checkCgroupMemory(models.CgroupMemoryInfo{Available: true, Groups: []models.CgroupMemGroup{c.g}}); len(got) != 0 {
			t.Errorf("%s: want no finding, got %+v", c.name, got)
		}
	}
	// cgroup v1 / old replay bundle: the collector's zero value.
	all := ApplyThresholds([]runner.Result{
		{Name: "Processes", Data: models.ProcessInfo{HungCount: 57, HungProcs: hungIn(57, "")}},
		{Name: "CgroupMemory", Data: &models.CgroupMemoryInfo{}},
	}, defaultThresh, platform.EnvBareMetal, platform.ContainerContext{})
	if got := cgMemInsights(all); len(got) != 0 {
		t.Errorf("zero value must give no finding, got %+v", got)
	}
}

func TestCgroupMemory_WarnBand(t *testing.T) {
	g := thrashingLXC()
	g.MemFullAvg10, g.MemFullAvg60, g.RefaultBytesPerSec = 0, 1.5, 0
	got := checkCgroupMemory(models.CgroupMemoryInfo{Groups: []models.CgroupMemGroup{g}})
	if len(got) != 1 || got[0].Level != "WARN" || !strings.Contains(got[0].Message, "stall waiting for memory") {
		t.Fatalf("want WARN stall, got %+v", got)
	}
}

func TestCgroupMemory_UnsafeNamesNeverEchoed(t *testing.T) {
	g := thrashingLXC()
	g.Kind, g.ID, g.Path = "other", "x;rm -rf /", "evil dir/$(id)"
	got := checkCgroupMemory(models.CgroupMemoryInfo{
		Groups:  []models.CgroupMemGroup{g},
		Context: models.CgroupMemContext{GuestNames: map[string]string{"x;rm -rf /": "a b"}},
	})
	if len(got) != 1 {
		t.Fatalf("want one finding, got %+v", got)
	}
	all := got[0].Message + strings.Join(got[0].Hints, "\n")
	if strings.Contains(all, "rm -rf") || strings.Contains(all, "$(id)") || !strings.Contains(all, "<cgroup>") {
		t.Errorf("unsafe name leaked or not replaced: %s", all)
	}
	if cg, _ := dominantHungCgroup(hungIn(3, "/evil dir/$(id)")); cg != "" {
		t.Errorf("unsafe dominant cgroup must not be named, got %q", cg)
	}
}

func TestWorkloadCgroup(t *testing.T) {
	cases := map[string]string{
		"/lxc/123/ns/init.scope":           "lxc/123",
		"/system.slice/nginx.service":      "system.slice/nginx.service",
		"/qemu.slice/101.scope":            "qemu.slice/101.scope",
		"/docker/abc":                      "docker/abc",
		"/user.slice/user-0.slice/x.scope": "user.slice/user-0.slice",
		"/lxc.payload.web/init.scope":      "lxc.payload.web",
		"/":                                "",
		"":                                 "",
	}
	for in, want := range cases {
		if got := workloadCgroup(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
	if cg, n := dominantHungCgroup(append(hungIn(2, "/lxc/1"), hungIn(2, "/lxc/2")...)); cg != "" || n != 0 {
		t.Errorf("no majority must give none, got %q %d", cg, n)
	}
}
