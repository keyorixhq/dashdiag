package analysis

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

// TestCgroupMemory_HungAndCorrelation is the item-3 regression: the hung
// finding names the cgroup holding them, and one correlated CRIT — the top
// catch — names the container instead of the symptoms.
func TestCgroupMemory_HungAndCorrelation(t *testing.T) {
	all := ApplyThresholds(thrashHost(thrashingLXC()), defaultThresh, platform.EnvBareMetal, platform.ContainerContext{})
	got := cgMemInsights(all)
	if len(got) != 1 {
		t.Fatalf("want one CgroupMemory finding, got %+v", got)
	}
	msg := got[0].Message

	// The hung-process finding says where they are.
	var proc *models.Insight
	for i := range all {
		if all[i].Check == "Processes" && all[i].Level == "CRIT" {
			proc = &all[i]
		}
	}
	if proc == nil || !strings.Contains(proc.Message, "57 of them in cgroup lxc/123") {
		t.Errorf("hung finding does not name the dominant cgroup: %+v", proc)
	}

	// One correlated finding, and it is the top catch.
	corrs := Correlate(all)
	c := corrByName(corrs, "Memory-Limit Thrashing")
	if c == nil || c.Level != "CRIT" || c.Summary != msg {
		t.Fatalf("want the Memory-Limit Thrashing correlation with the CgroupMemory summary, got %+v", corrs)
	}
	// render.ComputeTopCatch takes the first CRIT correlation in rule order.
	for _, x := range corrs {
		if x.Level == "CRIT" {
			if x.Name != "Memory-Limit Thrashing" {
				t.Errorf("top catch would be %q, not the thrashing container", x.Name)
			}
			break
		}
	}
}

func TestCgroupMemory_CorrelationNeedsBoth(t *testing.T) {
	g := thrashingLXC()
	g.MemFullAvg10, g.MemFullAvg60, g.RefaultBytesPerSec = 0, 1.5, 0
	got := checkCgroupMemory(models.CgroupMemoryInfo{Groups: []models.CgroupMemGroup{g}})
	// A WARN group alone does not make the correlation.
	if c := corrByName(Correlate(append(got, models.Insight{Level: "CRIT", Check: "Processes", Message: "57 hung"})), "Memory-Limit Thrashing"); c != nil {
		t.Errorf("WARN must not correlate, got %+v", c)
	}
	// CRIT without hungs or an IO/pressure signal does not correlate either.
	crit := checkCgroupMemory(models.CgroupMemoryInfo{Groups: []models.CgroupMemGroup{thrashingLXC()}})
	if c := corrByName(Correlate(crit), "Memory-Limit Thrashing"); c != nil {
		t.Errorf("CRIT alone must not correlate, got %+v", c)
	}
	// No thrashing group (cgroup v1 / old bundle): hungs alone do not correlate.
	all := ApplyThresholds([]runner.Result{
		{Name: "Processes", Data: models.ProcessInfo{HungCount: 57, HungProcs: hungIn(57, "")}},
		{Name: "CgroupMemory", Data: &models.CgroupMemoryInfo{}},
	}, defaultThresh, platform.EnvBareMetal, platform.ContainerContext{})
	if c := corrByName(Correlate(all), "Memory-Limit Thrashing"); c != nil {
		t.Errorf("no correlation without a thrashing group, got %+v", c)
	}
	for _, i := range all {
		if i.Check == "Processes" && strings.Contains(i.Message, "in cgroup") {
			t.Errorf("no cgroup known: the hung finding must not name one: %s", i.Message)
		}
	}
}
