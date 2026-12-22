package render

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

// The cgroup v2 insights come from the CPUDeep collector but are named "Cgroup".
// Every per-collector surface must attribute them to CPUDeep.
func cgroupRun() ([]runner.Result, []models.Insight) {
	results := []runner.Result{{Name: "CPUDeep", Data: models.HealthDeepInfo{}}}
	insights := []models.Insight{{Level: "CRIT", Check: "Cgroup", Message: "app.slice CPU throttled 40%"}}
	return results, insights
}

func TestPrometheus_CgroupInsightCountsForCPUDeep(t *testing.T) {
	results, insights := cgroupRun()
	prom := PrometheusMetrics(results, insights)
	if !strings.Contains(prom, `dsd_check_status{check="cpudeep"} 2`) {
		t.Errorf("cpudeep series must carry the cgroup CRIT:\n%s", prom)
	}
}

func TestJSONChecks_CgroupInsightCountsForCPUDeep(t *testing.T) {
	results, insights := cgroupRun()
	out := BuildJSONOutput(results, insights)
	for _, c := range out.Checks {
		if c.Name == "CPUDeep" {
			if c.Status != "CRIT" {
				t.Errorf("CPUDeep status = %q, want CRIT", c.Status)
			}
			return
		}
	}
	t.Fatalf("no CPUDeep check in %+v", out.Checks)
}

func TestInsightForResult_CgroupBelongsToCPUDeep(t *testing.T) {
	_, insights := cgroupRun()
	if got := insightForResult("CPUDeep", insights); got == nil || got.Check != "Cgroup" {
		t.Errorf("insightForResult(CPUDeep) = %+v, want the Cgroup insight", got)
	}
}

func TestInsightOwner_CgroupBelongsToCPUDeep(t *testing.T) {
	if got := insightOwner("Cgroup", []string{"CPU Load", "CPUDeep"}); got != "CPUDeep" {
		t.Errorf("owner = %q, want CPUDeep", got)
	}
}
