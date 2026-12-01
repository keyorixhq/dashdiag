package cmd

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

func TestCPUContainerRows(t *testing.T) {
	t.Parallel()
	if rows := cpuContainerRows(nil); rows != nil {
		t.Errorf("nil guest must give no rows, got %v", rows)
	}
	if rows := cpuContainerRows(&models.ContainerGuestInfo{InContainer: true}); rows != nil {
		t.Errorf("unmeasured counters must give no rows, got %v", rows)
	}
	g := &models.ContainerGuestInfo{InContainer: true, CgroupV2Measured: true, CPUQuotaCores: 1, ThrottledPct: 60, OOMKills: 85}
	rows := cpuContainerRows(g)
	if len(rows) != 3 {
		t.Fatalf("want quota+throttled+oom rows, got %v", rows)
	}
	if rows[1].level != 1 || rows[2].level != 2 {
		t.Errorf("throttled should be WARN and OOM CRIT: %+v", rows)
	}
	ok := cpuContainerRows(&models.ContainerGuestInfo{InContainer: true, CgroupV2Measured: true, ThrottledPct: 0.3})
	if len(ok) != 1 || ok[0].level != 0 {
		t.Errorf("light throttling must stay OK: %+v", ok)
	}
}
