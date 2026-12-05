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

func TestCPUContainerRows_HiddenLimit(t *testing.T) {
	t.Parallel()
	// Proxmox LXC: cpu.max reads "max" and nothing is throttled in the guest's
	// cgroup namespace while the host throttles the container; pressure is high.
	g := &models.ContainerGuestInfo{InContainer: true, CgroupV2Measured: true, CPUPressureKnown: true, CPUPressureSome60: 83.7}
	var found bool
	for _, r := range cpuContainerRows(g) {
		if r.label == "CPU quota:" {
			found = true
			if r.level != 0 {
				t.Errorf("the hint must not add a second WARN (pressure row already does): %+v", r)
			}
		}
	}
	if !found {
		t.Errorf("high pressure with no visible quota must hint at an outside limit: %+v", cpuContainerRows(g))
	}
	// No hint when pressure is low, when a quota is visible, or when throttling is visible.
	for name, c := range map[string]*models.ContainerGuestInfo{
		"low pressure":  {InContainer: true, CgroupV2Measured: true, CPUPressureKnown: true, CPUPressureSome60: 1},
		"quota visible": {InContainer: true, CgroupV2Measured: true, CPUPressureKnown: true, CPUPressureSome60: 80, CPUQuotaCores: 0.5},
		"throttled":     {InContainer: true, CgroupV2Measured: true, CPUPressureKnown: true, CPUPressureSome60: 80, ThrottledPct: 40},
	} {
		for _, r := range cpuContainerRows(c) {
			if r.label == "CPU quota:" && c.CPUQuotaCores <= 0 {
				t.Errorf("%s: unexpected hidden-limit hint %+v", name, r)
			}
		}
	}
}
