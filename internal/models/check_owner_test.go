package models

import "testing"

func TestCheckBase(t *testing.T) {
	for in, want := range map[string]string{
		"Network/DNS": "Network", "CPU Load/Steal": "CPU Load", "Disk": "Disk",
		"Cgroup": "CPUDeep", "Cgroup/x": "CPUDeep",
	} {
		if got := CheckBase(in); got != want {
			t.Errorf("CheckBase(%q) = %q, want %q", in, got, want)
		}
	}
	if CheckOwnerAlias("Disk") != "" || CheckOwnerAlias("Cgroup") != "CPUDeep" {
		t.Error("CheckOwnerAlias mismatch")
	}
}
