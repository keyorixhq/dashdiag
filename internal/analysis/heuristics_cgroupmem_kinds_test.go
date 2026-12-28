package analysis

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// Item 4: a systemd service with MemoryMax, a Docker or Podman container and a
// PVE VM scope go through the same verdict as an LXC container; only the label
// and the command that raises the limit differ.
func TestCgroupMemory_ServiceAndDockerShareThePath(t *testing.T) {
	svc := thrashingLXC()
	svc.Path, svc.Kind, svc.ID = "system.slice/app.service", "service", "app.service"
	dk := thrashingLXC()
	dk.Path, dk.Kind, dk.ID = "docker/0123456789abcdef", "docker", "0123456789ab"
	pod := thrashingLXC()
	pod.Path, pod.Kind, pod.ID = "machine.slice/libpod-0123456789abcdef.scope", "podman", "0123456789ab"
	vm := thrashingLXC()
	vm.Path, vm.Kind, vm.ID = "qemu.slice/101.scope", "vm", "101"
	cases := []struct {
		g          models.CgroupMemGroup
		label, fix string
	}{
		{svc, "service app.service is out of memory", "systemctl set-property app.service MemoryMax="},
		{dk, "Docker container 0123456789ab is out of memory", "docker update --memory <size> --memory-swap <size> 0123456789ab"},
		{pod, "Podman container 0123456789ab is out of memory", "podman update --memory <size> 0123456789ab"},
		{vm, "VM 101 is out of memory", "qm set 101 --memory"},
	}
	for _, c := range cases {
		got := checkCgroupMemory(models.CgroupMemoryInfo{Available: true, Groups: []models.CgroupMemGroup{c.g}})
		if len(got) != 1 || got[0].Level != "CRIT" || !strings.Contains(got[0].Message, c.label) {
			t.Errorf("%s: got %+v", c.g.Path, got)
			continue
		}
		if !strings.Contains(strings.Join(got[0].Hints, "\n"), c.fix) {
			t.Errorf("%s: hints lack %q: %v", c.g.Path, c.fix, got[0].Hints)
		}
	}
}
