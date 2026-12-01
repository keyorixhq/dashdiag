//go:build linux

package collectors

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/source"
)

// In a container /proc/partitions lists the HOST's disks. An unmounted NVMe there
// must not be labelled "Windows/other OS".
func TestCollectPhysicalDrives_ContainerHostNVMeNotWindows(t *testing.T) {
	b := source.NewBundle()
	b.PutFile("/proc/mounts", []byte("rootfs / ext4 rw 0 0\n"))
	b.PutFile("/proc/partitions", []byte("major minor  #blocks  name\n\n 259        0   1000000 nvme0n1\n"))
	b.PutCached("platform/container-context", []byte(`{"InContainer":true}`))
	prev := SetSource(source.NewReplay(b))
	t.Cleanup(func() { SetSource(prev) })

	drives := collectPhysicalDrives()
	if len(drives) != 1 {
		t.Fatalf("got %d drives, want 1", len(drives))
	}
	if got := drives[0].Mounts[0]; got != "not mounted (host device, not used by this container)" {
		t.Errorf("mount note = %q, want the host-device note", got)
	}
}
