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

func TestUnmountedLabel(t *testing.T) {
	t.Parallel()
	const (
		host    = "not mounted (host device, not used by this container)"
		windows = "not mounted (Windows/other OS)"
		plain   = "not mounted"
	)
	tests := []struct {
		name                          string
		inContainer, hasLinux, isNVMe bool
		want                          string
	}{
		{"container wins over NVMe", true, false, true, host},
		{"container, linux fs", true, true, false, host},
		{"bare-metal NVMe without linux fs", false, false, true, windows},
		{"bare-metal NVMe with linux fs", false, true, true, plain},
		{"bare-metal SATA without linux fs", false, false, false, plain},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := unmountedLabel(tc.inContainer, tc.hasLinux, tc.isNVMe); got != tc.want {
				t.Errorf("unmountedLabel(%v,%v,%v) = %q, want %q", tc.inContainer, tc.hasLinux, tc.isNVMe, got, tc.want)
			}
		})
	}
}

// A missing /proc/mounts must not fail the drive listing: drives still appear,
// just with no mounts attributed.
func TestCollectPhysicalDrives_MountsUnreadable(t *testing.T) {
	b := source.NewBundle()
	b.PutFile("/proc/partitions", []byte("major minor  #blocks  name\n\n   8        0   1000000 sda\n"))
	b.PutCached("platform/container-context", []byte(`{"InContainer":false}`))
	prev := SetSource(source.NewReplay(b))
	t.Cleanup(func() { SetSource(prev) })

	drives := collectPhysicalDrives()
	if len(drives) != 1 || drives[0].Name != "sda" {
		t.Fatalf("got %+v, want one drive sda", drives)
	}
	if got := drives[0].Mounts[0]; got != "not mounted" {
		t.Errorf("mount note = %q, want plain \"not mounted\"", got)
	}
}
