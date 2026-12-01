//go:build linux

package collectors

import (
	"errors"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// holdersSource serves a tiny /sys/block tree: nvme1n1 has a partition whose
// holders directory lists md0 (a RAID member); nvme0n1 has no holders.
type holdersSource struct {
	source.Source
}

func (holdersSource) ReadDir(dir string) ([]string, error) {
	switch dir {
	case "/sys/block/nvme1n1":
		return []string{"holders", "nvme1n1p1", "queue", "size"}, nil
	case "/sys/block/nvme1n1/nvme1n1p1/holders":
		return []string{"md0"}, nil
	case "/sys/block/nvme1n1/holders":
		return nil, nil
	default:
		return nil, errors.New("no such file or directory")
	}
}

func TestDiskHolders_RAIDMemberIsInUse(t *testing.T) {
	defer SetSource(SetSource(holdersSource{}))
	if got := diskHolders("nvme1n1"); len(got) != 1 || got[0] != "md0" {
		t.Errorf("diskHolders(nvme1n1) = %v, want [md0]", got)
	}
	if got := diskHolders("nvme0n1"); len(got) != 0 {
		t.Errorf("diskHolders(nvme0n1) = %v, want none", got)
	}
}

func TestIsVirtualDisk_QEMUHarddiskModel(t *testing.T) {
	if !isVirtualDisk(models.PhysicalDrive{Name: "sda", Model: "QEMU HARDDISK"}) {
		t.Error("QEMU HARDDISK must be recognised as a virtual disk (so it is not typed HDD)")
	}
	if isVirtualDisk(models.PhysicalDrive{Name: "sda", Model: "WDC WD2003FYYS"}) {
		t.Error("a real WDC model must not be virtual")
	}
}
