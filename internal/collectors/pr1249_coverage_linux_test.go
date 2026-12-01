//go:build linux

package collectors

import (
	"errors"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// hwmonLinkSource serves one NVMe hwmon sensor whose device symlink points at
// the controller, so collectHwmonThermals can attribute the sensor to a drive.
type hwmonLinkSource struct {
	source.Source
}

func (hwmonLinkSource) ReadDir(dir string) ([]string, error) {
	if dir == "/sys/class/hwmon" {
		return []string{"hwmon0"}, nil
	}
	return nil, errors.New("no such file or directory")
}

func (hwmonLinkSource) ReadFile(path string) ([]byte, error) {
	switch path {
	case "/sys/class/hwmon/hwmon0/name":
		return []byte("nvme\n"), nil
	case "/sys/class/hwmon/hwmon0/temp1_input":
		return []byte("41000\n"), nil
	}
	return nil, errors.New("no such file or directory")
}

func (hwmonLinkSource) Glob(pattern string) ([]string, error) {
	return []string{"/sys/class/hwmon/hwmon0/temp1_input"}, nil
}

func (hwmonLinkSource) Readlink(path string) (string, error) {
	if path == "/sys/class/hwmon/hwmon0/device" {
		return "../../nvme/nvme1", nil
	}
	return "", errors.New("no such file or directory")
}

func TestCollectHwmonThermals_NVMeDeviceFromSymlink(t *testing.T) {
	defer SetSource(SetSource(hwmonLinkSource{}))
	info := &models.HardwareInfo{}
	collectHwmonThermals(info)
	if len(info.Thermals) != 1 || info.Thermals[0].Device != "nvme1" {
		t.Fatalf("Thermals = %+v, want one sensor with Device=nvme1", info.Thermals)
	}
}

func TestDriveMounts_Branches(t *testing.T) {
	defer SetSource(SetSource(holdersSource{}))
	mounts := map[string][]string{"sda1": {"/boot"}, "sda2": {"/"}}
	fstype := map[string]string{"sda1": "ext4", "sda2": "xfs"}

	got := driveMounts("sda", false, false, mounts, fstype)
	if len(got) != 2 || got[0] != "sda1->/boot" || got[1] != "sda2->/" {
		t.Errorf("mounted disk = %v, want sorted partition mounts", got)
	}
	if got := driveMounts("nvme1n1", true, false, nil, nil); len(got) != 1 || got[0] != "in use by md0" {
		t.Errorf("md member = %v, want [in use by md0]", got)
	}
	if got := driveMounts("nvme0n1", true, false, nil, nil); len(got) != 1 || got[0] != "not mounted (Windows/other OS)" {
		t.Errorf("unmounted nvme = %v, want Windows/other OS note", got)
	}
	if got := driveMounts("nvme1n1", true, true, nil, nil); len(got) != 1 || got[0] != unmountedLabel(true, false, true) {
		t.Errorf("host md member seen from a container = %v, want the host-device label", got)
	}
	if got := driveMounts("sdb", false, false, nil, nil); len(got) != 1 || got[0] != "not mounted" {
		t.Errorf("unmounted sata = %v, want not mounted", got)
	}
}
