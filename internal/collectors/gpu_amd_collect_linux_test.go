//go:build linux

package collectors

import (
	"context"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// pciFn is one synthetic /sys/bus/pci/devices entry. An empty class leaves the
// class file unrecorded, as in a bundle captured before the AMD scan existed.
type pciFn struct{ addr, vendor, class, uevent string }

func seedPCI(b *source.Bundle, fns ...pciFn) {
	paths := make([]string, 0, len(fns))
	for _, f := range fns {
		d := "/sys/bus/pci/devices/" + f.addr
		paths = append(paths, d)
		b.PutFile(d+"/vendor", []byte(f.vendor+"\n"))
		if f.class != "" {
			b.PutFile(d+"/class", []byte(f.class+"\n"))
		}
		b.PutFile(d+"/uevent", []byte(f.uevent))
	}
	b.PutGlob("/sys/bus/pci/devices/*", paths)
}

// Values measured on an Instinct MI300X VF (vendor 0x1002, device 0x74b5,
// class 0x120000) with amdgpu not loaded, or loaded with the device unbound:
// in both cases the uevent has no DRIVER= line.
var mi300xUnbound = pciFn{"0000:83:00.0", "0x1002", "0x120000",
	"PCI_CLASS=120000\nPCI_ID=1002:74B5\nPCI_SUBSYS_ID=1002:74A1\nPCI_SLOT_NAME=0000:83:00.0\n"}

// TestGPUCollector_Collect_AMDNoDriver is the MI300X host as measured: card0 is
// a virtio display, nvidia-smi is not installed, the GPU has no driver bound.
// Before the fix this collected an empty GPUInfo ("no GPU detected", health OK).
func TestGPUCollector_Collect_AMDNoDriver(t *testing.T) {
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutGlob(gpuDRMCardGlob, []string{"/sys/class/drm/card0"})
		b.PutFile("/sys/class/drm/card0/device/vendor", []byte("0x1af4\n"))
		b.PutCmdNotFound("nvidia-smi", nvidiaSMIQueryArgs)
		seedPCI(b,
			pciFn{"0000:00:01.0", "0x1af4", "0x030000", "DRIVER=virtio-pci\n"},
			mi300xUnbound,
		)
	})
	got, err := NewGPUCollector().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	info := got.(*models.GPUInfo)
	if len(info.Devices) != 0 || info.Status != "" {
		t.Errorf("Devices=%+v Status=%q, want none", info.Devices, info.Status)
	}
	if len(info.NoDriver) != 1 || info.NoDriver[0] != (models.GPUDetected{Name: "AMD Instinct MI300X VF", Vendor: "amd", PCIAddr: "0000:83:00.0"}) {
		t.Errorf("NoDriver = %+v, want the MI300X", info.NoDriver)
	}
}

// TestGPUCollector_Collect_MixedNvidiaAndUnboundAMD: both vendors without a
// driver. The NVIDIA status reason counts only the NVIDIA GPU.
func TestGPUCollector_Collect_MixedNvidiaAndUnboundAMD(t *testing.T) {
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutGlob(gpuDRMCardGlob, nil)
		b.PutCmdNotFound("nvidia-smi", nvidiaSMIQueryArgs)
		seedPCI(b,
			pciFn{"0000:01:00.0", "0x10de", "0x030000", "PCI_ID=10DE:2204\nPCI_SLOT_NAME=0000:01:00.0\n"},
			mi300xUnbound,
		)
	})
	got, err := NewGPUCollector().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	info := got.(*models.GPUInfo)
	if info.Status != gpuStatusNoDriver || info.StatusReason != "1 NVIDIA GPU(s) found without proprietary driver — nvidia-smi unavailable" {
		t.Errorf("Status=%q Reason=%q", info.Status, info.StatusReason)
	}
	if len(info.NoDriver) != 2 || info.NoDriver[0].Vendor != "nvidia" || info.NoDriver[1].Vendor != "amd" {
		t.Errorf("NoDriver = %+v, want one NVIDIA then one AMD", info.NoDriver)
	}
}
