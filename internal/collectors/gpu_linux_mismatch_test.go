//go:build linux

package collectors

import (
	"context"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

var nvidiaSMIQueryArgs = []string{
	"--query-gpu=index,name,temperature.gpu,utilization.gpu,memory.used,memory.total,power.draw,driver_version,power.limit",
	"--format=csv,noheader,nounits",
}

func TestClassifyNvidiaFailure_DriverLibraryMismatch(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("nvidia-smi", nvidiaSMIQueryArgs,
			"Failed to initialize NVML: Driver/library version mismatch\nNVML library version: 550.54\n", 18)
		// The kernel module is bound, so detectNvidiaWithoutSMI would skip the card.
		b.PutGlob(gpuDRMCardGlob, []string{"/sys/class/drm/card0"})
		b.PutFile("/sys/class/drm/card0/device/vendor", []byte("0x10de\n"))
		b.PutFile("/sys/class/drm/card0/device/uevent", []byte("DRIVER=nvidia\nPCI_ID=10DE:2204\n"))
	})
	info := &models.GPUInfo{}
	classifyNvidiaFailure(context.Background(), info, true)
	if info.Status != gpuStatusMismatch {
		t.Fatalf("Status = %q, want %q", info.Status, gpuStatusMismatch)
	}
	if info.StatusReason != "nvidia-smi: Failed to initialize NVML: Driver/library version mismatch" {
		t.Errorf("StatusReason = %q", info.StatusReason)
	}
}

func TestClassifyNvidiaFailure_PCIPresentNoDriver(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmdNotFound("nvidia-smi", nvidiaSMIQueryArgs)
		b.PutGlob("/sys/bus/pci/devices/*", []string{
			"/sys/bus/pci/devices/0000:01:00.0", "/sys/bus/pci/devices/0000:01:00.1", "/sys/bus/pci/devices/0000:02:00.0",
		})
		b.PutFile("/sys/bus/pci/devices/0000:01:00.0/vendor", []byte("0x10de\n"))
		b.PutFile("/sys/bus/pci/devices/0000:01:00.0/class", []byte("0x030000\n"))
		b.PutFile("/sys/bus/pci/devices/0000:01:00.0/uevent", []byte("PCI_ID=10DE:2204\nPCI_SLOT_NAME=0000:01:00.0\n"))
		// HDMI audio function of the same card: not a display device.
		b.PutFile("/sys/bus/pci/devices/0000:01:00.1/vendor", []byte("0x10de\n"))
		b.PutFile("/sys/bus/pci/devices/0000:01:00.1/class", []byte("0x040300\n"))
		// vfio-pci passthrough GPU: by design, not reported.
		b.PutFile("/sys/bus/pci/devices/0000:02:00.0/vendor", []byte("0x10de\n"))
		b.PutFile("/sys/bus/pci/devices/0000:02:00.0/class", []byte("0x030200\n"))
		b.PutFile("/sys/bus/pci/devices/0000:02:00.0/uevent", []byte("DRIVER=vfio-pci\n"))
	})
	info := &models.GPUInfo{}
	classifyNvidiaFailure(context.Background(), info, false)
	if info.Status != gpuStatusNoDriver || len(info.NoDriver) != 1 {
		t.Fatalf("Status=%q NoDriver=%+v", info.Status, info.NoDriver)
	}
	if got := info.NoDriver[0]; got.PCIAddr != "0000:01:00.0" || got.Name != "NVIDIA GPU (2204)" {
		t.Errorf("NoDriver[0] = %+v", got)
	}
}

func TestClassifyNvidiaFailure_NoNvidiaHardware(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmdNotFound("nvidia-smi", nvidiaSMIQueryArgs)
		b.PutGlob("/sys/bus/pci/devices/*", []string{"/sys/bus/pci/devices/0000:00:02.0"})
		b.PutFile("/sys/bus/pci/devices/0000:00:02.0/vendor", []byte("0x8086\n"))
		b.PutFile("/sys/bus/pci/devices/0000:00:02.0/class", []byte("0x030000\n"))
	})
	info := &models.GPUInfo{}
	classifyNvidiaFailure(context.Background(), info, false)
	if info.Status != "" || len(info.NoDriver) != 0 {
		t.Errorf("non-NVIDIA host must stay silent, got %+v", info)
	}
}

func TestClassifyNvidiaFailure_BoundDriverSMIFails(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("nvidia-smi", nvidiaSMIQueryArgs,
			"NVIDIA-SMI has failed because it couldn't communicate with the NVIDIA driver.\n", 9)
		b.PutGlob(gpuDRMCardGlob, []string{"/sys/class/drm/card0"})
		b.PutFile("/sys/class/drm/card0/device/vendor", []byte("0x10de\n"))
		b.PutFile("/sys/class/drm/card0/device/uevent", []byte("DRIVER=nvidia\n"))
	})
	info := &models.GPUInfo{}
	classifyNvidiaFailure(context.Background(), info, true)
	if info.Status != gpuStatusSMIError {
		t.Fatalf("Status = %q, want %q", info.Status, gpuStatusSMIError)
	}
}
