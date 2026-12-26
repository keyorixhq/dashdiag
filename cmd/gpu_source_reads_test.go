package cmd

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/collectors"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// DD-AMD-2 item 6: the no-driver hints and the capture GPU autodetect read
// through the active source, so a replayed bundle answers for the captured
// host. Synthetic bundles only.

// TestModuleLoaded_ReadsActiveSource: a bundle that recorded /sys/module/amdgpu
// and /sys/module/nvidia reports both loaded, whatever the replaying host has;
// an empty bundle reports neither (and the probe is not a recording gap).
func TestModuleLoaded_ReadsActiveSource(t *testing.T) {
	b := source.NewBundle()
	b.PutStat("/sys/module/amdgpu", source.FileMeta{IsDir: true})
	b.PutStat("/sys/module/nvidia", source.FileMeta{IsDir: true})
	prev := collectors.SetSource(source.NewReplay(b))
	gotAMD, gotNV := amdgpuModuleLoaded(), nvidiaModuleLoaded()
	collectors.SetSource(prev)
	if !gotAMD || !gotNV {
		t.Errorf("recorded modules: amdgpu=%v nvidia=%v, want both true", gotAMD, gotNV)
	}

	rp := source.NewReplay(source.NewBundle())
	prev = collectors.SetSource(rp)
	gotAMD, gotNV = amdgpuModuleLoaded(), nvidiaModuleLoaded()
	collectors.SetSource(prev)
	if gotAMD || gotNV {
		t.Errorf("empty bundle: amdgpu=%v nvidia=%v, want both false", gotAMD, gotNV)
	}
}

// TestDetectGPUPresence_PCIOnly: no DRM card node (no driver bound), but an
// NVIDIA or AMD GPU on the PCI bus, is a GPU host. Other PCI devices are not.
func TestDetectGPUPresence_PCIOnly(t *testing.T) {
	for _, c := range []struct {
		name, vendor, class string
		want                bool
	}{
		{"AMD Instinct accelerator", "0x1002", "0x120000", true},
		{"AMD display controller", "0x1002", "0x030000", true},
		{"NVIDIA 3D controller", "0x10de", "0x030200", true},
		{"AMD audio function", "0x1002", "0x040300", false},
		{"Intel NIC", "0x8086", "0x020000", false},
	} {
		b := source.NewBundle()
		b.PutGlob("/sys/class/drm/card*", nil)
		b.PutGlob("/sys/bus/pci/devices/*", []string{"/sys/bus/pci/devices/0000:83:00.0"})
		b.PutFile("/sys/bus/pci/devices/0000:83:00.0/vendor", []byte(c.vendor+"\n"))
		b.PutFile("/sys/bus/pci/devices/0000:83:00.0/class", []byte(c.class+"\n"))
		prev := collectors.SetSource(source.NewReplay(b))
		got := detectGPUPresence()
		collectors.SetSource(prev)
		if got != c.want {
			t.Errorf("%s: detectGPUPresence = %v, want %v", c.name, got, c.want)
		}
	}
}
