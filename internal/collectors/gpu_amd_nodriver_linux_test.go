//go:build linux

package collectors

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

func withReplay(t *testing.T, seed func(b *source.Bundle)) *source.Replay {
	t.Helper()
	b := source.NewBundle()
	seed(b)
	rp := source.NewReplay(b)
	prev := SetSource(rp)
	t.Cleanup(func() { SetSource(prev) })
	return rp
}

func TestDetectAMDPCIWithoutDriver_OnlyUnboundGPUs(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		seedPCI(b,
			mi300xUnbound,
			// Display-class Radeon with no driver: reported.
			pciFn{"0000:03:00.0", "0x1002", "0x030000", "PCI_ID=1002:73BF\nPCI_SLOT_NAME=0000:03:00.0\n"},
			// GPU bound to amdgpu: has a DRM card, collected as a device instead.
			pciFn{"0000:04:00.0", "0x1002", "0x030000", "DRIVER=amdgpu\nPCI_ID=1002:744C\n"},
			// Old Radeon bound to radeon: also has a DRM card.
			pciFn{"0000:05:00.0", "0x1002", "0x030000", "DRIVER=radeon\nPCI_ID=1002:6798\n"},
			// vfio-pci passthrough Instinct: by design, not reported.
			pciFn{"0000:06:00.0", "0x1002", "0x120000", "DRIVER=vfio-pci\nPCI_ID=1002:74A1\n"},
			// Other AMD functions, none bound: never a GPU.
			pciFn{"0000:03:00.1", "0x1002", "0x040300", "PCI_ID=1002:AB28\n"}, // HDMI audio
			pciFn{"0000:00:01.1", "0x1022", "0x060400", "PCI_ID=1022:14AB\n"}, // bridge (AMD CPU vendor id)
			pciFn{"0000:00:01.2", "0x1002", "0x060400", "PCI_ID=1002:1478\n"}, // bridge
			pciFn{"0000:07:00.3", "0x1002", "0x0c0330", "PCI_ID=1002:15B6\n"}, // USB
			pciFn{"0000:07:00.2", "0x1002", "0x108000", "PCI_ID=1002:1649\n"}, // crypto coprocessor
			pciFn{"0000:07:00.1", "0x1002", "0x118000", "PCI_ID=1002:1502\n"}, // NPU
			pciFn{"0000:07:00.4", "0x1002", "0x120100", "PCI_ID=1002:1234\n"}, // other 0x12 subclass
			// Unbound NVIDIA GPU: the NVIDIA scan owns it.
			pciFn{"0000:01:00.0", "0x10de", "0x030000", "PCI_ID=10DE:2204\n"},
		)
	})
	got := detectAMDPCIWithoutDriver()
	want := []models.GPUDetected{
		{Name: "AMD Instinct MI300X VF", Vendor: "amd", PCIAddr: "0000:83:00.0"},
		{Name: "AMD GPU (73BF)", Vendor: "amd", PCIAddr: "0000:03:00.0"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestDetectAMDPCIWithoutDriver_OtherDriverAnnotated(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		seedPCI(b, pciFn{"0000:83:00.0", "0x1002", "0x120000", "DRIVER=pci-stub\nPCI_ID=1002:74B5\n"})
	})
	got := detectAMDPCIWithoutDriver()
	if len(got) != 1 || got[0].Name != "AMD Instinct MI300X VF [pci-stub]" {
		t.Fatalf("got %+v, want one entry annotated [pci-stub]", got)
	}
}

// TestDetectAMDPCIWithoutDriver_OlderBundle: bundles captured before the AMD
// scan never recorded the PCI listing (NVIDIA host with a working nvidia-smi),
// or recorded it with the vendor file but not the class file (non-NVIDIA host:
// the NVIDIA PCI scan reads vendor and stops). Replay must neither invent a GPU
// nor mark the GPU check "not recorded".
func TestDetectAMDPCIWithoutDriver_OlderBundle(t *testing.T) {
	t.Run("no PCI listing", func(t *testing.T) {
		rp := withReplay(t, func(*source.Bundle) {})
		if got := detectAMDPCIWithoutDriver(); got != nil {
			t.Errorf("got %+v, want nil", got)
		}
		if rp.Gaps() != 0 {
			t.Errorf("Gaps = %d, want 0", rp.Gaps())
		}
	})
	t.Run("vendor without class", func(t *testing.T) {
		rp := withReplay(t, func(b *source.Bundle) {
			seedPCI(b, pciFn{"0000:83:00.0", "0x1002", "", "PCI_ID=1002:74B5\n"})
		})
		if got := detectAMDPCIWithoutDriver(); got != nil {
			t.Errorf("got %+v, want nil", got)
		}
		if rp.Gaps() != 0 {
			t.Errorf("Gaps = %d, want 0", rp.Gaps())
		}
	})
}

func TestIsAMDGPUClass(t *testing.T) {
	for class, want := range map[string]bool{
		"0x030000": true, "0x030200": true, "0x038000": true, "0x120000": true,
		"0x040300": false, "0x060400": false, "0x0c0330": false, "0x108000": false,
		"0x118000": false, "0x120100": false, "": false, "0x03": false, "garbage": false,
	} {
		if got := isGPUPCIClass(class); got != want {
			t.Errorf("isGPUPCIClass(%q) = %v, want %v", class, got, want)
		}
	}
}
