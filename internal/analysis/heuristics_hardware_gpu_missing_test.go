package analysis

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// DD-GPU-MISSING-1: GPUs bound to their driver but not served, and nvidia-smi
// output dsd cannot read.

func TestCheckGPU_NvidiaMissingIsCritWithAddress(t *testing.T) {
	t.Parallel()
	gpu := models.GPUInfo{
		Devices: []models.GPUDevice{{Index: 0, Name: "H100", Vendor: "nvidia", TempC: 35, MemTotalMB: 81559}},
		Missing: []models.GPUDetected{{Name: "NVIDIA GPU (2330)", Vendor: "nvidia", PCIAddr: "0000:48:00.0"}},
	}
	if !hasInsightMsg(checkGPU(gpu), "CRIT", "not listed by nvidia-smi (0000:48:00.0)") {
		t.Errorf("got %+v", checkGPU(gpu))
	}
}

// Only Missing set (no device listed at all): must not be "no GPU".
func TestCheckGPU_OnlyMissingIsJudged(t *testing.T) {
	t.Parallel()
	gpu := models.GPUInfo{Missing: []models.GPUDetected{{Name: "AMD GPU", Vendor: "amd", PCIAddr: "0000:93:00.0"}}}
	if !hasInsightMsg(checkGPU(gpu), "CRIT", "without a DRM device (0000:93:00.0)") {
		t.Errorf("got %+v", checkGPU(gpu))
	}
}

func TestCheckGPU_SMIUnparsedIsUnverifiedWarn(t *testing.T) {
	t.Parallel()
	for _, gpu := range []models.GPUInfo{
		{Status: "nvidia-smi-unparsed", StatusReason: "nvidia-smi listed no GPU dsd can read: No devices were found"},
		{Devices: []models.GPUDevice{{Index: 0, Name: "H100", TempC: 35, MemTotalMB: 81559}}, SMIUnparsed: "Unable to determine the device handle", SMIUnparsedLines: 1},
	} {
		out := checkGPU(gpu)
		var found bool
		for _, i := range out {
			if i.Level == "WARN" && i.UnverifiedReason == models.ReasonParse && strings.Contains(i.Message, "not verified") {
				found = true
			}
			if i.Level == "CRIT" {
				t.Errorf("unexpected CRIT %+v", i)
			}
		}
		if !found {
			t.Errorf("%+v: no unverified WARN in %+v", gpu, out)
		}
	}
}

func TestGPUMultiPrefix(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		dev  models.GPUDevice
		want string
	}{
		{models.GPUDevice{Index: 3, Name: "H100", Vendor: "nvidia", PCIAddr: "0000:48:00.0"}, "GPU3 0000:48:00.0 (H100)"},
		{models.GPUDevice{Index: 33, Name: "MI300X", Vendor: "amd", PCIAddr: "0000:83:00.0"}, "GPU 0000:83:00.0 (MI300X)"},
		{models.GPUDevice{Index: 1, Name: "Arc", Vendor: "intel", PCIAddr: "0000:03:00.0"}, "GPU 0000:03:00.0 (Arc)"},
		{models.GPUDevice{Index: 0, Name: "RTX 4090"}, "GPU0 (RTX 4090)"},
	} {
		if got := GPUMultiPrefix(tc.dev); got != tc.want {
			t.Errorf("GPUMultiPrefix(%+v) = %q, want %q", tc.dev, got, tc.want)
		}
	}
}
