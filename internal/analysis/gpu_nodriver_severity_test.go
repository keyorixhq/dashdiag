package analysis

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// DD-AMD-2 item 1: a GPU with no driver bound is WARN in `dsd health`, for AMD
// and NVIDIA, matching `dsd gpu`. A GPU that nouveau drives is a working
// desktop and stays INFO.

func TestCheckGPU_NoDriverIsWarn(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		gpu  models.GPUInfo
		msg  string
	}{
		{"amd", models.GPUInfo{NoDriver: []models.GPUDetected{
			{Name: "AMD GPU (74B5)", Vendor: "amd", PCIAddr: "0000:83:00.0"},
		}}, "1 AMD GPU(s) detected with no amdgpu driver bound"},
		{"nvidia", models.GPUInfo{Status: "nvidia-no-driver", NoDriver: []models.GPUDetected{
			{Name: "NVIDIA GPU (2204)", Vendor: "nvidia", PCIAddr: "0000:01:00.0"},
		}}, "1 NVIDIA GPU(s) detected with no driver bound (0000:01:00.0)"},
		{"nvidia bound to a stub", models.GPUInfo{Status: "nvidia-no-driver", NoDriver: []models.GPUDetected{
			{Name: "NVIDIA GPU (2204) [pci-stub]", Vendor: "nvidia", PCIAddr: "0000:01:00.0"},
		}}, "1 NVIDIA GPU(s) detected with no driver bound"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out := checkGPU(tc.gpu)
			if !hasInsightMsg(out, "WARN", tc.msg) {
				t.Fatalf("want WARN %q, got %+v", tc.msg, out)
			}
		})
	}
}

// TestCheckGPU_NouveauDesktopNotWarn: nouveau drives the card, so the host
// works; only the metrics are missing. Must not become a WARN.
func TestCheckGPU_NouveauDesktopNotWarn(t *testing.T) {
	t.Parallel()
	gpu := models.GPUInfo{Status: "nvidia-no-driver", NoDriver: []models.GPUDetected{
		{Name: "NVIDIA GPU (2484) [nouveau]", Vendor: "nvidia", PCIAddr: "0000:01:00.0"},
	}}
	out := checkGPU(gpu)
	if len(out) != 1 || !hasInsightMsg(out, "INFO", "driven by nouveau") {
		t.Fatalf("want exactly one nouveau INFO, got %+v", out)
	}
}

// TestCheckGPU_NouveauPlusUnbound: one card on nouveau and one with nothing
// bound: the unbound card is WARN, the nouveau card stays INFO.
func TestCheckGPU_NouveauPlusUnbound(t *testing.T) {
	t.Parallel()
	gpu := models.GPUInfo{Status: "nvidia-no-driver", NoDriver: []models.GPUDetected{
		{Name: "NVIDIA GPU (2484) [nouveau]", Vendor: "nvidia", PCIAddr: "0000:01:00.0"},
		{Name: "NVIDIA GPU (2204)", Vendor: "nvidia", PCIAddr: "0000:02:00.0"},
	}}
	out := checkGPU(gpu)
	if len(out) != 2 || !hasInsightMsg(out, "WARN", "1 NVIDIA GPU(s) detected with no driver bound (0000:02:00.0)") ||
		!hasInsightMsg(out, "INFO", "driven by nouveau") {
		t.Fatalf("want one WARN for the unbound card and one nouveau INFO, got %+v", out)
	}
}
