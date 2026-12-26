package analysis

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// TestCheckGPU_AMDNoDriver: an AMD GPU with no driver bound was skipped
// silently (no devices, no status), so `dsd health --gpu` printed GPU OK.
func TestCheckGPU_AMDNoDriver(t *testing.T) {
	t.Parallel()
	gpu := models.GPUInfo{NoDriver: []models.GPUDetected{
		{Name: "AMD GPU (74B5)", Vendor: "amd", PCIAddr: "0000:83:00.0"},
	}}
	out := checkGPU(gpu)
	if len(out) != 1 || !hasInsightMsg(out, "WARN", "1 AMD GPU(s) detected with no amdgpu driver bound (0000:83:00.0)") {
		t.Fatalf("want one AMD no-driver WARN, got %+v", out)
	}
	for _, h := range out[0].Hints {
		if strings.Contains(strings.ToLower(h), "nvidia") {
			t.Errorf("AMD hint names NVIDIA tooling: %q", h)
		}
	}
}

// TestCheckGPU_MixedNvidiaAndAMDNoDriver: each vendor gets its own insight.
func TestCheckGPU_MixedNvidiaAndAMDNoDriver(t *testing.T) {
	t.Parallel()
	gpu := models.GPUInfo{Status: "nvidia-no-driver", NoDriver: []models.GPUDetected{
		{Name: "NVIDIA GPU (2204)", Vendor: "nvidia", PCIAddr: "0000:01:00.0"},
		{Name: "AMD GPU (74B5)", Vendor: "amd", PCIAddr: "0000:83:00.0"},
	}}
	out := checkGPU(gpu)
	if len(out) != 2 || !hasInsightMsg(out, "WARN", "1 NVIDIA GPU(s) detected with no driver bound (0000:01:00.0)") || !hasInsightMsg(out, "WARN", "1 AMD GPU(s)") {
		t.Fatalf("want one NVIDIA and one AMD WARN, got %+v", out)
	}
}

func TestCheckGPU_NothingFound(t *testing.T) {
	t.Parallel()
	if out := checkGPU(models.GPUInfo{}); out != nil {
		t.Errorf("empty GPUInfo must yield no insight, got %+v", out)
	}
}
