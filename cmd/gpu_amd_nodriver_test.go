package cmd

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
)

// TestPrintGPUNoDriver_AMDNoNvidiaText: an AMD card without a driver used to get
// the NVIDIA wording ("proprietary driver not loaded").
func TestPrintGPUNoDriver_AMDNoNvidiaText(t *testing.T) {
	out := captureStdout(t, func() {
		printGPUNoDriver([]models.GPUDetected{{Name: "AMD GPU (74B5)", Vendor: "amd", PCIAddr: "0000:83:00.0"}}, output.ModePlain)
	})
	if !strings.Contains(out, "GPU — AMD GPU (74B5) @ 0000:83:00.0") || !strings.Contains(out, "amdgpu driver not bound") {
		t.Errorf("want the AMD no-driver block, got:\n%s", out)
	}
	for _, bad := range []string{"nvidia", "proprietary"} {
		if strings.Contains(strings.ToLower(out), bad) {
			t.Errorf("AMD no-driver output mentions %q:\n%s", bad, out)
		}
	}
}

// TestGPUReport_AMDNoDriverSummary: the MI300X host printed "no GPU detected".
func TestGPUReport_AMDNoDriverSummary(t *testing.T) {
	out := captureStdout(t, func() {
		printGPUReport(&models.GPUInfo{NoDriver: []models.GPUDetected{
			{Name: "AMD GPU (74B5)", Vendor: "amd", PCIAddr: "0000:83:00.0"},
		}}, 0, output.ModePlain, cleanVerdict())
	})
	if strings.Contains(out, "no GPU detected") || !strings.Contains(out, "1 GPU(s) detected, no driver loaded") {
		t.Errorf("want the no-driver summary, got:\n%s", out)
	}
}
