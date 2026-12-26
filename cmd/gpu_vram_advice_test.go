package cmd

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
)

// DD-AMD-2 item 2: `dsd gpu` gives the same vendor advice as `dsd health`.
func TestGPUHints_VRAMAdviceAMDCompute(t *testing.T) {
	dev := models.GPUDevice{Vendor: "amd", MemUsedPct: 97, VRAMUsedPct: 97, MemTotalMB: 196288, VRAMTotalGB: 191.7}
	joined := strings.Join(gpuHints(&models.GPUInfo{Devices: []models.GPUDevice{dev}}, false, output.ModePlain), "\n")
	if strings.Contains(joined, "exture") || strings.Contains(joined, "nvidia") {
		t.Errorf("AMD compute card got gaming or NVIDIA advice:\n%s", joined)
	}
	if !strings.Contains(joined, "amd-smi process") {
		t.Errorf("AMD card should get amd-smi advice:\n%s", joined)
	}
}
