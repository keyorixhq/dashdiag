package cmd

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
)

// DD-AMD-2 item 1: `dsd gpu` counts a GPU with no driver bound as a concern
// (it is WARN in `dsd health` too); a nouveau desktop is not a concern.

func TestGPUConcerns_NoDriverCounts(t *testing.T) {
	info := &models.GPUInfo{NoDriver: []models.GPUDetected{{Name: "AMD GPU (74B5)", Vendor: "amd"}}}
	if _, warns := gpuConcerns(info); warns != 1 {
		t.Errorf("unbound AMD GPU: warns=%d, want 1", warns)
	}
}

func TestGPUReport_NouveauDesktopNotWarn(t *testing.T) {
	info := &models.GPUInfo{Status: "nvidia-no-driver", NoDriver: []models.GPUDetected{
		{Name: "NVIDIA GPU (2484) [nouveau]", Vendor: "nvidia", PCIAddr: "0000:01:00.0"},
	}}
	if crits, warns := gpuConcerns(info); crits+warns != 0 {
		t.Errorf("nouveau desktop: crits=%d warns=%d, want none", crits, warns)
	}
	out := captureStdout(t, func() { printGPUReport(info, 0, output.ModePlain, cleanVerdict()) })
	if strings.Contains(out, "WARN") || strings.Contains(out, "no driver loaded") {
		t.Errorf("nouveau desktop must not read as a warning, got:\n%s", out)
	}
	if !strings.Contains(out, "nouveau") {
		t.Errorf("nouveau desktop should name nouveau, got:\n%s", out)
	}
}
