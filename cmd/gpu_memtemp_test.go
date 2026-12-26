package cmd

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
)

// DD-AMD-2 item 5: `dsd gpu` scores HBM temperature like `dsd health`.

func TestGPUConcerns_MemTemp(t *testing.T) {
	for _, tc := range []struct {
		memC              int
		wantCrit, wantWrn int
	}{{44, 0, 0}, {96, 0, 1}, {106, 1, 0}, {9000, 0, 1}} {
		d := models.GPUDevice{Name: "AMD GPU (74B5)", Vendor: "amd", TempJunctionC: 60, TempMemC: tc.memC, PowerDrawW: 190}
		info := &models.GPUInfo{Devices: []models.GPUDevice{d}}
		if c, w := gpuConcerns(info); c != tc.wantCrit || w != tc.wantWrn {
			t.Errorf("HBM %d°C: crits=%d warns=%d, want %d/%d", tc.memC, c, w, tc.wantCrit, tc.wantWrn)
		}
		assertGPUConsistent(t, info)
	}
}

func TestGPUHints_MemTemp(t *testing.T) {
	info := &models.GPUInfo{Devices: []models.GPUDevice{{Vendor: "amd", TempJunctionC: 60, TempMemC: 97, PowerDrawW: 190}}}
	joined := strings.Join(gpuHints(info, false, output.ModePlain), "\n")
	if !strings.Contains(joined, "Memory temperature 97°C") {
		t.Errorf("want a memory-temperature hint, got:\n%s", joined)
	}
}
