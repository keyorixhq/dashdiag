package cmd

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
)

// DD-AMD-3 item 1: `dsd gpu` scores the amdgpu RAS counters like `dsd health`
// (analysis.GPURASLevel): UE or retired pages WARN, CE/DE only INFO.

func rasMI300X(ras *models.GPURAS) models.GPUDevice {
	return models.GPUDevice{Name: "AMD GPU (74B5)", Vendor: "amd", TempJunctionC: 45, TempMemC: 40,
		PowerDrawW: 190, MemTotalMB: 196288, RAS: ras}
}

func rasU64(v uint64) *uint64 { return &v }
func rasInt(v int) *int       { return &v }

func TestGPUConcerns_RAS(t *testing.T) {
	for _, tc := range []struct {
		name     string
		ras      *models.GPURAS
		wantWarn int
	}{
		{"not read", nil, 0},
		{"all zero", &models.GPURAS{Blocks: []models.GPURASBlock{{Block: "umc", DE: rasU64(0)}}, BadPages: rasInt(0)}, 0},
		{"corrected only", &models.GPURAS{Blocks: []models.GPURASBlock{{Block: "umc", CE: 9}}}, 0},
		{"unparsed", &models.GPURAS{Unparsed: []string{"umc_err_count"}}, 0},
		{"uncorrectable", &models.GPURAS{Blocks: []models.GPURASBlock{{Block: "umc", UE: 1}}}, 1},
		{"retired pages", &models.GPURAS{Blocks: []models.GPURASBlock{{Block: "umc"}}, BadPages: rasInt(3)}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info := &models.GPUInfo{Devices: []models.GPUDevice{rasMI300X(tc.ras)}}
			if c, w := gpuConcerns(info); c != 0 || w != tc.wantWarn {
				t.Errorf("crits=%d warns=%d, want 0/%d", c, w, tc.wantWarn)
			}
			if got := healthHasConcern(t, "GPU", info); got != (tc.wantWarn > 0) {
				t.Errorf("dsd health concern=%v, want %v", got, tc.wantWarn > 0)
			}
			assertGPUConsistent(t, info)
		})
	}
}

func TestGPUHints_RAS(t *testing.T) {
	info := &models.GPUInfo{Devices: []models.GPUDevice{rasMI300X(&models.GPURAS{
		Blocks: []models.GPURASBlock{{Block: "umc", UE: 2, CE: 5}}, BadPages: rasInt(1)})}}
	joined := strings.Join(gpuHints(info, false, output.ModePlain), "\n")
	for _, want := range []string{
		"RAS: 2 uncorrectable ECC errors since driver load (umc 2)",
		"1 retired VRAM pages recorded on the card",
		"amd-smi metric --ecc-blocks",
		"amd-smi bad-pages",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("hints lack %q:\n%s", want, joined)
		}
	}

	quiet := &models.GPUInfo{Devices: []models.GPUDevice{rasMI300X(&models.GPURAS{
		Blocks: []models.GPURASBlock{{Block: "umc"}}, BadPages: rasInt(0)})}}
	if joined := strings.Join(gpuHints(quiet, false, output.ModePlain), "\n"); strings.Contains(joined, "RAS") {
		t.Errorf("all-zero counters must not produce a RAS hint:\n%s", joined)
	}
}
