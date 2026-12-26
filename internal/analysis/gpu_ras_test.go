package analysis

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// DD-AMD-3 item 1: amdgpu RAS verdict. UE or retired pages → WARN, CE/DE only
// → INFO, absent or all-zero → nothing, unparsed → unverified INFO.

func u64p(v uint64) *uint64 { return &v }
func intPtr(v int) *int     { return &v }

func rasDev(ras *models.GPURAS) models.GPUDevice {
	d := mi300x(10)
	d.RAS = ras
	return d
}

func findInsight(out []models.Insight, substr string) *models.Insight {
	for i := range out {
		if strings.Contains(out[i].Message, substr) {
			return &out[i]
		}
	}
	return nil
}

func TestCheckGPUDevice_RAS(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		ras        *models.GPURAS
		wantLevel  string
		wantMsg    []string
		wantHint   []string
		unverified bool
	}{
		{
			name:      "uncorrectable",
			ras:       &models.GPURAS{Blocks: []models.GPURASBlock{{Block: "umc", UE: 3, CE: 41, DE: u64p(0)}, {Block: "gfx"}}, BadPages: intPtr(0)},
			wantLevel: "WARN",
			wantMsg:   []string{"3 uncorrectable ECC errors since driver load (umc 3)", "41 corrected ECC errors since driver load (umc 41)"},
			wantHint:  []string{"amd-smi metric --ecc-blocks", "amd-smi metric --ecc"},
		},
		{
			name:      "retired pages only",
			ras:       &models.GPURAS{Blocks: []models.GPURASBlock{{Block: "umc"}}, BadPages: intPtr(2)},
			wantLevel: "WARN",
			wantMsg:   []string{"2 retired VRAM pages recorded on the card"},
			wantHint:  []string{"amd-smi bad-pages"},
		},
		{
			name:      "corrected only",
			ras:       &models.GPURAS{Blocks: []models.GPURASBlock{{Block: "umc", CE: 7}}},
			wantLevel: "INFO",
			wantMsg:   []string{"7 corrected ECC errors since driver load (umc 7)"},
			wantHint:  []string{"amd-smi metric --ecc-blocks"},
		},
		{
			name:      "deferred only",
			ras:       &models.GPURAS{Blocks: []models.GPURASBlock{{Block: "umc", DE: u64p(4)}}},
			wantLevel: "INFO",
			wantMsg:   []string{"4 deferred ECC errors since driver load"},
		},
		{
			name:       "unparsed",
			ras:        &models.GPURAS{Unparsed: []string{"umc_err_count"}},
			wantLevel:  "INFO",
			wantMsg:    []string{"RAS counters not in the expected format (umc_err_count)", "unverified"},
			unverified: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			out := checkGPUDevice(rasDev(tt.ras), "GPU0", false)
			ins := findInsight(out, "RAS")
			if ins == nil {
				t.Fatalf("no RAS insight, got %+v", out)
			}
			if ins.Level != tt.wantLevel || ins.Unverified != tt.unverified {
				t.Errorf("level=%s unverified=%v, want %s %v", ins.Level, ins.Unverified, tt.wantLevel, tt.unverified)
			}
			for _, m := range tt.wantMsg {
				if !strings.Contains(ins.Message, m) {
					t.Errorf("message %q lacks %q", ins.Message, m)
				}
			}
			hints := strings.Join(ins.Hints, "\n")
			for _, h := range tt.wantHint {
				if !strings.Contains(hints, h) {
					t.Errorf("hints %q lack %q", hints, h)
				}
			}
			if strings.Contains(hints, "nvidia-smi") {
				t.Errorf("AMD RAS hints must not name nvidia-smi: %q", hints)
			}
		})
	}
}

// TestCheckGPUDevice_RASDoesNotFire: no RAS data, all-zero counters and a
// consumer Radeon card (no ras directory → RAS nil) produce no RAS finding,
// and never a "0 errors" claim.
func TestCheckGPUDevice_RASDoesNotFire(t *testing.T) {
	t.Parallel()
	radeon := models.GPUDevice{Name: "AMD GPU (73BF)", Vendor: "amd", TempC: 55, MemTotalMB: 16384, DRMDriver: "amdgpu"}
	zero := rasDev(&models.GPURAS{Blocks: []models.GPURASBlock{{Block: "umc", DE: u64p(0)}, {Block: "gfx"}}, BadPages: intPtr(0)})
	for name, d := range map[string]models.GPUDevice{
		"not read":       rasDev(nil),
		"all zero":       zero,
		"consumer card":  radeon,
		"empty non-nil":  rasDev(&models.GPURAS{}),
		"bad pages only": rasDev(&models.GPURAS{BadPages: intPtr(0)}),
	} {
		out := checkGPUDevice(d, "GPU0", false)
		if ins := findInsight(out, "RAS"); ins != nil {
			t.Errorf("%s: unexpected RAS insight %+v", name, *ins)
		}
		if ins := findInsight(out, "0 errors"); ins != nil {
			t.Errorf("%s: must never claim zero errors: %+v", name, *ins)
		}
		if GPURASLevel(d) != "" {
			t.Errorf("%s: GPURASLevel = %q, want empty", name, GPURASLevel(d))
		}
	}
}

// TestCheckGPUDevice_RASOnMetriclessDevice: a counted uncorrectable error is
// reported even when the device exposed no other metric.
func TestCheckGPUDevice_RASOnMetriclessDevice(t *testing.T) {
	t.Parallel()
	d := models.GPUDevice{Name: "AMD GPU", Vendor: "amd",
		RAS: &models.GPURAS{Blocks: []models.GPURASBlock{{Block: "umc", UE: 1}}}}
	if !hasInsightMsg(checkGPUDevice(d, "GPU0", false), "WARN", "uncorrectable ECC errors") {
		t.Error("RAS WARN dropped on a device without temperature/VRAM metrics")
	}
}

// TestGPURASTotals_Saturates: summing huge counters never wraps to a small
// number (which could hide a WARN).
func TestGPURASTotals_Saturates(t *testing.T) {
	t.Parallel()
	r := &models.GPURAS{Blocks: []models.GPURASBlock{{Block: "a", UE: ^uint64(0)}, {Block: "b", UE: 5}}}
	if ue, _, _ := gpuRASTotals(r); ue != ^uint64(0) {
		t.Errorf("ue total = %d, want saturated max", ue)
	}
}
