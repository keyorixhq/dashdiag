package analysis

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// DD-AMD-2 item 2: VRAM pressure is one finding at the higher severity, with
// the vendor's own tool and no gaming advice for a compute-class card.

// mi300x is a synthetic 192 GiB Instinct-class card with VRAM held by an idle
// process (no load, no heat).
func mi300x(pct float64) models.GPUDevice {
	total := 196288 // MB
	used := int(float64(total) * pct / 100)
	return models.GPUDevice{
		Name: "AMD GPU (74B5)", Vendor: "amd", TempJunctionC: 40, TempMemC: 38,
		PowerDrawW: 190, TDPCurrentW: 190, TDPLimitW: 750, TDPMaxW: 750,
		MemUsedMB: used, MemTotalMB: total, MemUsedPct: pct, VRAMUsedPct: pct,
		VRAMUsedGB: float64(used) / 1024, VRAMTotalGB: float64(total) / 1024,
	}
}

func vramInsights(out []models.Insight) []models.Insight {
	var v []models.Insight
	for _, i := range out {
		if strings.Contains(i.Message, "VRAM") {
			v = append(v, i)
		}
	}
	return v
}

func TestCheckGPUDevice_VRAMReportedOnce(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		pct  float64
		want string
	}{{92, "WARN"}, {97, "CRIT"}} {
		v := vramInsights(checkGPUDevice(mi300x(tc.pct), "GPU0", false))
		if len(v) != 1 || v[0].Level != tc.want {
			t.Errorf("VRAM %.0f%%: want one %s VRAM finding, got %+v", tc.pct, tc.want, v)
		}
	}
}

func TestCheckGPUDevice_VRAMAdviceAMDCompute(t *testing.T) {
	t.Parallel()
	v := vramInsights(checkGPUDevice(mi300x(97), "GPU0", false))
	if len(v) != 1 {
		t.Fatalf("want one VRAM finding, got %+v", v)
	}
	hints := strings.Join(v[0].Hints, "\n")
	if strings.Contains(hints, "nvidia") || strings.Contains(hints, "texture") {
		t.Errorf("AMD compute card got NVIDIA or gaming advice:\n%s", hints)
	}
	if !strings.Contains(hints, "amd-smi process") || !strings.Contains(hints, "rocm-smi --showpids") {
		t.Errorf("AMD card should get amd-smi / rocm-smi advice:\n%s", hints)
	}
}

func TestCheckGPUDevice_VRAMAdviceGamingCard(t *testing.T) {
	t.Parallel()
	dev := models.GPUDevice{Name: "RTX 4070", Vendor: "nvidia", TempC: 60,
		MemUsedMB: 11500, MemTotalMB: 12288, MemUsedPct: 93.6, VRAMUsedPct: 93.6, VRAMTotalGB: 12}
	v := vramInsights(checkGPUDevice(dev, "GPU0", false))
	if len(v) != 1 {
		t.Fatalf("want one VRAM finding, got %+v", v)
	}
	hints := strings.Join(v[0].Hints, "\n")
	if !strings.Contains(hints, "nvidia-smi --query-compute-apps") || !strings.Contains(hints, "texture") {
		t.Errorf("a 12 GB NVIDIA card should get nvidia-smi and the gaming hint:\n%s", hints)
	}
}

// TestCheckGPUDevice_VRAMNotOnAPU: Steam Deck / APU carve-out stays silent.
func TestCheckGPUDevice_VRAMNotOnAPU(t *testing.T) {
	t.Parallel()
	dev := models.GPUDevice{Name: "AMD Custom GPU 0405", Vendor: "amd", TempC: 55, IsAPU: true,
		MemUsedMB: 980, MemTotalMB: 1024, MemUsedPct: 95.7, VRAMUsedPct: 95.7, VRAMTotalGB: 1}
	if v := vramInsights(checkGPUDevice(dev, "GPU0", true)); len(v) != 0 {
		t.Errorf("APU must not raise VRAM pressure, got %+v", v)
	}
}
