package analysis

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// DD-AMD-2 item 4: a GPU at its power cap where the cap is the hardware
// maximum and temperatures are normal is INFO, without "raise the power cap".

// fullLoad is a synthetic Instinct-class card under full compute load: 748 W
// of a 750 W cap that is also power1_cap_max, junction 84 °C, HBM 44 °C, no
// edge sensor.
func fullLoad() models.GPUDevice {
	d := mi300x(60)
	d.UtilPct, d.PowerDrawW, d.TDPCurrentW = 100, 748, 748
	d.TempJunctionC, d.TempMemC = 84, 44
	d.ClockMHz, d.ClockMaxMHz = 1700, 2100
	d.Throttling = true // collector: draw >= 95% of cap
	return d
}

func TestCheckGPUDevice_PowerCapAtHardwareMaxIsInfo(t *testing.T) {
	t.Parallel()
	out := checkGPUDevice(fullLoad(), "GPU0", false)
	if hasLevel(out, "WARN") || hasLevel(out, "CRIT") {
		t.Errorf("healthy full load must raise no WARN/CRIT, got %+v", out)
	}
	if !hasInsightMsg(out, "INFO", "which is the hardware maximum") {
		t.Errorf("want the at-hardware-maximum INFO, got %+v", out)
	}
	for _, i := range out {
		for _, h := range i.Hints {
			if strings.Contains(h, "raise the power cap") {
				t.Errorf("must not advise raising a cap already at the maximum: %q", h)
			}
		}
	}
}

func TestCheckGPUDevice_PowerCapStillWarns(t *testing.T) {
	t.Parallel()
	belowMax := fullLoad()
	belowMax.TDPLimitW, belowMax.TDPCurrentW, belowMax.PowerDrawW = 600, 598, 598
	hotJunction := fullLoad()
	hotJunction.TempJunctionC = 92
	hotHBM := fullLoad()
	hotHBM.TempMemC = 96
	unknownMax := fullLoad()
	unknownMax.TDPMaxW = 0
	for name, d := range map[string]models.GPUDevice{
		"cap below hardware max": belowMax,
		"hot junction":           hotJunction,
		"hot memory":             hotHBM,
		"unknown cap max":        unknownMax,
	} {
		if !hasInsightMsg(checkGPUDevice(d, "GPU0", false), "WARN", "TDP throttling") {
			t.Errorf("%s: TDP throttling must stay WARN", name)
		}
	}
}
