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

// DD-GPU-MISSING-1 item 8: a lowered cap names both numbers and says how to
// raise it, by vendor.
func TestCheckGPUDevice_LoweredPowerCapNamesBoth(t *testing.T) {
	t.Parallel()
	amd := fullLoad()
	amd.Index, amd.TDPLimitW, amd.TDPCurrentW, amd.PowerDrawW = 1, 500, 498, 498
	amd.SettlePower()
	nv := models.GPUDevice{Name: "NVIDIA H100", Vendor: "nvidia", Index: 3, TempC: 60,
		TDPLimitW: 500, TDPMaxW: 700, TDPCurrentW: 499, PowerDrawW: 499}
	nv.SettlePower()
	for _, c := range []struct {
		d    models.GPUDevice
		hint string
	}{
		{amd, "echo 750000000 | sudo tee /sys/class/drm/card1/device/hwmon/hwmon*/power1_cap"},
		{nv, "nvidia-smi -i 3 -pl 700"},
	} {
		out := checkGPUDevice(c.d, "GPU", false)
		var found *models.Insight
		for i := range out {
			if strings.Contains(out[i].Message, "TDP throttling") {
				found = &out[i]
			}
		}
		if found == nil || found.Level != "WARN" {
			t.Fatalf("%s: want a WARN, got %+v", c.d.Vendor, out)
		}
		want := "(498.0W / 500.0W cap, hardware maximum 750.0W)"
		if c.d.Vendor == "nvidia" {
			want = "(499.0W / 500.0W cap, hardware maximum 700.0W)"
		}
		if !strings.Contains(found.Message, want) {
			t.Errorf("%s: %q lacks %q", c.d.Vendor, found.Message, want)
		}
		if len(found.Hints) != 1 || !strings.Contains(found.Hints[0], "below the hardware maximum") ||
			!strings.Contains(found.Hints[0], c.hint) || !strings.HasPrefix(found.Hints[0], "to fix: ") {
			t.Errorf("%s: hints %q", c.d.Vendor, found.Hints)
		}
	}
}

// throttling follows the verdict: at the hardware maximum, cool, the
// collector sets at_power_limit and not throttling, and health agrees.
func TestSettlePower_ThrottlingMatchesVerdict(t *testing.T) {
	t.Parallel()
	d := fullLoad()
	d.Throttling = false
	d.SettlePower()
	if !d.AtPowerLimit || d.Throttling {
		t.Fatalf("at_power_limit %v throttling %v, want true false", d.AtPowerLimit, d.Throttling)
	}
	out := checkGPUDevice(d, "GPU0", false)
	if hasLevel(out, "WARN") || !hasInsightMsg(out, "INFO", "which is the hardware maximum") {
		t.Errorf("got %+v", out)
	}
}
