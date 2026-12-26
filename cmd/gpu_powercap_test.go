package cmd

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
)

// DD-AMD-2 item 4: `dsd gpu` agrees with `dsd health` on a healthy card at a
// power cap that is the hardware maximum, and 100% utilization alone is not
// a warning.

func fullLoadDevice() models.GPUDevice {
	return models.GPUDevice{
		Name: "AMD GPU (74B5)", Vendor: "amd", UtilPct: 100,
		PowerDrawW: 748, TDPCurrentW: 748, TDPLimitW: 750, TDPMaxW: 750, Throttling: true,
		TempJunctionC: 84, TempMemC: 44, ClockMHz: 1700, ClockMaxMHz: 2100,
		MemUsedMB: 117000, MemTotalMB: 196288, MemUsedPct: 59.6, VRAMUsedPct: 59.6, VRAMTotalGB: 191.7,
	}
}

func TestGPUReport_FullLoadAtHardwareCapNotWarn(t *testing.T) {
	info := &models.GPUInfo{Devices: []models.GPUDevice{fullLoadDevice()}}
	if crits, warns := gpuConcerns(info); crits+warns != 0 {
		t.Errorf("healthy full load: crits=%d warns=%d, want none", crits, warns)
	}
	out := captureStdout(t, func() { printGPUReport(info, 0, output.ModePlain, cleanVerdict()) })
	for _, bad := range []string{"WARN", "Raise the power cap", "throttling", "GPU elevated"} {
		if strings.Contains(out, bad) {
			t.Errorf("healthy full load printed %q:\n%s", bad, out)
		}
	}
	if !strings.Contains(out, "hardware maximum") {
		t.Errorf("should say the cap is the hardware maximum:\n%s", out)
	}
}

func TestCmdHealthConsistency_GPUPowerCap(t *testing.T) {
	below := fullLoadDevice()
	below.TDPLimitW = 760
	below.TDPMaxW = 900
	for name, d := range map[string]models.GPUDevice{"at hardware max": fullLoadDevice(), "below hardware max": below} {
		t.Run(name, func(t *testing.T) { assertGPUConsistent(t, &models.GPUInfo{Devices: []models.GPUDevice{d}}) })
	}
}
