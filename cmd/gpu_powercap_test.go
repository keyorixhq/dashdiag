package cmd

import (
	"encoding/json"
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

// DD-GPU-MISSING-1 item 8: a cap below the hardware maximum is shown with
// both numbers on the TDP line and in the hint, which says how to raise it.
func TestGPUReport_LoweredCapNamesBoth(t *testing.T) {
	d := fullLoadDevice()
	d.Index, d.TDPLimitW, d.TDPCurrentW, d.PowerDrawW = 1, 500, 498, 498
	d.SettlePower()
	info := &models.GPUInfo{Devices: []models.GPUDevice{d}}
	out := captureStdout(t, func() { printGPUReport(info, 0, output.ModePlain, cleanVerdict()) })
	for _, want := range []string{
		"498.0 W of 500.0 W limit, hardware max 750.0 W",
		"(498.0W / 500.0W cap, hardware maximum 750.0W)",
		"The power cap (500W) is set below the hardware maximum (750W)",
		"power1_cap",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	assertGPUConsistent(t, info)
}

// item 7: at the hardware maximum the collector reports at_power_limit and
// not throttling, so the JSON field agrees with the verdict.
func TestGPUJSON_ThrottlingIsTheVerdict(t *testing.T) {
	d := fullLoadDevice()
	d.Throttling = false
	d.SettlePower()
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(b); !strings.Contains(s, `"at_power_limit":true`) || strings.Contains(s, `"throttling"`) {
		t.Errorf("JSON %s: want at_power_limit true and no throttling", s)
	}
	assertGPUConsistent(t, &models.GPUInfo{Devices: []models.GPUDevice{d}})
}

// item 6: `dsd gpu` and `dsd health` agree on every holder verdict, and
// `dsd gpu` lists the holders.
func TestCmdHealthConsistency_GPUVRAMHolders(t *testing.T) {
	u := func(v uint64) *uint64 { return &v }
	base := fullLoadDevice()
	base.MemUsedMB, base.MemUsedPct, base.VRAMUsedPct = 190000, 96.8, 96.8
	used := base.VRAMUsedBytes()
	mk := func(status string, hs ...models.GPUMemHolder) models.GPUDevice {
		d := base
		d.HoldersStatus, d.Holders = status, hs
		return d
	}
	cases := map[string]struct {
		d         models.GPUDevice
		crit, wrn int
		show      string
	}{
		"vLLM":       {mk(models.GPUHoldersComplete, models.GPUMemHolder{PID: 4100, Name: "vllm", Server: "vLLM", Bytes: u(used - 1<<30)}), 0, 0, "vllm (pid 4100, "},
		"trainer":    {mk(models.GPUHoldersComplete, models.GPUMemHolder{PID: 4200, Name: "trainer", Bytes: u(used - 1<<30)}), 0, 1, "trainer (pid 4200, "},
		"no owner":   {mk(models.GPUHoldersComplete, models.GPUMemHolder{PID: 4200, Name: "trainer", Bytes: u(10 << 30)}), 0, 1, "with no owner"},
		"unreadable": {mk(models.GPUHoldersUnreadable), 0, 0, "holder unknown"},
		"legacy":     {mk(""), 1, 0, "high memory pressure"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			info := &models.GPUInfo{Devices: []models.GPUDevice{c.d}}
			if crits, warns := gpuConcerns(info); crits != c.crit || warns != c.wrn {
				t.Errorf("crits=%d warns=%d, want %d %d", crits, warns, c.crit, c.wrn)
			}
			out := captureStdout(t, func() { printGPUReport(info, 0, output.ModePlain, cleanVerdict()) })
			if !strings.Contains(out, c.show) {
				t.Errorf("missing %q:\n%s", c.show, out)
			}
			assertGPUConsistent(t, info)
		})
	}
}
