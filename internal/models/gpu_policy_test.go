package models

import "testing"

// throttling is the verdict, at_power_limit the fact (DD-GPU-MISSING-1 item 7).
func TestSettlePower(t *testing.T) {
	cases := []struct {
		name                string
		d                   GPUDevice
		atLimit, throttling bool
	}{
		{"below the cap", GPUDevice{TDPLimitW: 700, TDPMaxW: 700, TDPCurrentW: 400, TempC: 60}, false, false},
		{"at a cap that is the maximum, cool", GPUDevice{TDPLimitW: 700, TDPMaxW: 700, TDPCurrentW: 698, TempC: 60}, true, false},
		{"at a cap that is the maximum, hot", GPUDevice{TDPLimitW: 700, TDPMaxW: 700, TDPCurrentW: 698, TempC: GPUTempEdgeWarnC}, true, true},
		{"at a cap that is the maximum, hot junction", GPUDevice{TDPLimitW: 750, TDPMaxW: 750, TDPCurrentW: 748, TempJunctionC: GPUTempJunctionWarnC}, true, true},
		{"at a lowered cap", GPUDevice{TDPLimitW: 500, TDPMaxW: 700, TDPCurrentW: 498, TempC: 60}, true, true},
		{"at a cap, maximum unknown", GPUDevice{TDPLimitW: 300, TDPCurrentW: 299, TempC: 60}, true, true},
		{"implausible sensor", GPUDevice{TDPLimitW: 700, TDPMaxW: 700, TDPCurrentW: 698, TempC: 200}, true, true},
		{"rounding: cap 0.4 W under the maximum", GPUDevice{TDPLimitW: 749.6, TDPMaxW: 750, TDPCurrentW: 749, TempC: 60}, true, false},
		{"no cap", GPUDevice{TDPCurrentW: 50}, false, false},
	}
	for _, c := range cases {
		d := c.d
		d.Throttling = true // a stale value must not leak into the verdict
		d.SettlePower()
		if d.AtPowerLimit != c.atLimit || d.Throttling != c.throttling {
			t.Errorf("%s: at_power_limit=%v throttling=%v, want %v %v", c.name, d.AtPowerLimit, d.Throttling, c.atLimit, c.throttling)
		}
	}
}

// A report written before at_power_limit existed carries only throttling
// (then: draw >= 95% of cap); it is judged as before.
func TestPowerCapNormal_OldReport(t *testing.T) {
	d := GPUDevice{Throttling: true, TDPLimitW: 700, TDPMaxW: 700, TDPCurrentW: 698, TempC: 60}
	if !d.PowerCapNormal() {
		t.Error("old report at the hardware maximum, cool: want normal")
	}
}

func u64(v uint64) *uint64 { return &v }

func TestHolderSums(t *testing.T) {
	d := GPUDevice{VRAMUsedGB: 100, HoldersStatus: GPUHoldersComplete, Holders: []GPUMemHolder{
		{PID: 1, Server: "vLLM", Bytes: u64(60 << 30)},
		{PID: 2, Bytes: u64(10 << 30)},
		{PID: 3},
	}}
	s := d.HolderSums()
	if s.Recognised != 60<<30 || s.Unrecognised != 10<<30 || s.UnknownSize != 1 || s.Unowned != 30<<30 {
		t.Errorf("sums = %+v", s)
	}
	if !d.HoldersUnownedLarge() {
		t.Error("30 of 100 GB unowned on a complete list: want large")
	}
	d.HoldersStatus = GPUHoldersPartial
	if d.HoldersUnownedLarge() {
		t.Error("a partial list never says no owner")
	}
	// Under 2 GB unowned is driver and firmware reserve, whatever the share.
	small := GPUDevice{MemUsedMB: 6000, HoldersStatus: GPUHoldersComplete, Holders: []GPUMemHolder{{PID: 1, Bytes: u64(4500 << 20)}}}
	if small.HoldersUnownedLarge() {
		t.Errorf("1.5 GB unowned: want not large, sums %+v", small.HolderSums())
	}
	// Over 2 GB but under a quarter of what is in use.
	big := GPUDevice{VRAMUsedGB: 180, HoldersStatus: GPUHoldersComplete, Holders: []GPUMemHolder{{PID: 1, Bytes: u64(170 << 30)}}}
	if big.HoldersUnownedLarge() {
		t.Error("10 of 180 GB unowned: want not large")
	}
}
