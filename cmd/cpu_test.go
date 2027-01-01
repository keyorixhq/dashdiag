package cmd

import (
	"errors"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/analysis"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

func TestCPUIcon(t *testing.T) {
	cases := []struct {
		name            string
		val, warn, crit float64
		want            string
	}{
		{"below warn", 10, 50, 90, "OK"},
		{"at warn", 50, 50, 90, "WARN"},
		{"between warn and crit", 70, 50, 90, "WARN"},
		{"at crit", 90, 50, 90, "CRIT"},
		{"above crit", 99, 50, 90, "CRIT"},
	}
	for _, c := range cases {
		got := strings.TrimSpace(cpuIcon(c.val, c.warn, c.crit, output.ModePlain))
		if got != c.want {
			t.Errorf("%s: cpuIcon(%v, warn=%v, crit=%v) = %q, want %q", c.name, c.val, c.warn, c.crit, got, c.want)
		}
	}
}

// TestCPUTotalFailureErr is a regression guard for cmd-02-01: runCPU used to
// discard every collector's error and fall through to a fabricated "CPU
// healthy" summary (exit 0) when all four collectors failed. It must now bail
// with a real error — surfacing the underlying collector error when one is
// available, and any single successful collector must NOT trigger the bail
// (thermal/cpufreq are honestly nil-without-error on VMs/containers).
func TestCPUTotalFailureErr(t *testing.T) {
	loadErr := errors.New("load average: permission denied")
	cases := []struct {
		name                               string
		cpuRaw, freqRaw, thermalRaw, hwRaw any
		results                            []runner.Result
		wantErr                            bool
		wantErrIs                          error
	}{
		{
			name: "all nil with an underlying error", wantErr: true, wantErrIs: loadErr,
			results: []runner.Result{{Name: "CPU Load", Err: loadErr}},
		},
		{
			name: "all nil with no underlying error", wantErr: true,
			results: []runner.Result{{Name: "CPU Load"}},
		},
		{
			name: "CPU present, rest nil (thermal/freq honestly absent)", wantErr: false,
			cpuRaw: &models.CPUInfo{}, results: []runner.Result{{Name: "CPU Load", Data: &models.CPUInfo{}}},
		},
		{
			name: "only Hardware present", wantErr: false,
			hwRaw: &models.HardwareInfo{}, results: []runner.Result{{Name: "Hardware", Data: &models.HardwareInfo{}}},
		},
		{
			name: "all four present", wantErr: false,
			cpuRaw: &models.CPUInfo{}, freqRaw: &models.CPUFreqInfo{},
			thermalRaw: &models.ThermalInfo{}, hwRaw: &models.HardwareInfo{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := cpuTotalFailureErr(tc.cpuRaw, tc.freqRaw, tc.thermalRaw, tc.hwRaw, tc.results)
			if tc.wantErr && err == nil {
				t.Fatal("expected an error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected no error, got %v", err)
			}
			if tc.wantErrIs != nil && !errors.Is(err, tc.wantErrIs) {
				t.Errorf("got error %v, want it to wrap %v", err, tc.wantErrIs)
			}
		})
	}
}

func TestCPULoadIsHostWide(t *testing.T) {
	if cpuLoadIsHostWide(nil) {
		t.Error("nil guest (bare metal / VM) must rate load normally")
	}
	if cpuLoadIsHostWide(&models.ContainerGuestInfo{InContainer: false}) {
		t.Error("not in a container: load is the machine's own")
	}
	if !cpuLoadIsHostWide(&models.ContainerGuestInfo{InContainer: true}) {
		t.Error("in a container /proc/loadavg is host-wide and must not be rated against container cores")
	}
}

func TestCPUContainerRowsPressure(t *testing.T) {
	g := &models.ContainerGuestInfo{InContainer: true, CgroupV2Measured: true, CPUPressureKnown: true, CPUPressureSome60: 42}
	rows := cpuContainerRows(g)
	var found bool
	for _, r := range rows {
		if r.label == "CPU pressure:" {
			found = true
			if r.level != 1 {
				t.Errorf("42%% pressure level = %v, want WARN(1)", r.level)
			}
		}
	}
	if !found {
		t.Fatal("CPU pressure row missing")
	}
	g.CPUPressureSome60 = 2
	for _, r := range cpuContainerRows(g) {
		if r.label == "CPU pressure:" && r.level != 0 {
			t.Errorf("2%% pressure level = %v, want OK", r.level)
		}
	}
	g.CPUPressureKnown = false
	for _, r := range cpuContainerRows(g) {
		if r.label == "CPU pressure:" {
			t.Error("unknown PSI must not print a 0% row")
		}
	}
}

// F31: the closing line counts a concern at exactly the boundary analysis
// raises an insight (steal >= 10%, CPU temp >= 95°C), not one step later.
func TestCPUConcernCountMatchesAnalysisBoundaries(t *testing.T) {
	cases := []struct {
		name    string
		cpu     *models.CPUInfo
		thermal *models.ThermalInfo
		want    int
	}{
		{"steal just below", &models.CPUInfo{StealPct: 9.9}, nil, 0},
		{"steal at boundary", &models.CPUInfo{StealPct: analysis.CPUStealWarnPct}, nil, 1},
		{"temp just below", nil, &models.ThermalInfo{CPUTempC: 94.9}, 0},
		{"temp at boundary", nil, &models.ThermalInfo{CPUTempC: analysis.CPUTempCritC}, 1},
	}
	for _, tc := range cases {
		if got := cpuConcernCount("", tc.cpu, tc.thermal); got != tc.want {
			t.Errorf("%s: cpuConcernCount = %d, want %d", tc.name, got, tc.want)
		}
	}
}

// A busy CPU is a concern exactly when `dsd health` rates it CRIT: a busy CPU
// nothing waits for (INFO there) must not read as a concern here.
func TestCPUConcernCountFollowsHealthLevel(t *testing.T) {
	busy := &models.CPUInfo{UsagePct: 97}
	for level, want := range map[string]int{"CRIT": 1, "WARN": 0, "INFO": 0, "": 0} {
		if got := cpuConcernCount(level, busy, nil); got != want {
			t.Errorf("level %q: cpuConcernCount = %d, want %d", level, got, want)
		}
	}
}
