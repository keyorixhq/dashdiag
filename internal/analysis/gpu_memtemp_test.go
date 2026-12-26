package analysis

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// DD-AMD-2 item 5: HBM/GDDR temperature (TempMemC) is scored at 95/105 °C
// with the plausibility guard, like the edge and junction sensors.

func TestCheckGPUDevice_MemTempScored(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		memC      int
		wantLevel string
		wantMsg   string
	}{
		{"cool HBM", 44, "", ""},
		{"just below warn", 94, "", ""},
		{"at warn", 95, "WARN", "memory temperature 95°C"},
		{"at crit", 105, "CRIT", "memory temperature 105°C"},
		{"implausible", 9000, "WARN", "implausible memory temperature"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := mi300x(50)
			d.TempJunctionC, d.TempMemC = 60, tt.memC
			out := checkGPUDevice(d, "GPU0", false)
			if tt.wantLevel == "" {
				if hasInsightMsg(out, "WARN", "memory temperature") || hasInsightMsg(out, "CRIT", "memory temperature") {
					t.Errorf("HBM %d°C must not fire, got %+v", tt.memC, out)
				}
				return
			}
			if !hasInsightMsg(out, tt.wantLevel, tt.wantMsg) {
				t.Errorf("HBM %d°C: want %s %q, got %+v", tt.memC, tt.wantLevel, tt.wantMsg, out)
			}
		})
	}
}

// TestGPUDeviceHasMetrics_MemTempOnly: a device whose only reading is the
// memory sensor was measured.
func TestGPUDeviceHasMetrics_MemTempOnly(t *testing.T) {
	t.Parallel()
	if !GPUDeviceHasMetrics(models.GPUDevice{TempMemC: 50}) {
		t.Error("a memory temperature is a health metric")
	}
}
