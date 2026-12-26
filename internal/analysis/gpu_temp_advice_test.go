package analysis

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// DD-AMD-3 item 2: the edge-temperature WARN and CRIT name the vendor's own
// tool. nvidia-smi does not exist on an AMD or Intel host.

func tempHints(out []models.Insight, level string) []string {
	for _, ins := range out {
		if ins.Level == level && strings.Contains(ins.Message, "temperature") &&
			!strings.Contains(ins.Message, "junction") && !strings.Contains(ins.Message, "memory") {
			return ins.Hints
		}
	}
	return nil
}

func TestCheckGPUDevice_EdgeTempAdviceByVendor(t *testing.T) {
	t.Parallel()
	tests := []struct {
		vendor   string
		want     string
		mustNot  string
		wantNone bool
	}{
		{vendor: "amd", want: "amd-smi metric --temperature", mustNot: "nvidia-smi"},
		{vendor: "intel", want: "hwmon*/temp1_input", mustNot: "nvidia-smi"},
		{vendor: "", want: "hwmon*/temp1_input", mustNot: "nvidia-smi"},
		{vendor: "nvidia", want: "nvidia-smi --query-gpu=temperature.gpu", mustNot: "amd-smi"},
	}
	for _, tt := range tests {
		for _, lv := range []struct {
			level string
			temp  int
		}{{"WARN", GPUTempEdgeWarnC}, {"CRIT", GPUTempEdgeCritC}} {
			t.Run(tt.vendor+"/"+lv.level, func(t *testing.T) {
				t.Parallel()
				d := models.GPUDevice{Name: "GPU", Vendor: tt.vendor, TempC: lv.temp, MemTotalMB: 8192}
				hints := tempHints(checkGPUDevice(d, "GPU0", false), lv.level)
				if hints == nil {
					t.Fatalf("%s edge %d°C: no %s temperature insight", tt.vendor, lv.temp, lv.level)
				}
				joined := strings.Join(hints, "\n")
				if !strings.Contains(joined, tt.want) {
					t.Errorf("%s %s hints = %q, want %q", tt.vendor, lv.level, joined, tt.want)
				}
				if strings.Contains(joined, tt.mustNot) {
					t.Errorf("%s %s hints = %q, must not name %q", tt.vendor, lv.level, joined, tt.mustNot)
				}
			})
		}
	}
}

// TestCheckGPUDevice_EdgeTempCoolNoAdvice: below the WARN threshold there is
// no edge-temperature finding for any vendor.
func TestCheckGPUDevice_EdgeTempCoolNoAdvice(t *testing.T) {
	t.Parallel()
	for _, v := range []string{"amd", "intel", "nvidia"} {
		d := models.GPUDevice{Name: "GPU", Vendor: v, TempC: GPUTempEdgeWarnC - 1, MemTotalMB: 8192}
		out := checkGPUDevice(d, "GPU0", false)
		if tempHints(out, "WARN") != nil || tempHints(out, "CRIT") != nil {
			t.Errorf("%s at %d°C must not fire, got %+v", v, d.TempC, out)
		}
	}
}
