package analysis

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// DD-AMD-2 item 3: "GPU Sustained Compute Load" needs real load evidence (the
// sustained-compute insight), not just any GPU finding.

// TestGPUSustainedLoad_IdleFullVRAMDoesNotFire: an idle GPU whose VRAM is held
// by an idle process, on a host with memory pressure, is not "under load".
// Built from checkGPUDevice so the insight texts are the real ones.
func TestGPUSustainedLoad_IdleFullVRAMDoesNotFire(t *testing.T) {
	t.Parallel()
	insights := checkGPUDevice(mi300x(97), "GPU0", false)
	insights = append(insights,
		ins("WARN", "Memory", "memory usage at 88%"),
		ins("WARN", "CPU Thermal", "CPU 82°C elevated"))
	if c := hasCorr(Correlate(insights), "GPU Sustained Compute Load"); c != nil {
		t.Errorf("idle GPU with full VRAM must not correlate as sustained load, got %+v", c)
	}
}

// TestGPUSustainedLoad_NoDriverDoesNotFire: a GPU with no driver bound is a
// GPU WARN but no load evidence.
func TestGPUSustainedLoad_NoDriverDoesNotFire(t *testing.T) {
	t.Parallel()
	insights := checkGPU(models.GPUInfo{NoDriver: []models.GPUDetected{{Name: "AMD GPU (74B5)", Vendor: "amd"}}})
	insights = append(insights, ins("WARN", "Memory", "memory usage at 88%"))
	if c := hasCorr(Correlate(insights), "GPU Sustained Compute Load"); c != nil {
		t.Errorf("unbound GPU must not correlate as sustained load, got %+v", c)
	}
}

// TestGPUSustainedLoad_RealLoadFires: real load plus full VRAM still fires and
// names the VRAM pressure.
func TestGPUSustainedLoad_RealLoadFires(t *testing.T) {
	t.Parallel()
	dev := mi300x(97)
	dev.UtilPct, dev.PowerDrawW, dev.TDPCurrentW = 100, 600, 600
	insights := checkGPUDevice(dev, "GPU0", false)
	c := hasCorr(Correlate(insights), "GPU Sustained Compute Load")
	if c == nil {
		t.Fatalf("loaded GPU with full VRAM must correlate, insights %+v", insights)
	}
	if !contains(c.Summary, "VRAM pressure") {
		t.Errorf("summary should name VRAM pressure, got %q", c.Summary)
	}
}

// TestGPUSustainedLoad_HotGPUIsNotVRAM: a GPU temperature WARN under load is
// not VRAM pressure (the old rule took any GPU WARN as VRAM).
func TestGPUSustainedLoad_HotGPUIsNotVRAM(t *testing.T) {
	t.Parallel()
	insights := []models.Insight{
		ins("INFO", "GPU", "RTX 3070 sustained compute load — util 100%, 200W"),
		ins("WARN", "GPU", "RTX 3070 temperature 84°C — elevated"),
	}
	if c := hasCorr(Correlate(insights), "GPU Sustained Compute Load"); c != nil {
		t.Errorf("GPU temperature is not VRAM pressure, got %+v", c)
	}
}
