package analysis

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

func TestCheckGPUDevice_ECCPending(t *testing.T) {
	t.Parallel()
	pending := models.GPUDevice{TempC: 50, ECCCurrent: "Disabled", ECCPending: "Enabled"}
	if !hasHintSubstr(checkGPUDevice(pending, "GPU0", false), "WARN", "nvidia-smi -q -d ECC") {
		t.Errorf("a queued ECC mode change must be a WARN")
	}
	same := models.GPUDevice{TempC: 50, ECCCurrent: "Enabled", ECCPending: "Enabled"}
	for _, in := range checkGPUDevice(same, "GPU0", false) {
		if in.Level == "WARN" || in.Level == "CRIT" {
			t.Errorf("matching ECC modes must stay quiet, got %+v", in)
		}
	}
}
