package render

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

// TestCoverage_GPUNothingFoundIsNotApplicable: `dsd health --gpu` on a host
// where no GPU of any vendor was found counted GPU as a checked, OK check. An
// AMD GPU without a driver stays a checked GPU with its own insight.
func TestCoverage_GPUNothingFoundIsNotApplicable(t *testing.T) {
	cov := Coverage([]runner.Result{{Name: "GPU", Data: &models.GPUInfo{}}}, nil)
	if cov.Checked != 0 || cov.NotApplicable != 1 || len(cov.Checks) != 1 || cov.Checks[0].Reason != models.ReasonNotPresent {
		t.Fatalf("empty GPUInfo: got %+v, want GPU not applicable (not_present)", cov)
	}
	if !shouldHideRow(runner.Result{Name: "GPU", Data: &models.GPUInfo{}}, nil) {
		t.Error("empty GPUInfo: the health row must be hidden, not printed as OK")
	}

	undriven := runner.Result{Name: "GPU", Data: &models.GPUInfo{NoDriver: []models.GPUDetected{{Vendor: "amd", PCIAddr: "0000:83:00.0"}}}}
	if cov := Coverage([]runner.Result{undriven}, nil); cov.Checked != 1 || cov.NotApplicable != 0 {
		t.Fatalf("AMD GPU without driver: got %+v, want GPU checked", cov)
	}
}
