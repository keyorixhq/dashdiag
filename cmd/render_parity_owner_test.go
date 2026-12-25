package cmd

import (
	"fmt"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

// TestRenderParityCollectorNamedByLongerName: a collector whose name continues
// another collector's name after a space ("DNS" / "DNS resolver" in the product)
// owns its insights, including the disclosure of an errored run. They must not
// show up in the status of the shorter name in any format.
func TestRenderParityCollectorNamedByLongerName(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	m := pmodel{host: "owner-host", results: []runner.Result{
		{Name: "DNS", Data: &models.CPUInfo{}},
		{Name: "DNS resolver", Err: fmt.Errorf("collector DNS resolver failed")},
	}, insights: []models.Insight{
		{Level: "INFO", Check: "DNS resolver", Message: "check could not run", Unverified: true, UnverifiedReason: models.ReasonCollectorError},
	}}
	for _, v := range parityViolations(m, realRenderers()) {
		t.Error(v)
	}
}
