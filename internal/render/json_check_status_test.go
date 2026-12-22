package render

import (
	"encoding/json"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

func checkStatusOf(t *testing.T, insights []models.Insight) string {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	results := []runner.Result{{Name: "Memory", Data: &models.CPUInfo{}}}
	data, err := RenderJSON(results, insights)
	if err != nil {
		t.Fatal(err)
	}
	var out JSONOutput
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	for _, c := range out.Checks {
		if c.Name == "Memory" {
			return c.Status
		}
	}
	t.Fatal("no Memory check in the output")
	return ""
}

// A collector has one status in every format: the worst level over its own
// insights and its subsystems', with INFO above OK.
func TestRenderJSON_CheckStatusIsWorstLevel(t *testing.T) {
	cases := []struct {
		name     string
		insights []models.Insight
		want     string
	}{
		{"own INFO, subsystem CRIT", []models.Insight{
			{Level: "INFO", Check: "Memory", Message: "a"},
			{Level: "CRIT", Check: "Memory/Slab", Message: "b"},
		}, "CRIT"},
		{"own WARN, subsystem INFO", []models.Insight{
			{Level: "WARN", Check: "Memory", Message: "a"},
			{Level: "INFO", Check: "Memory /x", Message: "b"},
		}, "WARN"},
		{"OK then INFO on the same check", []models.Insight{
			{Level: "OK", Check: "Memory", Message: "a"},
			{Level: "INFO", Check: "Memory", Message: "b"},
		}, "INFO"},
		{"subsystem INFO only", []models.Insight{
			{Level: "INFO", Check: "Memory/Slab", Message: "a"},
		}, "INFO"},
		{"unrelated check", []models.Insight{
			{Level: "CRIT", Check: "Memoryx", Message: "a"},
		}, "OK"},
		{"no insights", nil, "OK"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := checkStatusOf(t, tc.insights); got != tc.want {
				t.Fatalf("checks[Memory].status = %s, want %s", got, tc.want)
			}
		})
	}
}
