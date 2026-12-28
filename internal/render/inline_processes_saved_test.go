package render

import (
	"encoding/json"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// TestInlineProcessesSavedReport: a report saved before the runnable count
// existed still reads, and its total is called processes, not "running".
func TestInlineProcessesSavedReport(t *testing.T) {
	var old models.ProcessInfo
	if err := json.Unmarshal([]byte(`{"total":510,"zombie_count":0,"hung_count":0}`), &old); err != nil {
		t.Fatal(err)
	}
	if got := inlineProcesses(old); got != "510 processes" {
		t.Errorf("older saved report: got %q, want %q", got, "510 processes")
	}
}
