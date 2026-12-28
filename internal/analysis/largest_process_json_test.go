package analysis

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// A Processes result carrying processes.largest yields one INFO finding. Built
// from JSON so it also runs (and fails) on a tree that predates the field.
func TestLargestProcessFromJSON(t *testing.T) {
	var p models.ProcessInfo
	in := `{"total":300,"largest":{"pid":123,"name":"core.test","rss_anon_bytes":63350767616,"mem_total_bytes":137438953472}}`
	if err := json.Unmarshal([]byte(in), &p); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, i := range checkProcesses(p, defaultThresh) {
		if i.Level == "INFO" && strings.Contains(i.Message, "core.test (pid 123)") {
			found = true
		}
	}
	if !found {
		t.Errorf("no INFO finding for the largest process: %+v", checkProcesses(p, defaultThresh))
	}
}
