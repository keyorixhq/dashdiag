package cmd

import (
	"encoding/json"

	"github.com/keyorixhq/dashdiag/internal/analysis"
	"github.com/keyorixhq/dashdiag/internal/baseline"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

// loadPrevBaseline returns the previous run's saved snapshot (the one this run
// is about to replace). A variable so tests can supply one.
var loadPrevBaseline = func() (*baseline.Snapshot, error) { return baseline.LoadBaseline("") }

// processGrowthInsights compares this run's tracked processes with the ones
// saved by the previous `dsd health` on this host (analysis.ProcessGrowth).
//
// Only plain `dsd health` calls it, before the run's baseline is saved; replay,
// share, capture and watch do not, so a bundle is never compared with this
// machine's history. The insights are added to what this run prints and to
// its JSON, but not to the saved snapshot: its Processes status stays what the
// check itself found, so `--diff` and the history do not flip to INFO and back
// each time a process happens to grow.
//
// No previous snapshot, an unreadable one, another host's, or one without
// tracked processes gives nothing, and never an error.
func processGrowthInsights(results []runner.Result, snap *baseline.Snapshot) []models.Insight {
	cur := extractProcesses(results)
	if cur == nil || cur.Tracked == nil || snap == nil {
		return nil
	}
	prevSnap, err := loadPrevBaseline()
	if err != nil || prevSnap == nil || prevSnap.Hostname != snap.Hostname {
		return nil
	}
	prev := savedProcesses(prevSnap)
	if prev == nil {
		return nil
	}
	return analysis.ProcessGrowth(prev, cur, snap.Timestamp.Sub(prevSnap.Timestamp))
}

// savedProcesses decodes the Processes check of a saved snapshot. Raw is the
// collector model as stored (a JSON object once loaded), so it is converted
// back through JSON; anything else gives nil.
func savedProcesses(s *baseline.Snapshot) *models.ProcessInfo {
	for _, c := range s.Checks {
		if c.Name != "Processes" || c.Raw == nil {
			continue
		}
		data, err := json.Marshal(c.Raw)
		if err != nil {
			return nil
		}
		var p models.ProcessInfo
		if err := json.Unmarshal(data, &p); err != nil {
			return nil
		}
		return &p
	}
	return nil
}

// extractProcesses type-asserts *models.ProcessInfo from a runner results slice.
func extractProcesses(results []runner.Result) *models.ProcessInfo {
	for _, r := range results {
		if r.Err == nil {
			if v, ok := r.Data.(*models.ProcessInfo); ok {
				return v
			}
		}
	}
	return nil
}
