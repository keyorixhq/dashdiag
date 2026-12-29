//go:build linux

package cmd

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/analysis"
)

// TestToleratedInputsStillApply keeps the tolerated-input list honest in both
// directions. For each row the input is dropped from the committed non-root
// fixture and the bundle replayed: the row's collector must still record that
// input as failed (a row nothing asks for any more is stale and is deleted),
// and no insight may name it (the row really suppresses the note).
func TestToleratedInputsStillApply(t *testing.T) {
	for _, row := range analysis.ToleratedInputs() {
		t.Run(row.Collector+" "+row.Input, func(t *testing.T) {
			bt := goldenTree(t, fxNonroot)
			kind, what, _ := strings.Cut(strings.TrimSuffix(row.Input, "*"), " ")
			switch kind {
			case "cached":
				bt.dropFile(cachedPrefix + what)
			case "file":
				bt.dropFile(what)
			case "cmd":
				bt.dropCmd(strings.Fields(what))
			default:
				t.Fatalf("row input %q: no way to drop a %q input here; add one", row.Input, kind)
			}
			results, insights, _ := replayBundle(bt.bundle(t), false, true, false, false)
			r := findResult(results, row.Collector)
			if r == nil {
				t.Fatalf("no result for collector %q: stale row?", row.Collector)
			}
			matched := false
			for _, f := range r.Failed {
				matched = matched || row.Matches(r.Name, f)
			}
			if !matched {
				t.Fatalf("stale row: %s no longer records %q as a failed input (got %v); delete the row", row.Collector, row.Input, r.Failed)
			}
			for _, in := range insights {
				if in.Check == row.Collector && strings.Contains(in.Message+strings.Join(in.Hints, "\n"), what) {
					t.Errorf("the tolerated input is still named: %q", in.Message)
				}
			}
		})
	}
}
