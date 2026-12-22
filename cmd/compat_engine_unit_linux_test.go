package cmd

import "testing"

// Red/green proof for the comparison engine: a changed verdict, exit code or
// check status that is not documented is reported; a documented one is not; a
// documented difference that no longer occurs is reported as stale.
func TestCompatEngineRedGreen(t *testing.T) {
	row := compatRow{Path: "p", Verdict: "CRIT", Exit: "2"}
	golden := map[string]string{"Clock": "CRIT", "Disk": "OK"}
	same := compatObs{Verdict: "CRIT", Exit: "2", Checks: map[string]string{"Clock": "CRIT", "Disk": "OK"}}
	if d := compatDiffs(row, golden, same); len(d) != 0 {
		t.Fatalf("identical outcome produced diffs: %v", d)
	}
	// Planted verdict change for an old fixture: Clock CRIT -> OK, overall CRIT -> WARN.
	planted := compatObs{Verdict: "WARN", Exit: "1", Checks: map[string]string{"Clock": "OK", "Disk": "OK"}}
	diffs := compatDiffs(row, golden, planted)
	if len(diffs) != 3 {
		t.Fatalf("want 3 diffs (verdict, exit, check:Clock), got %v", diffs)
	}
	unl, _ := compatUnexplained("p", diffs, nil)
	if len(unl) != 3 {
		t.Fatalf("unlisted diffs must all be reported, got %v", unl)
	}
	docs := []compatDoc{
		{"p", "verdict", "CRIT", "WARN", "x"},
		{"p", "exit", "2", "1", "x"},
		{"p", "check:Clock", "CRIT", "OK", "x"},
	}
	if unl, stale := compatUnexplained("p", diffs, docs); len(unl)+len(stale) != 0 {
		t.Fatalf("documented diffs must pass: unlisted=%v stale=%v", unl, stale)
	}
	// Wrong "to" value in the documentation does not excuse the diff.
	bad := []compatDoc{{"p", "verdict", "CRIT", "OK", "x"}}
	if unl, stale := compatUnexplained("p", diffs[:1], bad); len(unl) != 1 || len(stale) != 1 {
		t.Fatalf("mismatching documentation must leave diff unlisted and entry stale: %v %v", unl, stale)
	}
	// A documented entry for a diff that no longer occurs is stale.
	if _, stale := compatUnexplained("p", nil, docs); len(stale) != 3 {
		t.Fatalf("want 3 stale entries, got %v", stale)
	}
	// A check that disappears or appears is a diff.
	gone := compatObs{Verdict: "CRIT", Exit: "2", Checks: map[string]string{"Clock": "CRIT"}}
	if d := compatDiffs(row, golden, gone); len(d) != 1 || d[0].Field != "check:Disk" || d[0].To != "-" {
		t.Fatalf("removed check not reported: %v", d)
	}
}
