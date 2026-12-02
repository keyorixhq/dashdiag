package cmd

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
)

// No t.Parallel(): captureStdout swaps the shared os.Stdout.
func TestPrintPVEGuests_SnapshotNote(t *testing.T) {
	info := &models.PVEInfo{
		RunningCount:   2,
		GuestsVerified: true,
		Guests: []models.PVEGuest{
			{VMID: 100, Name: "old", Type: "qemu", Status: "running", SnapshotCount: 2, OldestSnapshotDays: 120},
			{VMID: 101, Name: "fresh", Type: "lxc", Status: "running", SnapshotCount: 1, OldestSnapshotDays: 2},
		},
	}
	for _, mode := range []output.OutputMode{output.ModePlain, output.ModeHuman} {
		out := captureStdout(t, func() { printPVEGuests(info, mode) })
		for _, want := range []string{"[2 snapshot(s), oldest 120d]", "[1 snapshot(s), oldest 2d]"} {
			if !strings.Contains(out, want) {
				t.Errorf("mode %v: output missing %q:\n%s", mode, want, out)
			}
		}
	}
}

func TestPrintPVEHAIssues(t *testing.T) {
	if out := captureStdout(t, func() { printPVEHAIssues(&models.PVEInfo{}, output.ModePlain) }); out != "" {
		t.Errorf("no HA issues must print nothing, got %q", out)
	}
	info := &models.PVEInfo{HAIssues: []models.PVEHAIssue{
		{ID: "service:vm:100", Type: "service", State: "freeze", Level: "WARN"},
		{ID: "service:vm:101", Type: "service", State: "error\x1b[0m", Level: "CRIT"},
	}}
	for _, mode := range []output.OutputMode{output.ModePlain, output.ModeHuman} {
		out := captureStdout(t, func() { printPVEHAIssues(info, mode) })
		for _, want := range []string{"[HA]", "service:vm:100: freeze", "service:vm:101: error", "ha-manager status"} {
			if !strings.Contains(out, want) {
				t.Errorf("mode %v: output missing %q:\n%s", mode, want, out)
			}
		}
		if strings.Contains(out, "\x1b") {
			t.Errorf("mode %v: control byte leaked:\n%q", mode, out)
		}
	}
}

func TestCountPVEIssues_SnapshotsAndHA(t *testing.T) {
	t.Parallel()
	info := &models.PVEInfo{
		HAIssues: []models.PVEHAIssue{{ID: "a", Level: "WARN"}, {ID: "b", Level: "CRIT"}},
		Guests: []models.PVEGuest{
			{VMID: 1, SnapshotCount: 12},
			{VMID: 2, SnapshotCount: 1, OldestSnapshotDays: 5},
		},
	}
	if got := countPVEIssues(info); got != 3 {
		t.Errorf("countPVEIssues = %d, want 3 (2 HA + 1 snapshot-sprawl guest)", got)
	}
}
