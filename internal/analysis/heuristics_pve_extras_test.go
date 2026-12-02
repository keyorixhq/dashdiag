package analysis

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

func TestPVESnapshotLevel(t *testing.T) {
	t.Parallel()
	cases := []struct {
		g    models.PVEGuest
		want string
	}{
		{models.PVEGuest{}, ""},
		{models.PVEGuest{SnapshotCount: 2, OldestSnapshotDays: 3}, ""},
		{models.PVEGuest{SnapshotCount: 1, OldestSnapshotDays: 45}, "INFO"},
		{models.PVEGuest{SnapshotCount: 1, OldestSnapshotDays: 120}, "WARN"},
		{models.PVEGuest{SnapshotCount: 12, OldestSnapshotDays: 1}, "WARN"},
	}
	for _, c := range cases {
		if got := PVESnapshotLevel(c.g); got != c.want {
			t.Errorf("%+v: got %q want %q", c.g, got, c.want)
		}
	}
}

func TestCheckPVE_SnapshotsAndHA(t *testing.T) {
	t.Parallel()
	p := models.PVEInfo{
		IsPVE: true, APIReachable: true, QuorumOK: true, HAFencingOK: true, HAVerified: true,
		StoragesVerified: true, TasksVerified: true, BackupVerified: true, SnapshotsVerified: true,
		Guests: []models.PVEGuest{
			{VMID: 100, Name: "web", Type: "qemu", SnapshotCount: 14, OldestSnapshotDays: 5},
			{VMID: 101, Name: "db", Type: "qemu", SnapshotCount: 1, OldestSnapshotDays: 40},
		},
		HAIssues: []models.PVEHAIssue{
			{ID: "service:vm:100", Type: "service", State: "freeze", Level: "WARN"},
			{ID: "service:vm:101", Type: "service", State: "error", Level: "CRIT"},
		},
	}
	out := checkPVE(p)
	for _, w := range []struct{ level, sub string }{
		{"WARN", "numerous"},
		{"INFO", "older than 30d"},
		{"WARN", `"service:vm:100" is in "freeze"`},
		{"CRIT", `"service:vm:101" is in "error"`},
	} {
		if !hasInsightMsg(out, w.level, w.sub) {
			t.Errorf("missing %s %q in %+v", w.level, w.sub, out)
		}
	}
}

func TestCheckPVE_SnapshotsUnverified(t *testing.T) {
	t.Parallel()
	p := models.PVEInfo{
		IsPVE: true, APIReachable: true, QuorumOK: true, HAFencingOK: true, HAVerified: true,
		StoragesVerified: true, TasksVerified: true, BackupVerified: true,
		Guests: []models.PVEGuest{{VMID: 100, Type: "qemu"}},
	}
	if !hasInsightMsg(checkPVE(p), "INFO", "snapshot lists could NOT be read") {
		t.Error("unverified snapshots must INFO")
	}
}

func TestCapListAndSafePVEName(t *testing.T) {
	t.Parallel()
	if got := capList([]string{"a", "b"}); got != "a; b" {
		t.Errorf("capList short = %q", got)
	}
	got := capList([]string{"1", "2", "3", "4", "5", "6", "7"})
	if got != "1; 2; 3; 4; 5; +2 more" {
		t.Errorf("capList long = %q", got)
	}
	if got := safePVEName("we\x1b[31mb\x7f\n"); got != "we[31mb" {
		t.Errorf("safePVEName = %q", got)
	}
}
