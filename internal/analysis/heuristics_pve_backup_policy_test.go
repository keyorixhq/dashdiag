package analysis

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

func pveNoBackup(jobs int, known bool) models.PVEInfo {
	return models.PVEInfo{
		BackupAgeDays:   -1,
		BackupVerified:  true,
		GuestsVerified:  true,
		BackupStatuses:  []models.PVEBackupStatus{{VMID: 100, Name: "vm", LastBackupDays: -1}},
		BackupJobs:      jobs,
		BackupJobsKnown: known,
	}
}

func backupLevel(p models.PVEInfo) string {
	for _, in := range checkPVEBackups(p) {
		if in.Check == pveCatPVE {
			return in.Level
		}
	}
	return ""
}

func TestPVEBackup_NoBackupLevelFollowsJobs(t *testing.T) {
	t.Parallel()
	if got := backupLevel(pveNoBackup(0, true)); got != "WARN" {
		t.Errorf("no job configured: level = %q, want WARN", got)
	}
	if got := backupLevel(pveNoBackup(2, true)); got != "CRIT" {
		t.Errorf("job exists but nothing succeeded: level = %q, want CRIT", got)
	}
	if got := backupLevel(pveNoBackup(0, false)); got != "CRIT" {
		t.Errorf("job config unreadable keeps CRIT, got %q", got)
	}
}

// F22: the verdict agrees with `dsd pve`'s fail icon: a last successful backup
// older than 30 days is CRIT, 8..30 days stays WARN.
func TestPVEBackup_AgeTiers(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		days int
		want string
	}{{7, ""}, {8, "WARN"}, {30, "WARN"}, {31, "CRIT"}, {90, "CRIT"}} {
		p := models.PVEInfo{BackupAgeDays: tc.days, BackupVerified: true, GuestsVerified: true}
		if got := backupLevel(p); got != tc.want {
			t.Errorf("age %d days: level = %q, want %q", tc.days, got, tc.want)
		}
	}
}
