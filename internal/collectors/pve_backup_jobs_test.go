//go:build linux

package collectors

import "testing"

func TestCountVzdumpJobs(t *testing.T) {
	t.Parallel()
	cfg := "vzdump: backup-1\n\tschedule 02:00\n\tall 1\n\nvzdump: backup-2\n\tschedule sat 03:00\n\nsnapshot: x\n"
	if n := countVzdumpJobSections(cfg); n != 2 {
		t.Errorf("job sections = %d, want 2", n)
	}
	cron := "# comment\nSHELL=/bin/sh\n0 2 * * * root vzdump --all\n\n"
	if n := countVzdumpCronLines(cron); n != 1 {
		t.Errorf("cron lines = %d, want 1", n)
	}
	if n := countVzdumpJobSections(""); n != 0 {
		t.Errorf("empty config = %d, want 0", n)
	}
}
