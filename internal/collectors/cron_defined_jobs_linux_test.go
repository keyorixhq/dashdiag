//go:build linux

package collectors

import "testing"

func TestCountCronJobLines(t *testing.T) {
	sys := "# m h dom mon dow user command\nSHELL=/bin/sh\nPATH=/usr/bin\n\n17 * * * * root cd / && run-parts /etc/cron.hourly\n@reboot root /usr/local/bin/boot.sh\n@daily root\n"
	if got := countCronJobLines(sys, true); got != 2 {
		t.Errorf("system crontab: got %d, want 2 (@daily without a command is not a job)", got)
	}
	user := "MAILTO=x\n*/5 * * * * /usr/bin/foo\n@hourly /bin/bar\n# comment\n"
	if got := countCronJobLines(user, false); got != 2 {
		t.Errorf("user crontab: got %d, want 2", got)
	}
	if got := countCronJobLines("# only comments\n\n", true); got != 0 {
		t.Errorf("comments only: got %d, want 0", got)
	}
}
