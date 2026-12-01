//go:build linux

package collectors

import (
	"errors"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/source"
)

type cronCountSource struct {
	source.Source
	files map[string]string
	dirs  map[string][]string
}

func (s cronCountSource) ReadFile(p string) ([]byte, error) {
	if c, ok := s.files[p]; ok {
		return []byte(c), nil
	}
	return nil, errors.New("no such file or directory")
}

func (s cronCountSource) ReadDir(d string) ([]string, error) {
	if n, ok := s.dirs[d]; ok {
		return n, nil
	}
	return nil, errors.New("no such file or directory")
}

// TestCountDefinedCronJobs sums the system crontab, /etc/cron.d and both per-user
// spool layouts; the nested "crontabs" dir and dot-files are skipped, unreadable
// entries are tolerated.
func TestCountDefinedCronJobs(t *testing.T) {
	src := cronCountSource{
		files: map[string]string{
			"/etc/crontab":                     "SHELL=/bin/sh\n17 * * * * root run-parts /etc/cron.hourly\n",
			"/etc/cron.d/job":                  "* * * * * root /bin/a\n",
			"/var/spool/cron/crontabs/alice":   "*/5 * * * * /bin/b\n",
			"/var/spool/cron/bob":              "@daily /bin/c\n",
			"/var/spool/cron/crontabs/.hidden": "* * * * * /bin/x\n",
		},
		dirs: map[string][]string{
			"/etc/cron.d":              {"job", "unreadable"},
			"/var/spool/cron/crontabs": {"alice", ".hidden"},
			"/var/spool/cron":          {"crontabs", "bob", "missing"},
		},
	}
	defer SetSource(SetSource(src))
	if got := countDefinedCronJobs(); got != 4 {
		t.Errorf("countDefinedCronJobs = %d, want 4", got)
	}
}
