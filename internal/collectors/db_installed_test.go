package collectors

import (
	"errors"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/source"
)

type dbInstalledSource struct {
	source.Source
	dirs map[string][]string
	bins map[string]string
}

func (s dbInstalledSource) ReadDir(dir string) ([]string, error) {
	if n, ok := s.dirs[dir]; ok {
		return n, nil
	}
	return nil, errors.New("no such file or directory")
}

func (s dbInstalledSource) Cached(key string, _ func() ([]byte, error)) ([]byte, error) {
	if len(key) > 9 && key[:9] == "lookpath/" {
		if p, ok := s.bins[key[9:]]; ok {
			return []byte(p), nil
		}
	}
	return nil, errors.New("not found")
}

func TestInstalledStoppedDBs(t *testing.T) {
	src := dbInstalledSource{
		dirs: map[string][]string{
			"/lib/systemd/system":     {"postgresql.service", "ssh.service"},
			"/usr/lib/systemd/system": {"redis-server.service"},
		},
		bins: map[string]string{"mariadbd": "/usr/sbin/mariadbd"},
	}
	defer SetSource(SetSource(src))

	got := InstalledStoppedDBs(nil)
	if len(got) != 3 {
		t.Fatalf("want 3 stopped DBs, got %+v", got)
	}
	if got[0].Engine != "PostgreSQL" || got[1].Engine != "MySQL/MariaDB" || got[2].Engine != "Redis/Valkey" {
		t.Errorf("engines/order wrong: %+v", got)
	}

	got = InstalledStoppedDBs(map[string]bool{"PostgreSQL": true})
	if len(got) != 2 || got[0].Engine != "MySQL/MariaDB" {
		t.Errorf("running engine must be skipped: %+v", got)
	}
}

func TestInstalledStoppedDBsNone(t *testing.T) {
	defer SetSource(SetSource(dbInstalledSource{}))
	if got := InstalledStoppedDBs(nil); len(got) != 0 {
		t.Errorf("nothing installed must report none, got %+v", got)
	}
}

func TestInstalledStoppedDBsTemplatedUnit(t *testing.T) {
	defer SetSource(SetSource(dbInstalledSource{dirs: map[string][]string{
		"/etc/systemd/system": {"postgresql@15-main.service"},
	}}))
	got := InstalledStoppedDBs(nil)
	if len(got) != 1 || got[0].Engine != "PostgreSQL" {
		t.Errorf("templated unit not detected: %+v", got)
	}
}

func TestInstalledStoppedDBsDirectoryEvidence(t *testing.T) {
	defer SetSource(SetSource(dbInstalledSource{dirs: map[string][]string{
		"/usr/lib/postgresql": {"16"},
	}}))
	got := InstalledStoppedDBs(nil)
	if len(got) != 1 || got[0].Engine != "PostgreSQL" || got[0].Evidence != "directory /usr/lib/postgresql" {
		t.Errorf("data-dir evidence not reported: %+v", got)
	}
}
