package collectors

import "strings"

// StoppedDB is a database server that is installed on this host but has no
// listening socket (so the live collectors did not pick it up).
type StoppedDB struct {
	Engine   string // "PostgreSQL", "MySQL/MariaDB", "Redis/Valkey"
	Evidence string // what proved the install (unit file or binary)
}

var dbInstallProbes = []struct {
	engine string
	units  []string // systemd unit file names (prefix match for templated units)
	bins   []string // binaries looked up on $PATH
	dirs   []string // directories whose presence proves the install
}{
	{"PostgreSQL", []string{"postgresql.service", "postgresql@"}, []string{"postgres", "pg_ctl", "pg_ctlcluster"}, []string{"/usr/lib/postgresql"}},
	{"MySQL/MariaDB", []string{"mariadb.service", "mysql.service", "mysqld.service", "mysqld@"}, []string{"mariadbd", "mysqld", "mysqld_safe"}, nil},
	{"Redis/Valkey", []string{"redis.service", "redis-server.service", "valkey.service", "valkey-server.service"}, []string{"redis-server", "valkey-server"}, nil},
}

var systemdUnitDirs = []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}

// InstalledStoppedDBs reports PostgreSQL / MySQL-MariaDB / Redis-Valkey servers
// that are installed (systemd unit file, binary, or data dir) but not listening.
// Pass the engines the live collectors already detected (running) in `running`
// ("PostgreSQL", "MySQL/MariaDB", "Redis/Valkey") so they are skipped.
func InstalledStoppedDBs(running map[string]bool) []StoppedDB {
	var unitNames []string
	for _, d := range systemdUnitDirs {
		if names, err := readDirNames(d); err == nil {
			unitNames = append(unitNames, names...)
		}
	}
	var out []StoppedDB
	for _, p := range dbInstallProbes {
		if running[p.engine] {
			continue
		}
		if ev := dbInstallEvidence(p.units, p.bins, p.dirs, unitNames); ev != "" {
			out = append(out, StoppedDB{Engine: p.engine, Evidence: ev})
		}
	}
	return out
}

func dbInstallEvidence(units, bins, dirs, unitNames []string) string {
	for _, u := range units {
		for _, n := range unitNames {
			if n == u || (strings.HasSuffix(u, "@") && strings.HasPrefix(n, u)) {
				return "systemd unit " + n
			}
		}
	}
	for _, b := range bins {
		if p, err := lookPath(b); err == nil {
			return "binary " + p
		}
	}
	for _, d := range dirs {
		if names, err := readDirNames(d); err == nil && len(names) > 0 {
			return "directory " + d
		}
	}
	return ""
}
