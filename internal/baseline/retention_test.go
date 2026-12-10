package baseline

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"
)

// SaveBaseline keeps only the newest MaxSnapshotsPerHost timestamped snapshots
// of the host, never removes -latest/-prev, and touches nothing else in the
// baselines directory (DD-PRIVACY-DOC-1, audit finding F29).
func TestSaveBaseline_PrunesOldSnapshots(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".dsd", "baselines")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}

	const host = "prunehost"
	// Files that must survive: another host's snapshot (with a name that
	// shares this host's prefix), a non-snapshot name, a directory and a
	// symlink wearing an old snapshot name that points outside the directory.
	outside := filepath.Join(home, "outside.json")
	if err := os.WriteFile(outside, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	keepers := map[string]func() error{
		"prunehost-2-20200101-000000.json": func() error {
			return os.WriteFile(filepath.Join(dir, "prunehost-2-20200101-000000.json"), []byte("{}"), 0o600)
		},
		"other-20200101-000000.json": func() error {
			return os.WriteFile(filepath.Join(dir, "other-20200101-000000.json"), []byte("{}"), 0o600)
		},
		"prunehost-notes.json": func() error { return os.WriteFile(filepath.Join(dir, "prunehost-notes.json"), []byte("{}"), 0o600) },
		"prunehost-20200101-000000.json.bak": func() error {
			return os.WriteFile(filepath.Join(dir, "prunehost-20200101-000000.json.bak"), []byte("{}"), 0o600)
		},
		"prunehost-20190101-000000.json": func() error { return os.Symlink(outside, filepath.Join(dir, "prunehost-20190101-000000.json")) },
		"prunehost-20180101-000000.json": func() error { return os.Mkdir(filepath.Join(dir, "prunehost-20180101-000000.json"), 0o750) },
	}
	for name, create := range keepers {
		if err := create(); err != nil {
			t.Fatalf("creating %s: %v", name, err)
		}
	}

	total := MaxSnapshotsPerHost + 3
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var stamps []string
	for i := 0; i < total; i++ {
		snap := makeSnap(host, "v1.0.0", "mem", "OK")
		snap.Timestamp = base.Add(time.Duration(i) * time.Minute)
		stamps = append(stamps, host+"-"+snap.Timestamp.Format("20060102-150405")+".json")
		if err := SaveBaseline(snap); err != nil {
			t.Fatalf("save %d: %v", i, err)
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(entries))
	for _, e := range entries {
		got = append(got, e.Name())
	}
	sort.Strings(got)
	present := map[string]bool{}
	for _, n := range got {
		present[n] = true
	}

	// Oldest 3 snapshots are gone, newest MaxSnapshotsPerHost remain.
	for i, name := range stamps {
		want := i >= total-MaxSnapshotsPerHost
		if present[name] != want {
			t.Errorf("snapshot %s: present=%v, want %v", name, present[name], want)
		}
	}
	for _, name := range []string{host + "-latest.json", host + "-prev.json"} {
		if !present[name] {
			t.Errorf("%s was removed; rotating pointers must never be pruned", name)
		}
	}
	for name := range keepers {
		if !present[name] {
			t.Errorf("%s was removed; only exact snapshot names of this host may be pruned", name)
		}
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "{}" {
		t.Errorf("file behind the symlink was touched: %q, %v", b, err)
	}
}

func TestIsSnapshotName(t *testing.T) {
	cases := map[string]bool{
		"h-20260101-120000.json":      true,
		"h-latest.json":               false,
		"h-prev.json":                 false,
		"h-20260101-120000.json.tmp":  false,
		"h-2026010-1200000.json":      false,
		"h-20261301-120000.json":      false, // month 13
		"h-20260101-120000-x.json":    false,
		"h2-20260101-120000.json":     false,
		"x-h-20260101-120000.json":    false,
		"h-20260101-120000.JSON":      false,
		"h-2-20260101-120000.json":    false, // other host "h-2"
		"h-abcdefgh-ijklmn.json":      false,
		"h-20260101-120000":           false,
		"":                            false,
		"h-":                          false,
		"h-20260101-120000/../x.json": false,
	}
	for name, want := range cases {
		if got := isSnapshotName(name, "h-"); got != want {
			t.Errorf("isSnapshotName(%q) = %v, want %v", name, got, want)
		}
	}
}
