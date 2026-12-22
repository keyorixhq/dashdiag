package baseline

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

// A collector that gated itself off (nil data, no error — e.g. macOS-only
// Launchd on Linux) must NOT become a phantom "OK" check in the snapshot.
func TestBuildSnapshot_SkipsAbsentCollectors(t *testing.T) {
	results := []runner.Result{
		{Name: "CPU Load", Data: models.CPUInfo{UsagePct: 5}}, // present → kept
		{Name: "Launchd", Data: nil},                          // gated off → skipped
		{Name: "Disk", Data: models.DiskInfo{}},               // present → WARN below
	}
	insights := []models.Insight{{Check: "Disk", Level: "WARN", Message: "disk 90%"}}

	snap := BuildSnapshot(results, insights)

	got := map[string]string{}
	for _, c := range snap.Checks {
		got[c.Name] = c.Status
	}
	if _, ok := got["Launchd"]; ok {
		t.Errorf("absent (nil-data) collector must be skipped, got %+v", snap.Checks)
	}
	if got["CPU Load"] != "OK" {
		t.Errorf("present collector should be OK, got %q", got["CPU Load"])
	}
	if got["Disk"] != "WARN" {
		t.Errorf("insight status should apply, got %q", got["Disk"])
	}
	if len(snap.Checks) != 2 {
		t.Errorf("want 2 checks (absent skipped), got %d: %+v", len(snap.Checks), snap.Checks)
	}
}

// A collector that reports itself unavailable (Available=false) and carries no
// insight is "absent / not applicable" — it must NOT become a phantom "OK" check
// in the snapshot (e.g. Ceph with the CLI but no cluster, Auth with no sshd).
// This mirrors live health's render.shouldHideRow so --report and live agree.
func TestBuildSnapshot_SkipsUnavailableCollectors(t *testing.T) {
	results := []runner.Result{
		{Name: "CPU Load", Data: models.CPUInfo{UsagePct: 5}},             // no Available field → kept
		{Name: "Ceph", Data: &models.CephInfo{Available: false}},          // unavailable, no insight → skipped
		{Name: "Auth", Data: &models.AuthInfo{Available: false}},          // unavailable, no insight → skipped
		{Name: "Multipath", Data: &models.MultipathInfo{Available: true}}, // available → kept
		{Name: "Firewall", Data: &models.AuthInfo{Available: false}},      // unavailable BUT has insight → kept
	}
	insights := []models.Insight{{Check: "Firewall", Level: "CRIT", Message: "port open"}}

	snap := BuildSnapshot(results, insights)

	got := map[string]string{}
	for _, c := range snap.Checks {
		got[c.Name] = c.Status
	}
	if _, ok := got["Ceph"]; ok {
		t.Errorf("unavailable collector with no insight must be skipped, got %+v", snap.Checks)
	}
	if _, ok := got["Auth"]; ok {
		t.Errorf("unavailable collector with no insight must be skipped, got %+v", snap.Checks)
	}
	if got["CPU Load"] != "OK" {
		t.Errorf("collector without Available field should be kept as OK, got %q", got["CPU Load"])
	}
	if got["Multipath"] != "OK" {
		t.Errorf("available collector should be kept, got %q", got["Multipath"])
	}
	if got["Firewall"] != "CRIT" {
		t.Errorf("unavailable collector with an actionable insight must be kept, got %q", got["Firewall"])
	}
	if len(snap.Checks) != 3 {
		t.Errorf("want 3 checks (2 unavailable skipped), got %d: %+v", len(snap.Checks), snap.Checks)
	}
}

func makeSnap(hostname, version, checkName, status string) *Snapshot {
	return &Snapshot{
		Hostname:  hostname,
		Timestamp: time.Now().UTC().Truncate(time.Second),
		Version:   version,
		Checks:    []CheckResult{{Name: checkName, Status: status, Value: status + " value"}},
	}
}

func TestSaveLoad_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)

	hostname, _ := os.Hostname()
	snap := makeSnap(hostname, "v1.2.3", "cpu", "OK")

	if err := SaveBaseline(snap); err != nil {
		t.Fatalf("SaveBaseline: %v", err)
	}

	latestFile := filepath.Join(dir, ".dsd", "baselines", hostname+"-latest.json")
	loaded, err := LoadBaseline(latestFile)
	if err != nil {
		t.Fatalf("LoadBaseline: %v", err)
	}

	if loaded.Version != snap.Version {
		t.Errorf("Version: got %q, want %q", loaded.Version, snap.Version)
	}
	if loaded.Hostname != snap.Hostname {
		t.Errorf("Hostname: got %q, want %q", loaded.Hostname, snap.Hostname)
	}
	if len(loaded.Checks) != 1 || loaded.Checks[0].Status != "OK" {
		t.Errorf("Checks mismatch: got %+v", loaded.Checks)
	}
	if !loaded.Timestamp.Equal(snap.Timestamp) {
		t.Errorf("Timestamp: got %v, want %v", loaded.Timestamp, snap.Timestamp)
	}
}

// LoadBaseline("") backs `dsd health --diff`, which runs before the current run
// saves. It must return the LAST completed run (-latest.json), not the run
// before it (-prev.json). Regression for the off-by-one that diffed two runs ago.
func TestLoadBaseline_EmptyReturnsLastRun(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	hostname, _ := os.Hostname()

	if err := SaveBaseline(makeSnap(hostname, "run-A", "cpu", "OK")); err != nil {
		t.Fatalf("save A: %v", err)
	}
	if err := SaveBaseline(makeSnap(hostname, "run-B", "cpu", "OK")); err != nil {
		t.Fatalf("save B: %v", err)
	}
	// After A then B: latest=B, prev=A. The diff baseline must be B (last run).
	loaded, err := LoadBaseline("")
	if err != nil {
		t.Fatalf("LoadBaseline(\"\"): %v", err)
	}
	if loaded.Version != "run-B" {
		t.Errorf("LoadBaseline(\"\") = %q, want run-B (the last completed run, not run-A two runs ago)", loaded.Version)
	}
}

func TestSaveBaseline_RotatesPrevious(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)

	hostname, _ := os.Hostname()
	snap1 := makeSnap(hostname, "v1.0.0", "mem", "OK")
	snap2 := makeSnap(hostname, "v1.1.0", "mem", "WARN")
	// Ensure unique timestamps so filenames don't collide
	snap2.Timestamp = snap1.Timestamp.Add(2 * time.Second)

	if err := SaveBaseline(snap1); err != nil {
		t.Fatalf("first save: %v", err)
	}
	if err := SaveBaseline(snap2); err != nil {
		t.Fatalf("second save: %v", err)
	}

	// After two saves, prev must be snap1
	prevFile := filepath.Join(dir, ".dsd", "baselines", hostname+"-prev.json")
	loaded, err := LoadBaseline(prevFile)
	if err != nil {
		t.Fatalf("load prev: %v", err)
	}
	if loaded.Version != "v1.0.0" {
		t.Errorf("prev version: got %q, want v1.0.0", loaded.Version)
	}

	// Latest must be snap2
	latestFile := filepath.Join(dir, ".dsd", "baselines", hostname+"-latest.json")
	latest, err := LoadBaseline(latestFile)
	if err != nil {
		t.Fatalf("load latest: %v", err)
	}
	if latest.Version != "v1.1.0" {
		t.Errorf("latest version: got %q, want v1.1.0", latest.Version)
	}
}

func TestComputeDiff_OneChange(t *testing.T) {
	before := &Snapshot{Checks: []CheckResult{
		{Name: "memory", Status: "OK", Value: "50% used"},
	}}
	after := &Snapshot{Checks: []CheckResult{
		{Name: "memory", Status: "WARN", Value: "82% used"},
	}}

	diff := ComputeDiff(before, after)
	if len(diff) != 1 {
		t.Fatalf("expected 1 diff entry, got %d", len(diff))
	}
	d := diff[0]
	if !d.Changed {
		t.Error("expected Changed=true")
	}
	if d.Improved {
		t.Error("expected Improved=false for OK→WARN")
	}
	if d.StatusChange != "OK->WARN" {
		t.Errorf("StatusChange: got %q, want %q", d.StatusChange, "OK->WARN")
	}
	if d.Name != "memory" {
		t.Errorf("Name: got %q, want memory", d.Name)
	}
}

func TestComputeDiff_NoChange(t *testing.T) {
	snap := &Snapshot{Checks: []CheckResult{
		{Name: "cpu", Status: "OK", Value: "5% load"},
		{Name: "disk", Status: "OK", Value: "50% used"},
	}}

	diff := ComputeDiff(snap, snap)
	if len(diff) != 2 {
		t.Fatalf("expected 2 diff entries, got %d", len(diff))
	}
	for _, d := range diff {
		if d.Changed {
			t.Errorf("expected Changed=false for %q", d.Name)
		}
		if d.Improved {
			t.Errorf("expected Improved=false for %q", d.Name)
		}
	}
}

func TestComputeDiff_Improved(t *testing.T) {
	before := &Snapshot{Checks: []CheckResult{
		{Name: "swap", Status: "CRIT", Value: "90% used"},
	}}
	after := &Snapshot{Checks: []CheckResult{
		{Name: "swap", Status: "OK", Value: "5% used"},
	}}

	diff := ComputeDiff(before, after)
	if len(diff) != 1 {
		t.Fatalf("expected 1 diff entry, got %d", len(diff))
	}
	d := diff[0]
	if !d.Changed {
		t.Error("expected Changed=true")
	}
	if !d.Improved {
		t.Error("expected Improved=true for CRIT→OK")
	}
	if d.StatusChange != "CRIT->OK" {
		t.Errorf("StatusChange: got %q, want %q", d.StatusChange, "CRIT->OK")
	}
}

// A collector's INFO status (it errored, or a value went unmeasurable) must
// rank strictly between OK and WARN — not tie with OK. A prior local
// statusOrder map here scored INFO==OK, so OK->INFO only "degraded" by the
// tie-breaks-to-degraded default (fragile) and INFO->OK (a collector
// recovering) was misclassified as degraded instead of improved.
func TestComputeDiff_InfoRanksBetweenOKAndWarn(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name         string
		before       string
		after        string
		wantChanged  bool
		wantImproved bool
	}{
		{"starts erroring", "OK", "INFO", true, false},
		{"recovers from error", "INFO", "OK", true, true},
		{"error escalates to WARN", "INFO", "WARN", true, false},
		{"WARN downgrades to disclosure-only", "WARN", "INFO", true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			before := &Snapshot{Checks: []CheckResult{{Name: "chk", Status: c.before}}}
			after := &Snapshot{Checks: []CheckResult{{Name: "chk", Status: c.after}}}
			diff := ComputeDiff(before, after)
			if len(diff) != 1 {
				t.Fatalf("expected 1 diff entry, got %d", len(diff))
			}
			d := diff[0]
			if d.Changed != c.wantChanged {
				t.Errorf("Changed: got %v, want %v", d.Changed, c.wantChanged)
			}
			if d.Improved != c.wantImproved {
				t.Errorf("%s->%s: Improved: got %v, want %v", c.before, c.after, d.Improved, c.wantImproved)
			}
		})
	}
}

func TestComputeDiff_Ordering(t *testing.T) {
	before := &Snapshot{Checks: []CheckResult{
		{Name: "cpu", Status: "OK"},
		{Name: "mem", Status: "WARN"},
		{Name: "disk", Status: "OK"},
	}}
	after := &Snapshot{Checks: []CheckResult{
		{Name: "cpu", Status: "OK"},    // unchanged
		{Name: "mem", Status: "OK"},    // improved
		{Name: "disk", Status: "CRIT"}, // degraded
	}}

	diff := ComputeDiff(before, after)
	if len(diff) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(diff))
	}
	// degraded first
	if diff[0].Name != "disk" {
		t.Errorf("first entry should be degraded (disk), got %q", diff[0].Name)
	}
	// improved second
	if diff[1].Name != "mem" {
		t.Errorf("second entry should be improved (mem), got %q", diff[1].Name)
	}
	// unchanged last
	if diff[2].Name != "cpu" {
		t.Errorf("third entry should be unchanged (cpu), got %q", diff[2].Name)
	}
}

func TestComputeDiff_NewCheckInAfter(t *testing.T) {
	before := &Snapshot{Checks: []CheckResult{
		{Name: "cpu", Status: "OK"},
	}}
	after := &Snapshot{Checks: []CheckResult{
		{Name: "cpu", Status: "WARN"},
		{Name: "newcheck", Status: "OK"},
	}}

	diff := ComputeDiff(before, after)
	if len(diff) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(diff))
	}
	// cpu degraded → first
	if diff[0].Name != "cpu" || !diff[0].Changed || diff[0].Improved {
		t.Errorf("unexpected first entry: %+v", diff[0])
	}
}

// A new healthy check must NOT be reported as a (degraded) status change; a new
// problem check must be. Regression for the zero-value "->OK" misclassification.
func TestComputeDiff_NewCheckClassification(t *testing.T) {
	before := &Snapshot{Checks: []CheckResult{{Name: "cpu", Status: "OK"}}}
	after := &Snapshot{Checks: []CheckResult{
		{Name: "cpu", Status: "OK"},
		{Name: "newok", Status: "OK"},     // new + healthy → not a change
		{Name: "newwarn", Status: "WARN"}, // new + problem → degraded change
	}}
	byName := map[string]DiffEntry{}
	for _, d := range ComputeDiff(before, after) {
		byName[d.Name] = d
	}
	if d := byName["newok"]; d.Changed {
		t.Errorf("new healthy check must not be Changed, got %+v", d)
	}
	if d := byName["newwarn"]; !d.Changed || d.Improved {
		t.Errorf("new WARN check must be a degraded change, got %+v", d)
	}
}

// A WARN/CRIT check that vanishes from the current run must surface (not be
// silently dropped); a vanished OK check stays quiet.
func TestComputeDiff_DisappearedCheck(t *testing.T) {
	before := &Snapshot{Checks: []CheckResult{
		{Name: "nfs", Status: "CRIT"},
		{Name: "cpu", Status: "OK"},
	}}
	after := &Snapshot{Checks: []CheckResult{{Name: "cpu", Status: "OK"}}}

	var nfs *DiffEntry
	diff := ComputeDiff(before, after)
	for i := range diff {
		if diff[i].Name == "nfs" {
			nfs = &diff[i]
		}
	}
	if nfs == nil {
		t.Fatal("vanished CRIT check 'nfs' must be surfaced, not dropped")
	}
	if !nfs.Changed || nfs.After != "absent" {
		t.Errorf("vanished check entry = %+v, want Changed with After=absent", *nfs)
	}
}

func TestLoadBaseline_MissingFile(t *testing.T) {
	dir := t.TempDir()
	_, err := LoadBaseline(filepath.Join(dir, "nonexistent.json"))
	if err == nil {
		t.Error("expected error for missing file")
	}
}

func TestSaveBaseline_NoTmpFileLeft(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)

	hostname, _ := os.Hostname()
	snap := makeSnap(hostname, "v1.0", "cpu", "OK")
	if err := SaveBaseline(snap); err != nil {
		t.Fatalf("SaveBaseline: %v", err)
	}

	baseDir := filepath.Join(dir, ".dsd", "baselines")
	entries, _ := os.ReadDir(baseDir)
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".tmp" {
			t.Errorf("temp file %q was not cleaned up after save", e.Name())
		}
	}
}

// TestBuildSnapshot_WorstAndQualified pins two snapshot-status fixes:
//  1. A subsystem-qualified insight Check ("Network/DNS") must attach to its base
//     collector ("Network") — otherwise the CRIT never matched and the check was
//     recorded OK, hiding the degradation from drift.
//  2. The WORST level wins, not the first — a CRIT must not be hidden behind an
//     earlier INFO/WARN insight for the same check.
func TestBuildSnapshot_WorstAndQualified(t *testing.T) {
	results := []runner.Result{
		{Name: "Network", Data: models.NetworkInfo{}},
		{Name: "Memory", Data: models.MemoryInfo{TotalGB: 1}},
	}
	insights := []models.Insight{
		// Network: an INFO appears before the qualified CRIT in the slice.
		{Check: "Network", Level: "INFO", Message: "NAT detected"},
		{Check: "Network/DNS", Level: "CRIT", Message: "DNS resolution failed"},
		// Memory: a WARN before a CRIT for the same exact check.
		{Check: "Memory", Level: "WARN", Message: "slab high"},
		{Check: "Memory", Level: "CRIT", Message: "RAM at 99%"},
	}
	snap := BuildSnapshot(results, insights)
	got := map[string]string{}
	for _, c := range snap.Checks {
		got[c.Name] = c.Status
	}
	if got["Network"] != "CRIT" {
		t.Errorf("Network should be CRIT (qualified Network/DNS CRIT rolls up), got %q", got["Network"])
	}
	if got["Memory"] != "CRIT" {
		t.Errorf("Memory should be CRIT (worst wins over earlier WARN), got %q", got["Memory"])
	}
}

// TestReadCappedReader_ReadError covers the io.ReadAll error branch: this
// guards LoadBaseline("-")'s stdin ingestion against a broken pipe/reader.
// errReader is defined in since_deploy_test.go (same package).
func TestReadCappedReader_ReadError(t *testing.T) {
	t.Parallel()
	if _, err := readCappedReader(errReader{}, 1024); err == nil {
		t.Error("expected an error from a reader that always fails")
	}
}

// The cgroup v2 insights are named "Cgroup" but come from the CPUDeep collector;
// the snapshot must record CPUDeep at their level, or drift detection never sees it.
func TestBuildSnapshot_CgroupInsightAttachesToCPUDeep(t *testing.T) {
	results := []runner.Result{{Name: "CPUDeep", Data: models.HealthDeepInfo{}}}
	insights := []models.Insight{{Check: "Cgroup", Level: "CRIT", Message: "app.slice CPU throttled 40%"}}
	snap := BuildSnapshot(results, insights)
	if len(snap.Checks) != 1 || snap.Checks[0].Name != "CPUDeep" || snap.Checks[0].Status != "CRIT" {
		t.Errorf("snapshot = %+v, want CPUDeep CRIT", snap.Checks)
	}
}
