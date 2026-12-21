package baseline

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/runner"
	"github.com/keyorixhq/dashdiag/internal/source"
	"github.com/keyorixhq/dashdiag/internal/version"
)

type Snapshot struct {
	Hostname  string        `json:"hostname"`
	Timestamp time.Time     `json:"timestamp"`
	Version   string        `json:"version"`
	Checks    []CheckResult `json:"checks"`
	// Coverage is what the run actually looked at (render.Coverage, attached by
	// render.NewSnapshot): checked / not checked / not applicable. Additive and
	// omitempty: a snapshot stored before it existed has none, and its reports
	// fall back to the verdict phrases alone.
	Coverage *models.CoverageSummary `json:"coverage,omitempty"`
}

type CheckResult struct {
	Name string `json:"name"`
	// Status/Value are copied from the worst-ranked matching insight (see
	// BuildSnapshot). Unverified mirrors that insight's Unverified flag: the
	// data behind Status could not be read/measured this run, so Status is a
	// downgrade rather than a confirmed finding — see models.Insight.Unverified.
	Status     string `json:"status"`
	Value      string `json:"value"`
	Unverified bool   `json:"unverified,omitempty"`
	// NeedsRoot mirrors models.Insight.NeedsRoot so a stored snapshot derives the
	// same verdict as the run that wrote it (SnapshotVerdict).
	NeedsRoot bool `json:"needs_root,omitempty"`
	Raw       any  `json:"raw,omitempty"`
}

type DiffEntry struct {
	Name         string
	Before       string
	After        string
	StatusChange string
	Changed      bool
	Improved     bool
	// Unverified is true when either side of this diff came from an
	// Unverified CheckResult — the data behind that side's status was never
	// actually read/measured this run. Improved is always forced false in
	// that case (see ComputeDiff): a prior CRIT that now reads as an
	// unverified INFO has not been resolved, and a prior unverified INFO that
	// now reads OK is newly-confirmed information, not a verified improvement
	// over a known-bad state.
	Unverified bool
}

// writeAndCloseFn writes data to f and closes it, returning any error from
// either step (closing f on a write failure first so no fd leaks). A
// package-level var — like hashSSHConfigFilesFn below — so tests can
// simulate a write/close failure on an already-successfully-created temp
// file, a state not otherwise reachable without a real disk-full/IO error.
var writeAndCloseFn = func(f *os.File, data []byte) error {
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func baselineDir() (string, error) {
	home, err := resolveHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".dsd", "baselines"), nil
}

// SafeHostname strips path-unsafe characters from a hostname before it is used
// as a filename component. Bundles arriving via dsd replay carry a
// manifest-supplied hostname that is attacker-controlled; letting it flow into
// filepath.Join unsanitized allows writes (or, for readers, unintended path
// construction) outside the intended directory. Exported so every renderer
// that embeds a snapshot hostname in an output filename (report.go, html.go)
// shares this one sanitizer instead of re-implementing it.
func SafeHostname(h string) string {
	safe := strings.Map(func(r rune) rune {
		if r == '/' || r == '\\' || r == ':' || r == '\x00' {
			return '_'
		}
		return r
	}, h)
	if safe == "" || safe == "." || safe == ".." {
		return "unknown-host"
	}
	return safe
}

func latestPath(hostname string) (string, error) {
	dir, err := baselineDir()
	if err != nil {
		return "", err
	}
	full := filepath.Join(dir, SafeHostname(hostname)+"-latest.json")
	if !strings.HasPrefix(full, dir) {
		return filepath.Join(dir, "unknown-host-latest.json"), nil
	}
	return full, nil
}

func prevPath(hostname string) (string, error) {
	dir, err := baselineDir()
	if err != nil {
		return "", err
	}
	full := filepath.Join(dir, SafeHostname(hostname)+"-prev.json")
	if !strings.HasPrefix(full, dir) {
		return filepath.Join(dir, "unknown-host-prev.json"), nil
	}
	return full, nil
}

func SaveBaseline(snap *Snapshot) error {
	dir, err := baselineDir()
	if err != nil {
		return fmt.Errorf("resolving baseline dir: %w", err)
	}
	if err := os.MkdirAll(dir, 0750); err != nil {
		return fmt.Errorf("creating baseline dir: %w", err)
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("marshalling snapshot: %w", err)
	}

	tsFile := filepath.Join(dir, SafeHostname(snap.Hostname)+"-"+snap.Timestamp.Format("20060102-150405")+".json")
	if !strings.HasPrefix(tsFile, dir) {
		return fmt.Errorf("baseline path %q escapes baseline directory", tsFile)
	}
	tmp, err := os.CreateTemp(dir, ".snap-*.tmp")
	if err != nil {
		return fmt.Errorf("creating temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := writeAndCloseFn(tmp, data); err != nil {
		return err
	}
	if err := os.Rename(tmpName, tsFile); err != nil {
		return err
	}

	latest, err := latestPath(snap.Hostname)
	if err != nil {
		return fmt.Errorf("resolving latest path: %w", err)
	}
	if _, err := os.Stat(latest); err == nil {
		if prev, prevErr := prevPath(snap.Hostname); prevErr == nil {
			_ = os.Rename(latest, prev)
		}
	}

	tmp2, err := os.CreateTemp(dir, ".latest-*.tmp")
	if err != nil {
		return fmt.Errorf("creating latest temp: %w", err)
	}
	tmp2Name := tmp2.Name()
	defer func() { _ = os.Remove(tmp2Name) }()
	if err := writeAndCloseFn(tmp2, data); err != nil {
		return err
	}
	if err := os.Rename(tmp2Name, latest); err != nil {
		return err
	}
	pruneSnapshots(dir, snap.Hostname, MaxSnapshotsPerHost)
	return nil
}

// MaxSnapshotsPerHost is how many timestamped <host>-<YYYYMMDD-HHMMSS>.json
// snapshots SaveBaseline keeps per host. It matches the 48-snapshot window the
// readers (LoadHistory in `dsd health --story`/`dsd story`) ask for, so the cap
// loses nothing they use. <host>-latest.json and <host>-prev.json are rotating
// pointers, not timestamped snapshots, and are never pruned.
const MaxSnapshotsPerHost = 48

// pruneSnapshots deletes all but the newest keep timestamped snapshots of
// hostname in dir. Best effort: a failure here must never fail the save that
// just succeeded, so errors are ignored. It only ever removes a regular file
// whose name is exactly "<SafeHostname>-YYYYMMDD-HHMMSS.json" directly inside
// dir: symlinks, directories, -latest/-prev files and other hosts' snapshots
// never match.
func pruneSnapshots(dir, hostname string, keep int) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	prefix := SafeHostname(hostname) + "-"
	var names []string
	for _, e := range entries {
		// DirEntry.Type() comes from the directory read without following
		// links: a symlink is ModeSymlink here, never Regular.
		if !e.Type().IsRegular() {
			continue
		}
		if isSnapshotName(e.Name(), prefix) {
			names = append(names, e.Name())
		}
	}
	if len(names) <= keep {
		return
	}
	// The timestamp is embedded in the name, so lexical order is time order.
	sort.Strings(names)
	for _, name := range names[:len(names)-keep] {
		_ = os.Remove(filepath.Join(dir, name))
	}
}

// isSnapshotName reports whether name is exactly prefix + "YYYYMMDD-HHMMSS.json".
func isSnapshotName(name, prefix string) bool {
	const stamp = "20060102-150405"
	rest, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return false
	}
	ts, ok := strings.CutSuffix(rest, ".json")
	if !ok || len(ts) != len(stamp) {
		return false
	}
	_, err := time.Parse(stamp, ts)
	return err == nil
}

// maxBaselineFileBytes bounds how large a baseline JSON document LoadBaseline
// will read, whether from stdin, an explicit path, or the process's own
// -latest.json. A real snapshot (one run's worth of check results) is well
// under a megabyte; this is generous headroom while still stopping an
// oversized document (piped in, or referenced by path) from being read fully
// into memory before json.Unmarshal ever runs.
const maxBaselineFileBytes = 16 << 20 // 16 MiB

func LoadBaseline(path string) (*Snapshot, error) {
	var (
		data []byte
		err  error
	)
	switch path {
	case "-":
		data, err = readCappedReader(os.Stdin, maxBaselineFileBytes)
	case "":
		// The empty path means "the last completed run", used by `dsd health
		// --diff` (which runs before the current run is saved). That is the
		// -latest.json file. Reading -prev.json here was an off-by-one: at the
		// start of run N, -latest holds run N-1 and -prev holds run N-2, so the
		// diff compared against TWO runs ago and showed nothing on the 2nd run.
		hostname, _ := os.Hostname()
		var lp string
		lp, err = latestPath(hostname)
		if err != nil {
			return nil, fmt.Errorf("resolving latest baseline path: %w", err)
		}
		data, err = readCappedFile(lp, maxBaselineFileBytes)
	default:
		data, err = readCappedFile(filepath.Clean(path), maxBaselineFileBytes)
	}
	if err != nil {
		return nil, fmt.Errorf("reading baseline: %w", err)
	}
	var snap Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, fmt.Errorf("parsing baseline: %w", err)
	}
	if _, err := source.SanitizeTree(&snap); err != nil {
		return nil, fmt.Errorf("sanitizing baseline: %w", err)
	}
	return &snap, nil
}

// readCappedFile reads path fully into memory, rejecting it up front via
// Stat if it exceeds max — an oversized file is never read at all.
func readCappedFile(path string, maxBytes int64) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("file %q is %d bytes, exceeds %d byte limit", path, fi.Size(), maxBytes)
	}
	return os.ReadFile(path) // #nosec G304 -- caller-provided path, size-checked above
}

// readCappedReader reads at most max+1 bytes from r and errors if the stream
// didn't end within that bound — used for stdin, which has no Stat-able size
// up front the way a named file does.
func readCappedReader(r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("input exceeds %d byte limit", maxBytes)
	}
	return data, nil
}

// statusRank orders insight levels so BuildSnapshot can keep the worst per check.
func statusRank(level string) int {
	switch level {
	case "CRIT":
		return 3
	case "WARN":
		return 2
	case "INFO":
		return 1
	default:
		return 0
	}
}

func BuildSnapshot(results []runner.Result, insights []models.Insight) *Snapshot {
	hostname := platform.Hostname() // honors the replay identity override (dsd diff)
	snap := &Snapshot{
		Hostname:  hostname,
		Timestamp: time.Now(),
		Version:   version.Version,
	}
	for _, r := range results {
		// Skip collectors that gated themselves off (nil data, no error) — the
		// "absent / not applicable on this platform" signal. Recording them as a
		// passing check produced phantom rows (e.g. macOS-only "Launchd ✅ OK"
		// in a Linux report).
		if r.Data == nil && r.Err == nil {
			continue
		}
		cr := CheckResult{Name: r.Name, Raw: r.Data, Status: "OK"}
		hasInsight := false
		worstRank := -1
		for _, ins := range insights {
			// Match by the base check name so a subsystem-qualified insight
			// ("Network/DNS", "Memory/Slab", "CPU Load/Steal") still attaches to its
			// collector ("Network", "Memory", "CPU Load"). And keep the WORST level,
			// not the first matched — otherwise a CRIT hidden behind an earlier
			// INFO/WARN (or a qualified-Check CRIT that never matched) under-recorded
			// the check in the baseline and hid the degradation from drift detection.
			base := ins.Check
			if i := strings.IndexByte(base, '/'); i >= 0 {
				base = base[:i]
			}
			if base != r.Name {
				continue
			}
			hasInsight = true
			if rank := statusRank(ins.Level); rank > worstRank {
				worstRank = rank
				cr.Status = ins.Level
				cr.Value = ins.Message
				cr.Unverified = ins.Unverified
				cr.NeedsRoot = ins.Unverified && ins.NeedsRoot
			}
		}
		// Mirror live health (render.shouldHideRow): a collector that reports
		// itself unavailable (Available=false) and carries no insight is "absent /
		// not applicable" — recording it as a passing check produced phantom
		// "X ✅ OK" rows in dsd health --report (e.g. Ceph with the CLI installed
		// but no cluster, Auth with no sshd). An insight referencing the check is
		// an actionable finding and must never be dropped, so keep those.
		// runner.IsAvailable is the shared definition used by live health too
		// (render.shouldHideRow) so --report and live dsd health hide the same
		// not-applicable rows. An insight is an actionable finding and is kept
		// regardless.
		if !hasInsight && !runner.IsAvailable(r.Data) {
			continue
		}
		snap.Checks = append(snap.Checks, cr)
	}
	return snap
}

func ComputeDiff(before, after *Snapshot) []DiffEntry {
	beforeMap := make(map[string]CheckResult, len(before.Checks))
	for _, c := range before.Checks {
		beforeMap[c.Name] = c
	}

	// Reuse statusRank (not a second, locally-defined ordering) so a collector
	// that starts/stops erroring (OK<->INFO) ranks correctly relative to OK
	// instead of tying with it. A prior local `statusOrder` map here scored
	// INFO the same as OK (0), which made an INFO->OK recovery register as
	// "degraded" (equal rank -> Improved=false) — same fail-open class as the
	// --report table collapsing INFO to OK, just in the diff engine.

	var degraded, improved, unchanged []DiffEntry
	seen := make(map[string]bool, len(after.Checks))
	for _, ac := range after.Checks {
		seen[ac.Name] = true
		bc, existed := beforeMap[ac.Name]
		d := DiffEntry{
			Name:   ac.Name,
			Before: bc.Status + " " + bc.Value,
			After:  ac.Status + " " + ac.Value,
		}
		switch {
		case !existed:
			// A brand-new check. A new problem (WARN/CRIT) — or a newly-erroring
			// collector (INFO) — is a degraded change; a new healthy check is just
			// added coverage, not a status change — flagging it as "->OK degraded"
			// (the old zero-value bug) was wrong.
			d.StatusChange = "new->" + ac.Status
			d.Unverified = ac.Unverified
			if statusRank(ac.Status) > 0 {
				d.Changed = true
				degraded = append(degraded, d)
			} else {
				unchanged = append(unchanged, d)
			}
		default:
			d.StatusChange = bc.Status + "->" + ac.Status
			d.Changed = bc.Status != ac.Status
			d.Unverified = bc.Unverified || ac.Unverified
			// A transition into or out of an unverified reading is never a
			// verified improvement: a prior CRIT that now reads as an
			// unverified INFO (e.g. re-run non-root) has not been resolved,
			// it simply couldn't be checked, and a prior unverified INFO that
			// now reads OK is newly-confirmed information, not a recovery
			// from a known-bad state. Route it through "degraded" (if
			// Changed) rather than silently improved/unchanged, matching
			// cmd/migrate.go's certifyVerdict philosophy: an unknown must
			// never render as a green pass.
			if d.Unverified {
				d.Improved = false
			} else {
				d.Improved = statusRank(ac.Status) < statusRank(bc.Status)
			}
			switch {
			case d.Changed && !d.Improved:
				degraded = append(degraded, d)
			case d.Changed && d.Improved:
				improved = append(improved, d)
			default:
				unchanged = append(unchanged, d)
			}
		}
	}

	// Checks present in the baseline but gone from the current run. A vanished
	// WARN/CRIT must be surfaced — silently dropping it (the old loop only walked
	// after.Checks) hid real drift, e.g. a previously-CRIT mount no longer
	// reported. Vanished healthy checks are benign and left out to avoid noise.
	for _, bc := range before.Checks {
		if seen[bc.Name] || statusRank(bc.Status) == 0 {
			continue
		}
		degraded = append(degraded, DiffEntry{
			Name:         bc.Name,
			Before:       bc.Status + " " + bc.Value,
			After:        "absent",
			StatusChange: bc.Status + "->absent",
			Changed:      true,
			Unverified:   bc.Unverified,
		})
	}

	result := make([]DiffEntry, 0, len(degraded)+len(improved)+len(unchanged))
	result = append(result, degraded...)
	result = append(result, improved...)
	result = append(result, unchanged...)
	return result
}
