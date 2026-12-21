package baseline

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/keyorixhq/dashdiag/internal/source"
)

func goldenDir() (string, error) {
	home, err := resolveHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".dsd", "golden"), nil
}

// goldenPath sanitizes name the same way baseline hostnames are (SafeHostname)
// before it reaches a filename — `dsd baseline save/diff <name>` only cobra-
// validates the ARGUMENT COUNT (ExactArgs(1)), never the content, so a name of
// "../../../../home/victim/.ssh/evil" would otherwise escape goldenDir() on
// save (an attacker-chosen write path) or on load (reading an arbitrary file
// and returning its content as if it were a golden Snapshot). The belt-and-
// suspenders HasPrefix check mirrors latestPath/prevPath below.
func goldenPath(name string) (string, error) {
	dir, err := goldenDir()
	if err != nil {
		return "", err
	}
	full := filepath.Join(dir, SafeHostname(name)+".json")
	if !strings.HasPrefix(full, dir) {
		return filepath.Join(dir, "unknown-golden.json"), nil
	}
	return full, nil
}

// SaveGolden saves a snapshot as a named golden baseline.
// Golden baselines are stable reference points — unlike rolling latest/prev,
// they are only updated explicitly via 'dsd baseline save'.
func SaveGolden(snap *Snapshot, name string) error {
	dir, err := goldenDir()
	if err != nil {
		return fmt.Errorf("resolving golden dir: %w", err)
	}
	if err := os.MkdirAll(dir, 0750); err != nil {
		return fmt.Errorf("creating golden dir: %w", err)
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	path, err := goldenPath(name)
	if err != nil {
		return fmt.Errorf("resolving golden path: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".golden-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := writeAndCloseFn(tmp, data); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// LoadGolden loads a named golden baseline.
func LoadGolden(name string) (*Snapshot, error) {
	path, err := goldenPath(name)
	if err != nil {
		return nil, fmt.Errorf("resolving golden path: %w", err)
	}
	data, err := os.ReadFile(path) // #nosec G304 -- goldenPath sanitizes name (SafeHostname) before it reaches a path
	if err != nil {
		return nil, fmt.Errorf("golden baseline %q not found — run 'dsd baseline save %s' first", name, name)
	}
	var snap Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, fmt.Errorf("parsing golden baseline %q: %w", name, err)
	}
	if _, err := source.SanitizeTree(&snap); err != nil {
		return nil, fmt.Errorf("sanitizing golden baseline %q: %w", name, err)
	}
	return &snap, nil
}

// ListGolden returns all saved golden baseline names.
func ListGolden() ([]string, error) {
	dir, err := goldenDir()
	if err != nil {
		return nil, fmt.Errorf("resolving golden dir: %w", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".json" {
			names = append(names, e.Name()[:len(e.Name())-5])
		}
	}
	return names, nil
}

// DriftEntry represents a parameter that changed value between snapshots,
// even if its health status did not change.
type DriftEntry struct {
	Check  string
	Param  string
	Before any
	After  any
}

// ComputeSysctlDrift compares raw sysctl values between two snapshots.
// Returns parameters whose numeric values changed, regardless of status.
// Skips pid_count (changes every run) and fields absent on current system (value 0 or -1).
func ComputeSysctlDrift(golden, current *Snapshot) []DriftEntry {
	goldenRaw := extractSysctlRaw(golden)
	currentRaw := extractSysctlRaw(current)
	if goldenRaw == nil || currentRaw == nil {
		return nil
	}

	// Fields excluded from drift detection — change too frequently or are OS-specific
	skip := map[string]bool{
		"pid_count":      true, // changes every run
		"uptime_seconds": true, // collection-time metadata (/proc/uptime), not a tunable
		"status":         true, // metadata, not a tunable
		"status_reason":  true,
		"workload":       true,
	}

	var drift []DriftEntry
	for key, gVal := range goldenRaw {
		if skip[key] {
			continue
		}
		cVal, ok := currentRaw[key]
		if !ok {
			continue
		}
		// JSON numbers unmarshal as float64
		gf, gok := gVal.(float64)
		cf, cok := cVal.(float64)
		if !gok || !cok {
			continue
		}
		// Skip fields absent on current OS (0 or -1 means not available)
		if cf == 0 || cf == -1 {
			continue
		}
		if gf != cf {
			drift = append(drift, DriftEntry{
				Check:  "Sysctl",
				Param:  key,
				Before: int(gf),
				After:  int(cf),
			})
		}
	}
	return drift
}

// extractSysctlRaw finds the Sysctl check's Raw field and returns it as a map.
// Handles both JSON-decoded maps and live Go structs by normalising through JSON.
func extractSysctlRaw(snap *Snapshot) map[string]any {
	for _, c := range snap.Checks {
		if c.Name != "Sysctl" || c.Raw == nil {
			continue
		}
		// Normalise to map via JSON round-trip.
		// c.Raw may be a map[string]interface{} (loaded from disk)
		// or a live Go struct (*models.SysctlInfo) from a fresh health run.
		data, err := json.Marshal(c.Raw)
		if err != nil {
			return nil
		}
		var m map[string]any
		if err := json.Unmarshal(data, &m); err != nil {
			return nil
		}
		if _, err := source.SanitizeTree(&m); err != nil {
			return nil
		}
		return m
	}
	return nil
}
