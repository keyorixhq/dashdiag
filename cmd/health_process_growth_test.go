package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/keyorixhq/dashdiag/internal/baseline"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

const growthBoot = "6f1c2a9e-0b4d-4c7e-9a51-3d2e8f7b1c04"

func growthProcs(uptime int64, rssAnonGiB uint64) *models.ProcessInfo {
	return &models.ProcessInfo{Total: 300, Tracked: &models.ProcessSnapshot{
		BootID: growthBoot, UptimeSec: uptime, MemTotalBytes: 128 << 30,
		Procs: []models.TrackedProcess{{PID: 123, Name: "core.test", StartSec: 100,
			RSSBytes: (rssAnonGiB + 1) << 30, RssAnonBytes: rssAnonGiB << 30}}}}
}

// usePrevBaseline saves snap as a file and makes loadPrevBaseline read it back
// through baseline.LoadBaseline, so Raw arrives as decoded JSON, as it does
// from ~/.dsd/baselines.
func usePrevBaseline(t *testing.T, snap any) {
	t.Helper()
	data, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "prev.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	old := loadPrevBaseline
	loadPrevBaseline = func() (*baseline.Snapshot, error) { return baseline.LoadBaseline(path) }
	t.Cleanup(func() { loadPrevBaseline = old })
}

func TestProcessGrowthInsightsFromSavedBaseline(t *testing.T) {
	t0 := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	cur := &baseline.Snapshot{Hostname: "host-a", Timestamp: t0.Add(32 * time.Minute)}
	results := []runner.Result{{Name: "Processes", Data: growthProcs(20_000+32*60, 83)}}
	prev := func(host string, raw any) *baseline.Snapshot {
		return &baseline.Snapshot{Hostname: host, Timestamp: t0,
			Checks: []baseline.CheckResult{{Name: "Processes", Status: "OK", Raw: raw}}}
	}

	t.Run("grew", func(t *testing.T) {
		usePrevBaseline(t, prev("host-a", growthProcs(20_000, 59)))
		got := processGrowthInsights(results, cur)
		want := "core.test (pid 123) grew from 59.0 GB to 83.0 GB in 32 min"
		if len(got) != 1 || got[0].Message != want || got[0].Level != "INFO" {
			t.Fatalf("got %+v, want one INFO %q", got, want)
		}
	})
	noFinding := map[string]func(t *testing.T){
		"previous snapshot from before tracking": func(t *testing.T) {
			usePrevBaseline(t, prev("host-a", map[string]any{"total": 300, "zombies": 0}))
		},
		"previous snapshot of another host": func(t *testing.T) {
			usePrevBaseline(t, prev("host-b", growthProcs(20_000, 59)))
		},
		"previous snapshot newer than this run (clock went back)": func(t *testing.T) {
			s := prev("host-a", growthProcs(20_000, 59))
			s.Timestamp = t0.Add(time.Hour)
			usePrevBaseline(t, s)
		},
		"no previous snapshot": func(t *testing.T) {
			old := loadPrevBaseline
			loadPrevBaseline = func() (*baseline.Snapshot, error) { return nil, os.ErrNotExist }
			t.Cleanup(func() { loadPrevBaseline = old })
		},
		"previous Processes raw is not an object": func(t *testing.T) {
			usePrevBaseline(t, prev("host-a", "garbage"))
		},
	}
	for name, setup := range noFinding {
		t.Run(name, func(t *testing.T) {
			setup(t)
			if got := processGrowthInsights(results, cur); len(got) != 0 {
				t.Errorf("got %q", got[0].Message)
			}
		})
	}
	t.Run("this run has no tracked processes", func(t *testing.T) {
		usePrevBaseline(t, prev("host-a", growthProcs(20_000, 59)))
		if got := processGrowthInsights([]runner.Result{{Name: "Processes", Data: &models.ProcessInfo{Total: 3}}}, cur); len(got) != 0 {
			t.Errorf("got %q", got[0].Message)
		}
	})
}
