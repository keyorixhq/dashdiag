package cmd

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

func TestMigrateResourceChanges(t *testing.T) {
	t.Parallel()
	mk := func(cpu int, mem, root float64) migrateResources {
		return collectMigrateResources([]runner.Result{
			{Name: "CPU Load", Data: &models.CPUInfo{NumCPU: cpu}},
			{Name: "Memory", Data: &models.MemoryInfo{TotalGB: mem}},
			{Name: "Disk", Data: &models.DiskInfo{Filesystems: []models.FilesystemInfo{{Mount: "/", TotalGB: root}}}},
		})
	}
	got := migrateResourceChanges(mk(2, 2.0, 20), mk(2, 1.5, 21))
	if len(got) != 1 || got[0] != "RAM: 2.0 GB → 1.5 GB" {
		t.Errorf("want only the RAM line (5%% disk growth is noise), got %v", got)
	}
	if got := migrateResourceChanges(mk(4, 8, 50), mk(4, 8.1, 51)); len(got) != 0 {
		t.Errorf("noise must not print, got %v", got)
	}
	if got := migrateResourceChanges(mk(2, 2, 20), mk(4, 2, 20)); len(got) != 1 || got[0] != "vCPUs: 2 → 4" {
		t.Errorf("vCPU change not reported: %v", got)
	}
	if got := migrateResourceChanges(migrateResources{}, mk(4, 8, 50)); len(got) != 0 {
		t.Errorf("missing source figures must not print, got %v", got)
	}
}

func TestCollectMigrateResources_TypedNil(t *testing.T) {
	t.Parallel()
	got := collectMigrateResources([]runner.Result{
		{Name: "CPU Load", Data: (*models.CPUInfo)(nil)},
		{Name: "Memory", Data: (*models.MemoryInfo)(nil)},
		{Name: "Disk", Data: (*models.DiskInfo)(nil)},
	})
	if got.Present {
		t.Errorf("typed-nil results must yield nothing, got %+v", got)
	}
}

func TestMigrateResourceChanges_RootFilesystem(t *testing.T) {
	t.Parallel()
	src := migrateResources{VCPUs: 2, MemGB: 4, RootGB: 40, Present: true}
	dst := migrateResources{VCPUs: 2, MemGB: 4, RootGB: 20, Present: true}
	got := migrateResourceChanges(src, dst)
	if len(got) != 1 || got[0] != "root filesystem: 40.0 GB → 20.0 GB" {
		t.Errorf("root filesystem shrink not reported: %v", got)
	}
}

func TestPrintResourceChanges(t *testing.T) {
	// Not parallel: captureStdout swaps the process-wide os.Stdout.
	if out := captureStdout(t, func() { printResourceChanges(nil) }); out != "" {
		t.Errorf("no changes must print nothing, got %q", out)
	}
	out := captureStdout(t, func() { printResourceChanges([]string{"vCPUs: 2 → 4", "RAM: 2.0 GB → 1.0 GB"}) })
	for _, want := range []string{"Resource changes (informational", "  • vCPUs: 2 → 4", "  • RAM: 2.0 GB → 1.0 GB"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}
