package cmd

import (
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
