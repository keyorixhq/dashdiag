package cmd

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/analysis"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/render"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

// TestDiskRowFollowsHealthVerdict: the row of `dsd disk`, its inode detail line
// and the verdict (which sets the exit status) must say the same level that
// `dsd health` scores for the same filesystem, for space and inodes alike. A
// filesystem out of inodes with free space was "OK /" over "WARN inodes at 100%"
// while health said CRIT.
func TestDiskRowFollowsHealthVerdict(t *testing.T) {
	cases := []struct {
		name         string
		used, inodes float64
		want         string // "OK", "WARN" or "CRIT"
	}{
		{"clean", 10, 10, "OK"},
		{"inodes crit, space free", 5, 100, "CRIT"},
		{"inodes warn, space free", 5, 85, "WARN"},
		{"space crit, inodes free", 95, 5, "CRIT"},
		{"space warn, inodes crit", 85, 99, "CRIT"},
		{"no inode count (btrfs)", 50, 0, "OK"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := models.FilesystemInfo{Mount: "/", FSType: "ext4", Device: "/dev/x", TotalGB: 100, UsedGB: tc.used, UsedPct: tc.used, InodesUsedPct: tc.inodes}
			info := &models.DiskInfo{Filesystems: []models.FilesystemInfo{fs}}

			env := platform.CloudEnvironment(0)
			res := []runner.Result{{Name: "Disk", Data: info}}
			ins := analysis.ApplyThresholds(res, analysis.DefaultThresholds(env), env, platform.ContainerContext{})
			if got := render.Verdict(res, ins).Level; got != tc.want {
				t.Fatalf("health verdict = %s, want %s", got, tc.want)
			}

			out := captureStdout(t, func() { printDiskFilesystems(info, output.ModePlain) })
			lines := strings.Split(strings.TrimSpace(out), "\n")
			row := lines[1] // [0] is the "Filesystems (n)" header
			for _, lvl := range []string{"CRIT", "WARN"} {
				if strings.Contains(row, lvl) != (tc.want == lvl) {
					t.Errorf("row %q: %s present=%v, want verdict %s", row, lvl, strings.Contains(row, lvl), tc.want)
				}
			}
			if tc.inodes >= 80 && !strings.Contains(out, "inodes at") {
				t.Errorf("missing inode detail line:\n%s", out)
			}
			if tc.want == "CRIT" && tc.inodes >= 90 && !strings.Contains(out, "(CRIT)") {
				t.Errorf("inode detail line must carry the level:\n%s", out)
			}
			if tc.inodes == 0 && strings.Contains(out, "inodes at") {
				t.Errorf("a filesystem with no inode count must not print an inode line:\n%s", out)
			}
		})
	}
}
