//go:build linux

package collectors

import (
	"strings"
	"testing"
)

func TestPVEStaleVzdump(t *testing.T) {
	lvs := "  pve data\n  pve root\n  pve snap_vm-100-disk-0_vzdump\n  other snap_vm-7-disk-1_vzdump\n"
	zfs := "rpool/data/vm-101-disk-0@daily\nrpool/data/subvol-114-disk-0@vzdump\n"
	got := pveStaleVzdump(lvs, zfs)
	want := []string{"other/snap_vm-7-disk-1_vzdump", "pve/snap_vm-100-disk-0_vzdump", "rpool/data/subvol-114-disk-0@vzdump"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got %v, want %v", got, want)
	}
	if g := pveStaleVzdump("  pve data\n", "tank/a@daily\n"); len(g) != 0 {
		t.Errorf("clean storage flagged: %v", g)
	}
	if msg := staleVzdumpIssue(want).Msg; !strings.Contains(msg, "snap_vm-100-disk-0_vzdump") {
		t.Errorf("issue misses the snapshot name: %s", msg)
	}
}

func TestCephHealthIssues(t *testing.T) {
	if g := cephHealthIssues(`{"status":"HEALTH_OK","checks":{}}`); len(g) != 0 {
		t.Errorf("HEALTH_OK flagged: %v", g)
	}
	if g := cephHealthIssues("not json"); len(g) != 0 {
		t.Errorf("unparseable output must stay silent: %v", g)
	}
	g := cephHealthIssues(`{"status":"HEALTH_ERR","checks":{"OSD_NEARFULL":{"severity":"HEALTH_WARN","summary":{"message":"1 nearfull osd(s)"}},"PG_DAMAGED":{"severity":"HEALTH_ERR","summary":{"message":"Possible data damage: 2 pgs inconsistent"}}}}`)
	if len(g) != 2 || g[0].Level != "WARN" || g[1].Level != "CRIT" || !strings.Contains(g[0].Msg, "OSD_NEARFULL") {
		t.Errorf("unexpected issues: %+v", g)
	}
	if g := cephHealthIssues(`{"status":"HEALTH_WARN","checks":{}}`); len(g) != 1 || g[0].Level != "WARN" {
		t.Errorf("bare HEALTH_WARN: %+v", g)
	}
}
