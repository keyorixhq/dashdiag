//go:build linux

package collectors

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// collectPVEStorageStateIssues finds leftovers and faults in the storage layer a
// Proxmox cluster depends on: stale vzdump snapshots and the Ceph health state.
func collectPVEStorageStateIssues(ctx context.Context) []models.PVEConfigIssue {
	var out []models.PVEConfigIssue
	if stale := collectStaleVzdump(ctx); len(stale) > 0 {
		out = append(out, staleVzdumpIssue(stale))
	}
	out = append(out, collectCephIssues(ctx)...)
	return out
}

// collectStaleVzdump lists LVM and ZFS snapshots that a failed vzdump left behind.
// Nothing is reported while a vzdump process is running (its snapshot is live).
func collectStaleVzdump(ctx context.Context) []string {
	if _, err := runCmd(ctx, "pgrep", "-x", "vzdump"); err == nil {
		return nil
	}
	var lvs, zfs string
	if lookPathOK("lvs") {
		if out, err := runCmd(ctx, "lvs", "--noheadings", "-o", "vg_name,lv_name"); err == nil {
			lvs = out
		}
	}
	if lookPathOK("zfs") {
		if out, err := runCmd(ctx, "zfs", "list", "-H", "-t", "snapshot", "-o", "name"); err == nil {
			zfs = out
		}
	}
	return pveStaleVzdump(lvs, zfs)
}

// pveStaleVzdump picks the vzdump snapshot names out of `lvs -o vg_name,lv_name`
// and `zfs list -t snapshot -o name` output: LVs "snap_<guest-disk>_vzdump" and
// ZFS snapshots "<dataset>@vzdump".
func pveStaleVzdump(lvsOut, zfsOut string) []string {
	var found []string
	for _, line := range strings.Split(lvsOut, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && strings.HasPrefix(f[1], "snap_") && strings.HasSuffix(f[1], "_vzdump") {
			found = append(found, f[0]+"/"+f[1])
		}
	}
	for _, line := range strings.Split(zfsOut, "\n") {
		if n := strings.TrimSpace(line); strings.HasSuffix(n, "@vzdump") {
			found = append(found, n)
		}
	}
	sort.Strings(found)
	return found
}

func staleVzdumpIssue(names []string) models.PVEConfigIssue {
	shown := names
	if len(shown) > 5 {
		shown = shown[:5]
	}
	list := strings.Join(shown, ", ")
	if len(names) > len(shown) {
		list += ", …"
	}
	return models.PVEConfigIssue{Level: "WARN",
		Msg: "leftover vzdump snapshot(s) from a failed backup: " + list + " — they hold space and make the next backup of that guest fail",
		Fix: "to fix: with no backup running, remove each (lvremove <vg>/<lv>  or  zfs destroy <dataset>@vzdump), then qm unlock / pct unlock <vmid> if the guest stayed locked"}
}

// collectCephIssues reports the cluster health of a Ceph-backed Proxmox node.
func collectCephIssues(ctx context.Context) []models.PVEConfigIssue {
	if !fileExists("/etc/pve/ceph.conf") || !lookPathOK("ceph") {
		return nil
	}
	out, err := runCmdTimeout(ctx, 5*time.Second, "ceph", "health", "-f", "json")
	if err != nil && strings.TrimSpace(out) == "" {
		return []models.PVEConfigIssue{{Level: "WARN",
			Msg: "Ceph is configured but `ceph health` did not answer within 5 s — monitors may have lost quorum",
			Fix: "to inspect: ceph -s; systemctl status ceph-mon@$(hostname)"}}
	}
	return cephHealthIssues(out)
}

// cephHealthIssues turns `ceph health -f json` into findings: HEALTH_ERR is CRIT,
// HEALTH_WARN is WARN, one finding per failing check.
func cephHealthIssues(out string) []models.PVEConfigIssue {
	var h struct {
		Status string `json:"status"`
		Checks map[string]struct {
			Severity string `json:"severity"`
			Summary  struct {
				Message string `json:"message"`
			} `json:"summary"`
		} `json:"checks"`
	}
	if json.Unmarshal([]byte(out), &h) != nil || h.Status == "" || h.Status == "HEALTH_OK" {
		return nil
	}
	codes := make([]string, 0, len(h.Checks))
	for c := range h.Checks {
		codes = append(codes, c)
	}
	sort.Strings(codes)
	var issues []models.PVEConfigIssue
	for _, code := range codes {
		c := h.Checks[code]
		lvl := "WARN"
		if c.Severity == "HEALTH_ERR" {
			lvl = "CRIT"
		}
		issues = append(issues, models.PVEConfigIssue{Level: lvl,
			Msg: "Ceph " + code + ": " + c.Summary.Message,
			Fix: "to inspect: ceph health detail"})
	}
	if len(issues) == 0 {
		lvl := "WARN"
		if h.Status == "HEALTH_ERR" {
			lvl = "CRIT"
		}
		issues = append(issues, models.PVEConfigIssue{Level: lvl, Msg: "Ceph reports " + h.Status, Fix: "to inspect: ceph health detail"})
	}
	return issues
}
