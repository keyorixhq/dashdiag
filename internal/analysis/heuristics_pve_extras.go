package analysis

import (
	"fmt"
	"strings"

	"github.com/keyorixhq/dashdiag/internal/models"
)

const (
	pveSnapshotWarnCount = 10 // numerous snapshots slow the guest and bloat storage
	pveSnapshotWarnDays  = 90 // a snapshot this old has long outgrown its purpose
	pveSnapshotInfoDays  = 30
	pveListCap           = 5
)

// PVESnapshotLevel classifies a guest's snapshots: "WARN" for numerous or very
// old ones, "INFO" for a merely stale one, "" otherwise. Shared with dsd pve.
func PVESnapshotLevel(g models.PVEGuest) string {
	switch {
	case g.SnapshotCount >= pveSnapshotWarnCount || g.OldestSnapshotDays >= pveSnapshotWarnDays:
		return "WARN"
	case g.SnapshotCount > 0 && g.OldestSnapshotDays >= pveSnapshotInfoDays:
		return "INFO"
	}
	return ""
}

// checkPVESnapshotsHA reports snapshot sprawl per guest and HA resources in
// error/fence/freeze state.
func checkPVESnapshotsHA(p models.PVEInfo) []models.Insight {
	var out []models.Insight
	for _, iss := range p.HAIssues {
		out = append(out, insight(iss.Level, pveCatPVE,
			fmt.Sprintf("HA %s %q is in %q state", iss.Type, iss.ID, iss.State),
			[]string{
				"to inspect: ha-manager status",
				"to inspect: pvesh get /cluster/ha/status/current",
				"note: a frozen resource is not managed by HA until its node returns; an errored one must be disabled (ha-manager set <sid> --state disabled) and re-enabled after the fault is fixed",
			}))
	}

	var warn, info []string
	for _, g := range p.Guests {
		desc := fmt.Sprintf("%s %d (%s): %d, oldest %dd", g.Type, g.VMID, safePVEName(g.Name), g.SnapshotCount, g.OldestSnapshotDays)
		switch PVESnapshotLevel(g) {
		case "WARN":
			warn = append(warn, desc)
		case "INFO":
			info = append(info, desc)
		}
	}
	if len(warn) > 0 {
		out = append(out, insight("WARN", pveCatPVE,
			fmt.Sprintf("%d guest(s) with numerous (>=%d) or very old (>=%dd) snapshots — %s", len(warn), pveSnapshotWarnCount, pveSnapshotWarnDays, capList(warn)),
			[]string{
				"to inspect: qm listsnapshot <vmid>   (or: pct listsnapshot <ctid>)",
				"to fix: qm delsnapshot <vmid> <name>   (snapshots are not backups; remove ones no longer needed)",
			}))
	}
	if len(info) > 0 {
		out = append(out, insight("INFO", pveCatPVE,
			fmt.Sprintf("%d guest(s) with snapshots older than %dd — %s", len(info), pveSnapshotInfoDays, capList(info)),
			[]string{"to inspect: qm listsnapshot <vmid>   (or: pct listsnapshot <ctid>)"}))
	}
	if !p.SnapshotsVerified && len(p.Guests) > 0 {
		out = append(out, unverifiedInsight(models.ReasonUnreadable, "INFO", pveCatPVE,
			"snapshot lists could NOT be read for every guest — snapshot sprawl not fully checked",
			[]string{"to inspect: pvesh get /nodes/localhost/qemu/<vmid>/snapshot"}))
	}
	return out
}

func capList(items []string) string {
	if len(items) <= pveListCap {
		return strings.Join(items, "; ")
	}
	return strings.Join(items[:pveListCap], "; ") + fmt.Sprintf("; +%d more", len(items)-pveListCap)
}

// safePVEName strips control characters from a guest name for message text.
func safePVEName(n string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, n)
}
