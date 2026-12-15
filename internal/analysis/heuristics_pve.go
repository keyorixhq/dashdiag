package analysis

import (
	"fmt"
	"strings"

	"github.com/keyorixhq/dashdiag/internal/models"
)

const (
	pveCatPVE              = "PVE"
	inspectPVETasks        = "to inspect: pvesh get /nodes/localhost/tasks --typefilter vzdump"
	inspectPVECMStatus     = "to inspect: pvecm status"
	inspectPVESMStatus     = "to inspect: pvesm status"
	inspectPVESubscription = "to inspect: pvesh get /nodes/localhost/subscription"
)

// checkPVE surfaces Proxmox VE host health issues.
// Silent no-op on non-Proxmox hosts.
func checkPVE(p models.PVEInfo) []models.Insight {
	if !p.IsPVE {
		return nil
	}
	if p.NeedsRoot {
		return []models.Insight{needsRootInsight("INFO", pveCatPVE,
			"Proxmox VE detected — run as root for full cluster/storage/backup checks",
			[]string{"to run: sudo dsd health"},
		)}
	}
	// pvedaemon exists and we are root, but the pvesh API probe failed — pmxcfs /
	// pve-cluster down or unreachable. Every collection below is empty, so without
	// this the node reads as a clean "healthy" with quorum implicitly OK (false-OK).
	// Stop here: we cannot verify quorum, storage, or backups, so don't pretend to.
	if !p.APIReachable {
		return []models.Insight{unverifiedInsight(models.ReasonCollectorError, "WARN", pveCatPVE,
			"Proxmox VE API (pvesh) not responding — cluster quorum, storage, and backup health could NOT be verified",
			[]string{
				"to inspect: systemctl status pve-cluster corosync pvedaemon",
				"to inspect: pvesh get /cluster/status",
				"note: pmxcfs (/etc/pve) must be mounted and quorate for the API to respond",
			},
		)}
	}
	out := make([]models.Insight, 0, 8)
	out = append(out, checkPVESubscription(p)...)
	out = append(out, checkPVECluster(p)...)
	out = append(out, checkPVEStorage(p)...)
	out = append(out, checkPVEBackups(p)...)
	out = append(out, checkPVETaskErrors(p)...)
	out = append(out, checkPVESnapshotsHA(p)...)
	return out
}

// checkPVETaskErrors surfaces recent failed Proxmox tasks (last 24h). The
// collector gathers these but nothing consumed them, so failed migrations,
// snapshots, restores, etc. were silently invisible. Backups (vzdump) are
// excluded here — they're covered by checkPVEBackups via RecentBackups, so
// including them would double-warn.
func checkPVETaskErrors(p models.PVEInfo) []models.Insight {
	var types []string
	seen := map[string]bool{}
	n := 0
	for _, t := range p.TaskErrors {
		if t.Type == "vzdump" {
			continue // backups handled by checkPVEBackups
		}
		n++
		if !seen[t.Type] {
			seen[t.Type] = true
			types = append(types, t.Type)
		}
	}
	if n == 0 {
		if !p.TasksVerified {
			// The task list couldn't be read — recent failed migrations/restores/
			// snapshots are invisible exactly when the task API is unhealthy
			// (FALSE_OK_SWEEP #7). Report "not verified" instead of a silent clean.
			return []models.Insight{unverifiedInsight(models.ReasonUnreadable, "INFO", pveCatPVE,
				"Proxmox task log unreadable — recent task failures could NOT be verified",
				[]string{
					"to inspect: pvesh get /nodes/localhost/tasks --errors 1",
					"to inspect: cat /var/log/pve/tasks/index",
				},
			)}
		}
		return nil
	}
	return []models.Insight{insight("WARN", pveCatPVE,
		fmt.Sprintf("%d Proxmox task(s) failed in the last 24h (%s)", n, strings.Join(types, ", ")),
		[]string{
			"to inspect: pvesh get /nodes/localhost/tasks --errors 1",
			"to inspect: cat /var/log/pve/tasks/index",
		},
	)}
}

func checkPVESubscription(p models.PVEInfo) []models.Insight {
	switch p.Subscription.Status {
	case "notfound", "":
		// INFO: the subscription is a licensing/repo choice (many run the
		// no-subscription repo on purpose), not a host-health fault.
		return []models.Insight{insight("INFO", pveCatPVE,
			"no Proxmox VE subscription — enterprise repo and support are not active",
			[]string{
				"note: without a subscription, security patches lag behind the enterprise repo",
				"to subscribe: https://www.proxmox.com/en/proxmox-ve/pricing",
			},
		)}
	case "expired":
		return []models.Insight{insight("CRIT", pveCatPVE,
			"Proxmox VE subscription has EXPIRED — no access to security updates",
			[]string{
				"to renew: https://www.proxmox.com/en/proxmox-ve/pricing",
				inspectPVESubscription,
			},
		)}
	case "unverified":
		// pvesh failed and we fell back to the auth file — a key is configured but
		// its live status (active vs EXPIRED) could not be read. Don't claim healthy.
		return []models.Insight{unverifiedInsight(models.ReasonUnreadable, "INFO", pveCatPVE,
			"Proxmox VE subscription configured but live status could NOT be verified (pvesh failed)",
			[]string{
				inspectPVESubscription,
				"note: an expired subscription leaves the auth file in place, so presence alone is not proof of an active subscription",
			},
		)}
	case "active", "New":
		// A confirmed-active subscription (live pvesh) — genuinely healthy, stay
		// silent. "New" is the real Proxmox API status immediately after a fresh
		// key activation, before the first entitlement check; treated as healthy
		// rather than falling into the unrecognized-status disclosure below.
		return nil
	}
	// Any other status is either a live pvesh value this switch doesn't yet
	// recognize (e.g. "invalid", "suspended" — real Proxmox subscription API
	// states) or the collector's own "unknown" sentinel (auth file present but
	// in an unexpected format, collectPVESubscriptionFile). Neither is safe to
	// silently treat as healthy the way the old missing-default fall-through
	// did — disclose it instead.
	return []models.Insight{unverifiedInsight(models.ReasonCollectorError, "INFO", pveCatPVE,
		fmt.Sprintf("Proxmox VE subscription status %q not recognized — could not verify subscription health", p.Subscription.Status),
		[]string{inspectPVESubscription},
	)}
}

func checkPVECluster(p models.PVEInfo) []models.Insight {
	out := make([]models.Insight, 0, 4)

	if !p.QuorumOK {
		out = append(out, insight("CRIT", pveCatPVE,
			"cluster quorum LOST — VMs cannot start or migrate until quorum is restored",
			[]string{
				inspectPVECMStatus,
				"to inspect: systemctl status corosync pve-cluster",
				"note: do not force quorum unless certain of network partition vs node failure",
			},
		))
	}

	if lvl, msg := PVECorosyncVotesNote(p); lvl != "" {
		out = append(out, insight(lvl, pveCatPVE, msg, []string{
			"to inspect: corosync-quorumtool -s",
			"to fix: restore the missing nodes, or reset the override: pvecm expected <node-count>",
		}))
	}
	if msg := PVECorosyncTroubleNote(p); msg != "" {
		out = append(out, insight("WARN", pveCatPVE, msg, []string{
			"to inspect: journalctl -u corosync --since '1 hour ago'",
			"to inspect: corosync-cfgtool -n   (link status per node)",
			"note: corosync needs a stable, low-latency network (<5 ms); keep it off links shared with VM, backup or replication traffic",
		}))
	}
	if lvl, msg := PVEClockSkewNote(p); lvl != "" {
		out = append(out, insight(lvl, pveCatPVE, msg, []string{
			"to inspect: timedatectl status; chronyc tracking   (on each node)",
			"note: clock offset breaks cluster TLS certificates and auth tickets, and confuses logs and backups; run the same NTP source on every node",
		}))
	}
	out = append(out, pveConfigInsights(p)...)

	if !p.HAFencingOK {
		out = append(out, insight("CRIT", pveCatPVE,
			"HA fencing is not healthy — "+p.HAFencingMsg,
			[]string{
				inspectPVECMStatus,
				"to inspect: ha-manager status",
				"note: without fencing, HA cannot safely restart VMs from a failed node",
			},
		))
	} else if !p.HAVerified {
		// The HA endpoint failed or answered with an unparseable response — we cannot
		// say fencing is healthy. (A node without HA configured answers with just the
		// quorum entry, and an explicit 501 "not implemented" stays verified, so this
		// does not fire on the common standalone case.)
		out = append(out, unverifiedInsight(models.ReasonUnreadable, "INFO", pveCatPVE,
			"HA fencing state could NOT be verified — the HA status query failed or its response was unreadable",
			[]string{
				"to inspect: pvesh get /cluster/ha/status/current",
				"to inspect: ha-manager status",
			},
		))
	}

	if len(p.Nodes) > 1 {
		versions := map[string]bool{}
		for _, n := range p.Nodes {
			if n.Version != "" {
				versions[n.Version] = true
			}
		}
		if len(versions) > 1 {
			out = append(out, insight("WARN", pveCatPVE,
				fmt.Sprintf("cluster has mixed PVE versions across %d nodes — live migration may fail", len(p.Nodes)),
				[]string{
					inspectPVECMStatus,
					"to fix: apt update && apt full-upgrade  (on each node, one at a time)",
				},
			))
		}
		for _, n := range p.Nodes {
			if !n.Online {
				// internal-analysis-06-05: n.Name is a PVE cluster node name
				// parsed verbatim from the cluster status response with no
				// charset restriction — a crafted name containing shell
				// metacharacters would be spliced unvalidated into this
				// copy-pasteable "ssh root@<node> '...'" hint. Validate before
				// splicing it in (see looksLikeSafeToken); fall back to a
				// generic, non-pasteable hint otherwise.
				sshHint := "to inspect: ssh root@<node> 'systemctl status pve-cluster corosync'  (node name withheld — contains unexpected characters)"
				if looksLikeSafeToken(n.Name) {
					sshHint = fmt.Sprintf("to inspect: ssh root@%s 'systemctl status pve-cluster corosync'", n.Name)
				}
				out = append(out, insight("CRIT", pveCatPVE,
					fmt.Sprintf("cluster node %s is OFFLINE", n.Name),
					[]string{
						inspectPVECMStatus,
						sshHint,
					},
				))
			}
		}
	}
	return out
}

func checkPVEStorage(p models.PVEInfo) []models.Insight {
	var out []models.Insight
	if !p.StoragesVerified {
		// The storage list query failed — inactive/full storage (the exact failure
		// dsd pve exists to catch) would otherwise read clean (FALSE_OK_SWEEP #6).
		out = append(out, unverifiedInsight(models.ReasonCollectorError, "INFO", pveCatPVE,
			"Proxmox storage health NOT verified — the storage list query failed",
			[]string{
				inspectPVESMStatus,
				"to inspect: pvesh get /nodes/localhost/storage",
			},
		))
	}
	for _, s := range p.Storages {
		if !s.Active {
			if !s.Enabled {
				// Intentionally disabled in storage.cfg (admin-disabled or an
				// optional/removable mount) — not a fault. §O.4.
				out = append(out, insight("INFO", pveCatPVE,
					fmt.Sprintf("storage %s (%s) is disabled — skipping", s.Name, s.Type),
					nil,
				))
				continue
			}
			// s.Name is a Proxmox storage name (storage.cfg) parsed verbatim
			// with no charset restriction — same provenance class as
			// checkPVECluster's node names above; validate before splicing
			// into the copy-pasteable "to inspect: pvesh …" hint below.
			storageHint := "to inspect: pvesh get /nodes/localhost/storage/<storage>/status  (storage name withheld — contains unexpected characters)"
			if looksLikeSafeToken(s.Name) {
				storageHint = fmt.Sprintf("to inspect: pvesh get /nodes/localhost/storage/%s/status", s.Name)
			}
			out = append(out, insight("CRIT", pveCatPVE,
				fmt.Sprintf("storage %s (%s) is INACTIVE", s.Name, s.Type),
				[]string{
					inspectPVESMStatus,
					storageHint,
				},
			))
			continue
		}
		if l := PVEStorageLevel(s.UsedPct); l != "" {
			out = append(out, insight(l, pveCatPVE,
				fmt.Sprintf("storage %s (%s) is %.0f%% full (%.1f GB free of %.1f GB)",
					s.Name, s.Type, s.UsedPct, s.TotalGB-s.UsedGB, s.TotalGB),
				[]string{
					inspectPVESMStatus,
					"note: full storage prevents VM disk writes and snapshot creation",
					"to free: remove old backups, snapshots, or ISO images",
				},
			))
		}
	}
	return out
}

func checkPVEBackups(p models.PVEInfo) []models.Insight {
	var out []models.Insight
	if !p.BackupVerified && p.BackupAgeDays < 0 && len(p.BackupStatuses) == 0 {
		// The vzdump task query failed and the on-disk fallback found nothing, so
		// the "no successful backup" CRIT below (gated on len(BackupStatuses)>0) can
		// never fire — backup health unverified would read as a silent OK
		// (FALSE_OK_SWEEP #8). Surface it honestly instead.
		return []models.Insight{unverifiedInsight(models.ReasonCollectorError, "INFO", pveCatPVE,
			"Proxmox backup health NOT verified — the vzdump task query failed and no backup archives were found",
			[]string{
				inspectPVETasks,
				"to inspect: ls /var/log/vzdump/",
			},
		)}
	}
	if !p.GuestsVerified {
		out = append(out, pveGuestsUnverifiedInsight())
	}
	out = append(out, pveBackupAgeInsights(p)...)
	out = append(out, pveBackupFailedTasks(p)...)
	out = append(out, pveBackupGuestGaps(p)...)
	return out
}

// pveGuestsUnverifiedInsight discloses a failed guest enumeration.
// internal-models-11-02: BackupStatuses is built per-guest from
// p.Guests (collectPVEBackups(ctx, info.Guests)) — if guest
// enumeration itself failed, BackupStatuses is empty regardless of
// whether BackupVerified (the vzdump task query) succeeded, so the
// "no successful backup" CRIT (gated on BackupStatuses>0) can
// never fire for a real host with VMs/CTs that simply couldn't be
// listed. Disclose it in addition to whatever the vzdump-task-based
// checks still find — never a replacement for them.
func pveGuestsUnverifiedInsight() models.Insight {
	return unverifiedInsight(models.ReasonCollectorError, "INFO", pveCatPVE,
		"per-guest backup audit NOT verified — VM/LXC guest enumeration failed",
		[]string{
			"to inspect: pvesh get /nodes/localhost/qemu",
			"to inspect: pvesh get /nodes/localhost/lxc",
		},
	)
}

// pveBackupAgeInsights reports the node-wide backup age: no backup at all, or a stale newest one.
func pveBackupAgeInsights(p models.PVEInfo) []models.Insight {
	switch {
	case p.BackupAgeDays < 0 && len(p.BackupStatuses) > 0:
		// No backup at all is CRIT, not WARN — VMs have no recovery point.
		// This must bubble into the PVE summary row to match `dsd pve` (BUG-019).
		// Gate on BackupStatuses (one entry per NON-template guest): a fresh node
		// or a template-only node has nothing to back up, so "no recovery point"
		// there is a false positive — don't CRIT when there's nothing to protect.
		// CRIT when a schedule exists (or could not be read) and still nothing
		// succeeded: that is a broken backup. With no backup job configured it is an
		// unconfigured node (a lab, a fresh install): WARN, once per node.
		lvl, msg := "CRIT", "no successful backup found — VMs have no recovery point"
		if p.BackupJobsKnown && p.BackupJobs == 0 {
			lvl, msg = "WARN", "no backup job is configured and no successful backup exists — VMs have no recovery point"
		}
		return []models.Insight{insight(lvl, pveCatPVE, msg,
			[]string{
				inspectPVETasks,
				"to schedule: Datacenter → Backup → Add",
			},
		)}
	case p.BackupAgeDays > 7:
		// F22: `dsd pve` renders > 30 days as a red fail icon; the verdict now
		// agrees (CRIT) instead of showing red next to a WARN exit code.
		lvl := "WARN"
		if p.BackupAgeDays > 30 {
			lvl = "CRIT"
		}
		return []models.Insight{insight(lvl, pveCatPVE,
			fmt.Sprintf("last successful backup was %d days ago", p.BackupAgeDays),
			[]string{
				inspectPVETasks,
				"to run now: vzdump --all --compress zstd --storage local",
			},
		)}
	}
	return nil
}

// pveBackupFailedTasks warns about vzdump tasks that did not finish OK.
func pveBackupFailedTasks(p models.PVEInfo) []models.Insight {
	failed := 0
	for _, t := range p.RecentBackups {
		if t.Status != "OK" {
			failed++
		}
	}
	if failed == 0 {
		return nil
	}
	return []models.Insight{insight("WARN", pveCatPVE,
		fmt.Sprintf("%d backup task(s) failed in the last 7 days", failed),
		[]string{
			inspectPVETasks,
			"to inspect: ls /var/log/vzdump/",
		},
	)}
}

// pveBackupGuestGaps reports per-VM backup gaps hidden by a healthy global age. The node-wide
// BackupAgeDays only reflects the MOST RECENT successful backup across all
// guests, so a single never-backed-up or stale guest is invisible when others
// back up nightly. Only meaningful once the node has at least one successful
// backup (BackupAgeDays >= 0) — i.e. backups ARE working, so a guest with none
// is a forgotten/excluded guest, not an unconfigured node (already CRIT above).
func pveBackupGuestGaps(p models.PVEInfo) []models.Insight {
	if p.BackupAgeDays < 0 {
		return nil
	}
	var out []models.Insight
	var never, stale []string
	for _, s := range p.BackupStatuses {
		label := s.Name
		if label == "" {
			label = fmt.Sprintf("VMID %d", s.VMID)
		}
		switch {
		case s.LastBackupDays < 0:
			never = append(never, label)
		case s.LastBackupDays > 7:
			stale = append(stale, fmt.Sprintf("%s (%dd)", label, s.LastBackupDays))
		}
	}
	if len(never) > 0 {
		out = append(out, insight("WARN", pveCatPVE,
			fmt.Sprintf("%d VM/CT have no backup while others on this node do: %s — no recovery point",
				len(never), strings.Join(firstN(never, 5), ", ")),
			[]string{
				"to inspect: Datacenter → Backup — confirm every guest is in a backup job",
				"note: newly-created guests may simply not have hit their first backup window yet",
			},
		))
	}
	if len(stale) > 0 {
		out = append(out, insight("WARN", pveCatPVE,
			fmt.Sprintf("%d VM/CT backup(s) older than 7 days: %s",
				len(stale), strings.Join(firstN(stale, 5), ", ")),
			[]string{inspectPVETasks},
		))
	}
	return out
}

// PVECorosyncVotesNote reports a votequorum override: the running "Expected votes" below
// the votes configured in corosync.conf means someone ran `pvecm expected`, so this partition is
// quorate with fewer votes than the cluster was built for. Shared with dsd pve.
func PVECorosyncVotesNote(p models.PVEInfo) (level, msg string) {
	if p.ClusterName == "" || p.ExpectedVotes <= 0 || p.ConfiguredVotes <= 0 || p.ExpectedVotes >= p.ConfiguredVotes {
		return "", ""
	}
	return "WARN", fmt.Sprintf("quorum was forced: expected votes lowered to %d (the cluster is configured for %d votes) — this partition can act with a minority of the votes; split-brain risk", p.ExpectedVotes, p.ConfiguredVotes)
}

// Corosync journal thresholds: one blip is normal, repeated link-downs or any
// token loss in the last hour mean an unstable cluster network.
const (
	pveCorosyncLinkDownWarn = 2
	pveCorosyncRetransWarn  = 20
)

// PVECorosyncTroubleNote summarises link flaps, token losses and retransmits
// seen by corosync in the last hour ("" when quiet). Shared with dsd pve.
func PVECorosyncTroubleNote(p models.PVEInfo) string {
	if p.ClusterName == "" {
		return ""
	}
	var parts []string
	if p.CorosyncLinkDowns >= pveCorosyncLinkDownWarn {
		parts = append(parts, fmt.Sprintf("%d link-down events", p.CorosyncLinkDowns))
	}
	if p.CorosyncTokenLosses > 0 {
		parts = append(parts, fmt.Sprintf("%d token loss(es)", p.CorosyncTokenLosses))
	}
	if p.CorosyncRetransmits >= pveCorosyncRetransWarn {
		parts = append(parts, fmt.Sprintf("%d retransmits", p.CorosyncRetransmits))
	}
	if len(parts) == 0 {
		return ""
	}
	return "corosync cluster network unstable in the last hour: " + strings.Join(parts, ", ")
}

// PVESingleCorosyncLink reports a multi-node cluster running on one corosync link.
func PVESingleCorosyncLink(p models.PVEInfo) bool {
	return p.ClusterName != "" && len(p.Nodes) > 1 && p.CorosyncLinks == 1
}

// Clock skew thresholds between cluster nodes, in seconds.
const (
	pveClockSkewWarnSec = 5
	pveClockSkewCritSec = 120
)

// PVEClockSkewNote reports cluster nodes whose clock differs from this node's
// by pveClockSkewWarnSec or more ("" level when in step). Shared with dsd pve.
func PVEClockSkewNote(p models.PVEInfo) (level, msg string) {
	var parts []string
	for _, n := range p.Nodes {
		d := n.ClockSkewSec
		if d < 0 {
			d = -d
		}
		if d < pveClockSkewWarnSec {
			continue
		}
		if d >= pveClockSkewCritSec {
			level = "CRIT"
		} else if level == "" {
			level = "WARN"
		}
		parts = append(parts, fmt.Sprintf("%s %+ds", safePVEName(n.Name), n.ClockSkewSec))
	}
	if len(parts) == 0 {
		return "", ""
	}
	return level, "cluster node clocks differ from this node: " + strings.Join(parts, ", ")
}

// pveConfigInsights maps the file-based config findings, plus the single-link
// note, to insights.
func pveConfigInsights(p models.PVEInfo) []models.Insight {
	out := make([]models.Insight, 0, len(p.ConfigIssues)+1)
	if PVESingleCorosyncLink(p) {
		out = append(out, insight("INFO", pveCatPVE,
			"corosync uses a single link — one switch or cable fault can cost quorum and trigger fencing",
			[]string{"to fix: add a second link (ring1_addr on a separate network): see 'Adding Redundant Links' in the Proxmox admin guide"}))
	}
	for _, c := range p.ConfigIssues {
		var hints []string
		if c.Fix != "" {
			hints = []string{c.Fix}
		}
		out = append(out, insight(c.Level, pveCatPVE, c.Msg, hints))
	}
	return out
}
