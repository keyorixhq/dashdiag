//go:build linux

package collectors

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
)

const (
	pveCmdPvesh   = "pvesh"
	pveFmtJSON    = "json"
	pveCmdGet     = "get"
	pveFlagOutFmt = "--output-format"
	pveFldStatus  = "status"
	pveFldType    = "type"
	pveValRunning = "running"
	pveGuestQEMU  = "qemu"
	pveGuestLXC   = "lxc"
)

// IsPVEHost returns true when this machine is a Proxmox VE host.
// Fast check — just tests for the pvedaemon binary.
func IsPVEHost() bool {
	return fileExists("/usr/bin/pvedaemon")
}

// PVECollector checks Proxmox VE host health: subscription, cluster quorum,
// HA fencing, storage usage, and backup job status.
// Graceful no-op when not running on a Proxmox host.
type PVECollector struct{}

func NewPVECollector() *PVECollector { return &PVECollector{} }

func (c *PVECollector) Name() string { return "PVE" }

// Timeout covers ~11 sequential pvesh calls at ~0.8s each (pvesh spawns a Perl
// API client per call). Collectors cannot parallelize (the runner owns
// concurrency), so the budget must accommodate the full sequence.
func (c *PVECollector) Timeout() time.Duration { return 15 * time.Second }

func (c *PVECollector) Collect(ctx context.Context) (interface{}, error) {
	info := &models.PVEInfo{}

	// Quick Proxmox detection — pvedaemon binary must exist
	if !fileExists("/usr/bin/pvedaemon") {
		return info, nil
	}
	info.IsPVE = true

	// Node identity — these work without root.
	info.PVEVersion = collectPVEVersion(ctx)
	info.KernelVersion = collectKernelVersion()

	// Root check — pvesh requires root
	if getuid() != 0 {
		info.NeedsRoot = true
		// Still collect what we can without root
		info.Subscription = collectPVESubscriptionFile()
		return info, nil
	}

	// File-based config checks run first: they are cheap, and with a dead pmxcfs
	// every pvesh call below hangs until the collector's timeout discards the result.
	info.ConfigIssues = collectPVEConfigIssues(fileExists("/etc/corosync/corosync.conf"))

	// Node status — CPU% + uptime via pvesh
	info.CPUPct, info.UptimeSec = collectPVENodeStatus(ctx)

	// Subscription status
	info.Subscription = collectPVESubscription(ctx)

	// Cluster quorum + nodes. APIReachable doubles as the canonical "pvesh is
	// responding" probe: if it fails, every collection below is empty/unreliable.
	info.ClusterName, info.QuorumOK, info.Nodes, info.APIReachable = collectPVECluster(ctx)

	// Clock offset of the other cluster nodes (cert/ticket/corosync trouble)
	if info.ClusterName != "" && len(info.Nodes) > 1 {
		collectPVEClockSkew(ctx, info.Nodes)
	}

	// Core Proxmox services that are not running (web UI, API worker, stats...)
	info.StoppedServices = pveStoppedServices(func(u string) bool { return unitActive(ctx, u) }, info.ClusterName != "")

	// Corosync votes / links / recent link trouble (clustered nodes only)
	if info.ClusterName != "" {
		collectPVECorosync(ctx, info)
	}

	// HA fencing
	info.HAFencingOK, info.HAFencingMsg, info.HAVerified, info.HAIssues = collectPVEHA(ctx)

	info.ConfigIssues = append(info.ConfigIssues, collectPVEStorageStateIssues(ctx)...)

	// Storage usage
	info.Storages, info.StoragesVerified = collectPVEStorages(ctx)

	// VMs and LXC containers (collected before backups so the audit can map per-VM)
	info.Guests, info.RunningCount, info.StoppedCount, info.PausedCount, info.GuestsVerified = collectPVEGuests(ctx)

	// Snapshot counts / ages per guest
	info.SnapshotsVerified = collectPVESnapshots(ctx, info.Guests)

	// Backup tasks — global age + per-VM audit
	info.RecentBackups, info.BackupAgeDays, info.BackupStatuses, info.BackupVerified = collectPVEBackups(ctx, info.Guests)
	info.BackupJobs, info.BackupJobsKnown = countPVEBackupJobs()

	// Resource overcommit
	info.TotalVCPUs, info.TotalMemGB = collectPVEResourceUsage(info.Guests)
	info.PhysicalCores = collectPhysicalCores()
	info.HostMemGB = collectHostMemGB()

	// Recent task errors (last 24h)
	info.TaskErrors, info.TasksVerified = collectPVETaskErrors(ctx)

	// Network bridges
	info.Bridges, info.BridgesVerified = collectPVEBridges(ctx)

	return info, nil
}

// collectPVEVersion parses `pveversion -v` and extracts the pve-manager version.
// Output lines look like "pve-manager: 8.2.2 (running version: 8.2.2/...)" or,
// for plain `pveversion`, "pve-manager/8.2.2/<hash> (running kernel: ...)".
func collectPVEVersion(ctx context.Context) string {
	out, err := runCmd(ctx, "pveversion", "-v")
	if err != nil || strings.TrimSpace(out) == "" {
		// Fallback to plain pveversion (single line, slash-delimited)
		out, err = runCmd(ctx, "pveversion")
		if err != nil {
			return ""
		}
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "pve-manager") {
			continue
		}
		return parsePVEManagerVersion(line)
	}
	return ""
}

// parsePVEManagerVersion extracts the version token from a pve-manager line,
// handling both "pve-manager: 8.2.2 (...)" and "pve-manager/8.2.2/<hash> (...)".
func parsePVEManagerVersion(line string) string {
	rest := strings.TrimPrefix(line, "pve-manager")
	switch {
	case strings.HasPrefix(rest, ":"):
		rest = strings.TrimSpace(strings.TrimPrefix(rest, ":"))
	case strings.HasPrefix(rest, "/"):
		rest = strings.TrimPrefix(rest, "/")
	}
	fields := strings.FieldsFunc(rest, func(r rune) bool { return r == ' ' || r == '/' })
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// collectKernelVersion reads the running kernel release (uname -r equivalent).
func collectKernelVersion() string {
	data, err := readFile("/proc/sys/kernel/osrelease") // #nosec G304 -- hardcoded /proc path
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// collectPVENodeStatus reads CPU usage and uptime from the node status endpoint.
// The "cpu" field is a 0..1 fraction; multiply by 100 for a percentage.
func collectPVENodeStatus(ctx context.Context) (cpuPct float64, uptimeSec int64) {
	out, err := runCmd(ctx, pveCmdPvesh, pveCmdGet, "/nodes/localhost/status", pveFlagOutFmt, pveFmtJSON)
	if err != nil {
		return 0, 0
	}
	var result struct {
		CPU    float64 `json:"cpu"`
		Uptime int64   `json:"uptime"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		return 0, 0
	}
	return result.CPU * 100, result.Uptime
}

// collectPVESubscription runs pvesh to get subscription status.
func collectPVESubscription(ctx context.Context) models.PVESubscription {
	out, err := runCmd(ctx, pveCmdPvesh, pveCmdGet, "/nodes/localhost/subscription", pveFlagOutFmt, pveFmtJSON)
	if err != nil {
		return collectPVESubscriptionFile()
	}
	var result struct {
		Status  string `json:"status"`
		Level   string `json:"level"`
		Product string `json:"product"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		return collectPVESubscriptionFile()
	}
	return models.PVESubscription{
		Status:  result.Status,
		Level:   result.Level,
		Product: result.Product,
	}
}

// collectPVESubscriptionFile reads subscription status from the local file
// as a fallback when pvesh is unavailable or running without root.
func collectPVESubscriptionFile() models.PVESubscription {
	data, err := readFile("/etc/apt/auth.conf.d/pve.conf")
	if err != nil {
		// No subscription file — community/no subscription
		return models.PVESubscription{Status: "notfound"}
	}
	// File exists — a subscription key is CONFIGURED, but the file's presence does
	// NOT prove the subscription is currently active: an expired-but-still-configured
	// subscription leaves this file in place. Returning secValActive here (the old
	// behaviour) let a wedged subscription API silently flip a genuinely EXPIRED
	// subscription to active and suppress the CRIT (FALSE_OK_SWEEP #40). Report
	// "unverified" so the analysis layer surfaces it honestly.
	if strings.Contains(string(data), "login") {
		return models.PVESubscription{Status: "unverified"}
	}
	return models.PVESubscription{Status: "unknown"}
}

// collectPVECluster reads cluster quorum and node status via pvesh.
func collectPVECluster(ctx context.Context) (name string, quorumOK bool, nodes []models.PVENode, reachable bool) {
	out, err := runCmd(ctx, pveCmdPvesh, pveCmdGet, "/cluster/status", pveFlagOutFmt, pveFmtJSON)
	if err != nil {
		// pvesh failed — API/pmxcfs unreachable. NOT the same as a standalone node:
		// a standalone node returns exit 0 with a single `node` item (verified live
		// on PVE 9.1). reachable=false so the analysis layer reports "not verified"
		// instead of assuming quorum is implicitly OK (a false-OK).
		return "", false, nil, false
	}

	var items []struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Quorate int    `json:"quorate"`
		Online  int    `json:"online"`
		Version string `json:"pve_version"`
	}
	if err := json.Unmarshal([]byte(out), &items); err != nil {
		return "", false, nil, false
	}

	quorumOK = true
	for _, item := range items {
		switch item.Type {
		case "cluster":
			name = item.Name
			if item.Quorate == 0 {
				quorumOK = false
			}
		case "node":
			nodes = append(nodes, models.PVENode{
				Name:    item.Name,
				Online:  item.Online == 1,
				Version: item.Version,
			})
		}
	}
	return name, quorumOK, nodes, true
}

// collectPVEHAFencing checks HA fencing/manager status. The endpoint returns a JSON
// ARRAY of status entries — on a node without HA configured, just the quorum entry
// ([{"id":"quorum",pveFldStatus:"OK",...}]); with HA, additional lrm/crm/service entries.
// (The previous single-object struct never matched this array, so fence detection
// was dead and always fell through to a clean OK.) verified is false when the API
// answered but the body was unparseable, AND when pvesh failed for any reason other
// than the endpoint being explicitly absent (501 / not implemented): a timeout, a
// permission error or a wedged pmxcfs must not read as "HA not configured" — the
// sibling collectPVECluster likewise reports a pvesh error as unreachable.
func collectPVEHAFencing(ctx context.Context) (ok bool, msg string, verified bool) {
	ok, msg, verified, _ = collectPVEHA(ctx)
	return ok, msg, verified
}

// collectPVEHA is collectPVEHAFencing plus the per-resource error/freeze issues
// that `ha-manager status` would show (same data, one pvesh call).
func collectPVEHA(ctx context.Context) (ok bool, msg string, verified bool, issues []models.PVEHAIssue) {
	out, err := runCmdCombined(ctx, pveCmdPvesh, pveCmdGet, "/cluster/ha/status/current", pveFlagOutFmt, pveFmtJSON)
	if err != nil {
		lower := strings.ToLower(out)
		absent := strings.Contains(lower, "501") || strings.Contains(lower, "not implemented")
		return true, "", absent, nil
	}
	var entries []struct {
		ID     string `json:"id"`
		Type   string `json:"type"`
		Status string `json:"status"`
		State  string `json:"state"`
	}
	if err := json.Unmarshal([]byte(out), &entries); err != nil {
		// The API responded but we couldn't parse it — fencing state NOT verified.
		return true, "", false, nil
	}
	// An unreachable/failed fencing entry makes fencing unsafe (HAFencingOK=false);
	// any other HA entry (a service, an lrm) in an error/fence state is a
	// per-resource issue. Both used to share one branch that swallowed the
	// service error, so `dsd pve` printed nothing for an errored HA resource.
	ok, verified = true, true
	for _, e := range entries {
		raw := strings.TrimSpace(e.State + " " + e.Status)
		l := strings.ToLower(raw)
		switch {
		case e.Type == "fencing" && (strings.Contains(l, "fence") && !strings.Contains(l, "armed") || strings.Contains(l, "error")):
			if ok {
				ok, msg = false, fmt.Sprintf("HA %s %q is in %q state", e.Type, e.ID, e.Status)
			}
		case strings.Contains(l, "error") || (e.Type == "service" && strings.Contains(l, "fence")):
			issues = append(issues, models.PVEHAIssue{ID: e.ID, Type: e.Type, State: raw, Level: "CRIT"})
		case e.Type == "lrm" && strings.Contains(l, "dead"):
			issues = append(issues, models.PVEHAIssue{ID: e.ID, Type: e.Type, State: raw, Level: "CRIT"})
		case strings.Contains(l, "freeze") || strings.Contains(l, "frozen"):
			issues = append(issues, models.PVEHAIssue{ID: e.ID, Type: e.Type, State: raw, Level: "WARN"})
		}
	}
	return ok, msg, verified, issues
}

// maxSnapshotGuests bounds the per-guest snapshot queries (one pvesh call each).
const maxSnapshotGuests = 200

// collectPVESnapshots fills SnapshotCount/OldestSnapshotDays on each guest from
// `pvesh get /nodes/localhost/<qemu|lxc>/<vmid>/snapshot`. verified is false if
// any guest's list could not be read or parsed, or the guest list was truncated.
func collectPVESnapshots(ctx context.Context, guests []models.PVEGuest) (verified bool) {
	verified = true
	for i := range guests {
		if i >= maxSnapshotGuests {
			return false
		}
		g := &guests[i]
		path := fmt.Sprintf("/nodes/localhost/%s/%d/snapshot", g.Type, g.VMID)
		out, err := runCmd(ctx, pveCmdPvesh, pveCmdGet, path, pveFlagOutFmt, pveFmtJSON)
		if err != nil {
			verified = false
			continue
		}
		var snaps []struct {
			Name     string `json:"name"`
			SnapTime int64  `json:"snaptime"`
		}
		if err := json.Unmarshal([]byte(out), &snaps); err != nil {
			verified = false
			continue
		}
		var oldest int64
		for _, sn := range snaps {
			if sn.Name == "current" { // pseudo-entry for the running state
				continue
			}
			g.SnapshotCount++
			if sn.SnapTime > 0 && (oldest == 0 || sn.SnapTime < oldest) {
				oldest = sn.SnapTime
			}
		}
		if oldest > 0 {
			if d := int(time.Since(time.Unix(oldest, 0)).Hours() / 24); d > 0 {
				g.OldestSnapshotDays = d
			}
		}
	}
	return verified
}

// collectPVEStorages reads storage usage from pvesh. verified is false when the
// query failed or was unparseable, so the analysis layer can say "storage health
// not verified" instead of silently reporting no storage problems.
func collectPVEStorages(ctx context.Context) (storagesOut []models.PVEStorage, verified bool) {
	out, err := runCmd(ctx, pveCmdPvesh, pveCmdGet, "/nodes/localhost/storage",
		pveFlagOutFmt, pveFmtJSON)
	if err != nil {
		return nil, false
	}

	var items []struct {
		Storage string  `json:"storage"`
		Type    string  `json:"type"`
		Used    float64 `json:"used"`
		Total   float64 `json:"total"`
		Active  int     `json:"active"`
		Enabled int     `json:"enabled"`
	}
	if err := json.Unmarshal([]byte(out), &items); err != nil {
		return nil, false
	}

	var storages []models.PVEStorage
	for _, item := range items {
		s := models.PVEStorage{
			Name:    item.Storage,
			Type:    item.Type,
			UsedGB:  item.Used / (1024 * 1024 * 1024),
			TotalGB: item.Total / (1024 * 1024 * 1024),
			Active:  item.Active == 1,
			Enabled: item.Enabled == 1,
		}
		if item.Total > 0 {
			s.UsedPct = item.Used / item.Total * 100
		}
		storages = append(storages, s)
	}
	return storages, true
}

// collectPVEBackups reads recent backup tasks from pvesh and determines both
// the global age of the last successful backup and a per-VM/CT backup audit.
// Templates are skipped silently from the per-VM audit.
//
// The per-VM audit is driven by scanning the vzdump dump directories, because
// `vzdump --all` produces a single bulk task with no per-VM id field — the only
// place the VMID appears is the archive filename. pvesh task records are used
// only as a fallback (e.g. single-guest backups when no archive is on disk).
func collectPVEBackups(ctx context.Context, guests []models.PVEGuest) (
	tasks []models.PVEBackupTask, ageDays int, statuses []models.PVEBackupStatus, verified bool,
) {
	dumpByVM := scanBackupDumpDir() // authoritative per-VM source

	// 200 tasks gives enough history to age backups older than 30 days.
	out, err := runCmd(ctx, pveCmdPvesh, pveCmdGet, "/nodes/localhost/tasks",
		pveFlagOutFmt, pveFmtJSON,
		"--typefilter", "vzdump",
		"--limit", "200")
	if err != nil {
		// pvesh unavailable — derive everything from the dump dir + log scan. We
		// consider backups "verified" only if that on-disk fallback actually found
		// something; otherwise BackupAgeDays stays -1 with no statuses and the analysis
		// layer must say "not verified" rather than stay silent (FALSE_OK_SWEEP #8).
		ageDays = collectPVEBackupAgeFromLogs()
		if ageDays < 0 {
			if newest := newestBackupTime(dumpByVM); !newest.IsZero() {
				ageDays = int(time.Since(newest).Hours() / 24)
			}
		}
		audit := backupAudit(guests, dumpByVM)
		// backupAudit always emits one status per non-template guest (LastBackupDays=-1
		// when nothing found), so len(audit)>0 is true whenever guests exist — NOT a
		// signal that the disk fallback found anything. Verified must reflect actual
		// disk evidence (dumpByVM non-empty), not guest count, or a host with zero
		// vzdump archives reads as "verified: no backup issues" (FALSE_OK_SWEEP #8).
		verifiedFromDisk := ageDays >= 0 || len(dumpByVM) > 0
		return nil, ageDays, audit, verifiedFromDisk
	}

	tasks, ageDays, pveshByVM := parsePVEBackupTasks(out)

	// Per-VM: dump-dir scan wins; fall back to per-VM task records.
	perVM := dumpByVM
	if len(perVM) == 0 {
		perVM = pveshByVM
	}
	// Global age: if tasks gave nothing, derive from the newest archive on disk.
	if ageDays < 0 {
		if newest := newestBackupTime(perVM); !newest.IsZero() {
			ageDays = int(time.Since(newest).Hours() / 24)
		}
	}
	// The vzdump task list query succeeded, so backup health WAS verified (even an
	// empty list is a real answer: no backups configured).
	return tasks, ageDays, backupAudit(guests, perVM), true
}

// parsePVEBackupTasks parses the vzdump task list JSON into recent tasks (last
// 7 days), the global age in days of the last successful backup (-1 = none),
// and the most recent successful backup time per VMID.
func parsePVEBackupTasks(out string) (tasks []models.PVEBackupTask, ageDays int, byVM map[int]time.Time) {
	var items []struct {
		VMID    string  `json:"id"`
		Status  string  `json:"status"`
		EndTime float64 `json:"endtime"`
	}
	if err := json.Unmarshal([]byte(out), &items); err != nil {
		return nil, -1, nil
	}

	ageDays = -1 // -1 = never
	cutoff := time.Now().Add(-7 * 24 * time.Hour)
	lastSuccess := time.Time{}
	byVM = make(map[int]time.Time)

	for _, item := range items {
		end := time.Unix(int64(item.EndTime), 0)
		vmid := 0
		if n, err := strconv.Atoi(item.VMID); err == nil {
			vmid = n
		}
		if end.After(cutoff) {
			tasks = append(tasks, models.PVEBackupTask{
				VMID:    vmid,
				Status:  item.Status,
				EndTime: int64(item.EndTime),
			})
		}
		if item.Status == "OK" {
			if end.After(lastSuccess) {
				lastSuccess = end
			}
			if end.After(byVM[vmid]) {
				byVM[vmid] = end
			}
		}
	}

	if !lastSuccess.IsZero() {
		ageDays = int(time.Since(lastSuccess).Hours() / 24)
	}
	return tasks, ageDays, byVM
}

// backupDumpDirs are the candidate vzdump output directories, in priority order.
var backupDumpDirs = []string{
	"/mnt/data/dump",          // primary (local-hdd on the test node)
	"/var/lib/vz/dump",        // default local storage
	"/var/lib/pve/local/dump", // alternate
}

// vzdumpArchiveExts are the compression suffixes vzdump archives can carry.
var vzdumpArchiveExts = []string{
	"vma.zst", "tar.zst", "vma.lzo", "tar.lzo", "vma.gz", "tar.gz",
}

// scanBackupDumpDir scans the known vzdump output directories for backup
// archives and returns the most recent backup time per VMID. This is reliable
// even for `vzdump --all`, since the VMID is embedded in each archive filename.
// File mtime is used as the backup time (robust regardless of filename format).
func scanBackupDumpDir() map[int]time.Time {
	return scanBackupDumpDirs(backupDumpDirs)
}

// scanBackupDumpDirs is the testable core of scanBackupDumpDir.
func scanBackupDumpDirs(dirs []string) map[int]time.Time {
	result := make(map[int]time.Time)
	for _, dir := range dirs {
		for _, ext := range vzdumpArchiveExts {
			matches, err := glob(filepath.Join(dir, "vzdump-*."+ext))
			if err != nil {
				continue
			}
			for _, path := range matches {
				vmid, ok := parseVzdumpVMID(filepath.Base(path))
				if !ok {
					continue
				}
				fi, err := statFile(path)
				if err != nil {
					continue
				}
				if mt := fi.ModTime; mt.After(result[vmid]) {
					result[vmid] = mt
				}
			}
		}
	}
	return result
}

// parseVzdumpVMID extracts the VMID from a vzdump archive filename.
// Format: vzdump-<qemu|lxc>-<vmid>-<date>-<time>.<ext>
//
//	e.g. "vzdump-qemu-100-2024_06_03-19_16_09.vma.zst" → 100
func parseVzdumpVMID(name string) (int, bool) {
	if !strings.HasPrefix(name, "vzdump-") {
		return 0, false
	}
	parts := strings.Split(name, "-")
	// parts: ["vzdump", pveGuestQEMU|pveGuestLXC, "<vmid>", "<date>", "<time>.<ext>"]
	if len(parts) < 4 {
		return 0, false
	}
	if parts[1] != pveGuestQEMU && parts[1] != pveGuestLXC {
		return 0, false
	}
	vmid, err := strconv.Atoi(parts[2])
	if err != nil || vmid <= 0 {
		return 0, false
	}
	return vmid, true
}

// newestBackupTime returns the most recent time across a per-VM backup map.
func newestBackupTime(byVM map[int]time.Time) time.Time {
	var newest time.Time
	for _, t := range byVM {
		if t.After(newest) {
			newest = t
		}
	}
	return newest
}

// backupAudit produces a per-VM/CT backup status from the last-successful-backup
// map. Templates are skipped silently. LastBackupDays is -1 when never backed up.
func backupAudit(guests []models.PVEGuest, lastOKByVM map[int]time.Time) []models.PVEBackupStatus {
	statuses := make([]models.PVEBackupStatus, 0, len(guests))
	for _, g := range guests {
		if g.IsTemplate {
			continue // templates are not expected to have backups
		}
		days := -1
		if t, ok := lastOKByVM[g.VMID]; ok && !t.IsZero() {
			days = int(time.Since(t).Hours() / 24)
		}
		statuses = append(statuses, models.PVEBackupStatus{
			VMID:           g.VMID,
			Name:           g.Name,
			LastBackupDays: days,
		})
	}
	return statuses
}

// collectPVEBackupAgeFromLogs scans /var/log/vzdump/ for recent backup logs.
func collectPVEBackupAgeFromLogs() int {
	entries, err := glob("/var/log/vzdump/*.log")
	if err != nil || len(entries) == 0 {
		return -1
	}
	// Find the most recently modified log file
	var newest time.Time
	for _, e := range entries {
		fi, err := statFile(e)
		if err != nil {
			continue
		}
		// Only count logs that contain "Backup job finished successfully"
		f, err := openFile(e) // #nosec G304
		if err != nil {
			continue
		}
		success := false
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			if strings.Contains(scanner.Text(), "Backup job finished successfully") {
				success = true
				break
			}
		}
		if err := scanner.Err(); err != nil {
			// Partial/failed read of this log — skip it like the other
			// per-file failures above rather than treating it as success.
			f.Close() //nolint:errcheck
			continue
		}
		f.Close() //nolint:errcheck
		if success && fi.ModTime.After(newest) {
			newest = fi.ModTime
		}
	}
	if newest.IsZero() {
		return -1
	}
	return int(time.Since(newest).Hours() / 24)
}

// collectPVEGuests fetches VMs (qemu) and LXC containers from pvesh. verified
// is false if EITHER sub-query failed (bad exit or unparseable JSON) —
// internal-models-11-02: without this, a total pvesh-for-guests failure
// silently returns an empty guests slice, indistinguishable from a genuinely
// guest-less node, and the backup audit built from this list (BackupStatuses)
// then has nothing to CRIT on even though it was never actually checked.
func collectPVEGuests(ctx context.Context) (guests []models.PVEGuest, running, stopped, paused int, verified bool) {
	type guestRaw struct {
		VMID     int     `json:"vmid"`
		Name     string  `json:"name"`
		Status   string  `json:"status"`
		OnBoot   int     `json:"onboot"`
		CPUs     int     `json:"cpus"`
		MaxMem   float64 `json:"maxmem"`   // bytes
		Template int     `json:"template"` // 1 = template
		Lock     string  `json:"lock"`     // config lock held by a running (or crashed) task
	}
	verified = true
	for _, gtype := range []string{pveGuestQEMU, pveGuestLXC} {
		out, err := runCmd(ctx, pveCmdPvesh, pveCmdGet, "/nodes/localhost/"+gtype, pveFlagOutFmt, pveFmtJSON)
		if err != nil {
			verified = false
			continue
		}
		var raw []guestRaw
		if err := json.Unmarshal([]byte(out), &raw); err != nil {
			verified = false
			continue
		}
		for _, r := range raw {
			g := models.PVEGuest{
				VMID:       r.VMID,
				Name:       r.Name,
				Type:       gtype,
				Status:     r.Status,
				OnBoot:     r.OnBoot == 1,
				CPUs:       r.CPUs,
				MaxMemGB:   r.MaxMem / 1024 / 1024 / 1024,
				IsTemplate: r.Template == 1,
				Lock:       r.Lock,
			}
			guests = append(guests, g)
			switch r.Status {
			case pveValRunning:
				running++
			case "paused":
				paused++
			default:
				stopped++
			}
		}
	}
	return
}

// collectPVEResourceUsage sums vCPUs and memory assigned to running guests.
func collectPVEResourceUsage(guests []models.PVEGuest) (vcpus int, memGB float64) {
	for _, g := range guests {
		if g.Status != pveValRunning {
			continue
		}
		vcpus += g.CPUs
		memGB += g.MaxMemGB
	}
	return
}

// collectPhysicalCores reads the number of physical CPU cores from /proc/cpuinfo.
func collectPhysicalCores() int {
	data, err := readFile("/proc/cpuinfo") // #nosec G304
	if err != nil {
		return 0
	}
	coreSet := map[string]bool{}
	var physID, coreID string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "physical id") {
			physID = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
		} else if strings.HasPrefix(line, "core id") {
			coreID = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
			coreSet[physID+":"+coreID] = true
		}
	}
	if len(coreSet) == 0 {
		return runtime.NumCPU()
	}
	return len(coreSet)
}

// collectHostMemGB reads total physical RAM from /proc/meminfo.
func collectHostMemGB() float64 {
	data, err := readFile("/proc/meminfo") // #nosec G304
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				return parseFloat(fields[1]) / 1024 / 1024
			}
		}
	}
	return 0
}

// collectPVETaskErrors reads the last 100 tasks and returns errors from the last 24h.
// collectPVETaskErrors reads recent failed tasks. verified is false when the task
// list could not be read or parsed, so a nil result is reported as "task log
// unreadable" rather than a clean "no recent failures".
func collectPVETaskErrors(ctx context.Context) (errsOut []models.PVETaskError, verified bool) {
	out, err := runCmd(ctx, pveCmdPvesh, pveCmdGet, "/nodes/localhost/tasks",
		"--limit", "100", pveFlagOutFmt, pveFmtJSON)
	if err != nil {
		return nil, false
	}
	var raw []struct {
		Type       string  `json:"type"`
		ID         string  `json:"id"`
		ExitStatus string  `json:"exitstatus"`
		Status     string  `json:"status"`
		StartTime  float64 `json:"starttime"`
	}
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		return nil, false
	}
	cutoff := float64(time.Now().Add(-24 * time.Hour).Unix())
	var errs []models.PVETaskError
	for _, t := range raw {
		if t.StartTime < cutoff {
			continue
		}
		msg, failed := pveTaskFailure(t.ExitStatus, t.Status)
		if !failed {
			continue
		}
		startAt := ""
		if t.StartTime > 0 {
			startAt = time.Unix(int64(t.StartTime), 0).Format("15:04")
		}
		errs = append(errs, models.PVETaskError{
			Type:    t.Type,
			VMID:    t.ID,
			StartAt: startAt,
			Msg:     msg,
		})
	}
	return errs, true
}

// pveTaskFailure classifies a task-list entry. The task list reports the
// outcome in "status" ("OK", or the error text such as "start failed: QEMU
// exited with code 1" / "job errors"); "exitstatus" is only filled by some
// endpoints. Reading only exitstatus made every finished task look clean, so
// failed VM starts and vzdump errors were never counted. Any outcome other than
// empty, "OK" or "running" is a failure.
func pveTaskFailure(exitStatus, status string) (msg string, failed bool) {
	outcome := exitStatus
	if outcome == "" {
		outcome = status
	}
	if outcome == "" || outcome == "OK" || outcome == pveValRunning || status == pveValRunning {
		return "", false
	}
	return outcome, true
}

// collectPVEBridges reads the node network config and returns one entry per
// bridge interface, with active/uplink/STP state for misconfiguration checks.
// verified is false on a query/parse failure — internal-models-11-03: every
// real PVE node has at least one bridge (vmbr0), so an empty result here was
// previously indistinguishable from a failed query, and `dsd pve`'s
// printPVEBridges silently prints nothing either way (skipping a genuinely
// DOWN bridge's CRIT along with it, if the query happened to fail right when
// the bridge itself was down).
func collectPVEBridges(ctx context.Context) (bridges []models.PVEBridge, verified bool) {
	out, err := runCmd(ctx, pveCmdPvesh, pveCmdGet, "/nodes/localhost/network", pveFlagOutFmt, pveFmtJSON)
	if err != nil {
		return nil, false
	}
	var items []struct {
		Iface       string `json:"iface"`
		Type        string `json:"type"`
		Active      int    `json:"active"`
		BridgePorts string `json:"bridge_ports"`
	}
	if err := json.Unmarshal([]byte(out), &items); err != nil {
		return nil, false
	}
	for _, item := range items {
		if item.Type != "bridge" {
			continue
		}
		ports := strings.TrimSpace(item.BridgePorts)
		bridges = append(bridges, models.PVEBridge{
			Name:       item.Iface,
			Active:     item.Active == 1,
			HasUplink:  ports != "",
			Ports:      ports,
			STPEnabled: bridgeSTPEnabled(item.Iface),
		})
	}
	return bridges, true
}

// bridgeSTPEnabled reads /sys/class/net/<bridge>/bridge/stp_state (1=on, 0=off).
func bridgeSTPEnabled(name string) bool {
	clean := filepath.Base(name)                                           // defend against any path tricks in the iface name
	data, err := readFile("/sys/class/net/" + clean + "/bridge/stp_state") // #nosec G304 -- sysfs, name sanitised
	if err != nil {
		return false
	}
	return parseSTPState(string(data))
}

// parseSTPState reports whether a bridge stp_state value means STP is enabled.
// The sysfs file contains "1" (enabled) or "0" (disabled).
func parseSTPState(s string) bool {
	return strings.TrimSpace(s) == "1"
}

// CollectPVEPerf runs pveperf and parses the results. Exported for cmd/pve.go.
func CollectPVEPerf(ctx context.Context, path string) *models.PVEPerf {
	return collectPVEPerf(ctx, path)
}

// collectPVEPerf runs pveperf and parses the results.
func collectPVEPerf(ctx context.Context, path string) *models.PVEPerf {
	perf := &models.PVEPerf{Path: path}
	if !fileExists("/usr/bin/pveperf") {
		return perf // not available
	}
	perf.Available = true
	out, err := guarded(validOperand, "path", path, func() (string, error) { return runCmd(ctx, "pveperf", path) })
	if err != nil && strings.TrimSpace(out) == "" {
		return perf
	}
	for _, line := range strings.Split(out, "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		// strip units: "469.31 MB/sec" → "469.31"
		numStr := strings.Fields(val)
		if len(numStr) == 0 {
			continue
		}
		num, ok := parseFiniteFloat(numStr[0])
		if !ok {
			continue
		}
		switch {
		case strings.HasPrefix(key, "CPU BOGOMIPS"):
			perf.CPUBogomips = num
		case strings.HasPrefix(key, "REGEX/SECOND"):
			perf.RegexPerSec = num
		case strings.HasPrefix(key, "BUFFERED READS"):
			perf.BufferedReadMB = num
		case strings.HasPrefix(key, "AVERAGE SEEK"):
			perf.AvgSeekMs = num
		case strings.HasPrefix(key, "FSYNCS/SECOND"):
			perf.FsyncsPerSec = num
		case strings.HasPrefix(key, "DNS EXT"):
			perf.DNSExtMs = num
		case strings.HasPrefix(key, "DNS INT"):
			perf.DNSIntMs = num
		}
	}
	return perf
}

// countPVEBackupJobs counts scheduled vzdump jobs: PVE 7+ keeps them as "vzdump:"
// sections in /etc/pve/jobs.cfg, older releases as cron lines in /etc/pve/vzdump.cron.
// known is false when neither file could be read (not a PVE cluster filesystem, or
// no permission), so an unreadable config is never taken as "no jobs".
func countPVEBackupJobs() (jobs int, known bool) {
	if data, err := readFile("/etc/pve/jobs.cfg"); err == nil {
		known = true
		jobs += countVzdumpJobSections(string(data))
	}
	if data, err := readFile("/etc/pve/vzdump.cron"); err == nil {
		known = true
		jobs += countVzdumpCronLines(string(data))
	}
	return jobs, known
}

func countVzdumpJobSections(cfg string) int {
	n := 0
	for _, line := range strings.Split(cfg, "\n") {
		if strings.HasPrefix(line, "vzdump:") {
			n++
		}
	}
	return n
}

func countVzdumpCronLines(cron string) int {
	n := 0
	for _, line := range strings.Split(cron, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") && strings.Contains(line, "vzdump") {
			n++
		}
	}
	return n
}

// collectPVECorosync fills the votequorum, link-count and recent-journal fields.
// Every source is optional: a missing tool or unreadable file leaves zero values.
func collectPVECorosync(ctx context.Context, info *models.PVEInfo) {
	if out, err := runCmd(ctx, "corosync-quorumtool", "-s"); err == nil {
		info.ExpectedVotes, info.TotalVotes = parseQuorumVotes(out)
	}
	if b, err := readFile("/etc/pve/corosync.conf"); err == nil {
		info.CorosyncLinks = parseCorosyncLinks(string(b))
		info.ConfiguredVotes = parseConfiguredVotes(string(b))
	}
	if out, err := runCmd(ctx, "journalctl", "-u", "corosync", "--since", "1 hour ago", "--no-pager", "-o", "cat"); err == nil {
		info.CorosyncLinkDowns, info.CorosyncTokenLosses, info.CorosyncRetransmits = parseCorosyncJournal(out)
	}
}

var (
	reQuorumExpected = regexp.MustCompile(`(?mi)^\s*Expected votes:\s*(\d+)`)
	reVotesCfg       = regexp.MustCompile(`(?m)^\s*quorum_votes\s*:\s*(\d+)`)
	reQuorumTotal    = regexp.MustCompile(`(?mi)^\s*Total votes:\s*(\d+)`)
	reRingAddr       = regexp.MustCompile(`(?m)^\s*ring(\d+)_addr\s*:`)
	reKnetLinkDown   = regexp.MustCompile(`link: host: \d+ link: \d+ is down`)
)

// parseQuorumVotes reads the expected and total votes from of `corosync-quorumtool -s`.
func parseQuorumVotes(out string) (expected, total int) {
	get := func(re *regexp.Regexp) int {
		if m := re.FindStringSubmatch(out); m != nil {
			n, _ := strconv.Atoi(m[1])
			return n
		}
		return 0
	}
	return get(reQuorumExpected), get(reQuorumTotal)
}

// parseCorosyncLinks counts the distinct ringN_addr link numbers in corosync.conf.
func parseCorosyncLinks(conf string) int {
	seen := map[string]bool{}
	for _, m := range reRingAddr.FindAllStringSubmatch(conf, -1) {
		seen[m[1]] = true
	}
	return len(seen)
}

// parseCorosyncJournal counts knet link-down events, token losses and
// retransmit lines in a corosync journal excerpt.
func parseCorosyncJournal(out string) (linkDowns, tokenLosses, retransmits int) {
	for _, line := range strings.Split(out, "\n") {
		switch {
		case reKnetLinkDown.MatchString(line):
			linkDowns++
		case strings.Contains(line, "Token has not been received") || strings.Contains(line, "A processor failed"):
			tokenLosses++
		case strings.Contains(line, "Retransmit List"):
			retransmits++
		}
	}
	return
}

// parseConfiguredVotes sums the quorum_votes of every node in corosync.conf: the
// vote count the cluster was built for, which a forced `pvecm expected` does not
// change in the file (it only lowers the running "Expected votes").
func parseConfiguredVotes(conf string) int {
	n := 0
	for _, m := range reVotesCfg.FindAllStringSubmatch(conf, -1) {
		v, _ := strconv.Atoi(m[1])
		n += v
	}
	return n
}

// pveCoreServices are the units whose absence breaks a Proxmox node while
// `systemctl --failed` stays empty (a unit stopped by hand is not "failed").
var pveCoreServices = []string{"pve-cluster", "pvedaemon", "pveproxy", "pvestatd"}

// pveStoppedServices returns the core Proxmox units that are not active, plus
// corosync when the node is clustered. active reports whether a unit is running.
func pveStoppedServices(active func(unit string) bool, clustered bool) []string {
	units := pveCoreServices
	if clustered {
		units = append(append([]string{}, units...), "corosync")
	}
	var down []string
	for _, u := range units {
		if !active(u) {
			down = append(down, u)
		}
	}
	return down
}

// maxClockSkewNodes bounds the per-node time queries (one pvesh call each).
const maxClockSkewNodes = 16

// collectPVEClockSkew fills ClockSkewSec for every online node from
// `pvesh get /nodes/<name>/time`. A node that cannot be queried keeps 0.
func collectPVEClockSkew(ctx context.Context, nodes []models.PVENode) {
	for i := range nodes {
		if i >= maxClockSkewNodes {
			return
		}
		if !nodes[i].Online || nodes[i].Name == "" {
			continue
		}
		before := time.Now().Unix()
		out, err := runCmd(ctx, pveCmdPvesh, pveCmdGet, "/nodes/"+nodes[i].Name+"/time", pveFlagOutFmt, pveFmtJSON)
		after := time.Now().Unix()
		if err != nil {
			continue
		}
		var resp struct {
			Time int64 `json:"time"`
		}
		if json.Unmarshal([]byte(out), &resp) != nil || resp.Time <= 0 {
			continue
		}
		nodes[i].ClockSkewSec = pveClockSkew(resp.Time, before, after)
	}
}

// pveClockSkew is remote minus the midpoint of the local time around the call,
// which cancels most of the query latency.
func pveClockSkew(remote, before, after int64) int64 {
	return remote - (before+after)/2
}

var (
	reConfigVersion = regexp.MustCompile(`(?m)^\s*config_version\s*:\s*(\d+)`)
	reQDevice       = regexp.MustCompile(`(?m)^\s*device\s*\{`)
	reRingAddrVal   = regexp.MustCompile(`(?m)^\s*ring\d+_addr\s*:\s*(\S+)`)
)

// pveConfigInputs are the file contents the config checks read; empty means the
// file was not readable. PVEConfErr carries the error text of the /etc/pve read.
type pveConfigInputs struct {
	Clustered  bool
	Hostname   string
	HostsFile  string
	PVEConf    string // /etc/pve/corosync.conf (cluster-wide copy)
	LocalConf  string // /etc/corosync/corosync.conf (this node's running copy)
	PVEConfErr string
}

func collectPVEConfigIssues(clustered bool) []models.PVEConfigIssue {
	in := pveConfigInputs{Clustered: clustered}
	if b, err := readFile("/etc/hostname"); err == nil {
		in.Hostname = strings.TrimSpace(string(b))
	}
	if b, err := readFile("/etc/hosts"); err == nil {
		in.HostsFile = string(b)
	}
	if clustered {
		b, err := readFile("/etc/pve/corosync.conf")
		if err != nil {
			in.PVEConfErr = err.Error()
		} else {
			in.PVEConf = string(b)
		}
		if b, err := readFile("/etc/corosync/corosync.conf"); err == nil {
			in.LocalConf = string(b)
		}
	} else if _, err := readFile("/etc/pve/.version"); err != nil {
		in.PVEConfErr = err.Error()
	}
	return pveConfigIssues(in)
}

// pveConfigIssues turns the file contents into findings. Pure, so it is testable
// from fixtures.
func pveConfigIssues(in pveConfigInputs) []models.PVEConfigIssue {
	var out []models.PVEConfigIssue
	if strings.Contains(in.PVEConfErr, "not connected") {
		out = append(out, models.PVEConfigIssue{Level: "CRIT",
			Msg: "the cluster filesystem /etc/pve is not mounted (\"Transport endpoint is not connected\") — pmxcfs died; guest configs and the web login are unavailable",
			Fix: "to fix: systemctl restart pve-cluster   (if it fails: journalctl -u pve-cluster -b; a stale mount may need umount -l /etc/pve first)"})
	}
	if ip, bad := pveHostnameOnLoopback(in.Hostname, in.HostsFile); bad {
		out = append(out, models.PVEConfigIssue{Level: "WARN",
			Msg: "this node's hostname \"" + in.Hostname + "\" resolves to " + ip + " in /etc/hosts — Proxmox needs its real IP; joining a cluster and migrations fail",
			Fix: "to fix: in /etc/hosts replace the loopback line with:  <node-ip> <fqdn> " + in.Hostname})
	}
	out = append(out, pveCorosyncConfIssues(in.PVEConf, in.LocalConf)...)
	return out
}

// pveCorosyncConfIssues checks the cluster-wide corosync.conf and compares it with
// this node's local copy. Empty conf (unreadable) yields nothing.
func pveCorosyncConfIssues(conf, local string) []models.PVEConfigIssue {
	if conf == "" {
		return nil
	}
	var out []models.PVEConfigIssue
	if !reQDevice.MatchString(conf) && parseConfiguredVotes(conf) == 2 {
		out = append(out, models.PVEConfigIssue{Level: "WARN",
			Msg: "two-node cluster without a QDevice — losing either node costs quorum (and HA cannot fail over)",
			Fix: "to fix: add a third vote: pvecm qdevice setup <external-ip>   (needs corosync-qnetd on an outside host)"})
	}
	var names []string
	for _, m := range reRingAddrVal.FindAllStringSubmatch(conf, -1) {
		if net.ParseIP(m[1]) == nil {
			names = append(names, m[1])
		}
	}
	if len(names) > 0 {
		out = append(out, models.PVEConfigIssue{Level: "INFO",
			Msg: "corosync ring address is a hostname (" + strings.Join(names, ", ") + ") — if DNS or /etc/hosts changes, the cluster link breaks",
			Fix: "to fix: use IP addresses for ringN_addr (Proxmox recommends it)"})
	}
	if a, b := configVersion(conf), configVersion(local); a > 0 && b > 0 && a != b {
		out = append(out, models.PVEConfigIssue{Level: "WARN",
			Msg: "corosync.conf differs: cluster copy is version " + strconv.Itoa(a) + ", this node's /etc/corosync copy is version " + strconv.Itoa(b) + " — a stale config can split the cluster",
			Fix: "to inspect: diff /etc/pve/corosync.conf /etc/corosync/corosync.conf   (pmxcfs normally syncs it; do not hand-edit one node)"})
	}
	return out
}

func configVersion(conf string) int {
	if m := reConfigVersion.FindStringSubmatch(conf); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

// pveHostnameOnLoopback reports a hostname whose only /etc/hosts entries are
// loopback addresses (the Debian 127.0.1.1 default Proxmox cannot use).
func pveHostnameOnLoopback(host, hosts string) (ip string, bad bool) {
	if host == "" || hosts == "" {
		return "", false
	}
	short := strings.SplitN(host, ".", 2)[0]
	for _, line := range strings.Split(hosts, "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		for _, name := range f[1:] {
			if name != host && name != short {
				continue
			}
			if addr := net.ParseIP(f[0]); addr != nil && !addr.IsLoopback() {
				return "", false // a real address exists
			}
			ip, bad = f[0], true
		}
	}
	return ip, bad
}
