package models

// PVESubscription holds Proxmox VE subscription status.
type PVESubscription struct {
	Status  string `json:"status"`  // "active", "expired", "notfound", "unknown"
	Level   string `json:"level"`   // "c", "b", "a", "p" (community→premium)
	Product string `json:"product"` // e.g. "Proxmox VE Standard Subscription"
}

// PVEStorage represents a single Proxmox storage backend.
type PVEStorage struct {
	Name    string  `json:"name"` // e.g. "local", "local-lvm", "ceph"
	Type    string  `json:"type"` // "dir", "lvm", "zfspool", "rbd", "nfs"
	UsedPct float64 `json:"used_pct"`
	UsedGB  float64 `json:"used_gb"`
	TotalGB float64 `json:"total_gb"`
	Active  bool    `json:"active"`
	// Enabled reflects the storage.cfg `disable` flag (inverted) — false means
	// the storage was intentionally disabled by the admin, distinct from an
	// enabled storage that failed to activate.
	Enabled bool `json:"enabled"`
}

// PVEBackupTask represents a recent backup task result.
type PVEBackupTask struct {
	VMID    int    `json:"vmid"`
	Status  string `json:"status"`   // "OK", "WARNING", "ERROR"
	EndTime int64  `json:"end_time"` // unix timestamp
}

// PVENode represents a node in the Proxmox cluster.
type PVENode struct {
	Name    string `json:"name"`
	Online  bool   `json:"online"`
	Version string `json:"version"` // PVE version string
	// ClockSkewSec is the node's clock minus this node's clock, in seconds,
	// from pvesh /nodes/<n>/time (0 = in step or not measured).
	ClockSkewSec int64 `json:"clock_skew_sec,omitempty"`
}

// PVEGuest represents a VM or LXC container.
type PVEGuest struct {
	VMID       int     `json:"vmid"`
	Name       string  `json:"name"`
	Type       string  `json:"type"`   // "qemu" or "lxc"
	Status     string  `json:"status"` // "running", "stopped", "paused"
	OnBoot     bool    `json:"onboot"`
	CPUs       int     `json:"cpus,omitempty"`
	MaxMemGB   float64 `json:"max_mem_gb,omitempty"`
	IsTemplate bool    `json:"is_template,omitempty"` // template=1 — excluded from backup audit
	Lock       string  `json:"lock,omitempty"`        // config lock ("backup", "migrate", "snapshot", ...); stale after a crashed task

	// Snapshots (excluding the "current" pseudo-entry). OldestSnapshotDays is 0
	// when SnapshotCount is 0.
	SnapshotCount      int `json:"snapshot_count,omitempty"`
	OldestSnapshotDays int `json:"oldest_snapshot_days,omitempty"`
}

// PVEHAIssue is an HA-managed resource (or manager entry) in an error, fence or
// freeze state, from /cluster/ha/status/current (the data behind `ha-manager status`).
type PVEHAIssue struct {
	ID    string `json:"id"`    // e.g. "service:vm:100"
	Type  string `json:"type"`  // "service", "lrm", "master", ...
	State string `json:"state"` // raw state/status text
	Level string `json:"level"` // "CRIT" (error/fence) or "WARN" (freeze)
}

// PVEConfigIssue is a cluster/node configuration problem found by reading
// files (corosync.conf, /etc/hosts, the /etc/pve mount): nothing is probed live.
type PVEConfigIssue struct {
	Level string `json:"level"` // "CRIT", "WARN" or "INFO"
	Msg   string `json:"msg"`
	Fix   string `json:"fix,omitempty"`
}

// PVEBackupStatus is the per-VM/CT backup audit result.
type PVEBackupStatus struct {
	VMID           int    `json:"vmid"`
	Name           string `json:"name,omitempty"`
	LastBackupDays int    `json:"last_backup_days"`      // -1 = never backed up
	IsTemplate     bool   `json:"is_template,omitempty"` // templates are skipped, kept for completeness
}

// PVEBridge represents a Proxmox network bridge.
type PVEBridge struct {
	Name       string `json:"name"`            // e.g. "vmbr0"
	Active     bool   `json:"active"`          // UP/DOWN
	HasUplink  bool   `json:"has_uplink"`      // a physical NIC is attached
	Ports      string `json:"ports,omitempty"` // bridge_ports field
	STPEnabled bool   `json:"stp_enabled"`     // spanning-tree on (causes ~30s VM boot delay)
}

// PVETaskError represents a recent failed task.
type PVETaskError struct {
	Type    string `json:"type"` // "vzdump", "qmigrate", "vzsnapshot"...
	VMID    string `json:"vmid,omitempty"`
	StartAt string `json:"start_at,omitempty"` // HH:MM
	Msg     string `json:"msg,omitempty"`
}

// PVEPerf holds pveperf benchmark results.
type PVEPerf struct {
	Available      bool    `json:"available"` // pveperf binary found
	Path           string  `json:"path"`      // tested path
	CPUBogomips    float64 `json:"cpu_bogomips,omitempty"`
	RegexPerSec    float64 `json:"regex_per_sec,omitempty"`
	BufferedReadMB float64 `json:"buffered_read_mb,omitempty"`
	AvgSeekMs      float64 `json:"avg_seek_ms,omitempty"`
	FsyncsPerSec   float64 `json:"fsyncs_per_sec,omitempty"`
	DNSExtMs       float64 `json:"dns_ext_ms,omitempty"`
	DNSIntMs       float64 `json:"dns_int_ms,omitempty"`
}

// PVEInfo holds all Proxmox VE health data.
type PVEInfo struct {
	// Cluster
	ClusterName  string    `json:"cluster_name,omitempty"`
	QuorumOK     bool      `json:"quorum_ok"`
	Nodes        []PVENode `json:"nodes,omitempty"`
	HAFencingOK  bool      `json:"ha_fencing_ok"`
	HAFencingMsg string    `json:"ha_fencing_msg,omitempty"`
	// HAIssues lists HA resources in error/fence/freeze state not already
	// covered by HAFencingOK.
	HAIssues []PVEHAIssue `json:"ha_issues,omitempty"`
	// ConfigIssues: cluster filesystem, hostname resolution, corosync.conf checks.
	ConfigIssues []PVEConfigIssue `json:"config_issues,omitempty"`

	// Corosync detail (clustered nodes, read from corosync-quorumtool, the
	// corosync config and the last hour of the corosync journal). Zero = not
	// read or nothing found.
	// StoppedServices lists core Proxmox units that are not running (pveproxy,
	// pvedaemon, pvestatd, pve-cluster, corosync on a clustered node).
	StoppedServices []string `json:"stopped_services,omitempty"`

	ExpectedVotes       int `json:"expected_votes,omitempty"`   // votequorum "Expected votes" (lowered by `pvecm expected`)
	ConfiguredVotes     int `json:"configured_votes,omitempty"` // sum of quorum_votes in corosync.conf
	TotalVotes          int `json:"total_votes,omitempty"`
	CorosyncLinks       int `json:"corosync_links,omitempty"`        // distinct ringN_addr links configured
	CorosyncLinkDowns   int `json:"corosync_link_downs,omitempty"`   // "link: host: N link: M is down" in the last hour
	CorosyncTokenLosses int `json:"corosync_token_losses,omitempty"` // "Token has not been received" / "A processor failed" in the last hour
	CorosyncRetransmits int `json:"corosync_retransmits,omitempty"`  // "Retransmit List" lines in the last hour

	// This node
	PVEVersion    string  `json:"pve_version,omitempty"`    // pve-manager version, e.g. "8.2.2"
	KernelVersion string  `json:"kernel_version,omitempty"` // e.g. "6.8.4-3-pve"
	CPUPct        float64 `json:"cpu_pct"`                  // aggregate CPU usage %
	UptimeSec     int64   `json:"uptime_sec"`               // node uptime in seconds

	Subscription   PVESubscription   `json:"subscription"`
	Storages       []PVEStorage      `json:"storages,omitempty"`
	RecentBackups  []PVEBackupTask   `json:"recent_backups,omitempty"`
	BackupAgeDays  int               `json:"backup_age_days"`           // days since last successful backup (-1 = never)
	BackupStatuses []PVEBackupStatus `json:"backup_statuses,omitempty"` // per-VM/CT backup audit
	// BackupJobs counts the scheduled vzdump jobs in the cluster config; it is only
	// meaningful when BackupJobsKnown (the config was readable). With no job at all,
	// "no backup yet" is an unconfigured node (WARN), not a broken schedule (CRIT).
	BackupJobs      int  `json:"backup_jobs,omitempty"`
	BackupJobsKnown bool `json:"backup_jobs_known,omitempty"`

	// Network bridges
	Bridges []PVEBridge `json:"bridges,omitempty"`

	// Guests
	Guests       []PVEGuest `json:"guests,omitempty"`
	RunningCount int        `json:"running_count"`
	StoppedCount int        `json:"stopped_count"`
	PausedCount  int        `json:"paused_count"`

	// Resource overcommit
	TotalVCPUs    int     `json:"total_vcpus"`
	PhysicalCores int     `json:"physical_cores"`
	TotalMemGB    float64 `json:"total_mem_gb"` // sum of maxmem for running guests
	HostMemGB     float64 `json:"host_mem_gb"`  // physical RAM

	// Task errors (last 24h)
	TaskErrors []PVETaskError `json:"task_errors,omitempty"`

	// Performance (deep only)
	Perf *PVEPerf `json:"perf,omitempty"`

	// Meta
	IsPVE     bool `json:"is_pve"`     // false = not a Proxmox host
	NeedsRoot bool `json:"needs_root"` // some checks require root
	// APIReachable is true when the canonical `pvesh get /cluster/status` probe
	// succeeded and parsed (set only on the root path). When pvedaemon exists but
	// pvesh fails — pmxcfs/pve-cluster down, API unreachable — every collection
	// returns empty and the node would otherwise read as a clean "healthy" with
	// quorum implicitly OK. False here means "health NOT verified", not healthy.
	APIReachable bool `json:"api_reachable"`

	// Per-aspect "was this actually verified?" flags. Each pvesh sub-query can fail
	// INDEPENDENTLY of the canonical /cluster/status probe (APIReachable) — a storage
	// list that times out, a tasks call that errors, a garbled HA response — and a
	// nil/empty result then reads as a clean healthy verdict. False here means "this
	// aspect's health was NOT verified", so the analysis layer emits an explicit INFO
	// instead of a silent OK (the PVE false-OK class — FALSE_OK_SWEEP #5–#8).
	StoragesVerified bool `json:"storages_verified"`
	TasksVerified    bool `json:"tasks_verified"`
	BackupVerified   bool `json:"backup_verified"`
	HAVerified       bool `json:"ha_verified"`
	// SnapshotsVerified is false when at least one guest's snapshot list could
	// not be read (so a 0 SnapshotCount there means "not measured").
	SnapshotsVerified bool `json:"snapshots_verified"`
	// GuestsVerified/BridgesVerified: internal-models-11-02/11-03. Guests and
	// Bridges have no verified flag either, and Guests in particular feeds the
	// backup-audit CRIT (BackupStatuses is built per-guest) — an enumeration
	// failure here silently drops guests from that audit exactly like an
	// unverified storage/task/HA query silently drops those.
	GuestsVerified  bool `json:"guests_verified"`
	BridgesVerified bool `json:"bridges_verified"`
}
