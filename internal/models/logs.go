package models

// CrashFile is a crash dump or core file found on disk.
type CrashFile struct {
	Path    string  `json:"path"`
	SizeMB  float64 `json:"size_mb"`
	AgeDays int     `json:"age_days"`
}

// TopError is a single ranked error entry with its source and age.
// AgeMin is -1 when the timestamp could not be parsed.
type TopError struct {
	Message string `json:"message"`
	Source  string `json:"source"`  // unit or process name (e.g. "kernel", "nginx")
	AgeMin  int    `json:"age_min"` // minutes since the event; -1 if unknown
}

// LogsInfo holds system log health data.
type LogsInfo struct {
	Available     bool     `json:"available"`               // false on non-Linux
	OOMKills      int      `json:"oom_kills"`               // OOM kills in last hour from /dev/kmsg
	OOMProcesses  []string `json:"oom_processes"`           // Names of killed processes
	Segfaults     int      `json:"segfaults"`               // Segfaults in last hour from /dev/kmsg
	SegfaultProcs []string `json:"segfault_procs"`          // Names of faulting processes
	SoftLockups   int      `json:"soft_lockups"`            // kernel: BUG: soft lockup events
	HardLockups   int      `json:"hard_lockups"`            // NMI watchdog: BUG: hard lockup events
	KernelPanics  int      `json:"kernel_panics"`           // Kernel panic events from pstore or kmsg
	NVMeTimeouts  int      `json:"nvme_timeouts,omitempty"` // NVMe I/O timeout events from kmsg
	NVMeResets    int      `json:"nvme_resets,omitempty"`   // NVMe controller reset/down events from kmsg
	Virtualized   bool     `json:"virtualized,omitempty"`   // VM/cloud guest — NVMe is virtual storage, so timeouts are hypervisor/cloud events, not a failing physical drive
	JournalSizeGB float64  `json:"journal_size_gb"`
	CrashLoops    []string `json:"crash_loops"`
	NeedsRoot     bool     `json:"needs_root,omitempty"`
	// KmsgUnreadable is true when /dev/kmsg could not be opened THIS run —
	// derived from the actual open error, not from os.Getuid(). NeedsRoot is
	// a euid proxy: it fires on every non-root run whether or not the read
	// would have succeeded, and (the gap this closes) stays false on a ROOT
	// run where something other than plain uid blocks the read — a
	// seccomp/LSM policy inside a container, for instance. Without this,
	// that root-but-still-blocked case reports OOMKills/Segfaults at their
	// zero value with no caveat at all, identical to a genuinely quiet host.
	KmsgUnreadable bool `json:"kmsg_unreadable,omitempty"`
	// The four sentinels below are KmsgUnreadable's siblings for the remaining
	// sub-paths (DD-COLLECTOR-GAPS-1 High #5). Each is true when that read FAILED
	// (not when it found nothing), so its zero value — no crash loops, no crash
	// files, a 0 GB journal, no corruption — is never read as a clean result.
	// CrashLoopsUnverified: `systemctl list-units --failed`/`show` errored on a
	// systemd host, so CrashLoops is not evidence that nothing is looping.
	CrashLoopsUnverified bool `json:"crash_loops_unverified,omitempty"`
	// CrashFilesUnreadable: /var/crash, /var/lib/systemd/coredump or pstore exists
	// but could not be listed (permission denied), so CrashFiles may be incomplete.
	CrashFilesUnreadable bool `json:"crash_files_unreadable,omitempty"`
	// JournalSizeUnreadable: a journal directory could not be listed, so
	// JournalSizeGB (and the unbounded-growth check built on it) undercounts.
	JournalSizeUnreadable bool `json:"journal_size_unreadable,omitempty"`
	// JournalCorruptUnverified: archived journals could not be listed or
	// `journalctl --verify` could not run, so JournalCorrupt=false is unproven.
	JournalCorruptUnverified bool `json:"journal_corrupt_unverified,omitempty"`

	// Journal health
	// JournalCorrupt reflects corruption found in an ARCHIVED (rotated, *.journal~)
	// segment only — the collector deliberately skips active *.journal files because
	// journalctl --verify races with live writers (systemd#35916). A damaged archive
	// is a historical artifact (common after an unclean shutdown), not current
	// log-loss, so this drives a WARN, not a CRIT (§O.3).
	JournalCorrupt        bool    `json:"journal_corrupt,omitempty"`
	JournalVolatile       bool    `json:"journal_volatile,omitempty"`
	JournalRateLimited    bool    `json:"journal_rate_limited,omitempty"`
	JournalNoTextFallback bool    `json:"journal_no_text_fallback,omitempty"`
	JournalUnbounded      bool    `json:"journal_unbounded,omitempty"`
	JournalSyncRisk       bool    `json:"journal_sync_risk,omitempty"`
	LogDiskUsedPct        float64 `json:"log_disk_used_pct,omitempty"`
	LogDiskMount          string  `json:"log_disk_mount,omitempty"`

	// Severity summary (Spec 3 addition)
	ErrorCount   int `json:"error_count"`   // ERR + CRIT + ALERT + EMERG in last hour
	WarningCount int `json:"warning_count"` // WARNING in last hour
	// ErrorScanFailed is true when the `journalctl -p err` severity query errored
	// (timeout, journal inaccessible, non-root without journal access); ErrorCount
	// then stays 0. ErrorCountUnverified is the derived signal the verdict reads: the
	// scan failed AND no /var/log fallback covered it, so a flooded error log would
	// otherwise read as a clean "0 errors".
	ErrorScanFailed      bool `json:"error_scan_failed,omitempty"`
	ErrorCountUnverified bool `json:"error_count_unverified,omitempty"`
	// ErrorScanKind is why the error query failed, as a coverage reason:
	// "unreadable" (a permission failure), "timeout" or "collector_error".
	// Empty means unspecified and is treated as a permission failure.
	ErrorScanKind string     `json:"error_scan_kind,omitempty"`
	TopErrors     []string   `json:"top_errors,omitempty"`   // deduplicated top error messages (legacy)
	TopCritical   []TopError `json:"top_critical,omitempty"` // structured top errors with source + age

	// Crash files on disk (Spec 3 addition)
	CrashFiles    []CrashFile `json:"crash_files,omitempty"` // core dumps, crash reports
	CoreDumpCount int         `json:"core_dump_count"`       // total coredumps found

	// Log source used for this run
	LogSource string `json:"log_source,omitempty"` // "journald", "journald+syslog", "syslog"

	Status       string `json:"status,omitempty"`
	StatusReason string `json:"status_reason,omitempty"`
}
