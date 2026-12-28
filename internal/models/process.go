package models

type ProcessState struct {
	PID        int     `json:"pid"`
	PPID       int     `json:"ppid"`
	Name       string  `json:"name"`
	ParentName string  `json:"parent_name,omitempty"`
	State      string  `json:"state"`
	CPU        float64 `json:"cpu"`
	MemMB      float64 `json:"mem_mb"`
	WChan      string  `json:"wchan,omitempty"`
	// Cgroup is the cgroup v2 path of a hung (D-state) process, so a stall can
	// be traced to the container or service it happens in. Untrusted text.
	Cgroup string `json:"cgroup,omitempty"`
}

type ProcessInfo struct {
	Total int `json:"total"` // all processes in the listing (every state, not only running ones)
	// Runnable is how many processes were in state R (running or waiting for a
	// CPU) when the scan read them, dsd itself not counted. nil when it was not
	// measured: a scan cut short by its timeout, or a report saved before this
	// field existed.
	Runnable     *int           `json:"runnable,omitempty"`
	ZombieCount  int            `json:"zombie_count"`
	HungCount    int            `json:"hung_count"`
	ZombieProcs  []ProcessState `json:"zombie_procs"`
	HungProcs    []ProcessState `json:"hung_procs"`
	Status       string         `json:"status"`
	StatusReason string         `json:"status_reason"`
	// ListRestricted is true when the /proc listing hides other users' processes
	// (hidepid=1/2, systemd ProtectProc=invisible): PID 1 is absent from it, so
	// Total/ZombieCount/HungCount cover only what this UID could see, not the host.
	ListRestricted bool `json:"list_restricted,omitempty"`
	// ListUnreadable is true when the process table could not be listed at all
	// (macOS `ps` failed), so zero counts mean "not measured", not "none".
	ListUnreadable bool `json:"list_unreadable,omitempty"`
	// Largest is the process holding the most anonymous (private) memory among
	// those whose resident size reached LargestProcessMinBytes. Nil when no
	// process did, when RssAnon could not be read, when the scan was cut short,
	// on macOS, and in reports that predate it.
	Largest *LargestProcess `json:"largest,omitempty"`
	// Tracked is the few processes with the most resident memory, kept in the
	// saved snapshot so the next `dsd health` can tell whether one of them grew.
	// Names only, never command lines. Nil when the boot id, uptime or MemTotal
	// could not be read, when the list is restricted or the scan was cut short,
	// on macOS, and in reports that predate it.
	Tracked *ProcessSnapshot `json:"tracked,omitempty"`
}

// ProcessSnapshot says which boot, and at what moment (seconds since boot), the
// tracked processes were measured. A process is the same one in two snapshots
// only when the boot id, the pid and the start time all match.
type ProcessSnapshot struct {
	BootID        string           `json:"boot_id"`
	UptimeSec     int64            `json:"uptime_s"`
	MemTotalBytes uint64           `json:"mem_total_bytes"`
	Procs         []TrackedProcess `json:"procs"`
}

// TrackedProcess is one tracked process. StartSec is field 22 of the stat file
// in whole seconds after boot. RssAnonBytes is 0 when the kernel does not
// report RssAnon.
type TrackedProcess struct {
	PID          int    `json:"pid"`
	Name         string `json:"name"`
	StartSec     int64  `json:"start_s"`
	RSSBytes     uint64 `json:"rss_bytes"`
	RssAnonBytes uint64 `json:"rss_anon_bytes,omitempty"`
}

// LargestProcessMinBytes is the resident size from which the process scan reads
// a process's RssAnon (see ProcessInfo.Largest), and the anonymous size from
// which `dsd health` reports it: 32 GiB.
const LargestProcessMinBytes = 32 << 30

// LargestProcess is one process and its anonymous memory (RssAnon: heap, stack,
// private mappings; not file cache or shared memory), with the host's
// MemTotal so a reader can compute the share.
type LargestProcess struct {
	PID           int    `json:"pid"`
	Name          string `json:"name"`
	RssAnonBytes  uint64 `json:"rss_anon_bytes"`
	MemTotalBytes uint64 `json:"mem_total_bytes"`
}
