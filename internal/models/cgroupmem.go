package models

// CgroupMemoryInfo reports the memory state of the host's memory-limited
// workload cgroups: LXC containers, VM scopes, systemd services with
// MemoryMax/MemoryHigh, Docker/Podman containers. The host's own memory can be
// healthy while one of these sits at its limit with nothing left to reclaim, so
// the kernel keeps dropping and re-reading the pages of its running programs
// (no OOM kill, nothing logged). Linux cgroup v2 only; Available is false
// elsewhere and when no memory-limited group was found.
type CgroupMemoryInfo struct {
	Available bool `json:"available"`
	// SampleSec is the interval the refault rates were measured over.
	SampleSec float64 `json:"sample_sec,omitempty"`
	// Groups holds the memory-limited groups at or above 80% of their limit,
	// fullest first, capped (Truncated says the cap or the walk bound cut it).
	Groups    []CgroupMemGroup `json:"groups,omitempty"`
	Truncated bool             `json:"truncated,omitempty"`

	// Context is filled by analysis from the other collectors of the same run
	// (hung processes, PVE guest names); it is never collected or serialized.
	Context CgroupMemContext `json:"-"`
}

// CgroupMemGroup is one memory-limited cgroup. Byte counts are from
// memory.current/max/high, memory.stat and memory.swap.*; the Known flags say
// whether the file was readable, so a zero never reads as "measured, none".
type CgroupMemGroup struct {
	Path string `json:"path"`         // relative to /sys/fs/cgroup, e.g. "lxc/123"
	Kind string `json:"kind"`         // lxc | vm | service | docker | podman | other
	ID   string `json:"id,omitempty"` // VMID, unit name, short container id

	LimitBytes   int64 `json:"limit_bytes"`          // effective limit: the lower of memory.max and memory.high
	HighBytes    int64 `json:"high_bytes,omitempty"` // memory.high when set
	CurrentBytes int64 `json:"current_bytes"`

	StatKnown bool  `json:"stat_known"`
	AnonBytes int64 `json:"anon_bytes,omitempty"`
	FileBytes int64 `json:"file_bytes,omitempty"` // page cache: reclaimable, refills any limit

	SwapKnown        bool  `json:"swap_known"`
	SwapMaxBytes     int64 `json:"swap_max_bytes"` // -1 = unlimited
	SwapCurrentBytes int64 `json:"swap_current_bytes,omitempty"`

	PressureKnown bool    `json:"pressure_known"`
	MemFullAvg10  float64 `json:"mem_full_avg10,omitempty"`
	MemFullAvg60  float64 `json:"mem_full_avg60,omitempty"`
	IOFullAvg60   float64 `json:"io_full_avg60,omitempty"`

	// RefaultBytesPerSec is the workingset refault rate (pages dropped and read
	// back) over SampleSec; RefaultsTotal is the lifetime counter, context only.
	RefaultRateKnown   bool    `json:"refault_rate_known"`
	RefaultBytesPerSec float64 `json:"refault_bytes_per_sec,omitempty"`
	RefaultsTotal      uint64  `json:"refaults_total,omitempty"`

	OOMKills int64 `json:"oom_kills,omitempty"` // memory.events oom_kill, lifetime
}

// CgroupMemContext carries what analysis joins onto CgroupMemoryInfo from the
// rest of the run.
type CgroupMemContext struct {
	HungTotal   int               // hung (D-state) processes on the host
	HungCgroups []string          // the cgroup path of each hung process ("" = unknown)
	GuestNames  map[string]string // PVE VMID → guest name
}
