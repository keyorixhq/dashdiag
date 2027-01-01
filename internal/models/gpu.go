package models

// GPUProcess holds info about a process using the GPU.
type GPUProcess struct {
	PID      int    `json:"pid"`
	Name     string `json:"name"`
	MemUseMB int    `json:"mem_use_mb"`
}

// GPUDevice holds health data for a single GPU.
type GPUDevice struct {
	Index  int    `json:"index"`
	Name   string `json:"name"`
	Vendor string `json:"vendor,omitempty"` // "nvidia", "amd", "intel"
	// PCIAddr is the card's PCI address in sysfs form ("0000:83:00.0"); empty
	// when it was not read (older bundles, nvidia-smi without pci.bus_id).
	// Index stays what it was: nvidia-smi's index, or the DRM card number.
	PCIAddr    string       `json:"pci_addr,omitempty"`
	TempC      int          `json:"temp_c,omitempty"` // edge °C; omitted when not measured (no edge sensor, e.g. AMD Instinct)
	UtilPct    int          `json:"util_pct"`
	MemUsedMB  int          `json:"mem_used_mb"`
	MemTotalMB int          `json:"mem_total_mb"`
	MemUsedPct float64      `json:"mem_used_pct"`
	PowerDrawW float64      `json:"power_draw_w"`
	Processes  []GPUProcess `json:"processes,omitempty"`

	// Unreadable is set when nvidia-smi listed the GPU but reported "[N/A]"/"ERR!"
	// for its core metrics (temperature AND total memory) — the signature of a GPU
	// that has fallen off the bus / faulted. Without this flag those fields coerce
	// to 0 and the device reads as a perfectly healthy 0°C/0% GPU (a false-OK).
	Unreadable bool `json:"unreadable,omitempty"`

	// ECCCurrent / ECCPending are nvidia-smi's ecc.mode.current / ecc.mode.pending
	// ("Enabled"/"Disabled"). Empty when the GPU has no ECC or the query was not
	// answered. A differing pair means a mode change is queued and only takes effect
	// after a GPU reset or reboot, so the running state is not the configured one.
	ECCCurrent string `json:"ecc_current,omitempty"`
	ECCPending string `json:"ecc_pending,omitempty"`

	// Clock speeds
	ClockMHz    int `json:"clock_mhz,omitempty"`     // current GPU core clock
	ClockMaxMHz int `json:"clock_max_mhz,omitempty"` // max available clock

	// Power / TDP (more precise than PowerDrawW — that stays for NVIDIA compat).
	// For AMD, PowerDrawW is also set to TDPCurrentW so existing heuristics work.
	TDPLimitW   float64 `json:"tdp_limit_w,omitempty"`   // configured TDP cap
	TDPMaxW     float64 `json:"tdp_max_w,omitempty"`     // hardware max
	TDPCurrentW float64 `json:"tdp_current_w,omitempty"` // current draw (AMD power1_input)
	// AtPowerLimit is set when the draw is at least 95% of the cap.
	// Throttling is the verdict: at the limit, except at a cap that is the
	// hardware maximum with every temperature normal (PowerCapNormal), where
	// the card runs at full speed and nothing holds it back.
	AtPowerLimit bool `json:"at_power_limit,omitempty"`
	Throttling   bool `json:"throttling,omitempty"`

	// VRAM in GB (complement to MemUsedMB/MemTotalMB — GB is cleaner for display)
	VRAMUsedGB  float64 `json:"vram_used_gb,omitempty"`
	VRAMTotalGB float64 `json:"vram_total_gb,omitempty"`
	VRAMUsedPct float64 `json:"vram_used_pct,omitempty"`
	IsAPU       bool    `json:"is_apu,omitempty"` // shared system RAM (Steam Deck)

	// Thermal extras
	TempJunctionC int `json:"temp_junction_c,omitempty"` // hotspot / die temp
	TempMemC      int `json:"temp_mem_c,omitempty"`      // GDDR temp

	// Memory bus utilization
	MemBusyPct int `json:"mem_busy_pct,omitempty"`

	// Driver / Mesa
	MesaVersion string `json:"mesa_version,omitempty"` // e.g. "24.3.1"
	DRMDriver   string `json:"drm_driver,omitempty"`   // "amdgpu", "i915", "nouveau"

	// Deep-only
	PowerDPMLevel string `json:"power_dpm_level,omitempty"` // "auto", "low", "high"

	// RAS is the amdgpu RAS error counters (device/ras/). nil when nothing was
	// read: no ras directory, unreadable files, or not an AMD card. A non-nil
	// RAS with zero counts means the counters were read and are zero.
	RAS *GPURAS `json:"ras,omitempty"`

	// Holders lists the processes holding this card's VRAM, read only when
	// VRAM use is at or above GPUVRAMWarnPct (AMD: /sys/class/kfd, NVIDIA:
	// nvidia-smi --query-compute-apps). HoldersStatus says how far the list
	// can be trusted: "complete", "partial" (some sizes or processes unknown)
	// or "unreadable" (HoldersReason says why). Empty when not looked at,
	// including a replayed bundle recorded before this was read.
	Holders       []GPUMemHolder `json:"holders,omitempty"`
	HoldersStatus string         `json:"holders_status,omitempty"`
	HoldersReason string         `json:"holders_reason,omitempty"`
}

// GPUMemHolder is one process holding VRAM on a card. Name is the process
// comm, sanitized and capped; the command line is never kept. Server is the
// recognised inference server ("vLLM", "Ollama", ...) or empty. Bytes is nil
// when the driver did not report the size ([N/A]).
type GPUMemHolder struct {
	PID    int     `json:"pid"`
	Name   string  `json:"name"`
	Server string  `json:"server,omitempty"`
	Bytes  *uint64 `json:"bytes,omitempty"`
}

// Holder list states (GPUDevice.HoldersStatus).
const (
	GPUHoldersComplete   = "complete"
	GPUHoldersPartial    = "partial"
	GPUHoldersUnreadable = "unreadable"
)

// GPURAS holds the amdgpu RAS counters read from sysfs.
type GPURAS struct {
	// Blocks has one entry per parsed device/ras/<block>_err_count file.
	Blocks []GPURASBlock `json:"blocks,omitempty"`
	// BadPages is the number of retired VRAM pages listed in
	// gpu_vram_bad_pages; nil when that file was not read or not parsed.
	BadPages *int `json:"bad_pages,omitempty"`
	// Unparsed names the RAS files that were read but not in the kernel's
	// format (including "Query currently inaccessible").
	Unparsed []string `json:"unparsed,omitempty"`
}

// GPURASBlock is one <block>_err_count file: uncorrectable (UE), correctable
// (CE) and, for the UMC block on newer kernels, deferred (DE) error counts,
// cumulative since the driver loaded.
type GPURASBlock struct {
	Block string  `json:"block"`
	UE    uint64  `json:"ue"`
	CE    uint64  `json:"ce"`
	DE    *uint64 `json:"de,omitempty"`
}

// GPUDetected is a GPU found in sysfs but with no driver loaded.
type GPUDetected struct {
	Name    string `json:"name"`
	Vendor  string `json:"vendor"` // "nvidia", "amd", "intel"
	PCIAddr string `json:"pci_addr,omitempty"`
}

// GPUInfo holds data for all GPUs on the system.
type GPUInfo struct {
	Devices  []GPUDevice   `json:"devices"`
	NoDriver []GPUDetected `json:"no_driver,omitempty"` // GPUs found but driver not loaded
	// Missing lists GPUs bound to their vendor driver (nvidia, amdgpu) that the
	// driver does not serve: nvidia-smi does not list the card, or amdgpu made
	// no DRM device for it. Unusable and unmonitored.
	Missing       []GPUDetected `json:"missing,omitempty"`
	DriverVersion string        `json:"driver_version,omitempty"`
	Status        string        `json:"status,omitempty"`
	StatusReason  string        `json:"status_reason,omitempty"`
	// SMIUnparsed is set when nvidia-smi listed some GPUs but also printed
	// output dsd could not read (a line not in the query format, or a non-zero
	// exit): the first such line, sanitized and capped. The GPUs it stands
	// for are not verified. SMIUnparsedLines counts the unreadable lines.
	SMIUnparsed      string `json:"smi_unparsed,omitempty"`
	SMIUnparsedLines int    `json:"smi_unparsed_lines,omitempty"`
}
