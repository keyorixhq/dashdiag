package models

// HardwareDrive holds SMART health for a single drive (NVMe or SATA/SAS).
type HardwareDrive struct {
	Device string `json:"device"`
	Model  string `json:"model"`
	Type   string `json:"type"`
	// SmartRead is true only when smartctl actually reported a SMART verdict
	// (smart_status present). False = detected but unread (controller/USB bridge
	// /virtual disk) — must not fire a "drive may fail imminently" CRIT.
	SmartRead           bool  `json:"smart_read"`
	SmartOK             bool  `json:"smart_ok"`
	TempC               int   `json:"temp_c"`
	PowerOnH            int64 `json:"power_on_h"`
	WearPct             int   `json:"wear_pct"`
	MediaErrors         int64 `json:"media_errors"`
	UnsafeShutdowns     int64 `json:"unsafe_shutdowns"`
	ReallocatedSectors  int   `json:"reallocated_sectors"`
	PendingSectors      int   `json:"pending_sectors"`
	UncorrectableErrors int   `json:"uncorrectable_errors"`
	// BadSectorsRead is true only when smartctl's ATA SMART attribute table
	// (ata_smart_attributes) was actually present and parsed — the source of
	// ReallocatedSectors/PendingSectors/UncorrectableErrors above. False on a
	// real SAS/SCSI drive (grown-defect-list data lives in different log pages
	// this collector doesn't parse) or degraded smartctl output: the three
	// counters above stay zero in that case, but that means UNMEASURED, not
	// clean — callers must not render "Bad sectors: OK" when this is false.
	BadSectorsRead    bool   `json:"bad_sectors_read"`
	SmartctlAvailable bool   `json:"smartctl_available"`
	Error             string `json:"error,omitempty"`
	// ZeroDevicesReported is true on the synthetic Device:"(scan)" sentinel
	// entry when `smartctl --scan-open` exited cleanly and produced valid
	// JSON, but its devices array was empty. internal-collectors-14-02:
	// distinct from "smartctl not installed" (SmartctlAvailable false) and
	// from unparseable scan JSON (Error set, no magic here) — this is a
	// SUCCESSFUL scan that affirmatively reported zero devices. That is the
	// expected reading on a genuinely diskless host (e.g. a cloud VM with no
	// local SMART-capable drives), but --scan-open can also silently report
	// zero devices when it fails to OPEN any of them (a permissions
	// problem) — smartctl gives no further signal in that case (clean exit,
	// valid empty JSON), so the two are indistinguishable with the data
	// available here. Disclosed as a lower-confidence "zero devices
	// reported" signal rather than trusted as "genuinely diskless verified".
	ZeroDevicesReported bool `json:"zero_devices_reported,omitempty"`
}

// HardwareThermal holds a single hwmon temperature reading.
type HardwareThermal struct {
	Sensor string `json:"sensor"`
	Label  string `json:"label"`
	TempC  int    `json:"temp_c"`
	// Device names the device a drive sensor belongs to (e.g. "nvme0"), taken
	// from the hwmon "device" link. Empty for CPU sensors or when unreadable.
	Device string `json:"device,omitempty"`
}

// IsDriveSensor reports whether the sensor measures a storage device rather
// than a CPU package/core (NVMe "Composite", SATA drivetemp).
func (t HardwareThermal) IsDriveSensor() bool {
	return t.Sensor == "nvme" || t.Sensor == "drivetemp"
}

// MemorySlot holds info about a single RAM slot from dmidecode.
type MemorySlot struct {
	Locator string  `json:"locator"`
	SizeGB  float64 `json:"size_gb"`
	Type    string  `json:"type"`
	SpeedMT int     `json:"speed_mt"` // MT/s
}

// HardwareMemory holds EDAC error counts and RAM slot info.
type HardwareMemory struct {
	EDACAvailable     bool         `json:"edac_available"`
	UncorrectedErrors int64        `json:"uncorrected_errors"`
	CorrectedErrors   int64        `json:"corrected_errors"`
	TotalGB           float64      `json:"total_gb"`
	Slots             []MemorySlot `json:"slots,omitempty"`
	// EDACCountersUnreadable is true when EDACAvailable but at least one
	// controller's ce_count/ue_count could not be read/parsed — Corrected/
	// UncorrectedErrors are then an incomplete sum, not proof of zero errors.
	EDACCountersUnreadable bool `json:"edac_counters_unreadable,omitempty"`
}

// HardwareCPU holds CPU info from /proc/cpuinfo and cpufreq sysfs.
type HardwareCPU struct {
	Model      string  `json:"model"`
	Cores      int     `json:"cores"`
	Threads    int     `json:"threads"`
	FreqMHz    float64 `json:"freq_mhz"`     // current frequency
	MaxFreqMHz float64 `json:"max_freq_mhz"` // max boost frequency
	LoadPct    float64 `json:"load_pct"`     // 1-min load avg as % of CPU capacity
}

// HardwareNIC holds network interface hardware info.
type HardwareNIC struct {
	Name      string `json:"name"`
	MAC       string `json:"mac"`
	SpeedMbps int    `json:"speed_mbps"`
	State     string `json:"state"`
	RxErrors  int64  `json:"rx_errors"`
	TxErrors  int64  `json:"tx_errors"`
	Driver    string `json:"driver,omitempty"`
}

// HardwareSystem holds system identity from DMI/sysfs.
type HardwareSystem struct {
	Vendor string `json:"vendor"`
	Model  string `json:"model"`
	Board  string `json:"board,omitempty"`
}

// HardwareInfo is the top-level model returned by HardwareCollector.
type HardwareInfo struct {
	System   HardwareSystem    `json:"system"`
	CPU      HardwareCPU       `json:"cpu"`
	Drives   []HardwareDrive   `json:"drives"`
	Thermals []HardwareThermal `json:"thermals,omitempty"`
	Memory   HardwareMemory    `json:"memory"`
	NICs     []HardwareNIC     `json:"nics,omitempty"`
}
