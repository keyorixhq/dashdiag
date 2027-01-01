package analysis

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// Round-5 characterization tests: Proxmox VE (cluster/storage/backups), GPU,
// containerd, snapper snapshots, and the niche fabric/topology checks (NUMA,
// VLAN, iSCSI, InfiniBand, nspawn). Pure functions; reuses assertLevel.

func TestCheckPVECluster(t *testing.T) {
	ok := models.PVEInfo{QuorumOK: true, HAFencingOK: true, HAVerified: true} // healthy baseline
	tests := []struct {
		name string
		p    models.PVEInfo
		want string
	}{
		{"healthy is clean", ok, ""},
		{"quorum lost is CRIT", models.PVEInfo{QuorumOK: false, HAFencingOK: true}, "CRIT"},
		{"HA fencing down is CRIT", models.PVEInfo{QuorumOK: true, HAFencingOK: false}, "CRIT"},
		{
			name: "mixed versions is WARN",
			p: models.PVEInfo{QuorumOK: true, HAFencingOK: true, Nodes: []models.PVENode{
				{Name: "a", Online: true, Version: "8.1"}, {Name: "b", Online: true, Version: "8.2"},
			}},
			want: "WARN",
		},
		{
			name: "offline node is CRIT",
			p: models.PVEInfo{QuorumOK: true, HAFencingOK: true, Nodes: []models.PVENode{
				{Name: "a", Online: true, Version: "8.1"}, {Name: "b", Online: false, Version: "8.1"},
			}},
			want: "CRIT",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertLevel(t, checkPVECluster(tt.p), tt.want)
		})
	}
}

func TestCheckPVEStorage(t *testing.T) {
	stor := func(active bool, used float64) models.PVEInfo {
		return models.PVEInfo{StoragesVerified: true, Storages: []models.PVEStorage{{Name: "local", Type: "dir", Active: active, Enabled: true, UsedPct: used, TotalGB: 100}}}
	}
	assertLevel(t, checkPVEStorage(models.PVEInfo{StoragesVerified: true}), "") // verified, no storage
	assertLevel(t, checkPVEStorage(stor(true, 50)), "")
	assertLevel(t, checkPVEStorage(stor(false, 0)), "CRIT") // inactive but enabled — real fault
	assertLevel(t, checkPVEStorage(stor(true, 85)), "WARN") // 80-90
	assertLevel(t, checkPVEStorage(stor(true, 92)), "CRIT") // >=90

	// §O.4 — inactive AND disabled (storage.cfg `disable` flag) is intentional,
	// not a fault: e.g. an admin-disabled or optional/removable mount.
	disabled := models.PVEInfo{StoragesVerified: true, Storages: []models.PVEStorage{
		{Name: "old-nfs", Type: "dir", Active: false, Enabled: false, TotalGB: 100},
	}}
	assertLevel(t, checkPVEStorage(disabled), "INFO")
}

func TestCheckPVEBackups(t *testing.T) {
	// Fixtures are kept CONSISTENT: a guest's LastBackupDays matches the node-wide
	// BackupAgeDays story (a guest can't be "never backed up" while the node's last
	// backup was 3 days ago, unless ANOTHER guest backed up — that's the per-VM gap
	// case tested separately below).
	backedUp := []models.PVEBackupStatus{{VMID: 100, Name: "vm", LastBackupDays: 3}}
	neverGuest := []models.PVEBackupStatus{{VMID: 100, Name: "vm", LastBackupDays: -1}}
	staleGuest := []models.PVEBackupStatus{{VMID: 100, Name: "vm", LastBackupDays: 10}}

	// GuestsVerified: true throughout this function — these fixtures represent
	// a successful guest enumeration feeding the per-VM audit; the enumeration-
	// failure case (GuestsVerified: false) is covered separately below by
	// TestCheckPVEBackups_GuestsUnverifiedNotSilentlyVoidsAudit.
	assertLevel(t, checkPVEBackups(models.PVEInfo{BackupAgeDays: 3, BackupStatuses: backedUp, GuestsVerified: true}), "")        // recent, VM covered
	assertLevel(t, checkPVEBackups(models.PVEInfo{BackupAgeDays: -1, BackupStatuses: neverGuest, GuestsVerified: true}), "CRIT") // no backup at all
	assertLevel(t, checkPVEBackups(models.PVEInfo{BackupAgeDays: 10, BackupStatuses: staleGuest, GuestsVerified: true}), "WARN") // stale node-wide
	assertLevel(t, checkPVEBackups(models.PVEInfo{BackupAgeDays: 3, RecentBackups: []models.PVEBackupTask{{Status: "ERROR"}}, GuestsVerified: true}), "WARN")
	// FALSE-POSITIVE GUARD: a fresh / template-only node (no backable guests →
	// empty BackupStatuses) has nothing to back up, so "no backup" must NOT CRIT.
	assertLevel(t, checkPVEBackups(models.PVEInfo{BackupAgeDays: -1, BackupVerified: true, GuestsVerified: true}), "")

	// PER-VM GAP: the node's global age is healthy (1 day) because most guests back
	// up, but one guest has never been backed up — it must still be flagged, not
	// hidden by the healthy aggregate.
	mixed := []models.PVEBackupStatus{
		{VMID: 100, Name: "ok-vm", LastBackupDays: 1},
		{VMID: 101, Name: "forgotten-vm", LastBackupDays: -1},
	}
	if got := checkPVEBackups(models.PVEInfo{BackupAgeDays: 1, BackupStatuses: mixed, GuestsVerified: true}); !hasInsight(got, "WARN", "no backup") {
		t.Errorf("a never-backed-up VM must be flagged even when global age is healthy, got %+v", got)
	}
	// PER-VM STALE while the node's global age is recent.
	mixedStale := []models.PVEBackupStatus{
		{VMID: 100, Name: "ok-vm", LastBackupDays: 1},
		{VMID: 101, Name: "old-vm", LastBackupDays: 30},
	}
	if got := checkPVEBackups(models.PVEInfo{BackupAgeDays: 1, BackupStatuses: mixedStale, GuestsVerified: true}); !hasInsight(got, "WARN", "older than 7 days") {
		t.Errorf("a stale per-VM backup must be flagged when global age is healthy, got %+v", got)
	}
}

// TestCheckPVEBackups_GuestsUnverifiedNotSilentlyVoidsAudit guards
// internal-models-11-02: BackupStatuses is built per-guest from p.Guests, so
// a guest-enumeration failure leaves it empty regardless of BackupVerified —
// the CRIT below (gated on len(BackupStatuses)>0) can never fire for a real
// host with VMs that simply couldn't be listed. The disclosure must fire
// ADDITIONALLY to (never instead of) whatever the vzdump-task-based checks
// still find from RecentBackups/BackupAgeDays.
func TestCheckPVEBackups_GuestsUnverifiedNotSilentlyVoidsAudit(t *testing.T) {
	t.Parallel()

	// Guest enumeration failed (GuestsVerified: false, BackupStatuses empty)
	// but BackupVerified is true and BackupAgeDays looks fine — the OLD code's
	// early-return only fired when BackupVerified was ALSO false, so this
	// exact combination silently produced zero insights (a false "all clean").
	insights := checkPVEBackups(models.PVEInfo{
		BackupVerified: true,
		BackupAgeDays:  1,
		GuestsVerified: false,
	})
	if len(insights) != 1 || !insights[0].Unverified {
		t.Fatalf("expected a single Unverified INFO insight, got %+v", insights)
	}

	// The disclosure must not swallow a real WARN/CRIT the vzdump-task-based
	// checks (which don't depend on Guests) can still derive.
	withRealFinding := checkPVEBackups(models.PVEInfo{
		BackupVerified: true,
		BackupAgeDays:  10, // stale
		GuestsVerified: false,
	})
	if !hasInsight(withRealFinding, "WARN", "days ago") {
		t.Errorf("expected the stale-backup WARN to survive alongside the GuestsVerified disclosure, got %+v", withRealFinding)
	}
	if !hasLevel(withRealFinding, "INFO") {
		t.Errorf("expected the GuestsVerified disclosure to still be present, got %+v", withRealFinding)
	}
}

func TestCheckGPU(t *testing.T) {
	dev := func(d models.GPUDevice) models.GPUInfo { return models.GPUInfo{Devices: []models.GPUDevice{d}} }
	tests := []struct {
		name string
		gpu  models.GPUInfo
		want string
	}{
		{"no gpu is silent", models.GPUInfo{}, ""},
		{"healthy gpu is clean", dev(models.GPUDevice{Name: "card0", TempC: 50}), ""},
		// A detected GPU that exposed NO metrics (older Intel iGPU, no hwmon) must
		// not read healthy — it's an INFO "not verified", matching `dsd gpu`.
		{"metricless gpu is INFO not healthy", dev(models.GPUDevice{Name: "card0"}), "INFO"},
		{"nvidia no driver is WARN", models.GPUInfo{Status: "nvidia-no-driver"}, "WARN"},
		{"hot gpu is CRIT", dev(models.GPUDevice{Name: "card0", TempC: 92}), "CRIT"},
		{"elevated gpu is WARN", dev(models.GPUDevice{Name: "card0", TempC: 82}), "WARN"},
		{"junction emergency is CRIT", dev(models.GPUDevice{Name: "card0", TempJunctionC: 105}), "CRIT"},
		{"tdp throttling is WARN", dev(models.GPUDevice{Name: "card0", Throttling: true, TDPCurrentW: 15, TDPLimitW: 15}), "WARN"},
		// VRAM pressure: a discrete GPU at 92% is a real WARN; an APU at 95% is
		// normal (small shared-RAM carveout fills by design) and must stay silent.
		{"discrete GPU high VRAM is WARN", dev(models.GPUDevice{Name: "card0", TempC: 50, VRAMUsedPct: 92}), "WARN"},
		{"APU high VRAM is silent", dev(models.GPUDevice{Name: "card0", TempC: 50, VRAMUsedPct: 95, IsAPU: true}), ""},
		{"discrete GPU high MemUsedPct is WARN", dev(models.GPUDevice{Name: "card0", TempC: 50, MemUsedPct: 90}), "WARN"},
		{"APU high MemUsedPct is silent", dev(models.GPUDevice{Name: "card0", TempC: 50, MemUsedPct: 90, IsAPU: true}), ""},
		// A GPU whose nvidia-smi metrics came back [N/A] (TempC coerced to 0) would
		// previously read as a healthy 0°C card; Unreadable must force a CRIT.
		{"unreadable gpu is CRIT", dev(models.GPUDevice{Name: "card0", Unreadable: true}), "CRIT"},
		// §L/§Q raw-tool implausible-value class for GPU thermals: a garbage hwmon
		// read (readSysfsMilliC does no bounds check) surfaces as thousands of °C
		// and previously fired a false "thermal throttling likely" CRIT. It must
		// now be WARN ("implausible … rejected"), NOT CRIT, and not score the temp.
		{"implausible edge temp is WARN not CRIT", dev(models.GPUDevice{Name: "card0", TempC: 11758}), "WARN"},
		{"implausible junction temp is WARN not CRIT", dev(models.GPUDevice{Name: "card0", TempC: 50, TempJunctionC: 9000}), "WARN"},
		// A negative temp alongside a real metric (so the device isn't treated as
		// metricless) is also garbage → WARN, not scored. (A negative-ONLY reading
		// correctly falls to the "no metrics" INFO via GPUDeviceHasMetrics.)
		{"negative garbage edge temp with real metric is WARN", dev(models.GPUDevice{Name: "card0", TempC: -273, PowerDrawW: 30}), "WARN"},
		// Boundaries must NOT reject real readings: a genuinely overheating GPU
		// (hot but in-range) still CRITs, and a real high junction still CRITs.
		{"real overheat 105C still CRIT", dev(models.GPUDevice{Name: "card0", TempC: 105}), "CRIT"},
		{"real junction 110C still CRIT", dev(models.GPUDevice{Name: "card0", TempC: 50, TempJunctionC: 110}), "CRIT"},
		{"150C boundary still scored as CRIT", dev(models.GPUDevice{Name: "card0", TempC: 150}), "CRIT"},
		// DPM stuck "low" (deep-only field) only WARNs under real load — an idle GPU
		// legitimately parked at "low" by a power profile must stay silent.
		{"DPM low but idle is silent", dev(models.GPUDevice{Name: "card0", TempC: 50, PowerDPMLevel: "low", UtilPct: 10}), ""},
		{"DPM low under load is WARN", dev(models.GPUDevice{Name: "card0", TempC: 50, PowerDPMLevel: "low", UtilPct: 60}), "WARN"},
		// Raw-tool implausible-value class for GPU utilization: gpu_busy_percent is
		// read via a bare Atoi with no bounds check, so a garbled sysfs read can
		// surface above 100% — that bogus "under load" evidence must not fire the
		// DPM-stuck-low WARN, same pattern as the temperature plausibility gate above.
		{"DPM low with implausible (>100%) util is silent", dev(models.GPUDevice{Name: "card0", TempC: 50, PowerDPMLevel: "low", UtilPct: 150}), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertLevel(t, checkGPU(tt.gpu), tt.want)
		})
	}
}

func TestCheckContainerd(t *testing.T) {
	assertLevel(t, checkContainerd(models.ContainerdInfo{Available: false, StatusReason: "socket not found"}), "WARN")
	assertLevel(t, checkContainerd(models.ContainerdInfo{Available: true, ServiceState: "active", CtrBinaryFound: true}), "")
	assertLevel(t, checkContainerd(models.ContainerdInfo{Available: true, ServiceState: "failed", CtrBinaryFound: true}), "CRIT")
}

// TestCheckContainerd_CtrBinaryMissing is a regression guard for
// internal-collectors-05-01: when no ctr/containerd-ctr binary was found,
// Namespaces/TotalContainers stay at their zero value — byte-for-byte
// identical to a genuinely idle containerd with zero namespaces. Must
// disclose that enumeration was never attempted, not read as verified-clean.
func TestCheckContainerd_CtrBinaryMissing(t *testing.T) {
	got := checkContainerd(models.ContainerdInfo{Available: true, ServiceState: "active", CtrBinaryFound: false})
	if !hasInsightMsg(got, "INFO", "could not be enumerated") {
		t.Errorf("a missing ctr binary must disclose that containers could not be enumerated, got %+v", got)
	}
}

func TestCheckSnapper(t *testing.T) {
	tests := []struct {
		name string
		s    models.SnapperInfo
		want string
	}{
		{"not installed is silent", models.SnapperInfo{Available: false}, ""},
		{"permission error is WARN", models.SnapperInfo{Available: true, Error: "permission denied"}, "WARN"},
		{"run-as-root note is INFO", models.SnapperInfo{Available: true, Error: "run as root for snapshot list"}, "INFO"},
		{"no snapshots is WARN", models.SnapperInfo{Available: true, SnapshotCount: 0}, "WARN"},
		{"very stale is WARN, not an outage", models.SnapperInfo{Available: true, SnapshotCount: 5, LastSnapshotH: 80}, "WARN"},
		{"stale is WARN", models.SnapperInfo{Available: true, SnapshotCount: 5, LastSnapshotH: 30}, "WARN"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertLevel(t, checkSnapper(tt.s), tt.want)
		})
	}
}

func TestCheckNUMA(t *testing.T) {
	assertLevel(t, checkNUMA(models.NUMAInfo{Available: false}), "")
	assertLevel(t, checkNUMA(models.NUMAInfo{Available: true, Imbalanced: false}), "")
	assertLevel(t, checkNUMA(models.NUMAInfo{Available: true, Imbalanced: true, NodeCount: 2}), "WARN")
}

func TestCheckVLAN(t *testing.T) {
	assertLevel(t, checkVLAN(models.VLANInfo{}), "") // none
	assertLevel(t, checkVLAN(models.VLANInfo{Interfaces: []models.VLANInterface{{Name: "eth0.100", VLANID: 100, Up: true}}}), "")
	assertLevel(t, checkVLAN(models.VLANInfo{Interfaces: []models.VLANInterface{{Name: "eth0.100", VLANID: 100, Up: false}}}), "WARN")
}

func TestCheckISCSI(t *testing.T) {
	assertLevel(t, checkISCSI(models.ISCSIInfo{Available: false}), "")
	assertLevel(t, checkISCSI(models.ISCSIInfo{Available: true, Sessions: []models.ISCSISession{{}}, FailedCount: 0}), "")
	assertLevel(t, checkISCSI(models.ISCSIInfo{Available: true, Sessions: []models.ISCSISession{{}}, FailedCount: 1}), "CRIT")
}

func TestCheckInfiniBand(t *testing.T) {
	assertLevel(t, checkInfiniBand(models.InfiniBandInfo{}), "")
	assertLevel(t, checkInfiniBand(models.InfiniBandInfo{Ports: []models.IBPort{{Device: "mlx5_0", Port: 1, State: "ACTIVE"}}}), "")
	assertLevel(t, checkInfiniBand(models.InfiniBandInfo{Ports: []models.IBPort{{Device: "mlx5_0", Port: 1, State: "DOWN"}}}), "WARN")
	assertLevel(t, checkInfiniBand(models.InfiniBandInfo{Ports: []models.IBPort{{Device: "mlx5_0", Port: 1, State: ""}}}), "WARN") // unreadable state must not read healthy
}

// TestCheckInfiniBand_ReadFailedNotSilentlyAbsent: /sys/class/infiniband
// unreadable (restricted /sys view) must surface as an unverified INFO, never
// fold to the same "" (no concern) as genuinely having no IB hardware.
func TestCheckInfiniBand_ReadFailedNotSilentlyAbsent(t *testing.T) {
	insights := checkInfiniBand(models.InfiniBandInfo{ReadFailed: true})
	assertLevel(t, insights, "INFO")
	if len(insights) != 1 || !insights[0].Unverified {
		t.Errorf("expected a single Unverified insight, got %+v", insights)
	}
}

func TestCheckNspawn(t *testing.T) {
	assertLevel(t, checkNspawn(models.NspawnInfo{Available: false}), "")
	assertLevel(t, checkNspawn(models.NspawnInfo{Available: true, Containers: []models.NspawnContainer{{}}, FailedCount: 0}), "")
	assertLevel(t, checkNspawn(models.NspawnInfo{Available: true, Containers: []models.NspawnContainer{{}}, FailedCount: 1}), "WARN")
	// FailedCount is independent of machinectl's own success — a genuinely failed
	// unit must WARN even when `machinectl list` itself errored (systemd-machined
	// down), since countFailedNspawnUnits queries systemctl directly.
	assertLevel(t, checkNspawn(models.NspawnInfo{Status: "query-failed", StatusReason: "boom", FailedCount: 1}), "WARN")
	insights := checkNspawn(models.NspawnInfo{Status: "query-failed", StatusReason: "machinectl list failed: exit 1"})
	assertLevel(t, insights, "INFO")
	if len(insights) != 1 || !insights[0].Unverified {
		t.Errorf("expected a single Unverified insight for query-failed, got %+v", insights)
	}
}
