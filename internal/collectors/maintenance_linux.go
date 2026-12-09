//go:build linux

package collectors

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/platform"
)

const (
	maintCmdRPM       = "rpm"
	maintCmdZypper    = "zypper"
	maintCmdTunedAdm  = "tuned-adm"
	maintCmdSystemctl = "systemctl"
	maintValEnabled   = "enabled"
	maintCmdDPKG      = "dpkg"
)

// RHEL/Oracle-family maintenance & patch-effectiveness collectors. Each is gated
// (silent on hosts without the subsystem) and reads every input through the
// Source-routed helpers (readFile/runCmd*/glob/hasCmd) so capture → replay is
// faithful. See internal/models/maintenance.go for the recorded fields.

// The kdump / kernel-reboot / Ksplice checks are HOST-kernel concerns — a container
// shares the host's kernel (so `uname -r` shows the host's, which it can't reboot or
// kdump), making those checks meaningless and a quasi-false-OK inside a container.
// So each of those three collectors carries the ContainerContext (computed once in
// cmd/health.go, replay-safe) and gates off when InContainer — passed in (not
// fetched from global state) so the gate is deterministic and unit-testable.
// ServiceRestart deliberately does NOT gate: a container's own processes can still
// map a library replaced on disk.

// maintenanceSkip is the single gate decision shared by the three host-kernel
// collectors: skip when the subsystem is absent OR we're in a container. Centralised
// (one place to get right) and pure (the container regression — #655 — is pinned by
// TestMaintenanceSkip without faking the host's filesystem).
func maintenanceSkip(available, inContainer bool) bool { return !available || inContainer }

// ── Kdump ────────────────────────────────────────────────────────────────────

type KdumpCollector struct{ cc platform.ContainerContext }

func NewKdumpCollector(cc platform.ContainerContext) *KdumpCollector { return &KdumpCollector{cc: cc} }
func (c *KdumpCollector) Name() string                               { return "Kdump" }
func (c *KdumpCollector) Timeout() time.Duration                     { return 3 * time.Second }

// KdumpAvailable is true when the host ships kdump (kexec-tools) — i.e. the
// kdump.service unit exists. Gating on the unit (not on the kernel's kexec sysfs,
// which exists on nearly every kernel) means we never nag a host that never
// intended to use kdump.
func KdumpAvailable() bool {
	return fileExists("/usr/lib/systemd/system/kdump.service") ||
		fileExists("/lib/systemd/system/kdump.service") ||
		fileExists("/etc/systemd/system/kdump.service")
}

func (c *KdumpCollector) Collect(ctx context.Context) (interface{}, error) {
	if maintenanceSkip(KdumpAvailable(), c.cc.InContainer) {
		return &models.KdumpInfo{}, nil
	}
	info := &models.KdumpInfo{Available: true}

	// Key "did we get a state?" on the TRIMMED output, not raw non-emptiness: a
	// whitespace-only answer (" ", "\n" — e.g. a truncated write after a
	// context-cancel force-kill) carries no state and must read as unverified, not
	// as "not enabled, no fault". TunedCollector already trims here; matches it (EXF1).
	if out, _ := runCmdOutput(ctx, maintCmdSystemctl, "is-enabled", "kdump"); strings.TrimSpace(out) != "" {
		s := strings.TrimSpace(out)
		info.Enabled = s == maintValEnabled || s == "static" || s == "enabled-runtime"
	} else {
		info.StateUnverified = true // no answer is not "disabled"
	}
	if out, _ := runCmdOutput(ctx, maintCmdSystemctl, "is-active", "kdump"); strings.TrimSpace(out) != "" {
		info.ServiceState = strings.TrimSpace(out)
		info.ServiceActive = info.ServiceState == secValActive
	} else {
		info.StateUnverified = true
	}
	if b, err := readFile("/sys/kernel/kexec_crash_loaded"); err == nil {
		info.CrashLoaded = strings.TrimSpace(string(b)) == "1"
	}
	if b, err := readFile("/sys/kernel/kexec_crash_size"); err == nil {
		info.ReservedBytes, _ = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	}
	if b, err := readFile("/proc/cmdline"); err == nil {
		for _, tok := range strings.Fields(string(b)) {
			if strings.HasPrefix(tok, "crashkernel=") {
				info.Crashkernel = strings.TrimPrefix(tok, "crashkernel=")
			}
		}
	}
	return info, nil
}

// ── tuned ────────────────────────────────────────────────────────────────────

type TunedCollector struct{}

func NewTunedCollector() *TunedCollector         { return &TunedCollector{} }
func (c *TunedCollector) Name() string           { return "Tuned" }
func (c *TunedCollector) Timeout() time.Duration { return 4 * time.Second }

func TunedAvailable() bool {
	return hasCmd(maintCmdTunedAdm) ||
		fileExists("/usr/lib/systemd/system/tuned.service") ||
		fileExists("/lib/systemd/system/tuned.service")
}

func (c *TunedCollector) Collect(ctx context.Context) (interface{}, error) {
	if !TunedAvailable() {
		return &models.TunedInfo{}, nil
	}
	info := &models.TunedInfo{Available: true}

	if out, _ := runCmdOutput(ctx, maintCmdSystemctl, "is-active", "tuned"); strings.TrimSpace(out) == secValActive {
		info.Active = true
	} else if strings.TrimSpace(out) == "" {
		info.StateUnverified = true // no answer is not "inactive"
	}
	// "Current active profile: virtual-guest"
	if out, err := runCmd(ctx, maintCmdTunedAdm, secValActive); err == nil {
		if i := strings.LastIndex(out, ":"); i >= 0 {
			info.Profile = strings.TrimSpace(out[i+1:])
		}
	} else if info.Active {
		info.StateUnverified = true // running, but the profile could not be read
	}
	// tuned's own verdict for this hardware (e.g. "virtual-guest" on a VM).
	if out, err := runCmd(ctx, maintCmdTunedAdm, "recommend"); err == nil {
		info.Recommended = strings.TrimSpace(out)
	} else if info.Active {
		info.StateUnverified = true
	}
	return info, nil
}

// ── Kernel reboot-to-apply ───────────────────────────────────────────────────

type KernelPatchCollector struct{ cc platform.ContainerContext }

func NewKernelPatchCollector(cc platform.ContainerContext) *KernelPatchCollector {
	return &KernelPatchCollector{cc: cc}
}
func (c *KernelPatchCollector) Name() string           { return "Kernel" }
func (c *KernelPatchCollector) Timeout() time.Duration { return 5 * time.Second }

func KernelPatchAvailable() bool { return hasCmd(maintCmdRPM) || debianRebootMechanism() }

// debianRebootMechanism reports whether the host uses Ubuntu/Debian's
// /run/reboot-required signal — written by update-notifier-common /
// unattended-upgrades after a kernel or core-library update. A minimal Debian
// without that hook has no such signal, so we don't claim to check it there.
func debianRebootMechanism() bool {
	return fileExists("/usr/share/update-notifier/notify-reboot-required") ||
		fileExists("/run/reboot-required")
}

// kernelNVRAToUname strips the package-name prefix off a kernel NVRA so it matches
// `uname -r` (e.g. "kernel-uek-6.12.0-203.el10uek.x86_64" → "6.12.0-203.el10uek.x86_64").
// Longest prefix first.
func kernelNVRAToUname(nvra string) string {
	for _, p := range []string{"kernel-uek-core-", "kernel-uek-", "kernel-core-", "kernel-"} {
		if strings.HasPrefix(nvra, p) {
			return strings.TrimPrefix(nvra, p)
		}
	}
	return nvra
}

func (c *KernelPatchCollector) Collect(ctx context.Context) (interface{}, error) {
	if maintenanceSkip(KernelPatchAvailable(), c.cc.InContainer) {
		return &models.KernelPatchInfo{}, nil
	}
	info := &models.KernelPatchInfo{}
	if b, err := readFile("/proc/sys/kernel/osrelease"); err == nil {
		info.Running = strings.TrimSpace(string(b))
	}
	rpmProbeFailed := false
	if hasCmd(maintCmdRPM) {
		// RHEL/Oracle family: the running uname and the kernel package NVRA line up, so
		// compare directly against the newest-INSTALLED kernel (--last orders by install
		// time; rpm exits non-zero when a queried package is absent, so runCmdOutput to
		// keep the installed lines). kernel-uek-core is the actual UEK package on Oracle
		// Linux (the `kernel-uek` meta is often absent); kernel-core is EL9+ RHCK.
		out, rpmErr := runCmdOutput(ctx, maintCmdRPM, "-q", "--last", "kernel-uek-core", "kernel-uek", "kernel-core", "kernel")
		// A legitimate "none of these four are installed" result still prints a
		// "package X is not installed" line per package even on a non-zero exit — see
		// TestKernelPatchCollector_Collect_RPMSkipsUninstalledFallsBackToSUSE. Completely
		// empty stdout on a non-zero exit means the probe itself produced nothing (corrupt
		// or locked rpmdb, timeout) — a genuine "couldn't measure", not "not installed".
		rpmProbeFailed = rpmErr != nil && strings.TrimSpace(out) == ""
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSpace(line)
			fields := strings.Fields(line)
			if len(fields) == 0 || strings.Contains(line, "not installed") || strings.HasPrefix(line, "package ") {
				continue
			}
			info.LatestInstalled = kernelNVRAToUname(fields[0])
			break
		}
		if info.LatestInstalled != "" {
			info.Available = true
			info.RebootNeeded = info.Running != "" && info.Running != info.LatestInstalled
			return info, nil
		}
		// SUSE (kernel-default): the package NVRA and uname don't line up (uname carries
		// the `-default` flavor), so use zypper's own signal instead of parsing versions.
		if hasCmd(maintCmdZypper) {
			if ok, rebootNeeded, unverified := suseRebootSignal(ctx); ok {
				info.Available, info.RebootNeeded, info.CheckUnverified = true, rebootNeeded, unverified
				return info, nil
			}
		}
	}
	// Debian/Ubuntu: the canonical signal is /run/reboot-required, written by
	// update-notifier-common / unattended-upgrades after a kernel or core-library
	// update. The package NVRA→uname comparison above is RHEL-specific, so this file
	// is the right (and simpler) signal here.
	if debianRebootMechanism() {
		info.Available = true
		info.RebootNeeded = fileExists("/run/reboot-required")
		return info, nil
	}
	if rpmProbeFailed {
		// rpm is present (this is an rpm-based host) but the probe itself failed to
		// produce any usable output — disclose rather than silently drop the row.
		info.Available = true
		info.CheckUnverified = true
		return info, nil
	}
	// No recognized kernel-package signal (e.g. a distro family we don't cover yet) —
	// leave Available=false so health does NOT show a misleading "Kernel OK" having
	// checked nothing.
	return info, nil
}

// suseRebootSignal maps `zypper needs-rebooting` to a reboot verdict by its EXIT
// CODE — robust to C-locale wording shifts the old stdout-text match couldn't see:
//
//	0   → no reboot needed
//	102 → ZYPPER_EXIT_INF_REBOOT_NEEDED (a kernel/core-lib update awaits a reboot)
//	7   → ZYPP_LOCKED (the one global zypp lock is held)
//
// The lock matters because `dsd health` runs the package collector's `zypper verify`
// concurrently under root; it holds the lock, so needs-rebooting fails fast with
// EMPTY stdout (exit 7). The previous code keyed on stdout text → read empty → the
// whole Kernel row was silently DROPPED under root only (BUG-088, the lock-race
// sibling of the #480 integrity false-OK). Retry the lock like the package collector
// does; if it stays locked for the whole budget, report unverified (surfaced as INFO
// "couldn't determine") rather than dropping the row or implying "Kernel OK".
//
// Returns ok=false for a non-lock zypper error so the caller falls through to other
// distro signals instead of asserting an unverified SUSE row on a misread.
func suseRebootSignal(ctx context.Context) (ok, rebootNeeded, unverified bool) {
	for attempt := 0; attempt < 5; attempt++ {
		out, err := runCmdCombined(ctx, "zypper", zypperNoRefresh, "needs-rebooting")
		var ce *cmdError
		isExit := errors.As(err, &ce)
		switch {
		case err == nil: // exit 0
			return true, false, false
		case isExit && ce.code == 102:
			return true, true, false
		}
		locked := (isExit && ce.code == 7) || zypperLocked(out)
		if !locked {
			return false, false, false // non-lock error — let the caller fall through
		}
		if !sleepCtx(ctx, 800*time.Millisecond) {
			break // ctx cancelled — don't spin
		}
	}
	return true, false, true // locked the whole budget — honest "couldn't measure"
}

// ── Ksplice (Oracle live patching) ───────────────────────────────────────────

type KspliceCollector struct{ cc platform.ContainerContext }

func NewKspliceCollector(cc platform.ContainerContext) *KspliceCollector {
	return &KspliceCollector{cc: cc}
}
func (c *KspliceCollector) Name() string           { return "Ksplice" }
func (c *KspliceCollector) Timeout() time.Duration { return 6 * time.Second }

func KspliceAvailable() bool {
	return hasCmd("uptrack-uname") || hasCmd("uptrack-upgrade") || fileExists("/var/lib/ksplice")
}

func (c *KspliceCollector) Collect(ctx context.Context) (interface{}, error) {
	if maintenanceSkip(KspliceAvailable(), c.cc.InContainer) {
		return &models.KspliceInfo{}, nil
	}
	info := &models.KspliceInfo{Available: true}
	if b, err := readFile("/proc/sys/kernel/osrelease"); err == nil {
		info.RunningKernel = strings.TrimSpace(string(b))
	}
	if out, err := runCmd(ctx, "uptrack-uname", "-r"); err == nil {
		info.EffectiveKernel = strings.TrimSpace(out)
		info.Patched = info.EffectiveKernel != "" && info.EffectiveKernel != info.RunningKernel
	}
	// Dry-run upgrade lists pending live patches. "Nothing to be done." => up to date.
	// Both known-good outcomes (nothing pending, or patches listed) exit 0 — any
	// non-zero exit is a genuine probe failure regardless of what uptrack-upgrade
	// wrote to stdout on the way out (a partial/progress line before failing would
	// otherwise be silently parsed as "0 pending" instead of surfaced as unverified).
	out, err := runCmdOutput(ctx, "uptrack-upgrade", "-n")
	if err != nil {
		info.CheckUnverified = true
		return info, nil //nolint:nilerr // uptrack failure is carried in CheckUnverified, not the error
	}
	info.PendingUpdates = countKsplicePending(out)
	return info, nil
}

// countKsplicePending parses `uptrack-upgrade -n` output. Up-to-date prints
// "Nothing to be done." / "is already up to date"; otherwise each pending patch is
// an "Installing ..." line.
func countKsplicePending(out string) int {
	low := strings.ToLower(out)
	if strings.Contains(low, "nothing to be done") || strings.Contains(low, "already up to date") {
		return 0
	}
	n := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "Installing ") {
			n++
		}
	}
	return n
}

// ── Service restart (stale deleted libs) ─────────────────────────────────────

type ServiceRestartCollector struct{}

func NewServiceRestartCollector() *ServiceRestartCollector { return &ServiceRestartCollector{} }
func (c *ServiceRestartCollector) Name() string            { return "ServiceRestart" }
func (c *ServiceRestartCollector) Timeout() time.Duration  { return 8 * time.Second }

// ServiceRestartAvailable: the /proc/<pid>/maps "(deleted)" scan is package-manager
// agnostic, so gate on any mainstream Linux (rpm OR dpkg) — Ubuntu/Debian have the
// exact same "patched but not restarted" problem after an apt glibc/openssl update.
func ServiceRestartAvailable() bool { return hasCmd(maintCmdRPM) || hasCmd(maintCmdDPKG) }

// mapsHasDeletedLib reports whether a /proc/<pid>/maps body maps a shared library
// whose on-disk file was replaced (the kernel marks the stale mapping "(deleted)").
// Restricted to .so paths under a system lib dir to avoid flagging deleted temp
// files / memfd mappings.
func mapsHasDeletedLib(maps string) bool {
	for _, line := range strings.Split(maps, "\n") {
		if !strings.HasSuffix(strings.TrimRight(line, " "), "(deleted)") {
			continue
		}
		if !strings.Contains(line, ".so") {
			continue
		}
		if strings.Contains(line, "/lib") || strings.Contains(line, "/usr/") {
			return true
		}
	}
	return false
}

func (c *ServiceRestartCollector) Collect(ctx context.Context) (interface{}, error) {
	if !ServiceRestartAvailable() {
		return &models.ServiceRestartInfo{}, nil
	}
	info := &models.ServiceRestartInfo{Available: true, ToolUsed: "proc-maps"}
	mapsFiles, _ := glob("/proc/[0-9]*/maps")
	nonRoot := geteuid() != 0
	seen := map[string]bool{}
	deniedOthers := false
	// hidepid=2 (a documented hardening default) omits other users' /proc/<pid>
	// directory entries from readdir entirely — no permission error is ever
	// raised, so deniedOthers alone misses it (unlike hidepid=1, where the
	// directory entry stays visible and only the file read is denied, caught
	// below). PID 1 always exists on a running Linux system, so its absence
	// from the /proc/<pid>/maps glob results reliably signals the restricted
	// case — see procVisibilityRestricted in health_deep_linux.go, reused here.
	procEntries := make([]string, len(mapsFiles))
	for i, m := range mapsFiles {
		procEntries[i] = strings.TrimSuffix(m, "/maps")
	}
	hidepidRestricted := procVisibilityRestricted(procEntries)
	for _, mapPath := range mapsFiles {
		// internal-collectors-20-02: mapsFiles can hold up to maxCappedDirEntries
		// (200k) paths on a busy host — without a ctx check here, this loop runs
		// to completion regardless of the caller's cancellation or the collector's
		// own advertised Timeout(), leaking CPU past both.
		if err := ctx.Err(); err != nil {
			break
		}
		b, err := readFile(mapPath)
		if err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "permission") {
				deniedOthers = true
			}
			continue
		}
		if !mapsHasDeletedLib(string(b)) {
			continue
		}
		pid := strings.TrimSuffix(strings.TrimPrefix(mapPath, "/proc/"), "/maps")
		name := pid
		if cb, e := readFile("/proc/" + pid + "/comm"); e == nil {
			name = strings.TrimSpace(string(cb))
		}
		if !seen[name] {
			seen[name] = true
			info.StaleCount++
			if len(info.StaleNames) < 20 {
				info.StaleNames = append(info.StaleNames, name)
			}
		}
	}
	// Non-root can't read other users' maps → the scan is partial, not a clean OK.
	info.NeedsRoot = nonRoot && (deniedOthers || hidepidRestricted)
	return info, nil
}

// ── Kernel retention / /boot space ───────────────────────────────────────────

type KernelRetentionCollector struct{ cc platform.ContainerContext }

func NewKernelRetentionCollector(cc platform.ContainerContext) *KernelRetentionCollector {
	return &KernelRetentionCollector{cc: cc}
}
func (c *KernelRetentionCollector) Name() string           { return "KernelRetention" }
func (c *KernelRetentionCollector) Timeout() time.Duration { return 5 * time.Second }

// KernelRetentionAvailable gates on a recognized kernel package manager.
func KernelRetentionAvailable() bool { return hasCmd(maintCmdRPM) || hasCmd(maintCmdDPKG) }

func (c *KernelRetentionCollector) Collect(_ context.Context) (interface{}, error) {
	if maintenanceSkip(KernelRetentionAvailable(), c.cc.InContainer) {
		return &models.KernelRetentionInfo{}, nil
	}
	info := &models.KernelRetentionInfo{}

	// Count kernel images occupying /boot. The bare `vmlinuz`/`initrd` symlinks have no
	// version suffix and are excluded — this counts the per-version images, the
	// cross-distro proxy for what actually fills /boot regardless of package naming.
	imgs, bootUnreadable, _ := globChecked("/boot/vmlinuz-*")
	info.InstalledKernels = len(imgs)
	// A permission-denied /boot lists as empty: without this flag it reads as
	// "no kernels installed" (Available=false, i.e. not-applicable) rather than
	// "could not verify".
	info.BootUnreadable = bootUnreadable

	switch {
	case hasCmd(maintCmdZypper):
		info.PackageManager = maintCmdZypper
		if b, err := readFile("/etc/zypp/zypp.conf"); err == nil {
			info.RetentionPolicy, info.Unbounded = parseMultiversionKernels(string(b))
		}
	case hasCmd("dnf") || hasCmd("yum"):
		info.PackageManager = "dnf"
		if b, err := readFile("/etc/dnf/dnf.conf"); err == nil {
			info.RetentionPolicy, info.Unbounded = parseInstallonlyLimit(string(b))
		}
	case hasCmd(maintCmdDPKG):
		info.PackageManager = "apt"
		// apt has no built-in retention limit; old kernels are cleared by `apt autoremove`.
		// Don't claim a policy is unbounded — just report the boot-space risk below.
	}

	// /boot space. statFs follows the mount, so a SEPARATE small /boot reports a small
	// BootTotalGB (the at-risk case), while a /boot on a roomy root reports the root
	// size — large, so the heuristic never trips on it.
	if st, err := statFs("/boot"); err == nil && st.Blocks > 0 {
		info.BootTotalGB = float64(st.Blocks) * float64(st.Bsize) / (1 << 30)
		info.BootUsedPct = (1 - float64(st.Bavail)/float64(st.Blocks)) * 100
	}

	info.Available = info.InstalledKernels > 0 && info.PackageManager != ""
	return info, nil
}

// parseMultiversionKernels extracts zypper's `multiversion.kernels` value. "all" (alone
// or in the comma list) means libzypp keeps EVERY installed kernel — unbounded growth.
// An absent/empty setting is NOT unbounded: without multiversion, zypper removes the
// superseded kernel on update (keeps one).
func parseMultiversionKernels(conf string) (policy string, unbounded bool) {
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || !strings.HasPrefix(line, "multiversion.kernels") {
			continue
		}
		_, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		policy = strings.TrimSpace(val)
		for _, tok := range strings.Split(policy, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "all") {
				unbounded = true
			}
		}
		return policy, unbounded
	}
	return "", false
}

// parseInstallonlyLimit extracts dnf's installonly_limit (kernels to keep). 0 means
// "keep all" — unbounded growth. The dnf default is 3 when unset.
func parseInstallonlyLimit(conf string) (policy string, unbounded bool) {
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || !strings.HasPrefix(line, "installonly_limit") {
			continue
		}
		_, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v := strings.TrimSpace(val)
		policy = "installonly_limit=" + v
		if n, err := strconv.Atoi(v); err == nil && n == 0 {
			unbounded = true
		}
		return policy, unbounded
	}
	return "", false
}

// ── Kernel live patching (klp / kpatch / generic livepatch sysfs) ────────────

type LivePatchCollector struct{ cc platform.ContainerContext }

func NewLivePatchCollector(cc platform.ContainerContext) *LivePatchCollector {
	return &LivePatchCollector{cc: cc}
}
func (c *LivePatchCollector) Name() string           { return "LivePatch" }
func (c *LivePatchCollector) Timeout() time.Duration { return 3 * time.Second }

// LivePatchAvailable is true when at least one kernel livepatch is loaded
// (/sys/kernel/livepatch/<name>/). A kernel can support livepatch with none loaded —
// there's then nothing to verify, so the check stays silent.
func LivePatchAvailable() bool {
	dirs, _ := glob("/sys/kernel/livepatch/*")
	return len(dirs) > 0
}

// livePatchState is the verdict for a single livepatch's maintValEnabled sysfs attribute.
type livePatchState int

const (
	livePatchEnabled    livePatchState = iota // enabled=1, the patch is active
	livePatchDisabled                         // enabled=0, loaded but NOT applied (kernel runs old code)
	livePatchUnverified                       // could not read enabled (non-root / kernel lockdown / SELinux)
)

// classifyLivePatchEnabled interprets a livepatch maintValEnabled attribute. A READ ERROR is
// "unverified", NOT disabled: on most kernels the attribute is world-readable (0644), but
// where it isn't (lockdown, SELinux, a future root-only build) a non-root run can't read
// it — and reporting an unreadable patch as "disabled" would false-WARN a healthy, active
// patch as unprotected. Honest degradation: unverified, surfaced as INFO ("re-run as
// root"), never a WARN that asserts a state we never measured.
func classifyLivePatchEnabled(content string, readErr error) livePatchState {
	if readErr != nil {
		return livePatchUnverified
	}
	if strings.TrimSpace(content) == "1" {
		return livePatchEnabled
	}
	return livePatchDisabled
}

func (c *LivePatchCollector) Collect(_ context.Context) (interface{}, error) {
	if maintenanceSkip(LivePatchAvailable(), c.cc.InContainer) {
		return &models.LivePatchInfo{}, nil
	}
	info := &models.LivePatchInfo{}
	dirs, _ := glob("/sys/kernel/livepatch/*")
	for _, p := range dirs {
		info.PatchesLoaded++
		name := p[strings.LastIndex(p, "/")+1:]
		// enabled=1 means the patch is active; 0 means loaded-but-not-applied (the kernel
		// runs the OLD code). transition=1 means tasks are still migrating to the patch.
		en, enErr := readFile(p + "/enabled")
		switch classifyLivePatchEnabled(string(en), enErr) {
		case livePatchEnabled:
			info.PatchesEnabled++
		case livePatchDisabled:
			info.DisabledPatches = append(info.DisabledPatches, name)
		case livePatchUnverified:
			info.UnverifiedPatches = append(info.UnverifiedPatches, name)
		}
		if tr, err := readFile(p + "/transition"); err == nil && strings.TrimSpace(string(tr)) == "1" {
			info.TransitioningPatches = append(info.TransitioningPatches, name)
		}
	}
	info.Available = info.PatchesLoaded > 0
	switch {
	case hasCmd("klp"):
		info.Tool = "klp"
	case hasCmd("kpatch"):
		info.Tool = "kpatch"
	}
	return info, nil
}

// ── Transactional pending-reboot (MicroOS / SLE Micro / transactional-update) ─

type TransactionalCollector struct{ cc platform.ContainerContext }

func NewTransactionalCollector(cc platform.ContainerContext) *TransactionalCollector {
	return &TransactionalCollector{cc: cc}
}
func (c *TransactionalCollector) Name() string           { return "Transactional" }
func (c *TransactionalCollector) Timeout() time.Duration { return 4 * time.Second }

func isTransactionalHost() bool {
	return fileExists("/usr/sbin/transactional-update") || fileExists("/sbin/transactional-update")
}

// TransactionalAvailable gates on a transactional/immutable host.
func TransactionalAvailable() bool { return isTransactionalHost() }

func (c *TransactionalCollector) Collect(ctx context.Context) (interface{}, error) {
	if maintenanceSkip(TransactionalAvailable(), c.cc.InContainer) {
		return &models.TransactionalInfo{}, nil
	}
	info := &models.TransactionalInfo{Available: true}
	// Booted snapshot — the btrfs subvol currently MOUNTED at / (findmnt). MicroOS/SLE
	// Micro boot the btrfs DEFAULT subvol, so the kernel cmdline carries no subvol —
	// the mounted subvol is the real "what am I running" answer. Default (next-boot)
	// snapshot — btrfs get-default. Both report a ".snapshots/N/snapshot" path.
	if out, err := runCmdOutput(ctx, "findmnt", "-no", "FSROOT", "/"); err == nil {
		info.BootedSnapshot = snapshotNumberFromPath(out)
	}
	if out, err := runCmdOutput(ctx, "btrfs", "subvolume", "get-default", "/"); err == nil {
		info.DefaultSnapshot = snapshotNumberFromPath(out)
	}
	switch {
	case info.BootedSnapshot > 0 && info.DefaultSnapshot > 0 && info.BootedSnapshot != info.DefaultSnapshot:
		// Only assert a pending reboot when BOTH numbers were read and they
		// differ — a missing read (non-root btrfs) must not read as a false
		// alarm either.
		info.RebootPending = true
	case info.BootedSnapshot == 0 || info.DefaultSnapshot == 0:
		// One or both reads failed (commonly `btrfs subvolume get-default`
		// needing CAP_SYS_ADMIN under non-root, or a non-transactional/non-
		// btrfs layout on a host that has the transactional-update binary but
		// isn't using it for /) — RebootPending's false zero value would
		// otherwise be indistinguishable from a genuinely clean "no reboot
		// pending" host. Disclose instead.
		info.Unverified = true
	}
	return info, nil
}

// snapshotNumberFromPath extracts N from a btrfs snapshot path ".snapshots/N/snapshot"
// — the form in both `findmnt -no FSROOT /` (e.g. "/@/.snapshots/2/snapshot") and
// `btrfs subvolume get-default /` (e.g. "ID 269 ... path @/.snapshots/2/snapshot"),
// verified on real openSUSE MicroOS 6.x. Returns 0 when no such path is present.
func snapshotNumberFromPath(s string) int {
	const marker = ".snapshots/"
	i := strings.Index(s, marker)
	if i < 0 {
		return 0
	}
	rest := s[i+len(marker):]
	j := strings.IndexByte(rest, '/')
	if j < 0 {
		return 0
	}
	n, err := strconv.Atoi(rest[:j])
	if err != nil {
		return 0
	}
	return n
}
