package analysis

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// Shared GPU verdict policy. `dsd health` (checkGPU) and `dsd gpu`
// (cmd/gpu.go gpuConcerns, hints, icons) both read these, so the two verdict
// paths cannot drift (the #275 sibling-divergence class).

// GPUNoDriverNouveau reports a GPU listed in GPUInfo.NoDriver that nouveau
// drives. The collector lists it there because nvidia-smi has no metrics for
// it, but the card works: a desktop on nouveau is a working host, not a GPU
// without a driver.
func GPUNoDriverNouveau(nd models.GPUDetected) bool {
	return nd.Vendor == "nvidia" && strings.Contains(nd.Name, "nouveau")
}

// GPUUnboundCount counts GPUs with no working driver bound: every NoDriver
// entry except nouveau-driven ones. A bare "nvidia-no-driver" status with no
// entry left counts as one, so the status is never dropped.
func GPUUnboundCount(info models.GPUInfo) int {
	n, nvidia := 0, 0
	for _, nd := range info.NoDriver {
		if nd.Vendor == "nvidia" {
			nvidia++
		}
		if !GPUNoDriverNouveau(nd) {
			n++
		}
	}
	if info.Status == "nvidia-no-driver" && nvidia == 0 {
		n++
	}
	return n
}

// gpuComputeClassVRAMGiB: no consumer (gaming) card ships with more than 32 GB
// of VRAM, so a larger card is a datacenter or workstation part, where texture
// and resolution advice is meaningless.
const gpuComputeClassVRAMGiB = 40

// GPUVRAMPct is the device's VRAM use in percent (models.GPUDevice.VRAMPct).
func GPUVRAMPct(d models.GPUDevice) float64 {
	return d.VRAMPct()
}

// GPUVRAMLevel is the VRAM-pressure level by percentage alone: WARN from 85%,
// CRIT from 95%, "" below or on an APU (its small shared-RAM carve-out fills
// by design; real exhaustion there shows in the system-RAM checks).
// GPUVRAMVerdict turns it into the finding, by who holds the memory.
func GPUVRAMLevel(d models.GPUDevice) string {
	if d.IsAPU {
		return ""
	}
	return levelPct(GPUVRAMPct(d), models.GPUVRAMWarnPct, models.GPUVRAMCritPct)
}

// GPUVRAMAdvice returns the inspect and fix advice for VRAM pressure, by
// vendor and card class: the vendor's own tool to see who holds the memory,
// and gaming advice only for a card that can be a gaming card.
func GPUVRAMAdvice(d models.GPUDevice) (inspect, fix string) {
	switch d.Vendor {
	case "nvidia":
		inspect = "nvidia-smi --query-compute-apps=pid,process_name,used_memory --format=csv"
	case "amd":
		inspect = "amd-smi process   (older ROCm: rocm-smi --showpids)"
	default:
		inspect = "fuser -v /dev/dri/renderD*   (processes holding the GPU)"
	}
	totalGiB := d.VRAMTotalGB
	if totalGiB == 0 {
		totalGiB = float64(d.MemTotalMB) / 1024
	}
	if totalGiB >= gpuComputeClassVRAMGiB {
		return inspect, "stop or shrink the workload holding the memory (batch or model size); idle processes keep their allocation"
	}
	return inspect, "close GPU-heavy apps or lower texture/resolution settings"
}

// GPUTempInspect returns the command that shows a GPU's temperatures, by
// vendor: nvidia-smi exists only on NVIDIA hosts, amd-smi (ROCm) only on AMD.
// Intel, and AMD without ROCm, still have the hwmon files the collector read.
func GPUTempInspect(d models.GPUDevice) string {
	switch d.Vendor {
	case "nvidia":
		return "nvidia-smi --query-gpu=temperature.gpu --format=csv,noheader"
	case "amd":
		return "amd-smi metric --temperature   (older ROCm: rocm-smi --showtemp; no ROCm: sensors)"
	default:
		return "cat /sys/class/drm/card*/device/hwmon/hwmon*/temp1_input   (or: sensors)"
	}
}

// Message markers the GPU correlation rule matches (correlate.go
// gpuLoadSignals); checkGPUDevice builds its messages from the same constants.
const (
	gpuLoadMarker = "sustained compute load"
	gpuVRAMMarker = "VRAM usage at"
)

// GPU temperature thresholds (°C), the one source for `dsd health` and the
// `dsd gpu` icons and hints (defined in models, which the collector shares).
const (
	GPUTempEdgeWarnC     = models.GPUTempEdgeWarnC
	GPUTempEdgeCritC     = models.GPUTempEdgeCritC
	GPUTempJunctionWarnC = models.GPUTempJunctionWarnC
	GPUTempJunctionCritC = models.GPUTempJunctionCritC
	GPUTempMemWarnC      = models.GPUTempMemWarnC
	GPUTempMemCritC      = models.GPUTempMemCritC
)

// GPUPowerCapNormal reports a GPU at its power cap where that cap is already
// the hardware maximum and every temperature is below WARN: a healthy card
// under full load (models.GPUDevice.PowerCapNormal). A cap below the maximum,
// a hot sensor, or an unknown maximum is not normal: the WARN stands.
func GPUPowerCapNormal(d models.GPUDevice) bool {
	return d.PowerCapNormal()
}

// GPUPowerText is the power reading for a finding: "(498.0W / 500.0W)", and
// for a cap below the hardware maximum "(498.0W / 500.0W cap, hardware
// maximum 750.0W)".
func GPUPowerText(d models.GPUDevice) string {
	if d.PowerCapBelowMax() {
		return fmt.Sprintf("(%.1fW / %.1fW cap, hardware maximum %.1fW)", d.TDPCurrentW, d.TDPLimitW, d.TDPMaxW)
	}
	return fmt.Sprintf("(%.1fW / %.1fW)", d.TDPCurrentW, d.TDPLimitW)
}

// GPUPowerCapAdvice is the advice for a GPU throttled at its power cap. A cap
// set below the hardware maximum says so and how to raise it, by vendor
// (nvidia-smi -pl; the amdgpu hwmon power1_cap file, in microwatts).
func GPUPowerCapAdvice(d models.GPUDevice) string {
	if !d.PowerCapBelowMax() {
		return "raise the power cap or improve cooling if more performance is needed"
	}
	how := ""
	switch d.Vendor {
	case "nvidia":
		how = fmt.Sprintf(": nvidia-smi -i %d -pl %.0f", d.Index, d.TDPMaxW)
	case "amd":
		how = fmt.Sprintf(": echo %d | sudo tee /sys/class/drm/card%d/device/hwmon/hwmon*/power1_cap", int64(d.TDPMaxW*1e6), d.Index)
	}
	return fmt.Sprintf("the power cap (%.0fW) is set below the hardware maximum (%.0fW); raise it if the lower cap is not deliberate%s", d.TDPLimitW, d.TDPMaxW, how)
}

// GPURASLevel is the verdict for the amdgpu RAS counters: WARN when any block
// counted an uncorrectable error or the card has retired VRAM pages, INFO when
// only corrected or deferred errors were counted, "" when nothing was read or
// everything read is zero. A file that was not read never counts as zero.
func GPURASLevel(d models.GPUDevice) string {
	if d.RAS == nil {
		return ""
	}
	ue, ce, de := gpuRASTotals(d.RAS)
	switch {
	case ue > 0 || (d.RAS.BadPages != nil && *d.RAS.BadPages > 0):
		return "WARN"
	case ce > 0 || de > 0:
		return "INFO"
	}
	return ""
}

// gpuRASTotals sums the per-block counts, saturating instead of wrapping.
func gpuRASTotals(r *models.GPURAS) (ue, ce, de uint64) {
	add := func(a, b uint64) uint64 {
		if a+b < a {
			return math.MaxUint64
		}
		return a + b
	}
	for _, b := range r.Blocks {
		ue, ce = add(ue, b.UE), add(ce, b.CE)
		if b.DE != nil {
			de = add(de, *b.DE)
		}
	}
	return ue, ce, de
}

// GPURASSummary describes the non-zero RAS counts, without the device prefix:
// "3 uncorrectable ECC errors since driver load (umc 3); 2 retired VRAM pages
// recorded on the card". "" when GPURASLevel is "".
func GPURASSummary(d models.GPUDevice) string {
	if GPURASLevel(d) == "" {
		return ""
	}
	ue, ce, de := gpuRASTotals(d.RAS)
	var parts []string
	perBlock := func(get func(models.GPURASBlock) uint64) string {
		var bs []string
		for _, b := range d.RAS.Blocks {
			if n := get(b); n > 0 {
				bs = append(bs, fmt.Sprintf("%s %d", b.Block, n))
			}
		}
		return strings.Join(bs, ", ")
	}
	if ue > 0 {
		parts = append(parts, fmt.Sprintf("%d uncorrectable ECC errors since driver load (%s)", ue,
			perBlock(func(b models.GPURASBlock) uint64 { return b.UE })))
	}
	if d.RAS.BadPages != nil && *d.RAS.BadPages > 0 {
		parts = append(parts, fmt.Sprintf("%d retired VRAM pages recorded on the card", *d.RAS.BadPages))
	}
	if ce > 0 {
		parts = append(parts, fmt.Sprintf("%d corrected ECC errors since driver load (%s)", ce,
			perBlock(func(b models.GPURASBlock) uint64 { return b.CE })))
	}
	if de > 0 {
		parts = append(parts, fmt.Sprintf("%d deferred ECC errors since driver load", de))
	}
	return strings.Join(parts, "; ")
}

// GPURASAdvice returns the hint lines for a RAS finding (amd-smi, ROCm).
func GPURASAdvice(d models.GPUDevice) []string {
	hints := []string{"to inspect: amd-smi metric --ecc-blocks   (totals: amd-smi metric --ecc)"}
	if d.RAS != nil && d.RAS.BadPages != nil && *d.RAS.BadPages > 0 {
		hints = append(hints, "to inspect: amd-smi bad-pages")
	}
	if GPURASLevel(d) == "WARN" {
		hints = append(hints, "to fix: if uncorrectable errors or retired pages keep growing, drain this GPU and contact the vendor")
	}
	return append(hints, "note: error counts restart when the amdgpu driver loads; retired pages are kept on the card")
}

// GPURASUnparsed lists the RAS files that were read but not in the kernel's
// format; the error status of those blocks is unverified, never "0 errors".
func GPURASUnparsed(d models.GPUDevice) []string {
	if d.RAS == nil {
		return nil
	}
	return d.RAS.Unparsed
}

// GPUVRAMFinding is the VRAM-pressure verdict for one card. What follows the
// "VRAM usage at N%" marker; Fix may be empty.
type GPUVRAMFinding struct {
	Level   string // "", "INFO", "WARN" or "CRIT"
	What    string
	Inspect string
	Fix     string
}

// GPUVRAMVerdict judges VRAM pressure by who holds the memory (the holder
// list the collector reads at or above the WARN threshold). Without a list
// (an APU, Intel, a bundle recorded before holders existed) it is
// GPUVRAMLevel with the old advice. With one:
//   - unreadable: INFO, holder unknown (a full card alone is not a fault);
//   - a large part held by no listed process, on a complete list: WARN;
//   - mostly a recognised inference server: INFO, it reserves memory by design;
//   - otherwise: WARN naming the top holders, never CRIT.
//
// A process that names itself like a server is taken at its word: that can
// only lower this WARN to INFO, it hides no other finding.
func GPUVRAMVerdict(d models.GPUDevice) GPUVRAMFinding {
	level := GPUVRAMLevel(d)
	if level == "" {
		return GPUVRAMFinding{}
	}
	inspect, fix := GPUVRAMAdvice(d)
	switch d.HoldersStatus {
	case "":
		return GPUVRAMFinding{Level: level, What: "high memory pressure", Inspect: inspect, Fix: fix}
	case models.GPUHoldersUnreadable:
		what := "holder unknown"
		if d.HoldersReason != "" {
			what += " (" + d.HoldersReason + ")"
		}
		return GPUVRAMFinding{Level: "INFO", What: what, Inspect: inspect}
	}
	s := d.HolderSums()
	if d.HoldersUnownedLarge() {
		return GPUVRAMFinding{Level: "WARN",
			What:    fmt.Sprintf("%s in use with no owner: no listed process holds it", gpuGiB(s.Unowned)),
			Inspect: inspect,
			Fix:     "memory no process holds is often left by a process that exited uncleanly or a driver leak; a driver reload or reboot frees it"}
	}
	if top, ok := recognisedHolder(d, s); ok {
		return GPUVRAMFinding{Level: "INFO",
			What:    fmt.Sprintf("held by %s (%s), which reserves memory by design", top.Server, holderText(top)),
			Inspect: "expected for an inference server; lower its memory share only if other work needs this card"}
	}
	what := "held by " + topHolders(d.Holders, 3)
	if len(d.Holders) == 0 {
		what = "not held by a listed process"
		if d.HoldersReason != "" {
			what += " (" + d.HoldersReason + ")"
		}
	}
	return GPUVRAMFinding{Level: "WARN", What: what, Inspect: inspect, Fix: fix}
}

// recognisedHolder returns the largest recognised holder when recognised
// servers hold most of the memory: more than the other processes and at
// least half of what is in use. With no sizes at all, when every holder is
// recognised.
func recognisedHolder(d models.GPUDevice, s models.GPUHolderSums) (models.GPUMemHolder, bool) {
	var top models.GPUMemHolder
	found := false
	for _, h := range d.Holders {
		if h.Server == "" {
			continue
		}
		if !found || holderBytes(h) > holderBytes(top) {
			top, found = h, true
		}
	}
	if !found {
		return top, false
	}
	if s.Recognised+s.Unrecognised == 0 {
		return top, s.UnknownSize == len(d.Holders) && allRecognised(d.Holders)
	}
	return top, s.Recognised > s.Unrecognised && 2*s.Recognised >= d.VRAMUsedBytes()
}

func allRecognised(hs []models.GPUMemHolder) bool {
	for _, h := range hs {
		if h.Server == "" {
			return false
		}
	}
	return true
}

func holderBytes(h models.GPUMemHolder) uint64 {
	if h.Bytes == nil {
		return 0
	}
	return *h.Bytes
}

// topHolders names the n largest holders, largest first.
func topHolders(hs []models.GPUMemHolder, n int) string {
	sorted := append([]models.GPUMemHolder(nil), hs...)
	slices.SortStableFunc(sorted, func(a, b models.GPUMemHolder) int { return cmp.Compare(holderBytes(b), holderBytes(a)) })
	parts := make([]string, 0, n+1)
	for i, h := range sorted {
		if i == n {
			parts = append(parts, fmt.Sprintf("%d more", len(sorted)-n))
			break
		}
		parts = append(parts, h.Name+" ("+holderText(h)+")")
	}
	return strings.Join(parts, ", ")
}

// holderText is "pid N, X.X GB" (or "size unknown").
func holderText(h models.GPUMemHolder) string {
	if h.Bytes == nil {
		return fmt.Sprintf("pid %d, size unknown", h.PID)
	}
	return fmt.Sprintf("pid %d, %s", h.PID, gpuGiB(*h.Bytes))
}

// GPUHolderLine renders one holder for `dsd gpu`.
func GPUHolderLine(h models.GPUMemHolder) string {
	s := h.Name + " (" + holderText(h) + ")"
	if h.Server != "" {
		s += " — " + h.Server
	}
	return s
}

func gpuGiB(b uint64) string { return fmt.Sprintf("%.1f GB", float64(b)/(1<<30)) }
