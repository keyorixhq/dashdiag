package analysis

import (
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

// GPUVRAMPct is the device's VRAM use in percent: the larger of the MB-based
// and GB-based readings (the collectors fill both from the same numbers).
func GPUVRAMPct(d models.GPUDevice) float64 {
	return max(d.MemUsedPct, d.VRAMUsedPct)
}

// GPUVRAMLevel is the one VRAM-pressure verdict: WARN from 85%, CRIT from 95%,
// "" below or on an APU (its small shared-RAM carve-out fills by design;
// real exhaustion there shows in the system-RAM checks).
func GPUVRAMLevel(d models.GPUDevice) string {
	if d.IsAPU {
		return ""
	}
	return levelPct(GPUVRAMPct(d), 85, 95)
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

// Message markers the GPU correlation rule matches (correlate.go
// gpuLoadSignals); checkGPUDevice builds its messages from the same constants.
const (
	gpuLoadMarker = "sustained compute load"
	gpuVRAMMarker = "VRAM usage at"
)
