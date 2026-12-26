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
// `dsd gpu` icons and hints. Memory is HBM/GDDR, rated hotter than the die.
const (
	GPUTempEdgeWarnC     = 80
	GPUTempEdgeCritC     = 90
	GPUTempJunctionWarnC = 90
	GPUTempJunctionCritC = 100
	GPUTempMemWarnC      = 95
	GPUTempMemCritC      = 105
)

// gpuTempsBelowWarn reports every temperature sensor plausible and below its
// WARN threshold. An absent sensor reads 0 and counts as below.
func gpuTempsBelowWarn(d models.GPUDevice) bool {
	for _, s := range []struct{ c, warn int }{
		{d.TempC, GPUTempEdgeWarnC},
		{d.TempJunctionC, GPUTempJunctionWarnC},
		{d.TempMemC, GPUTempMemWarnC},
	} {
		if !GPUTempPlausible(s.c) || s.c >= s.warn {
			return false
		}
	}
	return true
}

// GPUPowerCapNormal reports a GPU drawing at its power cap where that cap is
// already the hardware maximum (power1_cap == power1_cap_max) and every
// temperature is below its WARN threshold: a healthy card under full load,
// with no cap left to raise. A cap below the maximum, a hot sensor, or an
// unknown maximum (NVIDIA, older AMD) is not normal: today's WARN stands.
func GPUPowerCapNormal(d models.GPUDevice) bool {
	if !d.Throttling || d.TDPMaxW <= 0 || d.TDPLimitW <= 0 {
		return false
	}
	// power1_cap and power1_cap_max are integer microwatts; allow rounding.
	if d.TDPLimitW < d.TDPMaxW-0.5 {
		return false
	}
	return gpuTempsBelowWarn(d)
}
