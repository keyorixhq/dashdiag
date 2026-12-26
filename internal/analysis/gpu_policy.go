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
