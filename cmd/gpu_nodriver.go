package cmd

import (
	"github.com/keyorixhq/dashdiag/internal/collectors"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// kernelModuleLoaded reports /sys/module/<name> present, read through the
// active source so `dsd capture --raw` records it and `dsd replay` answers for
// the captured host, not the replaying one. A probe: a bundle from before this
// read does not count the miss as a gap.
func kernelModuleLoaded(name string) bool {
	_, err := source.StatProbe(collectors.ActiveSource(), "/sys/module/"+name)
	return err == nil
}

// nvidiaModuleLoaded reports whether the nvidia kernel module is loaded at all.
// A GPU with no bound driver while the module IS loaded means the module
// refused the device (probe failed), not that no driver is installed.
func nvidiaModuleLoaded() bool {
	return kernelModuleLoaded("nvidia")
}

// nvidiaNoDriverHint returns the arrow lines shown under a NVIDIA GPU that has
// no driver bound, for the given distro ID (os-release ID) and module state.
func nvidiaNoDriverHint(distroID string, moduleLoaded bool) []string {
	var lines []string
	if moduleLoaded {
		lines = append(lines,
			"  → the nvidia kernel module is loaded but did not bind to this GPU — check: dmesg | grep NVRM",
			"  → \"not supported by open kernel modules\" means this GPU (Pascal or older) needs the proprietary modules, not the -open ones")
	}
	switch distroID {
	case "ubuntu":
		lines = append(lines, "  → install: ubuntu-drivers install  (or apt-get install nvidia-driver-<branch>, proprietary variant for older GPUs)")
	case "debian":
		lines = append(lines, "  → install: apt-get install nvidia-driver")
	case "rhel", "centos", "rocky", "almalinux", "ol", "fedora", "amzn":
		lines = append(lines, "  → install: dnf install akmod-nvidia  (Fedora: RPM Fusion; RHEL family: NVIDIA's CUDA/driver repository)")
	default:
		lines = append(lines, "  → install: the proprietary NVIDIA driver from your distribution or NVIDIA's repository")
	}
	return lines
}

// amdgpuModuleLoaded reports whether the amdgpu kernel module is loaded.
func amdgpuModuleLoaded() bool {
	return kernelModuleLoaded("amdgpu")
}

// amdNoDriverHint returns the arrow lines shown under an AMD GPU that has no
// driver bound. amdgpu is in-tree and open, so there is no proprietary package
// to name; a datacenter part (Instinct) usually needs AMD's amdgpu-dkms.
func amdNoDriverHint(moduleLoaded bool) []string {
	if moduleLoaded {
		return []string{
			"  → the amdgpu kernel module is loaded but did not bind to this GPU — check: dmesg | grep -i amdgpu",
			"  → a device unbound by hand can be rebound: echo <pci-addr> > /sys/bus/pci/drivers/amdgpu/bind",
		}
	}
	return []string{
		"  → load: modprobe amdgpu  (check that modprobe.blacklist=amdgpu / nomodeset are not on the kernel command line)",
		"  → module missing: install amdgpu-dkms from AMD's ROCm repository (Instinct), or your kernel's extra-modules package",
	}
}
