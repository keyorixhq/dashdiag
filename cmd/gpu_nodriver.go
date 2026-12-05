package cmd

import "os"

// nvidiaModuleLoaded reports whether the nvidia kernel module is loaded at all.
// A GPU with no bound driver while the module IS loaded means the module
// refused the device (probe failed), not that no driver is installed.
func nvidiaModuleLoaded() bool {
	_, err := os.Stat("/sys/module/nvidia")
	return err == nil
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
