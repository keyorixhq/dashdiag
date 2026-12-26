package collectors

import (
	"strings"

	"github.com/keyorixhq/dashdiag/internal/source"
)

// PCIGPUPresent reports an NVIDIA (0x10de) or AMD (0x1002) GPU on the PCI bus
// (display class 0x03xxxx, or processing accelerator 0x1200xx as on AMD
// Instinct), whether or not a driver is bound. `dsd capture --raw` uses it
// next to the DRM card scan: a GPU with no driver has no /sys/class/drm card
// node, and its capture still needs the GPU collector. Reads go through the
// active source so the bundle records them; probes, so a bundle from before
// this read does not count the miss as a gap.
func PCIGPUPresent() bool {
	src := curSource()
	devs, err := source.GlobProbe(src, "/sys/bus/pci/devices/*")
	if err != nil {
		return false
	}
	for _, d := range capDirEntries(devs) {
		vendor := strings.ToLower(probeAttr(src, d+"/vendor"))
		if vendor != "0x10de" && vendor != "0x1002" {
			continue
		}
		if isAMDGPUClass(probeAttr(src, d+"/class")) {
			return true
		}
	}
	return false
}

// isAMDGPUClass reports a PCI class that is a GPU: display controller (0x03xxxx)
// or processing accelerator (0x1200xx, AMD Instinct). The name predates its
// use for NVIDIA in PCIGPUPresent.
func isAMDGPUClass(class string) bool {
	c := strings.ToLower(strings.TrimPrefix(strings.ToLower(class), "0x"))
	return len(c) == 6 && (strings.HasPrefix(c, "03") || strings.HasPrefix(c, "1200"))
}

// probeAttr reads a small sysfs attribute through source.ReadFileProbe,
// trimmed; "" on any error.
func probeAttr(src source.Source, path string) string {
	b, err := source.ReadFileProbe(src, path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(capFileBytes(b)))
}
