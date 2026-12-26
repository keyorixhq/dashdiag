package collectors

import "strings"

// amdInstinctNames maps AMD (vendor 0x1002) PCI device IDs of Instinct
// accelerators to their product names. Source: the PCI ID Repository,
// pci.ids version 2026.12.25 (https://pci-ids.ucw.cz/read/PC/1002), vendor
// 1002 entries whose bracketed name is a single Instinct product. Vega-era IDs
// shared with Radeon Pro cards are left out. amdgpu's hwmon name is always
// "amdgpu", so without this table the GPU reads as "AMD GPU (74B5)".
var amdInstinctNames = map[string]string{
	"738c": "AMD Instinct MI100",
	"738e": "AMD Instinct MI100",
	"7408": "AMD Instinct MI250X",
	"740c": "AMD Instinct MI250X/MI250",
	"740f": "AMD Instinct MI210",
	"74a0": "AMD Instinct MI300A",
	"74a1": "AMD Instinct MI300X",
	"74a2": "AMD Instinct MI308X",
	"74a5": "AMD Instinct MI325X",
	"74a9": "AMD Instinct MI300X HF",
	"74b5": "AMD Instinct MI300X VF",
	"74b9": "AMD Instinct MI325X VF",
	"74bd": "AMD Instinct MI300X HF",
	"75a0": "AMD Instinct MI350X",
	"75a3": "AMD Instinct MI355X",
	"75a8": "AMD Instinct MI350P",
}

// amdPCIName names an AMD GPU from its PCI device ID (the part after "1002:"
// in uevent PCI_ID): the Instinct product name when the ID is in the table,
// otherwise "AMD GPU (<id>)" as before.
func amdPCIName(deviceID string) string {
	id := strings.TrimSpace(deviceID)
	if n, ok := amdInstinctNames[strings.ToLower(id)]; ok {
		return n
	}
	return "AMD GPU (" + id + ")"
}
