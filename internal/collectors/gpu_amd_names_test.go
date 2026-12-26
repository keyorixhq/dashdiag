package collectors

import "testing"

// DD-AMD-2 item 9: known Instinct device IDs get their product name (pci.ids);
// unknown IDs keep the "AMD GPU (<id>)" text.
func TestAMDPCIName(t *testing.T) {
	t.Parallel()
	for id, want := range map[string]string{
		"74B5":   "AMD Instinct MI300X VF",
		"74b5":   "AMD Instinct MI300X VF",
		"74A1":   "AMD Instinct MI300X",
		"740F\n": "AMD Instinct MI210",
		"687F":   "AMD GPU (687F)",
		"73BF":   "AMD GPU (73BF)",
	} {
		if got := amdPCIName(id); got != want {
			t.Errorf("amdPCIName(%q) = %q, want %q", id, got, want)
		}
	}
}
