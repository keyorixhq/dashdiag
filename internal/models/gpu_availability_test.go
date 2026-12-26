package models

import "testing"

// TestGPUInfoIsAvailable: a GPU check that found nothing is not applicable
// (reported as not_present), never a bare OK.
func TestGPUInfoIsAvailable(t *testing.T) {
	cases := []struct {
		name string
		info GPUInfo
		want bool
	}{
		{"nothing found", GPUInfo{}, false},
		{"device", GPUInfo{Devices: []GPUDevice{{Name: "MI300X"}}}, true},
		{"no driver", GPUInfo{NoDriver: []GPUDetected{{Vendor: "amd"}}}, true},
		{"nvidia status only", GPUInfo{Status: "nvidia-driver-mismatch"}, true},
	}
	for _, c := range cases {
		if got := c.info.IsAvailable(); got != c.want {
			t.Errorf("%s: IsAvailable = %v, want %v", c.name, got, c.want)
		}
		if got := (&c.info).IsAvailable(); got != c.want {
			t.Errorf("%s: (*GPUInfo).IsAvailable = %v, want %v", c.name, got, c.want)
		}
	}
}
