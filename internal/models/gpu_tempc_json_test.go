package models

import (
	"encoding/json"
	"strings"
	"testing"
)

// DD-AMD-2 item 8: temp_c is left out when the edge temperature was not
// measured (no edge sensor reads 0), for every vendor; a real reading stays.
func TestGPUDeviceJSON_TempCOmittedWhenNotMeasured(t *testing.T) {
	for _, v := range []string{"amd", "nvidia", "intel", ""} {
		b, err := json.Marshal(GPUDevice{Name: "GPU", Vendor: v, TempJunctionC: 60, TempMemC: 44})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), `"temp_c"`) {
			t.Errorf("vendor %q: unmeasured edge temperature must be omitted, got %s", v, b)
		}
	}
	b, _ := json.Marshal(GPUDevice{Name: "GPU", Vendor: "nvidia", TempC: 55})
	if !strings.Contains(string(b), `"temp_c":55`) {
		t.Errorf("a measured edge temperature must stay, got %s", b)
	}
	var back GPUDevice
	if err := json.Unmarshal([]byte(`{"index":0,"name":"GPU"}`), &back); err != nil || back.TempC != 0 {
		t.Errorf("a record without temp_c must decode as not measured: %+v %v", back, err)
	}
}
