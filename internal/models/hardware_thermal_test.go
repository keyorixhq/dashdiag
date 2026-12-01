package models

import "testing"

func TestHardwareThermal_IsDriveSensor(t *testing.T) {
	for sensor, want := range map[string]bool{"nvme": true, "drivetemp": true, "k10temp": false, "coretemp": false} {
		if got := (HardwareThermal{Sensor: sensor}).IsDriveSensor(); got != want {
			t.Errorf("IsDriveSensor(%q) = %v, want %v", sensor, got, want)
		}
	}
}
