package cmd

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
)

// TestPrintHardwareThermalsSection_SplitsCPUAndDrive guards that an NVMe
// "Composite" sensor is listed under "Drive Thermals" (prefixed with its device),
// never under "CPU Thermals". No t.Parallel() — captureStdout swaps os.Stdout.
func TestPrintHardwareThermalsSection_SplitsCPUAndDrive(t *testing.T) {
	info := &models.HardwareInfo{Thermals: []models.HardwareThermal{
		{Sensor: "coretemp", Label: "Package", TempC: 50},
		{Sensor: "nvme", Label: "Composite", TempC: 41, Device: "nvme1"},
	}}
	out := captureStdout(t, func() { printHardwareThermalsSection(info, output.ModePlain) })

	cpuIdx := strings.Index(out, "CPU Thermals")
	driveIdx := strings.Index(out, "Drive Thermals")
	if cpuIdx < 0 || driveIdx < 0 || cpuIdx > driveIdx {
		t.Fatalf("want CPU Thermals then Drive Thermals sections, got:\n%s", out)
	}
	if !strings.Contains(out[driveIdx:], "nvme1 Composite") {
		t.Errorf("drive group must label the sensor with its device, got:\n%s", out[driveIdx:])
	}
	if strings.Contains(out[cpuIdx:driveIdx], "Composite") {
		t.Errorf("NVMe Composite leaked into CPU Thermals:\n%s", out[cpuIdx:driveIdx])
	}
}
