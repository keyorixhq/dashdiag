package cmd

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
)

// DD-GPU-MISSING-1: `dsd gpu` shows the cards the vendor stack does not serve
// and an nvidia-smi answer it could not read, with the same verdict as
// `dsd health` (CRIT for a missing card, WARN for unreadable output).

var eightMinusOne = &models.GPUInfo{
	Devices: []models.GPUDevice{{Index: 0, Name: "NVIDIA H100 80GB HBM3", Vendor: "nvidia", PCIAddr: "0000:18:00.0", TempC: 35, MemTotalMB: 81559}},
	Missing: []models.GPUDetected{{Name: "NVIDIA GPU (2330)", Vendor: "nvidia", PCIAddr: "0000:48:00.0"}},
}

func TestGPUConcerns_MissingIsCrit(t *testing.T) {
	if crits, _ := gpuConcerns(eightMinusOne); crits != 1 {
		t.Errorf("crits = %d, want 1", crits)
	}
	amd := &models.GPUInfo{Missing: []models.GPUDetected{{Name: "AMD GPU", Vendor: "amd", PCIAddr: "0000:93:00.0"}}}
	if crits, _ := gpuConcerns(amd); crits != 1 {
		t.Errorf("amd crits = %d, want 1", crits)
	}
}

func TestGPUConcerns_UnparsedIsWarn(t *testing.T) {
	for _, info := range []*models.GPUInfo{
		{Status: "nvidia-smi-unparsed", StatusReason: "nvidia-smi listed no GPU dsd can read: No devices were found"},
		{Devices: eightMinusOne.Devices, SMIUnparsed: "Unable to determine the device handle", SMIUnparsedLines: 1},
	} {
		if crits, warns := gpuConcerns(info); crits != 0 || warns != 1 {
			t.Errorf("%+v: crits=%d warns=%d, want 0 and 1", info, crits, warns)
		}
	}
}

func TestCmdHealthConsistency_GPUMissing(t *testing.T) {
	for name, info := range map[string]*models.GPUInfo{
		"nvidia missing": eightMinusOne,
		"amd missing":    {Missing: []models.GPUDetected{{Name: "AMD GPU", Vendor: "amd", PCIAddr: "0000:93:00.0"}}},
		"smi unparsed":   {Status: "nvidia-smi-unparsed", StatusReason: "nvidia-smi listed no GPU dsd can read: no output"},
		"smi partial":    {Devices: eightMinusOne.Devices, SMIUnparsed: "garbage", SMIUnparsedLines: 2},
	} {
		t.Run(name, func(t *testing.T) {
			if !healthHasConcern(t, "GPU", info) {
				t.Error("dsd health raised no concern")
			}
			assertGPUConsistent(t, info)
		})
	}
}

func TestPrintGPUReport_MissingAndAddress(t *testing.T) {
	out := captureStdout(t, func() { printGPUReport(eightMinusOne, 0, output.ModePlain, cleanVerdict()) })
	for _, want := range []string{
		"[NVIDIA H100 80GB HBM3] @ 0000:18:00.0  GPU 0",
		"NVIDIA GPU (2330) @ 0000:48:00.0",
		"nvidia-smi does not list it",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "No GPU") {
		t.Errorf("reported no GPU:\n%s", out)
	}
}

func TestPrintGPUReport_UnparsedNotNoGPU(t *testing.T) {
	info := &models.GPUInfo{Status: "nvidia-smi-unparsed", StatusReason: "nvidia-smi listed no GPU dsd can read: No devices were found"}
	out := captureStdout(t, func() { printGPUReport(info, 0, output.ModePlain, cleanVerdict()) })
	if !strings.Contains(out, "No devices were found") || !strings.Contains(out, "not verified") {
		t.Errorf("unparsed status not shown:\n%s", out)
	}
	if gpuNothingFound(info) {
		t.Error("gpuNothingFound = true: JSON would print []")
	}
}
