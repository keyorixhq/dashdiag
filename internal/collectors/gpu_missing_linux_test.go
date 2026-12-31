//go:build linux

package collectors

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// Fake hosts for DD-GPU-MISSING-1: GPUs the kernel has bound to the vendor
// driver against the GPUs the vendor stack serves. Synthetic data only; the
// same cases run live under scripts/fake-gpu-matrix.py.

func h100Row(idx int) string {
	return fmt.Sprintf("%d, NVIDIA H100 80GB HBM3, 35, 0, 1, 81559, 70.50, 550.54.15, 700.00", idx)
}

// nvAddr is the sysfs address of fake GPU i; nvBusID the same in nvidia-smi
// form (8-digit domain, upper case).
func nvAddr(i int) string  { return fmt.Sprintf("0000:%02x:00.0", 0x18+0x10*i) }
func nvBusID(i int) string { return strings.ToUpper(fmt.Sprintf("0000%s", nvAddr(i))) }

func nvidiaPCI(addr string) pciFn {
	return pciFn{addr, "0x10de", "0x030200", "DRIVER=nvidia\nPCI_ID=10DE:2330\nPCI_SLOT_NAME=" + addr + "\n"}
}

// seedNvidiaHost seeds n GPUs bound to nvidia, of which nvidia-smi lists the
// ones in listed; extra PCI functions are added to the listing.
func seedNvidiaHost(b *source.Bundle, n int, listed []int, extra ...pciFn) {
	b.PutGlob(gpuDRMCardGlob, nil)
	b.PutCached("platform/container-context", []byte(`{"InContainer":false}`))
	rows := make([]string, 0, len(listed))
	bus := make([]string, 0, len(listed))
	for i, idx := range listed {
		rows = append(rows, h100Row(i))
		bus = append(bus, fmt.Sprintf("%d, %s", i, nvBusID(idx)))
	}
	b.PutCmd("nvidia-smi", nvidiaSMIQueryArgs, strings.Join(rows, "\n")+"\n", 0)
	b.PutCmd("nvidia-smi", nvidiaSMIBusIDArgs, strings.Join(bus, "\n")+"\n", 0)
	fns := append([]pciFn(nil), extra...)
	for i := 0; i < n; i++ {
		fns = append(fns, nvidiaPCI(nvAddr(i)))
	}
	seedPCI(b, fns...)
}

func collectGPU(t *testing.T) *models.GPUInfo {
	t.Helper()
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	got, err := NewGPUCollector().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return got.(*models.GPUInfo)
}

// 8 cards bound to nvidia, nvidia-smi lists 7: the one it skips (the 4th) is
// named by its address. Before the fix: 7 healthy GPUs, nothing else.
func TestGPUCollect_NvidiaBoundNotListed(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		seedNvidiaHost(b, 8, []int{0, 1, 2, 4, 5, 6, 7})
	})
	info := collectGPU(t)
	if len(info.Devices) != 7 {
		t.Fatalf("Devices = %d, want 7", len(info.Devices))
	}
	want := models.GPUDetected{Name: "NVIDIA GPU (2330)", Vendor: "nvidia", PCIAddr: nvAddr(3)}
	if len(info.Missing) != 1 || info.Missing[0] != want {
		t.Errorf("Missing = %+v, want [%+v]", info.Missing, want)
	}
	if got := info.Devices[3].PCIAddr; got != nvAddr(4) {
		t.Errorf("Devices[3].PCIAddr = %q, want %q (index 3 is the 5th card)", got, nvAddr(4))
	}
}

// All bound cards listed, plus functions that must not count: the card's HDMI
// audio function (class 0403), an SR-IOV VF of a vGPU host (physfn), a card
// passed through with vfio-pci, and one on nouveau.
func TestGPUCollect_NvidiaAllListedNoFalseMissing(t *testing.T) {
	vf := nvidiaPCI("0000:18:00.4")
	withFixtureSource(t, func(b *source.Bundle) {
		seedNvidiaHost(b, 2, []int{0, 1},
			pciFn{"0000:18:00.1", "0x10de", "0x040300", "DRIVER=snd_hda_intel\nPCI_SLOT_NAME=0000:18:00.1\n"},
			vf,
			pciFn{"0000:a0:00.0", "0x10de", "0x030200", "DRIVER=vfio-pci\nPCI_SLOT_NAME=0000:a0:00.0\n"},
			pciFn{"0000:b0:00.0", "0x10de", "0x030000", "DRIVER=nouveau\nPCI_SLOT_NAME=0000:b0:00.0\n"},
		)
		b.PutStat("/sys/bus/pci/devices/0000:18:00.4/physfn", source.FileMeta{IsDir: true})
	})
	info := collectGPU(t)
	if len(info.Devices) != 2 || len(info.Missing) != 0 {
		t.Errorf("Devices=%d Missing=%+v, want 2 and none", len(info.Devices), info.Missing)
	}
	if info.Devices[0].PCIAddr != nvAddr(0) || info.Devices[1].PCIAddr != nvAddr(1) {
		t.Errorf("PCIAddr = %q, %q", info.Devices[0].PCIAddr, info.Devices[1].PCIAddr)
	}
}

// MIG: --query-gpu lists physical GPUs only (MIG instances are listed by
// nvidia-smi -L and nvidia-smi mig -lgi, not here), so a MIG host is the plain case.
// One physical GPU listed twice must not hide a missing one.
func TestGPUCollect_NvidiaDuplicateBusIDNotTrusted(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutGlob(gpuDRMCardGlob, nil)
		b.PutCached("platform/container-context", []byte(`{"InContainer":false}`))
		b.PutCmd("nvidia-smi", nvidiaSMIQueryArgs, h100Row(0)+"\n"+h100Row(1)+"\n", 0)
		b.PutCmd("nvidia-smi", nvidiaSMIBusIDArgs, "0, "+nvBusID(0)+"\n1, "+nvBusID(0)+"\n", 0)
		seedPCI(b, nvidiaPCI(nvAddr(0)), nvidiaPCI(nvAddr(1)))
	})
	if info := collectGPU(t); len(info.Missing) != 0 {
		t.Errorf("Missing = %+v, want none when the bus-id answer is inconsistent", info.Missing)
	}
}

// In a container /sys/bus/pci shows every GPU of the host, nvidia-smi only the
// ones passed in.
func TestGPUCollect_NvidiaContainerSkipsComparison(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		seedNvidiaHost(b, 8, []int{2})
		b.PutCached("platform/container-context", []byte(`{"InContainer":true}`))
	})
	info := collectGPU(t)
	if len(info.Devices) != 1 || len(info.Missing) != 0 {
		t.Errorf("Devices=%d Missing=%+v, want 1 and none", len(info.Devices), info.Missing)
	}
	if info.Devices[0].PCIAddr != nvAddr(2) {
		t.Errorf("PCIAddr = %q, want %q", info.Devices[0].PCIAddr, nvAddr(2))
	}
}

// A bundle captured before this change recorded the main query but neither
// the bus-id query nor the PCI listing: no new finding, no new gap.
func TestGPUCollect_OldBundleNoNewFindingOrGap(t *testing.T) {
	seed := func(b *source.Bundle) {
		b.PutGlob(gpuDRMCardGlob, nil)
		b.PutCmd("nvidia-smi", nvidiaSMIQueryArgs, h100Row(0)+"\n", 0)
	}
	b := source.NewBundle()
	seed(b)
	rp := source.NewReplay(b)
	prev := SetSource(rp)
	t.Cleanup(func() { SetSource(prev) })
	info := &models.GPUInfo{Devices: []models.GPUDevice{{Index: 0, Vendor: "nvidia"}}}
	applyNvidiaBusIDs(context.Background(), info)
	if len(info.Missing) != 0 || info.Devices[0].PCIAddr != "" {
		t.Errorf("Missing=%+v PCIAddr=%q, want nothing", info.Missing, info.Devices[0].PCIAddr)
	}
	if got := amdBoundWithoutDRM([]models.GPUDevice{{PCIAddr: "0000:83:00.0"}}); got != nil {
		t.Errorf("amdBoundWithoutDRM = %+v, want nil", got)
	}
	if drmPCIAddr("/sys/class/drm/card0/device") != "" || nvidiaDRMBound() {
		t.Error("probe reads answered from nothing")
	}
	if n := rp.Gaps(); n != 0 {
		t.Errorf("Gaps = %d, want 0: the new reads are probes", n)
	}
}

// nvidia-smi exits 0 but prints nothing in the query format. With a card bound
// to nvidia that is "not verified", carrying nvidia-smi's first line; before
// the fix it was an empty GPUInfo ("no GPU").
func TestGPUCollect_NvidiaExit0Unparsed(t *testing.T) {
	for _, out := range []string{
		"Unable to determine the device handle for GPU0000:18:00.0: Unknown Error\n",
		"No devices were found\n",
	} {
		t.Run(out[:10], func(t *testing.T) {
			withFixtureSource(t, func(b *source.Bundle) {
				b.PutGlob(gpuDRMCardGlob, nil)
				b.PutCmd("nvidia-smi", nvidiaSMIQueryArgs, out, 0)
				seedPCI(b, nvidiaPCI(nvAddr(0)))
			})
			info := collectGPU(t)
			if info.Status != gpuStatusSMIUnparsed {
				t.Fatalf("Status = %q, want %q", info.Status, gpuStatusSMIUnparsed)
			}
			if !strings.Contains(info.StatusReason, strings.TrimSpace(out)) {
				t.Errorf("StatusReason = %q, want nvidia-smi's line", info.StatusReason)
			}
		})
	}
}

// Same output on a host where no card is bound to nvidia (nvidia-smi
// installed, GPU on vfio-pci): nothing to verify, nothing reported.
func TestGPUCollect_NvidiaExit0UnparsedNoBoundCard(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutGlob(gpuDRMCardGlob, nil)
		b.PutCmd("nvidia-smi", nvidiaSMIQueryArgs, "No devices were found\n", 0)
		seedPCI(b, pciFn{"0000:a0:00.0", "0x10de", "0x030200", "DRIVER=vfio-pci\n"})
	})
	if info := collectGPU(t); info.Status != "" || len(info.Devices) != 0 {
		t.Errorf("Status=%q Devices=%d, want nothing", info.Status, len(info.Devices))
	}
}

// Some lines unreadable: before the fix they were dropped silently.
func TestGPUCollect_NvidiaPartlyUnparsed(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		seedNvidiaHost(b, 2, []int{0})
		b.PutCmd("nvidia-smi", nvidiaSMIQueryArgs,
			h100Row(0)+"\nUnable to determine the device handle for GPU1: 0000:28:00.0: Unknown Error\x1b[31m\n", 0)
	})
	info := collectGPU(t)
	if len(info.Devices) != 1 || info.SMIUnparsedLines != 1 {
		t.Fatalf("Devices=%d SMIUnparsedLines=%d, want 1 and 1", len(info.Devices), info.SMIUnparsedLines)
	}
	if len(info.Missing) != 0 {
		t.Errorf("Missing = %+v: a card on an unreadable line is not verified, not missing", info.Missing)
	}
	if want := "Unable to determine the device handle for GPU1: 0000:28:00.0: Unknown Error[31m"; info.SMIUnparsed != want {
		t.Errorf("SMIUnparsed = %q, want %q (sanitized)", info.SMIUnparsed, want)
	}
}

// Rows printed before a non-zero exit are devices; the exit is reported.
// Before the fix the rows were thrown away with the exit status.
func TestGPUCollect_NvidiaRowsThenNonZeroExit(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutGlob(gpuDRMCardGlob, nil)
		b.PutCmd("nvidia-smi", nvidiaSMIQueryArgs, h100Row(0)+"\n", 15)
	})
	info := collectGPU(t)
	if len(info.Devices) != 1 || info.SMIUnparsed != "exit status 15" || info.Status != "" {
		t.Errorf("Devices=%d SMIUnparsed=%q Status=%q", len(info.Devices), info.SMIUnparsed, info.Status)
	}
}

func TestSMILine_CapsAndStrips(t *testing.T) {
	got := smiLine(strings.Repeat("x", 300) + "\x07")
	if !strings.HasSuffix(got, "…") || len([]rune(got)) != 161 {
		t.Errorf("smiLine len = %d (%q...)", len([]rune(got)), got[:10])
	}
	if got := smiLine("a\tb\x1b]0;t\x07c"); got != "ab]0;tc" {
		t.Errorf("smiLine = %q", got)
	}
}

func TestNormalizePCIAddr(t *testing.T) {
	for in, want := range map[string]string{
		"00000000:B7:00.0":  "0000:b7:00.0",
		"0000:b7:00.0":      "0000:b7:00.0",
		" 00000001:0A:1F.7": "0001:0a:1f.7",
		"00010000:E1:00.0":  "10000:e1:00.0",
		"10000:e1:00.0":     "10000:e1:00.0",
	} {
		if got, ok := normalizePCIAddr(in); !ok || got != want {
			t.Errorf("normalizePCIAddr(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "N/A", "b7:00.0", "0000:b7:20.0", "0000:b7:00.8", "0000:zz:00.0"} {
		if got, ok := normalizePCIAddr(in); ok {
			t.Errorf("normalizePCIAddr(%q) = %q, want rejected", in, got)
		}
	}
}

// AMD: two MI300X bound to amdgpu, only one has a DRM card. Before the fix
// the second was skipped (bound to amdgpu = not "without driver") and the
// host read as one healthy GPU.
func TestGPUCollect_AMDBoundWithoutDRM(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutGlob(gpuDRMCardGlob, []string{"/sys/class/drm/card1"})
		b.PutFile("/sys/class/drm/card1/device/vendor", []byte("0x1002\n"))
		b.PutFile("/sys/class/drm/card1/device/uevent", []byte("DRIVER=amdgpu\nPCI_ID=1002:74A1\nPCI_SLOT_NAME=0000:83:00.0\n"))
		b.PutCmdNotFound("nvidia-smi", nvidiaSMIQueryArgs)
		seedPCI(b,
			pciFn{"0000:83:00.0", "0x1002", "0x120000", "DRIVER=amdgpu\nPCI_ID=1002:74A1\nPCI_SLOT_NAME=0000:83:00.0\n"},
			pciFn{"0000:93:00.0", "0x1002", "0x120000", "DRIVER=amdgpu\nPCI_ID=1002:74A1\nPCI_SLOT_NAME=0000:93:00.0\n"},
			pciFn{"0000:83:00.1", "0x1002", "0x040300", "DRIVER=snd_hda_intel\n"},
		)
	})
	info := collectGPU(t)
	if len(info.Devices) != 1 || info.Devices[0].PCIAddr != "0000:83:00.0" {
		t.Fatalf("Devices = %+v, want card1 at 0000:83:00.0", info.Devices)
	}
	if len(info.Missing) != 1 || info.Missing[0].PCIAddr != "0000:93:00.0" || info.Missing[0].Vendor != "amd" {
		t.Errorf("Missing = %+v, want the card at 0000:93:00.0", info.Missing)
	}
}

// An AMD card whose address was not read (older bundle): nothing to match
// against, so nothing is reported.
func TestGPUCollect_AMDUnknownAddrNoMissing(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutGlob(gpuDRMCardGlob, []string{"/sys/class/drm/card1"})
		b.PutFile("/sys/class/drm/card1/device/vendor", []byte("0x1002\n"))
		b.PutCmdNotFound("nvidia-smi", nvidiaSMIQueryArgs)
		seedPCI(b, pciFn{"0000:93:00.0", "0x1002", "0x030000", "DRIVER=amdgpu\n"})
	})
	if info := collectGPU(t); len(info.Missing) != 0 {
		t.Errorf("Missing = %+v, want none", info.Missing)
	}
}
