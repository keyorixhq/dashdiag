//go:build linux

package collectors

import (
	"context"
	"fmt"
	"sort"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// mi300x8GPUCards is a synthetic 8x MI300X node as amdgpu numbers it: card0 is
// the virtual display (with its connector), each GPU takes one card followed by
// seven amdgpu_xcp_* platform cards whose device/ has no vendor file, so the
// GPUs are card1, card9, ..., card57 and the listing reaches card64. Seeded the
// way the kernel lists it: the widened pattern sees every node (lexical order,
// as filepath.Glob returns it), the single-digit one only card0..card9.
func mi300x8GPUCards(b *source.Bundle) (gpus []string) {
	all := []string{"/sys/class/drm/card0", "/sys/class/drm/card0-Virtual-1"}
	b.PutFile("/sys/class/drm/card0/device/vendor", []byte("0x1af4\n"))
	var pci []pciFn
	for n := 1; n <= 64; n++ {
		card := fmt.Sprintf("/sys/class/drm/card%d", n)
		all = append(all, card)
		if (n-1)%8 != 0 {
			continue // XCP partition node: no device/vendor
		}
		addr := fmt.Sprintf("0000:%02x:00.0", 0x10+n)
		gpus = append(gpus, card)
		b.PutFile(card+"/device/vendor", []byte("0x1002\n"))
		b.PutFile(card+"/device/uevent", []byte("DRIVER=amdgpu\nPCI_ID=1002:74B5\nPCI_SLOT_NAME="+addr+"\n"))
		b.PutFile(card+"/device/gpu_busy_percent", []byte(fmt.Sprintf("%d\n", n)))
		b.PutFile(card+"/device/mem_busy_percent", []byte(fmt.Sprintf("%d\n", n+1)))
		pci = append(pci, pciFn{addr, "0x1002", "0x120000", "DRIVER=amdgpu\nPCI_ID=1002:74B5\n"})
	}
	sort.Strings(all)
	b.PutGlob("/sys/class/drm/card*", all)
	var single []string
	for _, c := range all {
		if len(c) == len("/sys/class/drm/card0") {
			single = append(single, c)
		}
	}
	b.PutGlob("/sys/class/drm/card[0-9]", single)
	seedPCI(b, pci...)
	return gpus
}

// TestAmdCardPaths_EightGPUsAboveCard9: with the single-digit pattern only
// card1 and card9 were found; xcp nodes and the connector are never GPUs.
func TestAmdCardPaths_EightGPUsAboveCard9(t *testing.T) {
	var want []string
	withFixtureSource(t, func(b *source.Bundle) { want = mi300x8GPUCards(b) })
	got := amdCardPaths()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("amdCardPaths = %v\nwant (card-number order) %v", got, want)
	}
}

// TestGPUCollector_Collect_EightGPUsBusyAligned: all eight GPUs are collected,
// in card-number order, each with its own busy sample (the async sampler is
// aligned with the devices by position), and none of them is also reported as
// a GPU without a driver.
func TestGPUCollector_Collect_EightGPUsBusyAligned(t *testing.T) {
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	withFixtureSource(t, func(b *source.Bundle) {
		mi300x8GPUCards(b)
		b.PutCmdNotFound("nvidia-smi", nvidiaSMIQueryArgs)
	})
	got, err := NewGPUCollector().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	info := got.(*models.GPUInfo)
	if len(info.Devices) != 8 || len(info.NoDriver) != 0 {
		t.Fatalf("got %d devices, %d no-driver; want 8 and 0: %+v", len(info.Devices), len(info.NoDriver), info)
	}
	for i, d := range info.Devices {
		n := 1 + 8*i
		if d.Index != n || d.Vendor != "amd" || d.UtilPct != n || d.MemBusyPct != n+1 {
			t.Errorf("device %d = {Index:%d Vendor:%q Util:%d MemBusy:%d}, want {%d amd %d %d}",
				i, d.Index, d.Vendor, d.UtilPct, d.MemBusyPct, n, n, n+1)
		}
	}
}
