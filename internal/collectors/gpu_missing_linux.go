//go:build linux

package collectors

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// GPUs the kernel sees against GPUs the vendor stack serves. A card bound to
// nvidia that nvidia-smi does not list, or bound to amdgpu with no DRM device,
// is unusable and unmonitored; without this comparison the host read as
// "GPU healthy" with one card fewer.

const gpuStatusSMIUnparsed = "nvidia-smi-unparsed"

var nvidiaSMIArgs = []string{
	"--query-gpu=index,name,temperature.gpu,utilization.gpu,memory.used,memory.total,power.draw,driver_version,power.limit",
	"--format=csv,noheader,nounits",
}

// nvidiaSMIBusIDArgs asks for the PCI address of every GPU nvidia-smi lists.
// pci.bus_id is "domain:bus:device.function" in hex with an 8-digit domain and
// upper-case letters ("00000000:B7:00.0", nvidia-smi --help-query-gpu).
var nvidiaSMIBusIDArgs = []string{"--query-gpu=index,pci.bus_id", "--format=csv,noheader"}

// collectNvidia runs the nvidia-smi query and fills info. The exit status is
// not trusted either way: rows that parse are devices even after a non-zero
// exit, and an exit 0 with no readable row on a host with a card bound to
// nvidia is "not verified", never "no GPU".
func collectNvidia(ctx context.Context, info *models.GPUInfo, nvidiaPresent bool) {
	res, err := curSource().Run(ctx, "nvidia-smi", nvidiaSMIArgs...)
	if err != nil {
		classifyNvidiaFailure(ctx, info, nvidiaPresent)
		return
	}
	var unparsed []string
	for _, line := range strings.Split(strings.TrimSpace(string(res.Stdout)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		dev, driverVer, perr := parseNvidiaSMILine(line)
		if perr != nil {
			unparsed = append(unparsed, line)
			continue
		}
		dev.Vendor = gpuDriverNvidia
		dev.DRMDriver = gpuDriverNvidia
		if driverVer != "" && info.DriverVersion == "" {
			info.DriverVersion = driverVer
		}
		if dev.UtilPct >= 50 || dev.TempC >= 70 {
			dev.Processes = collectGPUProcesses(ctx)
		}
		info.Devices = append(info.Devices, dev)
	}
	if len(info.Devices) == 0 {
		if res.ExitCode != 0 {
			classifyNvidiaFailure(ctx, info, nvidiaPresent)
			return
		}
		// Exit 0, nothing readable ("No devices were found", "Unable to
		// determine the device handle ..."). Silent only when no card is bound
		// to nvidia (nvidia-smi installed on a host without one, or vfio).
		if len(nvidiaBoundPCI(curSource())) > 0 || nvidiaDRMBound() {
			msg := smiLine(firstLine(string(res.Stdout) + "\n" + string(res.Stderr)))
			if msg == "" {
				msg = "no output"
			}
			info.Status = gpuStatusSMIUnparsed
			info.StatusReason = "nvidia-smi listed no GPU dsd can read: " + msg
		}
		return
	}
	switch {
	case len(unparsed) > 0:
		info.SMIUnparsed, info.SMIUnparsedLines = smiLine(unparsed[0]), len(unparsed)
	case res.ExitCode != 0:
		msg := smiLine(firstLine(string(res.Stderr)))
		if msg == "" {
			msg = fmt.Sprintf("exit status %d", res.ExitCode)
		}
		info.SMIUnparsed = msg
	}
	applyNvidiaECC(ctx, info)
	applyNvidiaBusIDs(ctx, info)
	applyNvidiaPowerMax(ctx, info)
}

// applyNvidiaPowerMax sets TDPMaxW from power.max_limit ("the maximum value in
// watts that power limit can be set to", nvidia-smi --help-query-gpu) and
// settles the power flags again: at a cap that is the maximum, with normal
// temperatures, the card is not throttled. A separate query, as a probe, so
// the main query and older bundles stay as they were; a GPU without the field
// answers [N/A] and keeps an unknown maximum.
func applyNvidiaPowerMax(ctx context.Context, info *models.GPUInfo) {
	res, err := source.RunProbe(ctx, curSource(), "nvidia-smi", "--query-gpu=index,power.max_limit", "--format=csv,noheader,nounits")
	if err != nil || res.ExitCode != 0 {
		return
	}
	for _, line := range strings.Split(strings.TrimSpace(string(res.Stdout)), "\n") {
		f := strings.Split(line, ",")
		if len(f) != 2 {
			continue
		}
		idx, err := strconv.Atoi(strings.TrimSpace(f[0]))
		if err != nil {
			continue
		}
		w, ok := parseFiniteFloat(strings.TrimSpace(f[1]))
		if !ok || w <= 0 || w > 10000 {
			continue
		}
		for i := range info.Devices {
			if d := &info.Devices[i]; d.Vendor == gpuDriverNvidia && d.Index == idx {
				d.TDPMaxW = w
				d.SettlePower()
			}
		}
	}
}

// smiLine makes one line of nvidia-smi output safe to show: printable runes
// only, at most 160 of them.
func smiLine(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range strings.TrimSpace(s) {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			continue
		}
		if n == 160 {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// applyNvidiaBusIDs sets PCIAddr on the NVIDIA devices and lists the cards
// bound to nvidia that nvidia-smi does not list (GPUInfo.Missing).
//
// The comparison runs only when every input was read: the bus-id query
// answered with one readable row per listed GPU, and the PCI listing was read.
// A bundle captured before this query never recorded it (a probe: no gap, no
// finding). After main-query output dsd could not read (SMIUnparsed) a card
// may be on an unreadable line rather than missing; that is already reported
// as not verified, so the comparison is skipped. Inside a container nvidia-smi sees only the GPUs passed in while
// /sys/bus/pci shows the whole host, so the comparison is skipped there.
func applyNvidiaBusIDs(ctx context.Context, info *models.GPUInfo) {
	src := curSource()
	res, err := source.RunProbe(ctx, src, "nvidia-smi", nvidiaSMIBusIDArgs...)
	if err != nil || res.ExitCode != 0 {
		return
	}
	byIndex := map[int]string{}
	complete := true
	for _, line := range strings.Split(strings.TrimSpace(string(res.Stdout)), "\n") {
		idx, addr, ok := parseNvidiaBusIDLine(line)
		if !ok {
			complete = false
			continue
		}
		byIndex[idx] = addr
	}
	listed := map[string]bool{}
	for i := range info.Devices {
		d := &info.Devices[i]
		if d.Vendor != gpuDriverNvidia {
			continue
		}
		addr, ok := byIndex[d.Index]
		if !ok {
			complete = false
			continue
		}
		d.PCIAddr = addr
		listed[addr] = true
	}
	if !complete || len(byIndex) != len(listed) || info.SMIUnparsed != "" {
		return
	}
	if ContainerContextViaSource().InContainer {
		return
	}
	for _, fn := range nvidiaBoundPCI(src) {
		if !listed[fn.PCIAddr] {
			info.Missing = append(info.Missing, fn)
		}
	}
}

// parseNvidiaBusIDLine reads "3, 00000000:B7:00.0".
func parseNvidiaBusIDLine(line string) (int, string, bool) {
	idxStr, bus, ok := strings.Cut(line, ",")
	if !ok {
		return 0, "", false
	}
	idx, err := strconv.Atoi(strings.TrimSpace(idxStr))
	if err != nil || idx < 0 {
		return 0, "", false
	}
	addr, ok := normalizePCIAddr(bus)
	return idx, addr, ok
}

// normalizePCIAddr turns a PCI address in nvidia-smi form (8-digit domain,
// upper case) or sysfs form into the sysfs form: "0000:b7:00.0", and a domain
// above 0xffff (Intel VMD) as sysfs prints it, "10000:e1:00.0".
func normalizePCIAddr(s string) (string, bool) {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(s)), ":")
	if len(parts) != 3 {
		return "", false
	}
	devFn := strings.Split(parts[2], ".")
	if len(devFn) != 2 {
		return "", false
	}
	dom, e1 := strconv.ParseUint(parts[0], 16, 32)
	bus, e2 := strconv.ParseUint(parts[1], 16, 8)
	dev, e3 := strconv.ParseUint(devFn[0], 16, 8)
	fn, e4 := strconv.ParseUint(devFn[1], 16, 8)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || dev > 0x1f || fn > 7 {
		return "", false
	}
	return fmt.Sprintf("%04x:%02x:%02x.%x", dom, bus, dev, fn), true
}

// pciFunc is one GPU function from /sys/bus/pci/devices, read with probes.
type pciFunc struct {
	addr, driver, pciID string
}

// gpuPCIFuncs lists the display-class (and, for AMD, processing-accelerator)
// PCI functions of one vendor. ok is false when the listing was not read
// (a bundle from before the PCI scans).
func gpuPCIFuncs(src source.Source, vendor string) ([]pciFunc, bool) {
	devs, err := source.GlobProbe(src, "/sys/bus/pci/devices/*")
	if err != nil {
		return nil, false
	}
	var out []pciFunc
	for _, d := range capDirEntries(devs) {
		if !strings.EqualFold(probeAttr(src, d+"/vendor"), vendor) {
			continue
		}
		if !isGPUPCIClass(probeAttr(src, d+"/class")) {
			continue
		}
		fn := pciFunc{addr: filepath.Base(d)}
		for _, line := range strings.Split(probeAttr(src, d+gpuUeventFile), "\n") {
			switch {
			case strings.HasPrefix(line, "DRIVER="):
				fn.driver = strings.TrimSpace(strings.TrimPrefix(line, "DRIVER="))
			case strings.HasPrefix(line, gpuPCIIDPrefix):
				if parts := strings.SplitN(strings.TrimPrefix(line, gpuPCIIDPrefix), ":", 2); len(parts) == 2 {
					fn.pciID = strings.TrimSpace(parts[1])
				}
			}
		}
		out = append(out, fn)
	}
	return out, true
}

// nvidiaBoundPCI lists the NVIDIA display functions (class 0x03xx) bound to
// the nvidia driver. SR-IOV virtual functions (a physfn link, as on a vGPU
// host) are left out: nvidia-smi lists the physical GPU only. The card's
// audio, USB and NVSwitch functions carry other classes; vfio-pci and nouveau
// are other drivers.
func nvidiaBoundPCI(src source.Source) []models.GPUDetected {
	fns, _ := gpuPCIFuncs(src, "0x10de")
	var out []models.GPUDetected
	for _, fn := range fns {
		addr, ok := normalizePCIAddr(fn.addr)
		if fn.driver != gpuDriverNvidia || !ok {
			continue
		}
		if _, err := source.StatProbe(src, "/sys/bus/pci/devices/"+fn.addr+"/physfn"); err == nil {
			continue
		}
		name := "NVIDIA GPU"
		if fn.pciID != "" {
			name += " (" + fn.pciID + ")"
		}
		out = append(out, models.GPUDetected{Name: name, Vendor: gpuDriverNvidia, PCIAddr: addr})
	}
	return out
}

// nvidiaDRMBound reports a DRM card of an NVIDIA GPU bound to nvidia
// (nvidia-drm loaded).
func nvidiaDRMBound() bool {
	src := curSource()
	for _, card := range drmCards() {
		if !strings.EqualFold(probeAttr(src, card+"/device/vendor"), "0x10de") {
			continue
		}
		if ueventValue(probeAttr(src, card+"/device"+gpuUeventFile), "DRIVER") == gpuDriverNvidia {
			return true
		}
	}
	return false
}

// ueventValue returns KEY's value from a uevent file's text.
func ueventValue(uevent, key string) string {
	for _, line := range strings.Split(uevent, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), key+"="); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// drmPCIAddr is the PCI address of a DRM card's device, from its uevent
// (PCI_SLOT_NAME, which the kernel's PCI uevent always carries). A probe:
// "" when not read.
func drmPCIAddr(devPath string) string {
	addr, ok := normalizePCIAddr(ueventValue(probeAttr(curSource(), devPath+gpuUeventFile), "PCI_SLOT_NAME"))
	if !ok {
		return ""
	}
	return addr
}

// amdBoundWithoutDRM lists the AMD GPUs bound to amdgpu with no DRM card:
// the driver claimed the card but did not bring it up. Compared only when
// every collected AMD card has a known PCI address and the PCI listing was
// read; otherwise nothing can be matched and nothing is reported.
func amdBoundWithoutDRM(amd []models.GPUDevice) []models.GPUDetected {
	have := map[string]bool{}
	for _, d := range amd {
		if d.PCIAddr == "" {
			return nil
		}
		have[d.PCIAddr] = true
	}
	fns, ok := gpuPCIFuncs(curSource(), "0x1002")
	if !ok {
		return nil
	}
	var out []models.GPUDetected
	for _, fn := range fns {
		addr, ok := normalizePCIAddr(fn.addr)
		if fn.driver != gpuDriverAMD || !ok || have[addr] {
			continue
		}
		name := "AMD GPU"
		if fn.pciID != "" {
			name = amdPCIName(fn.pciID)
		}
		out = append(out, models.GPUDetected{Name: name, Vendor: "amd", PCIAddr: addr})
	}
	return out
}
