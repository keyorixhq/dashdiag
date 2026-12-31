package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/dashdiag/internal/analysis"
	"github.com/keyorixhq/dashdiag/internal/collectors"
	"github.com/keyorixhq/dashdiag/internal/cvedata"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/render"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

func init() {
	rootCmd.AddCommand(gpuCmd)
	gpuCmd.Flags().Bool("deep", false, "deep mode: DPM performance level + extra sysfs reads")
}

var gpuCmd = &cobra.Command{
	Use:   "gpu",
	Short: "GPU health — temperature, VRAM, clocks, TDP, utilization",
	RunE:  runGPU,
}

func runGPU(cmd *cobra.Command, _ []string) error {
	ctx := context.Background()
	plain, _ := cmd.Flags().GetBool("plain")
	deep, _ := cmd.Flags().GetBool("deep")
	jsonOut, _ := cmd.Flags().GetBool("json")
	outputFmt := ""
	if jsonOut {
		outputFmt = "json"
	}
	mode := output.DetectMode(plain, false, outputFmt)

	col := collectors.NewGPUCollector()
	col.Deep = deep

	p := output.NewCommandProgress("GPU health", 6*time.Second, mode, 1)
	if mode != output.ModeJSON {
		p.Start()
		defer p.Done()
	}

	var result runner.Result
	for r := range runner.RunAll(ctx, []runner.Collector{col}) {
		if mode != output.ModeJSON {
			p.Step(r.Name)
		}
		result = r
	}

	elapsed := p.Elapsed()

	info, ok := result.Data.(*models.GPUInfo)
	if !ok || info == nil {
		return result.Err
	}
	v := recordResultSeverity([]runner.Result{result})

	if mode == output.ModeJSON {
		// Print [] for an empty GPU list — no GPU is not an error.
		if gpuNothingFound(info) {
			fmt.Println("[]")
			return nil
		}
		return outputJSON(os.Stdout, info)
	}

	printGPUReport(info, elapsed, mode, v)
	return nil
}

func printGPUReport(info *models.GPUInfo, elapsed time.Duration, mode output.OutputMode, v render.VerdictInfo) {
	sep := strings.Repeat("─", 56)
	timing := fmt.Sprintf(" in %.1fs", elapsed.Seconds())

	fmt.Println("\n🎮 GPU")

	if gpuNothingFound(info) {
		fmt.Printf("\nGPU   %s no GPU detected (virtual machine or no sysfs data)\n", asciiOr("info", iconInfoSp, mode))
		return
	}

	steamOS := platform.Detect().IsSteamOS

	for _, dev := range info.Devices {
		printGPUDevice(dev, info.DriverVersion, mode)
	}
	printGPUNoDriver(info.NoDriver, mode)
	printGPUMissing(info.Missing, mode)
	printGPUSMIFailure(info, mode)

	hints := gpuHints(info, steamOS, mode)
	if len(hints) > 0 {
		fmt.Println()
		fmt.Println(sep)
		for _, h := range hints {
			fmt.Println(h)
		}
	}

	fmt.Println()
	fmt.Println(sep)
	fmt.Println(gpuSummaryLine(info, timing, mode, v))
}

// gpuNothingFound reports a run that found no GPU and nothing to say about one.
func gpuNothingFound(info *models.GPUInfo) bool {
	return len(info.Devices) == 0 && len(info.NoDriver) == 0 && len(info.Missing) == 0 &&
		info.Status == "" && info.SMIUnparsed == ""
}

func printGPUDevice(dev models.GPUDevice, driverVersion string, mode output.OutputMode) {
	printGPUHeader(dev, driverVersion, mode)
	printGPUTemps(dev, mode)
	printGPUPerformance(dev, mode)
}

// printGPUHeader renders the device identity line:
// "[Name] @ 0000:83:00.0  Driver: amdgpu  Mesa 24.3.1"; NVIDIA adds
// nvidia-smi's index ("GPU 3"), the number `nvidia-smi -i` takes.
func printGPUHeader(dev models.GPUDevice, driverVersion string, _ output.OutputMode) {
	var parts []string
	if dev.Vendor == "nvidia" && dev.PCIAddr != "" {
		parts = append(parts, fmt.Sprintf("GPU %d", dev.Index))
	}
	driver := dev.DRMDriver
	if driver == "" && dev.Vendor == "nvidia" {
		driver = "nvidia"
	}
	if driver != "" {
		parts = append(parts, "Driver: "+driver)
	}
	if dev.Vendor == "nvidia" && driverVersion != "" {
		parts = append(parts, driverVersion)
	}
	if dev.MesaVersion != "" {
		parts = append(parts, "Mesa "+dev.MesaVersion)
	}
	suffix := ""
	if len(parts) > 0 {
		suffix = "  " + strings.Join(parts, "  ")
	}
	addr := ""
	if dev.PCIAddr != "" {
		addr = " @ " + dev.PCIAddr
	}
	fmt.Printf("\n[%s]%s%s\n", output.SanitizeControl(dev.Name), addr, suffix)
}

// printGPUTemps renders the Temperature section. Intel (and any device with no
// junction/memory sensors) gets a single compact temperature line.
func printGPUTemps(dev models.GPUDevice, mode output.OutputMode) {
	if dev.TempC == 0 && dev.TempJunctionC == 0 && dev.TempMemC == 0 {
		return
	}
	fmt.Println("\n  Temperature")
	if dev.TempJunctionC == 0 && dev.TempMemC == 0 {
		fmt.Printf("    %s %d°C\n", tempIcon(dev.TempC, analysis.GPUTempEdgeWarnC, analysis.GPUTempEdgeCritC, mode), dev.TempC)
		return
	}
	if dev.TempC > 0 {
		fmt.Printf("    %s Edge:      %d°C\n", tempIcon(dev.TempC, analysis.GPUTempEdgeWarnC, analysis.GPUTempEdgeCritC, mode), dev.TempC)
	}
	if dev.TempJunctionC > 0 {
		note := ""
		if dev.TempJunctionC >= analysis.GPUTempJunctionWarnC {
			note = fmt.Sprintf("  (approaching thermal limit — %d°C threshold)", analysis.GPUTempJunctionWarnC)
		}
		fmt.Printf("    %s Junction:  %d°C%s\n", tempIcon(dev.TempJunctionC, analysis.GPUTempJunctionWarnC, analysis.GPUTempJunctionCritC, mode), dev.TempJunctionC, note)
	}
	if dev.TempMemC > 0 {
		fmt.Printf("    %s Memory:    %d°C\n", tempIcon(dev.TempMemC, analysis.GPUTempMemWarnC, analysis.GPUTempMemCritC, mode), dev.TempMemC)
	}
}

// printGPUPerformance renders the Performance section: clocks, TDP, VRAM, util.
func printGPUPerformance(dev models.GPUDevice, mode output.OutputMode) {
	lines := make([]string, 0, 5)

	if dev.ClockMaxMHz > 0 {
		pct := 0
		if dev.ClockMaxMHz > 0 {
			pct = dev.ClockMHz * 100 / dev.ClockMaxMHz
		}
		lines = append(lines, fmt.Sprintf("    %s Clock:       %d / %d MHz  (%d%%)", asciiOr("ok", iconOK, mode), dev.ClockMHz, dev.ClockMaxMHz, pct))
	}

	if dev.TDPLimitW > 0 {
		icon := asciiOr("ok", iconOK, mode)
		tail := ""
		switch {
		case analysis.GPUPowerCapNormal(dev):
			tail = " ← at the hardware maximum"
		case dev.Throttling:
			icon = asciiOr("warn", iconWarnSp, mode)
			tail = " ← throttling"
		}
		hwMax := ""
		if dev.PowerCapBelowMax() {
			hwMax = fmt.Sprintf(", hardware max %.1f W", dev.TDPMaxW)
		}
		lines = append(lines, fmt.Sprintf("    %s TDP:         %.1f W of %.1f W limit%s%s",
			icon, dev.TDPCurrentW, dev.TDPLimitW, hwMax, tail))
	}

	if dev.VRAMTotalGB > 0 {
		apu := ""
		if dev.IsAPU {
			apu = "  [shared APU memory]"
		}
		lines = append(lines, fmt.Sprintf("    %s VRAM:        %.1f / %.1f GB  (%.0f%%)%s",
			vramDevIcon(dev, dev.VRAMUsedPct, mode), dev.VRAMUsedGB, dev.VRAMTotalGB, dev.VRAMUsedPct, apu))
	} else if dev.MemTotalMB > 0 {
		lines = append(lines, fmt.Sprintf("    %s VRAM:        %d / %d MB  (%.0f%%)",
			vramDevIcon(dev, dev.MemUsedPct, mode), dev.MemUsedMB, dev.MemTotalMB, dev.MemUsedPct))
	}

	// High utilization alone is a busy GPU, not a warning (gpuConcerns and
	// checkGPUDevice agree: BUG-089).
	if dev.UtilPct > 0 {
		lines = append(lines, fmt.Sprintf("    %s Utilization: %d%%", asciiOr("ok", iconOK, mode), dev.UtilPct))
	}

	if dev.PowerDPMLevel != "" {
		icon := asciiOr("ok", iconOK, mode)
		if dev.PowerDPMLevel == "low" && dev.UtilPct >= 50 {
			icon = asciiOr("warn", iconWarnSp, mode)
		}
		lines = append(lines, fmt.Sprintf("    %s DPM level:   %s", icon, dev.PowerDPMLevel))
	}

	if dev.Unreadable {
		lines = append(lines, fmt.Sprintf("    %s Metrics unreadable: nvidia-smi reported [N/A] — GPU may have fallen off the bus / faulted", asciiOr("fail", iconFail, mode)))
	}

	if len(lines) == 0 {
		return
	}
	fmt.Println("\n  Performance")
	for _, l := range lines {
		fmt.Println(l)
	}

	if len(dev.Processes) > 0 {
		fmt.Printf("\n  Processes\n")
		for _, p := range dev.Processes {
			// p.Name is the process comm string reported by nvidia-smi, which any
			// unprivileged local user holding a GPU context fully controls (argv[0]
			// or prctl PR_SET_NAME) — sanitize before printing.
			fmt.Printf("    %-8d %-8s %s\n", p.PID, fmt.Sprintf("%dMB", p.MemUseMB), output.SanitizeControl(p.Name))
		}
	}
}

// gpuHints builds the actionable hint lines shown under the separator.
func gpuHints(info *models.GPUInfo, steamOS bool, mode output.OutputMode) []string {
	var hints []string
	for _, dev := range info.Devices {
		if analysis.GPUECCChangePending(dev) {
			hints = append(hints,
				fmt.Sprintf("%s ECC mode change pending (%s now, %s after the next GPU reset or host restart)", asciiOr("warn", iconWarnSp, mode), dev.ECCCurrent, dev.ECCPending),
				"   → the running mode is not the configured one; check: nvidia-smi -q -d ECC")
		}
		if !analysis.GPUTempPlausible(dev.TempJunctionC) {
			// Implausible reading (faulted/virtual sensor) — surface as unverified
			// rather than firing a scary false "emergency thermal threshold" CRIT.
			// Matches checkGPUDevice (dsd health) so the two verdict paths agree.
			hints = append(hints,
				fmt.Sprintf("%s Junction temperature %d°C is implausible — sensor faulted/virtual, thermal health unverified", asciiOr("warn", iconWarnSp, mode), dev.TempJunctionC),
				"   → reading ignored to avoid a false thermal alarm; check the hwmon sensor")
		} else if dev.TempJunctionC >= analysis.GPUTempJunctionCritC {
			hints = append(hints,
				fmt.Sprintf("%s Junction temperature %d°C — emergency thermal threshold (%d°C)", asciiOr("fail", iconFail, mode), dev.TempJunctionC, analysis.GPUTempJunctionCritC),
				"   → Shut down and inspect cooling immediately")
		} else if dev.TempJunctionC >= analysis.GPUTempJunctionWarnC {
			hints = append(hints,
				fmt.Sprintf("%s Junction temperature %d°C — approaching %d°C threshold", asciiOr("warn", iconWarnSp, mode), dev.TempJunctionC, analysis.GPUTempJunctionWarnC),
				"   → Check thermal paste and fan curve if sustained")
		}
		if !analysis.GPUTempPlausible(dev.TempMemC) {
			hints = append(hints,
				fmt.Sprintf("%s Memory temperature %d°C is implausible — sensor faulted/virtual, thermal health unverified", asciiOr("warn", iconWarnSp, mode), dev.TempMemC),
				"   → reading ignored to avoid a false thermal alarm; check the hwmon sensor")
		} else if dev.TempMemC >= analysis.GPUTempMemCritC {
			hints = append(hints,
				fmt.Sprintf("%s Memory temperature %d°C — at or above the %d°C memory limit", asciiOr("fail", iconFail, mode), dev.TempMemC, analysis.GPUTempMemCritC),
				"   → Check cooling now: memory errors and throttling follow")
		} else if dev.TempMemC >= analysis.GPUTempMemWarnC {
			hints = append(hints,
				fmt.Sprintf("%s Memory temperature %d°C — approaching the %d°C memory limit", asciiOr("warn", iconWarnSp, mode), dev.TempMemC, analysis.GPUTempMemCritC),
				"   → Check airflow over the card if sustained")
		}
		if analysis.GPUPowerCapNormal(dev) {
			hints = append(hints,
				fmt.Sprintf("%s GPU at its power limit %s, the hardware maximum — normal under full load", asciiOr("info", iconInfoSp, mode), analysis.GPUPowerText(dev)))
		} else if dev.Throttling {
			hints = append(hints,
				fmt.Sprintf("%s TDP throttling — GPU at power limit %s", asciiOr("warn", iconWarnSp, mode), analysis.GPUPowerText(dev)))
			if steamOS {
				hints = append(hints, "   → On Steam Deck: increase TDP limit in Performance settings when plugged in")
			} else {
				hints = append(hints, "   → "+upperFirst(analysis.GPUPowerCapAdvice(dev)))
			}
		}
		hints = append(hints, gpuVRAMHints(dev, mode)...)
		// Same RAS verdict and advice as checkGPUDevice (GPURASLevel).
		if l := analysis.GPURASLevel(dev); l != "" {
			icon := asciiOr("warn", iconWarnSp, mode)
			if l == "INFO" {
				icon = asciiOr("info", iconInfoSp, mode)
			}
			hints = append(hints, fmt.Sprintf("%s RAS: %s", icon, analysis.GPURASSummary(dev)))
			for _, h := range analysis.GPURASAdvice(dev) {
				hints = append(hints, "   → "+h)
			}
		}
		if files := analysis.GPURASUnparsed(dev); len(files) > 0 {
			hints = append(hints,
				fmt.Sprintf("%s RAS counters not in the expected format (%s) — ECC error status unverified", asciiOr("info", iconInfoSp, mode), strings.Join(files, ", ")),
				"   → to inspect: amd-smi metric --ecc-blocks")
		}
		if dev.PowerDPMLevel == "low" && dev.UtilPct >= 50 {
			hints = append(hints,
				fmt.Sprintf("%s GPU stuck in low-power DPM mode under load (%d%% util) — performance capped", asciiOr("warn", iconWarnSp, mode), dev.UtilPct),
				"   → echo auto > /sys/class/drm/card*/device/power_dpm_force_performance_level")
		}
	}
	return hints
}

// gpuVRAMHints gives the same VRAM verdict and advice as checkGPUDevice
// (GPUVRAMVerdict), with the holders listed one per line.
func gpuVRAMHints(dev models.GPUDevice, mode output.OutputMode) []string {
	v := analysis.GPUVRAMVerdict(dev)
	if v.Level == "" {
		return nil
	}
	icon := asciiOr("warn", iconWarnSp, mode)
	switch v.Level {
	case "CRIT":
		icon = asciiOr("fail", iconFail, mode)
	case "INFO":
		icon = asciiOr("info", iconInfoSp, mode)
	}
	hints := []string{fmt.Sprintf("%s VRAM at %.0f%% — %s", icon, analysis.GPUVRAMPct(dev), v.What)}
	for i, h := range dev.Holders {
		if i == gpuHolderLines {
			hints = append(hints, fmt.Sprintf("     … %d more", len(dev.Holders)-i))
			break
		}
		hints = append(hints, "     · "+analysis.GPUHolderLine(h))
	}
	if v.Level == "INFO" {
		hints = append(hints, "   → "+v.Inspect)
	} else {
		hints = append(hints, "   → see who holds it: "+v.Inspect)
	}
	if v.Fix != "" {
		hints = append(hints, "   → "+v.Fix)
	}
	return hints
}

func printGPUNoDriver(noDriver []models.GPUDetected, mode output.OutputMode) {
	if len(noDriver) == 0 {
		return
	}
	fmt.Println()
	for _, nd := range noDriver {
		pci := ""
		if nd.PCIAddr != "" {
			pci = " @ " + nd.PCIAddr
		}
		fmt.Printf("GPU — %s%s\n", nd.Name, pci)
		switch {
		case nd.Vendor == "amd":
			fmt.Printf("  %s  amdgpu driver not bound to this GPU — temperature/power/VRAM metrics unavailable\n", asciiOr("warn", iconWarnSp, mode))
		case nd.Vendor == "nvidia" && nvidiaModuleLoaded():
			fmt.Printf("  %s  nvidia module loaded but no driver bound to this GPU — power/VRAM metrics unavailable\n", asciiOr("warn", iconWarnSp, mode))
		case analysis.GPUNoDriverNouveau(nd):
			// nouveau drives the card (a working desktop): only metrics are missing.
			fmt.Printf("  %s  nouveau driver bound — power/VRAM metrics unavailable\n", asciiOr("info", iconInfoSp, mode))
		default:
			fmt.Printf("  %s  proprietary driver not loaded — power/VRAM metrics unavailable\n", asciiOr("warn", iconWarnSp, mode))
		}
		switch nd.Vendor {
		case "nvidia":
			nixos := isNixOS(cvedata.DetectDistroID())
			if strings.Contains(nd.Name, "nouveau") {
				fmt.Printf("  → nouveau is bound; for full metrics install: nvidia proprietary driver\n")
				if nixos {
					fmt.Printf("  → NixOS: set services.xserver.videoDrivers = [ \"nvidia\" ]; in configuration.nix, then nixos-rebuild switch\n")
				} else {
					fmt.Printf("  → RHEL/Fedora: dnf install akmod-nvidia (RPM Fusion required)\n")
				}
			} else if nixos {
				fmt.Printf("  → NixOS: set services.xserver.videoDrivers = [ \"nvidia\" ]; in configuration.nix, then nixos-rebuild switch\n")
			} else {
				for _, l := range nvidiaNoDriverHint(cvedata.DetectDistroID(), nvidiaModuleLoaded()) {
					fmt.Println(l)
				}
			}
		case "amd":
			for _, l := range amdNoDriverHint(amdgpuModuleLoaded()) {
				fmt.Println(l)
			}
		}
	}
}

// printGPUSMIFailure reports an NVIDIA stack that is present but unusable
// (driver/library mismatch, or nvidia-smi failing with the driver bound).
func printGPUSMIFailure(info *models.GPUInfo, mode output.OutputMode) {
	switch info.Status {
	case "nvidia-driver-mismatch":
		fmt.Printf("\nGPU — NVIDIA\n  %s  %s\n", asciiOr("warn", iconWarnSp, mode), output.SanitizeControl(info.StatusReason))
		fmt.Println("  → kernel module and userspace driver versions differ (usually after a driver upgrade)")
		fmt.Println("  → fix: reboot, or unload and reload the modules: rmmod nvidia_uvm nvidia_drm nvidia_modeset nvidia && modprobe nvidia")
	case "nvidia-smi-failed":
		fmt.Printf("\nGPU — NVIDIA\n  %s  %s\n", asciiOr("warn", iconWarnSp, mode), output.SanitizeControl(info.StatusReason))
		fmt.Println("  → check: dmesg | grep -i -E 'nvrm|xid'; lsmod | grep nvidia; install nvidia-utils if nvidia-smi is missing")
	case "nvidia-smi-unparsed":
		fmt.Printf("\nGPU — NVIDIA\n  %s  %s — GPU health not verified\n", asciiOr("warn", iconWarnSp, mode), output.SanitizeControl(info.StatusReason))
		fmt.Println("  → check: nvidia-smi; dmesg | grep -i -E 'nvrm|xid'")
	}
	if info.SMIUnparsed != "" {
		fmt.Printf("\nGPU — NVIDIA\n  %s  nvidia-smi output partly unreadable (%q) — not every GPU verified\n", asciiOr("warn", iconWarnSp, mode), output.SanitizeControl(info.SMIUnparsed))
		fmt.Println("  → check: nvidia-smi; dmesg | grep -i -E 'nvrm|xid'")
	}
}

// printGPUMissing reports GPUs bound to their vendor driver that the driver
// does not serve (checkGPUMissing in `dsd health`: CRIT).
func printGPUMissing(missing []models.GPUDetected, mode output.OutputMode) {
	for _, m := range missing {
		fmt.Printf("\nGPU — %s @ %s\n", output.SanitizeControl(m.Name), m.PCIAddr)
		if m.Vendor == "amd" {
			fmt.Printf("  %s  bound to amdgpu but no DRM device — not initialised, unusable and not monitored\n", asciiOr("fail", iconFail, mode))
			fmt.Println("  → check: dmesg | grep -i amdgpu; amd-smi list")
			continue
		}
		fmt.Printf("  %s  bound to the nvidia driver but nvidia-smi does not list it — unusable and not monitored\n", asciiOr("fail", iconFail, mode))
		fmt.Println("  → check: dmesg | grep -iE 'NVRM|Xid|fell off the bus'; lspci -nnk -s " + m.PCIAddr)
	}
}

// gpuConcerns counts CRIT/WARN devices using the SAME thresholds as
// analysis.checkGPUDevice. Kept as one pure function so the standalone `dsd gpu`
// verdict can't drift from `dsd health` (the sibling-divergence class, #275) —
// pinned by the cmd↔health consistency test (cmd_health_consistency_test.go).
func gpuConcerns(info *models.GPUInfo) (crits, warns int) {
	switch info.Status {
	case "nvidia-driver-mismatch", "nvidia-smi-failed", "nvidia-smi-unparsed":
		warns++
	}
	if info.SMIUnparsed != "" {
		warns++
	}
	// A card bound to its driver that the driver does not serve: CRIT, as in
	// checkGPUMissing.
	crits += len(info.Missing)
	// A GPU with no driver bound is WARN in both paths; nouveau is not counted.
	warns += analysis.GPUUnboundCount(*info)
	for _, dev := range info.Devices {
		// A temperature only drives a thermal verdict when it's physically plausible
		// — a garbage hwmon read (thousands of °C) must NOT count as a CRIT (§L/§Q,
		// matches checkGPUDevice). An implausible reading is surfaced as a WARN
		// (unverified sensor) below so the summary never falsely reads healthy.
		plausEdge := analysis.GPUTempPlausible(dev.TempC)
		plausJunc := analysis.GPUTempPlausible(dev.TempJunctionC)
		plausMem := analysis.GPUTempPlausible(dev.TempMemC)
		switch {
		// APUs carve out a small shared-RAM "VRAM" that fills to 90%+ by design;
		// skip the memory-pressure tiers for them, matching checkGPU.
		case dev.Unreadable || (plausEdge && dev.TempC >= analysis.GPUTempEdgeCritC) ||
			(plausJunc && dev.TempJunctionC >= analysis.GPUTempJunctionCritC) ||
			(plausMem && dev.TempMemC >= analysis.GPUTempMemCritC) || analysis.GPUVRAMVerdict(dev).Level == "CRIT":
			crits++
		// NOTE: high UtilPct alone is NOT a concern — a GPU at 95–100% util is just
		// busy (like a CPU under load). checkGPUDevice treats sustained load as an INFO
		// correlation signal (util≥80 AND power≥80), never a WARN; counting bare util
		// here made `dsd gpu` falsely report "GPU elevated" on a working GPU while
		// `dsd health` stayed clean (the #275 sibling-divergence class, BUG-089).
		case !plausEdge || !plausJunc || !plausMem ||
			(plausEdge && dev.TempC >= analysis.GPUTempEdgeWarnC) ||
			(plausJunc && dev.TempJunctionC >= analysis.GPUTempJunctionWarnC) ||
			(plausMem && dev.TempMemC >= analysis.GPUTempMemWarnC) ||
			(dev.Throttling && !analysis.GPUPowerCapNormal(dev)) ||
			analysis.GPUVRAMVerdict(dev).Level == "WARN" ||
			// Uncorrectable RAS errors or retired VRAM pages (checkGPUDevice).
			analysis.GPURASLevel(dev) == "WARN" ||
			// DPM at "low" only counts under real load (UtilPct >= 50, matches
			// checkGPUDevice) — many power profiles legitimately park an idle GPU
			// at "low", which is correct behavior, not a concern.
			(dev.PowerDPMLevel == "low" && dev.UtilPct >= 50):
			warns++
		}
	}
	return crits, warns
}

func gpuSummaryLine(info *models.GPUInfo, timing string, mode output.OutputMode, v render.VerdictInfo) string {
	crits, warns := gpuConcerns(info)
	n := len(info.NoDriver)
	unbound := analysis.GPUUnboundCount(*info)
	// Every detected device exposed ZERO health metrics (e.g. an older Intel iGPU
	// with no hwmon temperature — verified live on a MacBookAir4,2 / HD 3000). We
	// measured nothing, so we must not claim "healthy. Checks passed".
	metriclessCount := 0
	for _, dev := range info.Devices {
		if !analysis.GPUDeviceHasMetrics(dev) {
			metriclessCount++
		}
	}
	metricless := len(info.Devices) > 0 && metriclessCount == len(info.Devices)
	switch {
	case crits > 0:
		return render.StyleCrit.Render(fmt.Sprintf("%s %d GPU issue(s) found%s", asciiOr("fail", iconFail, mode), crits, timing))
	case warns > unbound:
		return render.StyleWarn.Render(fmt.Sprintf("%s GPU elevated%s", asciiOr("warn", iconWarnSp, mode), timing))
	case unbound > 0 && len(info.Devices) == 0:
		return render.StyleWarn.Render(fmt.Sprintf("%s %d GPU(s) detected, no driver loaded%s", asciiOr("warn", iconWarnSp, mode), unbound, timing))
	case unbound > 0:
		return render.StyleWarn.Render(fmt.Sprintf("%s active GPU healthy — %d GPU(s) without driver%s", asciiOr("warn", iconWarnSp, mode), unbound, timing))
	case n > 0 && len(info.Devices) == 0:
		// Only nouveau-driven GPUs: working, just not measured.
		return render.StyleInfo.Render(fmt.Sprintf("%s %d GPU(s) on the nouveau driver — no health metrics (install the proprietary driver)%s", asciiOr("info", iconInfoSp, mode), n, timing))
	case !v.Clean():
		// A collector error or Unverified insight: never worded as healthy below.
		return subcommandSummary(v, "GPU", asciiOr("ok", iconOK, mode)+" ", asciiOr("warn", iconWarnSp, mode), timing)
	case metricless:
		return render.StyleInfo.Render(fmt.Sprintf("%s GPU detected — no health metrics exposed (driver reports no temperature/utilization); health not verified%s", asciiOr("info", iconInfoSp, mode), timing))
	case metriclessCount > 0:
		// Some GPUs are healthy but at least one exposed no metrics — don't let the
		// readable one(s) mask the unmeasured device with a plain "Checks passed".
		return render.StyleInfo.Render(fmt.Sprintf("%s GPU(s) healthy, but %d exposed no health metrics (not verified)%s", asciiOr("info", iconInfoSp, mode), metriclessCount, timing))
	case n > 0:
		return render.StyleInfo.Render(fmt.Sprintf("%s active GPU healthy — %d GPU(s) on the nouveau driver, not measured%s", asciiOr("info", iconInfoSp, mode), n, timing))
	default:
		return subcommandSummary(v, "GPU", asciiOr("ok", iconOK, mode)+" ", asciiOr("warn", iconWarnSp, mode), timing)
	}
}

// tempIcon returns the status icon for a temperature against warn/crit thresholds.
func tempIcon(temp, warn, crit int, mode output.OutputMode) string {
	switch {
	case temp >= crit:
		return asciiOr("fail", iconFail, mode)
	case temp >= warn:
		return asciiOr("warn", iconWarnSp, mode)
	default:
		return asciiOr("ok", iconOK, mode)
	}
}

// upperFirst capitalises an ASCII first letter (dsd gpu hints are sentences).
func upperFirst(s string) string {
	if s != "" && s[0] >= 'a' && s[0] <= 'z' {
		return string(s[0]-'a'+'A') + s[1:]
	}
	return s
}

// gpuHolderLines caps the VRAM holders listed per card in `dsd gpu`.
const gpuHolderLines = 5

// vramDevIcon is vramIcon, or the holder verdict's icon once the holders
// were read (a full card held by an inference server is INFO, never CRIT).
func vramDevIcon(dev models.GPUDevice, pct float64, mode output.OutputMode) string {
	if dev.HoldersStatus == "" {
		return vramIcon(pct, mode)
	}
	switch analysis.GPUVRAMVerdict(dev).Level {
	case "WARN":
		return asciiOr("warn", iconWarnSp, mode)
	case "INFO":
		return asciiOr("info", iconInfoSp, mode)
	}
	return vramIcon(pct, mode)
}

// vramIcon returns the status icon for a VRAM usage percentage.
func vramIcon(pct float64, mode output.OutputMode) string {
	switch {
	case pct >= 95:
		return asciiOr("fail", iconFail, mode)
	case pct >= 85:
		return asciiOr("warn", iconWarnSp, mode)
	default:
		return asciiOr("ok", iconOK, mode)
	}
}
