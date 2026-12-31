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
	"github.com/keyorixhq/dashdiag/internal/drilldown"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/render"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

const (
	cpuLoadCollectorName    = "CPU Load"
	cpuThermalCollectorName = "CPU Thermal"
)

func init() {
	rootCmd.AddCommand(cpuCmd)
}

var cpuCmd = &cobra.Command{
	Use:   "cpu",
	Short: "CPU health — load, frequency, temperature, top processes (~3s)",
	Long:  "CPU health snapshot: load averages, usage %, iowait, steal, frequency scaling, thermal, top consumers.",
	RunE:  runCPU,
}

// cpuCollectors is what `dsd cpu` reads.
func cpuCollectors(ctrCtx platform.ContainerContext) []runner.Collector {
	// Run through runner.RunAll rather than calling Collect(ctx) directly —
	// the runner owns concurrency and bounds each collector with its own
	// per-collector timeout (cmd-02-02); a hung collector can no longer hang
	// `dsd cpu` on a bare context.Background() with no deadline.
	cols := []runner.Collector{
		collectors.NewCPUCollector(ctrCtx),
		collectors.NewCPUFreqCollector(),
		collectors.NewThermalCollector(),
		collectors.NewHardwareCollector(),
	}
	// Inside a container the cgroup quota and its throttling are what slow the
	// workload, and the host-wide numbers above hide them: read them too.
	if ctrCtx.InContainer {
		cols = append(cols, collectors.NewContainerGuestCollector())
	}
	// PSI decides how serious a busy CPU is (analysis/harm.go); without it here
	// `dsd cpu` would judge the same reading by use alone and disagree with
	// `dsd health` on the level and the exit code.
	if collectors.IsPSIAvailable() {
		cols = append(cols, collectors.NewPressureCollector())
	}
	return cols
}

func runCPU(cmd *cobra.Command, _ []string) error {
	ctx := context.Background()
	plain, _ := cmd.Flags().GetBool("plain")
	isJSON, _ := cmd.Flags().GetBool("json")
	mode := output.DetectMode(plain, false, "")

	ctrCtx := platform.DetectContainerContext()
	start := time.Now()

	cols := cpuCollectors(ctrCtx)
	resultByName := make(map[string]runner.Result, len(cols))
	for r := range runner.RunAll(ctx, cols) {
		resultByName[r.Name] = r
	}
	elapsed := time.Since(start)

	cpuRaw, cpuErr := resultByName[cpuLoadCollectorName].Data, resultByName[cpuLoadCollectorName].Err
	freqRaw, freqErr := resultByName["CPUFreq"].Data, resultByName["CPUFreq"].Err
	thermalRaw, thermalErr := resultByName[cpuThermalCollectorName].Data, resultByName[cpuThermalCollectorName].Err
	hwRaw, hwErr := resultByName["Hardware"].Data, resultByName["Hardware"].Err

	results := []runner.Result{
		{Name: cpuLoadCollectorName, Data: cpuRaw, Err: cpuErr},
		{Name: "CPUFreq", Data: freqRaw, Err: freqErr},
		{Name: cpuThermalCollectorName, Data: thermalRaw, Err: thermalErr},
		{Name: "Hardware", Data: hwRaw, Err: hwErr},
	}
	if r, ok := resultByName["Pressure"]; ok {
		results = append(results, r)
	}

	if err := cpuTotalFailureErr(cpuRaw, freqRaw, thermalRaw, hwRaw, results); err != nil {
		return err
	}

	verdict := recordResultSeverity(results)
	loadLevel := cpuLoadLevel(results, ctrCtx)

	if isJSON {
		type cpuReport struct {
			CPU     any `json:"cpu"`
			Freq    any `json:"freq"`
			Thermal any `json:"thermal"`
		}
		return outputJSON(os.Stdout, cpuReport{cpuRaw, freqRaw, thermalRaw})
	}

	var cpu *models.CPUInfo
	switch v := cpuRaw.(type) {
	case *models.CPUInfo:
		cpu = v
	case models.CPUInfo:
		cpu = &v
	}
	var freq *models.CPUFreqInfo
	switch v := freqRaw.(type) {
	case *models.CPUFreqInfo:
		freq = v
	case models.CPUFreqInfo:
		freq = &v
	}
	var thermal *models.ThermalInfo
	switch v := thermalRaw.(type) {
	case *models.ThermalInfo:
		thermal = v
	case models.ThermalInfo:
		thermal = &v
	}
	var hw *models.HardwareInfo
	switch v := hwRaw.(type) {
	case *models.HardwareInfo:
		hw = v
	case models.HardwareInfo:
		hw = &v
	}

	var guest *models.ContainerGuestInfo
	switch v := resultByName["ContainerGuest"].Data.(type) {
	case *models.ContainerGuestInfo:
		guest = v
	case models.ContainerGuestInfo:
		guest = &v
	}

	printCPUReport(ctx, cpuReportData{CPU: cpu, Freq: freq, Thermal: thermal, HW: hw, Guest: guest, LoadLevel: loadLevel}, mode, elapsed, verdict)
	return nil
}

// cpuReportData groups the collected inputs printCPUReport renders. Only CPU is
// required; Freq, Thermal and HW are optional and may be nil.
type cpuReportData struct {
	CPU     *models.CPUInfo
	Freq    *models.CPUFreqInfo
	Thermal *models.ThermalInfo
	HW      *models.HardwareInfo
	Guest   *models.ContainerGuestInfo // set only inside a container
	// LoadLevel is the level `dsd health` gives the CPU usage finding ("CRIT",
	// "WARN", "INFO" or "" for none), so the Usage row and the closing line agree
	// with it: a busy CPU nothing waits for is INFO there, not a concern here.
	LoadLevel string
}

func printCPUReport(ctx context.Context, d cpuReportData, mode output.OutputMode, elapsed time.Duration, v render.VerdictInfo) { //nolint:funlen,cyclop // NOSONAR — flat display renderer — each section is independent
	cpu, freq, thermal, hw := d.CPU, d.Freq, d.Thermal, d.HW
	// printed after Load below via cpuContainerRows
	sep := strings.Repeat("─", 56)
	timing := fmt.Sprintf(" in %.1fs", elapsed.Seconds())

	numCPU := 1
	if cpu != nil && cpu.NumCPU > 0 {
		numCPU = cpu.NumCPU
	}

	// cpuLine prints a labelled metric row with consistent column alignment:
	//   <icon>  <label>         <value>
	// icon: iconOK, iconWarnSp, "❌", or "   " (3-char placeholder when no icon)
	cpuLine := func(icon, label, value string) {
		fmt.Printf("  %s  %-20s %s\n", icon, label, value)
	}
	noIcon := "   "

	// Identity
	fmt.Println()
	if hw != nil && hw.CPU.Model != "" {
		fmt.Printf("CPU  %s\n", output.SanitizeControl(hw.CPU.Model))
		if hw.CPU.Cores > 0 {
			threadStr := ""
			if hw.CPU.Threads > hw.CPU.Cores {
				threadStr = fmt.Sprintf("  %d threads (hyperthreading)", hw.CPU.Threads)
			}
			fmt.Printf("     %d cores%s\n", hw.CPU.Cores, threadStr)
		}
	} else {
		fmt.Printf("CPU  %d logical CPUs\n", numCPU)
	}

	// Load & Usage
	fmt.Println("\nLoad")
	if cpu != nil {
		load1Pct := cpu.LoadAvg1 / float64(numCPU) * 100
		cpuLine(cpuLevelIcon(d.LoadLevel, mode), "Usage:", fmt.Sprintf("%.1f%%", cpu.UsagePct))
		if cpuLoadIsHostWide(d.Guest) {
			// /proc/loadavg is not namespaced: inside LXC/Docker it is the HOST's
			// load, so rating it against the container's core count raised a WARN
			// for a host that was half idle. Show it, unrated; the cgroup's own
			// CPU pressure (Container limits below) is the container-level signal.
			cpuLine(noIcon, "Load avg 1m:", fmt.Sprintf("%.2f  (host-wide)", cpu.LoadAvg1))
		} else {
			cpuLine(cpuIcon(load1Pct, 70, 90, mode), "Load avg 1m:", fmt.Sprintf("%.2f  (%d%% of capacity)", cpu.LoadAvg1, int(load1Pct)))
		}
		cpuLine(noIcon, "Load avg 5m:", fmt.Sprintf("%.2f", cpu.LoadAvg5))
		cpuLine(noIcon, "Load avg 15m:", fmt.Sprintf("%.2f", cpu.LoadAvg15))
		if cpu.IOwaitPct > 0.5 {
			cpuLine(cpuIcon(cpu.IOwaitPct, 10, 25, mode), "IOWait:", fmt.Sprintf("%.1f%%", cpu.IOwaitPct))
		}
		if cpu.StealPct > 0.1 {
			// The "over-provisioned?" hint belongs to a WARN/CRIT reading only; on an
			// OK line (a shared vCPU at 1%) it reads as an accusation.
			hint := ""
			if cpu.StealPct >= analysis.CPUStealWarnPct {
				hint = "  <- hypervisor over-provisioned?"
			}
			cpuLine(cpuIcon(cpu.StealPct, analysis.CPUStealWarnPct, analysis.CPUStealCritPct, mode), "Steal:", fmt.Sprintf("%.1f%%%s", cpu.StealPct, hint))
		}
	}

	// Container limits: the quota and its throttling, which host-wide Load hides.
	if rows := cpuContainerRows(d.Guest); len(rows) > 0 {
		fmt.Println("\nContainer limits (cgroup)")
		for _, r := range rows {
			cpuLine(cpuIcon(r.level, 1, 2, mode), r.label, r.value)
		}
	}

	// Frequency
	if freq != nil {
		fmt.Println("\nFrequency")
		// No cpufreq interface (common on VMware/KVM/cloud guests, where the host
		// owns scaling): the struct is all-zero. Say so honestly rather than print
		// "0 MHz" / a blank governor / a "✅ Throttled 0.0%" that reads as a verified
		// pass when nothing was actually measured.
		if freq.Governor == "" && freq.CurrentMHz == 0 && freq.MaxMHz == 0 {
			cpuLine(noIcon, "Scaling:", "unavailable — no cpufreq interface (normal on VMs/cloud guests; the host controls frequency)")
		} else {
			cpuLine(noIcon, "Governor:", freq.Governor)
			cpuLine(noIcon, "Current:", fmt.Sprintf("%d MHz", freq.CurrentMHz))
			if freq.MaxMHz > 0 {
				cpuLine(noIcon, "Max (boost):", fmt.Sprintf("%d MHz", freq.MaxMHz))
			}
			underLoad := cpu != nil && cpu.UsagePct > 30
			if freq.ThrottledPct > 5 && underLoad {
				cpuLine(cpuIcon(freq.ThrottledPct, 20, 50, mode), "Throttled:", fmt.Sprintf("%.1f%%  <- CPU throttled under load", freq.ThrottledPct))
			} else {
				cpuLine(asciiOr("ok", iconOK, mode), "Throttled:", fmt.Sprintf("%.1f%%", freq.ThrottledPct))
			}
		}
	}

	// Thermal
	if thermal != nil && thermal.Available {
		fmt.Println("\nThermal")
		cpuLine(cpuIcon(thermal.CPUTempC, 80, 95, mode), "CPU temp:", fmt.Sprintf("%.1f°C", thermal.CPUTempC))
		if len(thermal.CoreTemps) > 1 {
			for name, temp := range thermal.CoreTemps {
				// name is a hwmon sensor label read verbatim from sysfs —
				// untrusted (Finding: internal-collectors-32-07).
				cpuLine(cpuIcon(temp, 80, 95, mode), output.SanitizeControl(name)+":", fmt.Sprintf("%.1f°C", temp))
			}
		}
	}

	// Top CPU processes — live 1s sample via drilldown
	fmt.Println("\nTop processes by CPU")
	if d, err := drilldown.TopProcessesByCPU(ctx, 10); err == nil && d != nil {
		if len(d.Rows) == 0 {
			fmt.Println("  (all processes idle)")
		} else {
			fmt.Printf("  %-8s %-6s %s\n", "PID", "CPU%", "COMMAND")
			for _, row := range d.Rows {
				if len(row) >= 3 {
					fmt.Printf("  %-8s %-6s %s\n", row[0], row[1], row[2])
				}
			}
		}
	}

	fmt.Println()
	fmt.Println(sep)
	issues := cpuConcernCount(d.LoadLevel, cpu, thermal)
	if issues == 0 {
		level, text := v.SubcommandSummary("CPU")
		icon := asciiOr("ok", iconOK, mode)
		if level != "ok" {
			icon = asciiOr("warn", iconWarnSp, mode)
		}
		fmt.Printf("%s %s%s\n", icon, text, timing)
	} else {
		fmt.Printf("%s %d CPU concern(s) found%s\n", asciiOr("warn", iconWarnSp, mode), issues, timing)
	}
}

// cpuConcernCount counts the readings the closing line reports as concerns.
// The steal and temperature boundaries are the analysis constants, and a busy
// CPU counts only when `dsd health` rates it CRIT (loadLevel), so this line
// cannot disagree with the insight health raises on the same reading (F31:
// it used strict > where analysis uses >=).
func cpuConcernCount(loadLevel string, cpu *models.CPUInfo, thermal *models.ThermalInfo) int {
	issues := 0
	if loadLevel == "CRIT" {
		issues++
	}
	if cpu != nil {
		if cpu.StealPct >= analysis.CPUStealWarnPct {
			issues++
		}
	}
	if thermal != nil && thermal.CPUTempC >= analysis.CPUTempCritC {
		issues++
	}
	return issues
}

// cpuTotalFailureErr returns a non-nil error when every CPU-family collector
// failed to produce data — cmd-02-01: `dsd cpu` used to fall through to
// recordResultSeverity's silent zero-insight result on nil Data and print a
// fabricated "CPU healthy. Checks passed" (exit 0) even when nothing was
// measured. CPU (load average) and Hardware (DMI) never legitimately return
// nil without an error; thermal/cpufreq CAN be honestly absent (VM/cloud
// guest, container — see ThermalCollector's InContainer gate), so this only
// trips when NOTHING could be measured.
func cpuTotalFailureErr(cpuRaw, freqRaw, thermalRaw, hwRaw any, results []runner.Result) error {
	if cpuRaw != nil || freqRaw != nil || thermalRaw != nil || hwRaw != nil {
		return nil
	}
	if err := firstErr(results); err != nil {
		return err
	}
	return fmt.Errorf("cpu: no collector returned data")
}

// cpuLoadLevel is the level the shared heuristics give the busy-CPU finding
// for these results, "" when there is none.
func cpuLoadLevel(results []runner.Result, ctrCtx platform.ContainerContext) string {
	cloudEnv := platform.DetectCloudEnvironment()
	return analysis.CPUUsageLevel(analysis.ApplyThresholds(results, analysis.DefaultThresholds(cloudEnv), cloudEnv, ctrCtx))
}

// cpuLevelIcon is the row icon for an insight level: ❌ CRIT, ⚠ WARN, ✅ otherwise.
func cpuLevelIcon(level string, mode output.OutputMode) string {
	switch level {
	case "CRIT":
		return asciiOr("fail", "❌", mode)
	case "WARN":
		return asciiOr("warn", iconWarnSp, mode)
	}
	return asciiOr("ok", iconOK, mode)
}

func cpuIcon(val, warn, crit float64, mode output.OutputMode) string {
	if val >= crit {
		return asciiOr("fail", "❌", mode)
	}
	if val >= warn {
		return asciiOr("warn", iconWarnSp, mode)
	}
	return asciiOr("ok", iconOK, mode)
}

// cpuContainerRow is one line of the container-limits block; level 0 = OK,
// 1 = WARN, 2 = CRIT (fed to cpuIcon with thresholds 1 and 2).
type cpuContainerRow struct {
	label, value string
	level        float64
}

// cpuLoadIsHostWide reports whether the load average shown is the host's rather
// than the container's: true inside any container whose cgroup was measured.
func cpuLoadIsHostWide(g *models.ContainerGuestInfo) bool {
	return g != nil && g.InContainer
}

// cpuContainerRows describes the cgroup CPU quota, its throttling and OOM kills
// for `dsd cpu` inside a container. Empty outside one, or when the counters could
// not be read (nothing is claimed rather than a false "no throttling").
func cpuContainerRows(g *models.ContainerGuestInfo) []cpuContainerRow {
	if g == nil || !g.InContainer || (!g.CgroupV2Measured && !g.CgroupV1Measured) {
		return nil
	}
	var rows []cpuContainerRow
	if g.CPUQuotaCores > 0 {
		rows = append(rows, cpuContainerRow{"CPU quota:", fmt.Sprintf("%.2f cores (Usage and Load above are host-wide)", g.CPUQuotaCores), 0})
	}
	lvl := 0.0
	hint := ""
	if g.ThrottledPct >= analysis.ContainerThrottleWarnPct {
		lvl, hint = 1, "  <- the container keeps hitting its CPU quota"
	}
	if g.CPUPressureKnown {
		plvl, phint := 0.0, ""
		if g.CPUPressureSome60 >= analysis.CPUPressureWarnPct {
			plvl, phint = 1, "  <- tasks in this container wait for CPU time"
		}
		rows = append(rows, cpuContainerRow{"CPU pressure:", fmt.Sprintf("%.1f%% avg60 (this cgroup)%s", g.CPUPressureSome60, phint), plvl})
	}
	rows = append(rows, cpuContainerRow{"Throttled:", fmt.Sprintf("%.1f%% of periods%s", g.ThrottledPct, hint), lvl})
	if g.CPUPressureKnown && g.CPUQuotaCores <= 0 && g.ThrottledPct == 0 && g.CPUPressureSome60 >= analysis.CPUPressureWarnPct {
		// Inside an LXC/Proxmox guest the cgroup namespace hides the limit set on
		// the parent cgroup: cpu.max reads "max" and cpu.stat shows no throttling
		// while the host throttles the whole container. Say so rather than letting
		// "Throttled 0.0%" read as "no limit".
		rows = append(rows, cpuContainerRow{"CPU quota:", "none visible in this cgroup, yet tasks wait for CPU — a limit may be set outside the container (LXC/Proxmox cpulimit, or a parent cgroup); check on the host: cat /sys/fs/cgroup/lxc/<ctid>/cpu.max", 0})
	}
	if g.OOMKills > 0 {
		rows = append(rows, cpuContainerRow{"OOM kills:", fmt.Sprintf("%d in this cgroup (memory.events)", g.OOMKills), 2})
	}
	return rows
}
