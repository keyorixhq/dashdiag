//go:build linux

package cmd

// DDMONO-1 knob table: for each collector with a documented threshold, the recorded input
// that drives it, how to re-render ONE numeric field of that input in the tool's own format,
// and the direction of "worse". Thresholds are read from the production constants (or the
// production default struct) at run time, never copied, so a changed constant is noticed.
// Thresholds that are bare literals in production code are copied here ONCE, named, and
// pinned by the boundary oracle (a changed literal makes that oracle fail loudly).

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/keyorixhq/dashdiag/internal/analysis"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/source"
)

type sourceStatfs = source.StatfsInfo

type boundCase struct {
	v    float64
	want int // expected family rank for a value of v, floor already folded in by the caller
	desc string
}

type monoKnob struct {
	name    string
	family  string // Check family whose verdict is observed
	fixture string // "nonroot" | "seam"
	worse   string // direction of "worse", human readable
	unit    string
	maxV    float64 // value reached at scale 1 (kept inside the plausible range)
	// orig reads the fixture's own value of the field (same unit as apply's argument).
	orig func(bt *bundleTree) float64
	// apply renders value v of the field in the tool's format (higher v = worse for every
	// knob here; "lower free space" is expressed as higher used %).
	apply func(bt *bundleTree, v float64)
	// drop removes the field's recorded input; false when the fixture never recorded it.
	drop func(bt *bundleTree) bool
	// bound lists the documented class for values around each threshold.
	bound func() []boundCase
	note  string // fixture / rendering caveats, copied into the survey
}

func monoThresholds() analysis.Thresholds {
	return analysis.DefaultThresholds(platform.EnvVirtualized)
}

// pctCases builds the documented classes around a warn/crit pair (levelPct semantics:
// value >= crit is CRIT, >= warn is WARN). warnReachable=false means the WARN band is gated
// on another signal (swap needs paging activity) and reads as the floor.
func pctCases(warn, crit, eps float64, warnReachable bool, floor int) []boundCase {
	warnRank := rankWarn
	if !warnReachable {
		warnRank = floor
	}
	mx := func(a, b int) int {
		if a > b {
			return a
		}
		return b
	}
	return []boundCase{
		{warn - eps, floor, "just below warn"},
		{warn, mx(floor, warnRank), "at warn"},
		{warn + eps, mx(floor, warnRank), "just above warn"},
		{crit - eps, mx(floor, warnRank), "just below crit"},
		{crit, rankCrit, "at crit"},
		{crit + eps, rankCrit, "just above crit"},
	}
}

func parseMeminfoKB(text, key string) float64 {
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, key+":") {
			f := strings.Fields(strings.TrimPrefix(l, key+":"))
			if len(f) > 0 {
				v, _ := strconv.ParseFloat(f[0], 64)
				return v
			}
		}
	}
	return 0
}

const (
	pathMeminfo  = "/proc/meminfo"
	pathSwaps    = "/proc/swaps"
	pathFileNr   = "/proc/sys/fs/file-nr"
	pathLoadavg  = "/proc/loadavg"
	pathThermal0 = "/sys/class/thermal/thermal_zone0/temp"
	globThermal  = "/sys/class/thermal/thermal_zone*/temp"

	// thermalWarnC is the CPU-temperature WARN floor. It is a BARE LITERAL (85) in
	// analysis/heuristics_hardware.go checkThermal; only the CRIT floor is a named constant
	// (analysis.CPUTempCritC). Pinned here and by the boundary oracle.
	thermalWarnC = 85.0
	// eccCorrectedWarnAbove is the corrected-ECC-error WARN floor: a bare literal
	// (`corrected > 100`, strict) in analysis.eccInsights.
	eccCorrectedWarnAbove = 100.0
)

var (
	argvFailedUnits = []string{"systemctl", "list-units", "--state=failed", "--no-legend", "--no-pager", "--plain"}
	argvDNFAdvisory = []string{"dnf", "--cacheonly", "advisory", "list", "--security", "--quiet"}
	argvSmartA      = []string{"smartctl", "-A", "/dev/sda"}
)

func monoKnobs() []monoKnob {
	return []monoKnob{
		{
			name: "mem-used-pct", family: "Memory", fixture: "nonroot", unit: "%",
			worse: "RAM used % higher (MemAvailable lower)", maxV: 99.5,
			orig: func(bt *bundleTree) float64 {
				d, _ := bt.readFile(pathMeminfo)
				tot, av := parseMeminfoKB(string(d), "MemTotal"), parseMeminfoKB(string(d), "MemAvailable")
				return (tot - av) / tot * 100
			},
			apply: func(bt *bundleTree, v float64) {
				d, _ := bt.readFile(pathMeminfo)
				tot := parseMeminfoKB(string(d), "MemTotal")
				// floor: the rendered used % is >= v, never below it.
				avail := math.Floor(tot * (1 - v/100))
				if avail < 0 {
					avail = 0
				}
				s, _ := replaceLine(string(d), "MemAvailable:", fmt.Sprintf("MemAvailable:%15s kB", fmtKB(avail)))
				bt.setFile(pathMeminfo, []byte(s))
			},
			drop: func(bt *bundleTree) bool { return bt.dropFile(pathMeminfo) },
			bound: func() []boundCase {
				th := monoThresholds()
				return pctCases(th.RAMWarnPct, th.RAMCritPct, 0.01, true, rankOK)
			},
		},
		{
			name: "swap-used-pct", family: "Swap", fixture: "nonroot", unit: "%",
			worse: "swap used % higher (/proc/swaps Used column)", maxV: 99.5,
			orig: func(*bundleTree) float64 { return 0 },
			apply: func(bt *bundleTree, v float64) {
				d, _ := bt.readFile(pathSwaps)
				lines := strings.Split(string(d), "\n")
				for i, l := range lines {
					f := strings.Fields(l)
					if len(f) >= 5 && strings.HasPrefix(f[0], "/") {
						size, _ := strconv.ParseFloat(f[2], 64)
						used := math.Ceil(size * v / 100)
						lines[i] = fmt.Sprintf("%s\t%s\t%s\t%s\t%s", f[0], f[1], f[2], fmtKB(used), f[4])
					}
				}
				bt.setFile(pathSwaps, []byte(strings.Join(lines, "\n")))
			},
			drop: func(bt *bundleTree) bool { return bt.dropFile(pathSwaps) },
			bound: func() []boundCase {
				th := monoThresholds()
				// WARN band is gated on paging activity (checkSwap), absent in a static capture.
				return pctCases(th.SwapWarnPct, th.SwapCritPct, 0.01, false, rankOK)
			},
			note: "WARN band needs nonzero paging activity (pages in/out); a static capture reaches CRIT only",
		},
		{
			name: "fd-used-pct", family: "FDLimits", fixture: "nonroot", unit: "%",
			worse: "system open-FD % higher (file-nr first field)", maxV: 99.5,
			orig: func(*bundleTree) float64 { return 0 },
			apply: func(bt *bundleTree, v float64) {
				const max = 1000000.0
				bt.setFile(pathFileNr, []byte(fmt.Sprintf("%s\t0\t%s\n", fmtKB(math.Ceil(max*v/100)), fmtKB(max))))
			},
			drop: func(bt *bundleTree) bool { return bt.dropFile(pathFileNr) },
			bound: func() []boundCase {
				th := monoThresholds()
				return pctCases(th.FDSystemWarnPct, th.FDSystemCritPct, 0.01, true, rankOK)
			},
			note: "file-nr max field re-rendered as 1000000 (fixture records an unlimited 2^63-1 max, which pins the ratio to 0)",
		},
		{
			name: "clock-offset-ms", family: "Clock", fixture: "nonroot", unit: "ms",
			worse: "absolute NTP offset larger", maxV: 100000,
			orig: func(*bundleTree) float64 { return 0 },
			apply: func(bt *bundleTree, v float64) {
				raw, _ := json.Marshal(map[string]any{"synced": true, "offset_ms": v, "source": "adjtimex"})
				bt.setCached("clock/state", raw)
			},
			drop: func(bt *bundleTree) bool { return bt.dropFile(cachedPrefix + "clock/state") },
			bound: func() []boundCase {
				th := monoThresholds()
				return pctCases(th.NTPOffsetWarnMs, th.NTPOffsetCritMs, 0.01, true, rankOK)
			},
			note: "rendering forces synced=true: the fixture records synced=false, which is an independent CRIT",
		},
		{
			name: "cpu-load-pct", family: "CPU Load", fixture: "nonroot", unit: "% of host CPUs",
			worse: "1-min load average / host CPUs higher", maxV: 400,
			orig: func(*bundleTree) float64 { return 0 },
			apply: func(bt *bundleTree, v float64) {
				ncpu := hostCPUs()
				load := math.Ceil(v/100*ncpu*100) / 100
				bt.setFile(pathLoadavg, []byte(fmt.Sprintf("%.2f 0.00 0.00 3/160 1621\n", load)))
				// the instantaneous usage sample overrides the load ratio when > 0; zero it so
				// the load-average path is the one under test.
				bt.setCached("cpu/usage-sample", []byte(`{"usage_pct":0,"steal_pct":0,"iowait_pct":0,"ctx_switch_rate":0,"run_queue":0,"procs_blocked":0}`))
				// tasks wait for CPU (PSI some 50% over 60 s and 300 s): the harm rule keeps the
				// load-ratio level, so the documented boundary is the one under test. With the
				// fixture's own near-zero PSI a busy CPU is INFO by design (DD-NOISE-RESOURCE-1).
				bt.setFile("/proc/pressure/cpu", []byte("some avg10=50.00 avg60=50.00 avg300=50.00 total=1\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"))
			},
			drop: func(bt *bundleTree) bool { return bt.dropFile(pathLoadavg) },
			bound: func() []boundCase {
				th := monoThresholds()
				// eps 1 point: load is rendered with 2 decimals over NumCPU.
				return pctCases(th.CPULoadWarnMultiplier*100, th.CPULoadCritMultiplier*100, 1, true, rankOK)
			},
			note: "load ratio divides by runtime.NumCPU() of the REPLAYING host; usage-sample zeroed (it masks the load ratio)",
		},
		{
			name: "disk-used-pct", family: "Disk", fixture: "nonroot", unit: "%",
			worse: "root filesystem used % higher (statfs bavail lower)", maxV: 99.5,
			orig: func(bt *bundleTree) float64 {
				v := 0.0
				bt.editStatfs("/", func(s *sourceStatfs) { v = (1 - float64(s.Bavail)/float64(s.Blocks)) * 100 })
				return v
			},
			apply: func(bt *bundleTree, v float64) {
				bt.editStatfs("/", func(s *sourceStatfs) {
					reserved := s.Bfree - s.Bavail
					s.Bavail = uint64(math.Floor(float64(s.Blocks) * (1 - v/100)))
					s.Bfree = s.Bavail + reserved
				})
			},
			drop: func(bt *bundleTree) bool { return bt.dropStatfs("/") },
			bound: func() []boundCase {
				return pctCases(analysis.DefaultDiskWarnPct, analysis.DefaultDiskCritPct, 0.01, true, rankOK)
			},
		},
		{
			name: "cpu-temp-c", family: "CPU Thermal", fixture: "nonroot", unit: "°C",
			worse: "CPU temperature higher", maxV: 120,
			orig: func(*bundleTree) float64 { return 40 },
			apply: func(bt *bundleTree, v float64) {
				bt.setGlob(globThermal, []string{"/sys/class/thermal/thermal_zone0/temp"})
				bt.setFile(pathThermal0, []byte(fmt.Sprintf("%d\n", int64(math.Ceil(v*1000)))))
			},
			drop: func(bt *bundleTree) bool { a := bt.dropGlob(globThermal); return bt.dropFile(pathThermal0) || a },
			bound: func() []boundCase {
				return pctCases(thermalWarnC, analysis.CPUTempCritC, 0.01, true, rankOK)
			},
			note: "golden VM fixtures record no thermal sensor: a thermal_zone0 reading is ADDED (base 40 °C); plausibility gate rejects >" + fmt.Sprint(analysis.TempCeilSilicon) + " °C",
		},
		{
			name: "failed-units", family: "Systemd", fixture: "nonroot", unit: "units",
			worse: "more failed systemd units", maxV: 30,
			orig: func(bt *bundleTree) float64 {
				s, _ := bt.readCmd(argvFailedUnits)
				return float64(len(strings.Fields(strings.ReplaceAll(s, "\n", " "))) / 5)
			},
			apply: func(bt *bundleTree, v float64) {
				bt.setStat("/run/systemd/system")
				var sb strings.Builder
				for i := 0; i < int(math.Ceil(v)); i++ {
					fmt.Fprintf(&sb, "mono-fail-%d.service loaded failed failed Mono failing unit %d\n", i, i)
				}
				bt.setCmd(argvFailedUnits, sb.String())
			},
			drop: func(bt *bundleTree) bool { return bt.dropCmd(argvFailedUnits) },
			bound: func() []boundCase {
				return []boundCase{{0, rankOK, "no failed unit"}, {1, rankCrit, "one failed unit"}, {2, rankCrit, "two failed units"}}
			},
			note: "adds the /run/systemd/system stat the golden fixtures never recorded (without it the Systemd row is hidden); count knob: any failed unit is a per-unit finding; each failed (non-benign) unit is its own CRIT finding",
		},
		{
			name: "dnf-important-updates", family: "Packages", fixture: "seam", unit: "advisories",
			worse: "more pending Important security advisories", maxV: 40,
			orig: func(*bundleTree) float64 { return 2 },
			apply: func(bt *bundleTree, v float64) {
				var sb strings.Builder
				for i := 0; i < int(math.Ceil(v)); i++ {
					fmt.Fprintf(&sb, "RHSA-2024:%04d Important/Sec. pkg%d-1.0.x86_64\n", i+1, i)
				}
				bt.setCmd(argvDNFAdvisory, sb.String())
			},
			drop: func(bt *bundleTree) bool { return bt.dropCmd(argvDNFAdvisory) },
			bound: func() []boundCase {
				return []boundCase{{0, rankInfo, "empty advisory list (reads as unverified metadata, not as clean)"}, {1, rankWarn, "one Important"}, {2, rankWarn, "two Important"}}
			},
		},
		{
			name: "dnf-critical-updates", family: "Packages", fixture: "seam", unit: "advisories",
			worse: "more pending Critical security advisories", maxV: 40,
			orig: func(*bundleTree) float64 { return 0 },
			apply: func(bt *bundleTree, v float64) {
				var sb strings.Builder
				sb.WriteString("RHSA-2024:0001 Important/Sec. openssl-1.1.1w.x86_64\n")
				for i := 0; i < int(math.Ceil(v)); i++ {
					fmt.Fprintf(&sb, "RHSA-2024:%04d Critical/Sec. critpkg%d-1.0.x86_64\n", i+2, i)
				}
				bt.setCmd(argvDNFAdvisory, sb.String())
			},
			drop: func(bt *bundleTree) bool { return bt.dropCmd(argvDNFAdvisory) },
			bound: func() []boundCase {
				return []boundCase{{0, rankWarn, "Important only"}, {1, rankCrit, "one Critical"}, {2, rankCrit, "two Critical"}}
			},
		},
		{
			name: "ecc-corrected-count", family: "Memory", fixture: "seam", unit: "errors",
			worse: "EDAC corrected-error counter higher", maxV: 100000,
			orig: func(*bundleTree) float64 { return 2 },
			apply: func(bt *bundleTree, v float64) {
				n := fmtKB(math.Ceil(v))
				bt.setFile("/sys/devices/system/edac/mc/mc0/ce_count", []byte(n+"\n"))
			},
			drop: func(bt *bundleTree) bool { return bt.dropFile("/sys/devices/system/edac/mc/mc0/ce_count") },
			bound: func() []boundCase {
				a := eccCorrectedWarnAbove
				// mc1 contributes 1 corrected error: total = v + 1, WARN when total > 100.
				return []boundCase{
					{a - 2, rankOK, "total just below the literal"},
					{a - 1, rankOK, "total at the literal (strict >)"},
					{a, rankWarn, "total just above the literal"},
				}
			},
			note: "bare literal `corrected > 100` in analysis.eccInsights; mc1 holds 1 more corrected error in the seam bundle",
		},
		{
			name: "smart-media-errors", family: "Disk", fixture: "seam", unit: "sectors",
			worse: "SMART reallocated/pending sector raw value higher", maxV: 100000,
			orig: func(*bundleTree) float64 { return 1 },
			apply: func(bt *bundleTree, v float64) {
				l1 := fmt.Sprintf("  5 Reallocated_Sector_Ct  0x0033  100 100 010  Pre-fail  Always  -  %s", fmtKB(math.Ceil(v)))
				bt.setCmd(argvSmartA, l1+"\n"+smartBaselineAttr2+"\n")
			},
			drop: func(bt *bundleTree) bool { return bt.dropCmd(argvSmartA) },
			bound: func() []boundCase {
				return []boundCase{{0, rankWarn, "pending sector (1, other attr) still present"}, {1, rankWarn, "one"}}
			},
			note: "second attribute line (Current_Pending_Sector raw 1) is kept, so the floor is already WARN",
		},
	}
}
