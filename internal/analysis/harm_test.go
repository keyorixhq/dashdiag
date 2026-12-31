package analysis

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

// harmHost is one host's collector results for the harm-level tests. A nil
// field means that collector did not run (macOS, PSI off, an old bundle).
type harmHost struct {
	cpu  *models.CPUInfo
	mem  *models.MemoryInfo
	swap *models.SwapInfo
	psi  *models.PressureInfo
	oom  *models.OOMInfo
	proc *models.ProcessInfo
}

func (h harmHost) results() []runner.Result {
	var rs []runner.Result
	add := func(name string, d any) { rs = append(rs, runner.Result{Name: name, Data: d}) }
	if h.cpu != nil {
		add("CPU", *h.cpu)
	}
	if h.mem != nil {
		add("Memory", *h.mem)
	}
	if h.swap != nil {
		add("Swap", *h.swap)
	}
	if h.psi != nil {
		add("Pressure", *h.psi)
	}
	if h.oom != nil {
		add("OOM", *h.oom)
	}
	if h.proc != nil {
		add("Processes", *h.proc)
	}
	return rs
}

func psiOf(cpu60, cpu300, memSome60, memFull60 float64) *models.PressureInfo {
	return &models.PressureInfo{
		Available:  true,
		CPUSome:    models.PSILine{Avg60: cpu60, Avg300: cpu300},
		MemorySome: models.PSILine{Avg60: memSome60, Avg300: memSome60},
		MemoryFull: models.PSILine{Avg60: memFull60, Avg300: memFull60},
	}
}

// quietHost is a host where nothing suffers: no CPU or memory waits, no
// paging, no OOM kill, half the RAM available.
func quietHost() harmHost {
	return harmHost{
		cpu:  &models.CPUInfo{UsagePct: 95, LoadPct: 95, LoadAvg1: 3.8, NumCPU: 4},
		mem:  &models.MemoryInfo{TotalGB: 16, FreeGB: 8, UsedPct: 50},
		swap: &models.SwapInfo{TotalGB: 4},
		psi:  psiOf(2, 1, 0, 0),
		oom:  &models.OOMInfo{Available: true},
		proc: &models.ProcessInfo{Tracked: &models.ProcessSnapshot{Procs: []models.TrackedProcess{
			{PID: 4242, Name: "java", RSSBytes: 9 << 30},
			{PID: 77, Name: "postgres", RSSBytes: 2 << 30},
		}}},
	}
}

func analyse(h harmHost, thresh Thresholds, ctr platform.ContainerContext) []models.Insight {
	return ApplyThresholds(h.results(), thresh, platform.EnvBareMetal, ctr)
}

func findIns(ins []models.Insight, check string) (models.Insight, bool) {
	for _, i := range ins {
		if i.Check == check {
			return i, true
		}
	}
	return models.Insight{}, false
}

func wantCheck(t *testing.T, ins []models.Insight, check, level string) models.Insight {
	t.Helper()
	got, ok := findIns(ins, check)
	if !ok {
		t.Fatalf("no %s insight; got %+v", check, ins)
	}
	if got.Level != level {
		t.Fatalf("%s level = %s, want %s (%q)", check, got.Level, level, got.Message)
	}
	return got
}

func TestHarmCPU(t *testing.T) {
	inContainer := platform.ContainerContext{InContainer: true}
	policyCPU := defaultThresh
	policyCPU.CPUSetByPolicy = true
	cases := []struct {
		name   string
		mutate func(*harmHost)
		thresh Thresholds
		ctr    platform.ContainerContext
		want   string
	}{
		{"busy, nothing waits: INFO", func(*harmHost) {}, defaultThresh, platform.ContainerContext{}, "INFO"},
		{"busy, moderate waits: CRIT becomes WARN", func(h *harmHost) { h.psi = psiOf(20, 15, 0, 0) }, defaultThresh, platform.ContainerContext{}, "WARN"},
		{"busy, long strong waits: CRIT stays", func(h *harmHost) { h.psi = psiOf(60, 40, 0, 0) }, defaultThresh, platform.ContainerContext{}, "CRIT"},
		{"strong but short waits (avg300 low): WARN", func(h *harmHost) { h.psi = psiOf(60, 12, 0, 0) }, defaultThresh, platform.ContainerContext{}, "WARN"},
		{"no PSI: today's CRIT", func(h *harmHost) { h.psi = nil }, defaultThresh, platform.ContainerContext{}, "CRIT"},
		{"PSI present but not Available: today's CRIT", func(h *harmHost) { h.psi = &models.PressureInfo{} }, defaultThresh, platform.ContainerContext{}, "CRIT"},
		{"cpu PSI unreadable: today's CRIT", func(h *harmHost) { h.psi.UnreadableMetrics = []string{"cpu"} }, defaultThresh, platform.ContainerContext{}, "CRIT"},
		{"in a container: today's CRIT", func(*harmHost) {}, defaultThresh, inContainer, "CRIT"},
		{"policy sets CPU thresholds: today's CRIT", func(*harmHost) {}, policyCPU, platform.ContainerContext{}, "CRIT"},
		{"never raised: WARN band with strong waits stays WARN", func(h *harmHost) {
			h.cpu.UsagePct, h.cpu.LoadPct = 75, 75
			h.psi = psiOf(60, 40, 0, 0)
		}, defaultThresh, platform.ContainerContext{}, "WARN"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := quietHost()
			tc.mutate(&h)
			got := wantCheck(t, analyse(h, tc.thresh, tc.ctr), corrCatCPULoad, tc.want)
			if tc.want == "INFO" {
				if !got.ShowConsumers || !strings.Contains(got.Message, "in use, not short") {
					t.Errorf("lowered INFO must explain itself and ask for the consumer table: %+v", got)
				}
			}
		})
	}
}

// The run-queue CRIT is not touched by PSI: a saturated run queue stays CRIT.
func TestHarmCPURunQueueCritUnchanged(t *testing.T) {
	h := quietHost()
	h.cpu.RunQueue, h.cpu.LoadPct, h.cpu.LoadAvg1 = 20, 250, 10
	wantCheck(t, analyse(h, defaultThresh, platform.ContainerContext{}), catCPULoadRunQ, "CRIT")
}

func TestHarmMemory(t *testing.T) {
	policyRAM := defaultThresh
	policyRAM.RAMSetByPolicy = true
	at := func(pct float64) func(*harmHost) {
		return func(h *harmHost) { h.mem.UsedPct, h.mem.FreeGB = pct, 16*(100-pct)/100 }
	}
	then := func(a, b func(*harmHost)) func(*harmHost) { return func(h *harmHost) { a(h); b(h) } }
	cases := []struct {
		name   string
		mutate func(*harmHost)
		thresh Thresholds
		want   string
	}{
		{"90%, nothing suffers: INFO", at(90), defaultThresh, "INFO"},
		{"97%, nothing suffers: WARN", at(97), defaultThresh, "WARN"},
		{"97% with a memory full stall: CRIT", then(at(97), func(h *harmHost) { h.psi = psiOf(2, 1, 12, 11) }), defaultThresh, "CRIT"},
		{"97% with a small stall: CRIT", then(at(97), func(h *harmHost) { h.psi = psiOf(2, 1, 3, 0) }), defaultThresh, "CRIT"},
		{"97% with an OOM kill: CRIT", then(at(97), func(h *harmHost) { h.oom.EventsLast24h = 1 }), defaultThresh, "CRIT"},
		{"97% while paging: CRIT", then(at(97), func(h *harmHost) { h.swap.PagesInPerSec = 30 }), defaultThresh, "CRIT"},
		{"90% while paging: WARN", then(at(90), func(h *harmHost) { h.swap.PagesOutPerSec = 5 }), defaultThresh, "WARN"},
		{"90%, paging not measured: WARN", then(at(90), func(h *harmHost) { h.swap.PagesInPerSec, h.swap.PagesOutPerSec = -1, -1 }), defaultThresh, "WARN"},
		{"90%, no OOM collector: WARN", then(at(90), func(h *harmHost) { h.oom = nil }), defaultThresh, "WARN"},
		{"90%, OOM log unreadable: WARN", then(at(90), func(h *harmHost) { h.oom.StatusReason = "permission denied" }), defaultThresh, "WARN"},
		{"90%, OOM count incomplete: WARN", then(at(90), func(h *harmHost) { h.oom.EventsCountUnverified = true }), defaultThresh, "WARN"},
		{"90%, no PSI (macOS, old kernel): WARN", then(at(90), func(h *harmHost) { h.psi = nil }), defaultThresh, "WARN"},
		{"90%, memory PSI unreadable: WARN", then(at(90), func(h *harmHost) { h.psi.UnreadableMetrics = []string{"memory"} }), defaultThresh, "WARN"},
		{"97%, no swap collector: CRIT", then(at(97), func(h *harmHost) { h.swap = nil }), defaultThresh, "CRIT"},
		{"policy sets RAM thresholds: WARN", at(90), policyRAM, "WARN"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := quietHost()
			tc.mutate(&h)
			got := wantCheck(t, analyse(h, tc.thresh, platform.ContainerContext{}), "Memory", tc.want)
			if strings.HasPrefix(tc.name, "90%, nothing") {
				for _, s := range []string{"by MemAvailable", "no swap paging", "java (pid 4242) 9.0 GB", "postgres (pid 77)"} {
					if !strings.Contains(got.Message, s) {
						t.Errorf("message %q lacks %q", got.Message, s)
					}
				}
				if !got.ShowConsumers {
					t.Error("lowered INFO must ask for the consumer table")
				}
			}
		})
	}
}

func TestHarmMemoryContainerUnchanged(t *testing.T) {
	h := quietHost()
	h.mem.UsedPct = 90
	h.mem.CgroupMemMeasured = true
	ctr := platform.ContainerContext{InContainer: true, MemLimitMB: 16384}
	wantCheck(t, analyse(h, defaultThresh, ctr), "Memory", "WARN")
}

// Process names are untrusted: control characters and shell metacharacters
// never reach the message, and the name is capped at the comm length.
func TestHarmMemoryHolderNameSanitized(t *testing.T) {
	h := quietHost()
	h.mem.UsedPct = 90
	h.proc.Tracked.Procs = []models.TrackedProcess{{PID: 1, Name: "x\x1b[31m$(rm -rf)`;\u202eAAAAAAAAAAAAAAAAAAAA", RSSBytes: 9 << 30}}
	got := wantCheck(t, analyse(h, defaultThresh, platform.ContainerContext{}), "Memory", "INFO")
	for _, bad := range []string{"\x1b", "$", "`", "\u202e", "AAAAAAAAAAAAAAAA"} {
		if strings.Contains(got.Message, bad) {
			t.Errorf("message %q contains %q", got.Message, bad)
		}
	}
	if !strings.Contains(got.Message, "largest: x??31m??rm -rf? (pid 1)") {
		t.Errorf("name not sanitized and capped as expected: %q", got.Message)
	}
}

func TestSafeProcName(t *testing.T) {
	for in, want := range map[string]string{
		"":                 "?",
		"kworker/0:1H":     "kworker/0:1H",
		"Web Content":      "Web Content",
		"a\tb\nc":          "a?b?c",
		"1234567890123456": "123456789012345",
	} {
		if got := safeProcName(in); got != want {
			t.Errorf("safeProcName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHarmSwap(t *testing.T) {
	inContainer := platform.ContainerContext{InContainer: true}
	policySwap := defaultThresh
	policySwap.SwapSetByPolicy = true
	full := func(h *harmHost) { h.swap.UsedPct, h.swap.UsedGB = 80, 3.2 }
	then := func(b func(*harmHost)) func(*harmHost) { return func(h *harmHost) { full(h); b(h) } }
	cases := []struct {
		name   string
		mutate func(*harmHost)
		thresh Thresholds
		ctr    platform.ContainerContext
		want   string
	}{
		{"full, parked, RAM available: WARN", full, defaultThresh, platform.ContainerContext{}, "WARN"},
		{"full and paging: CRIT", then(func(h *harmHost) { h.swap.PagesInPerSec = 3 }), defaultThresh, platform.ContainerContext{}, "CRIT"},
		{"full, little RAM available: CRIT", then(func(h *harmHost) { h.mem.UsedPct = 85 }), defaultThresh, platform.ContainerContext{}, "CRIT"},
		{"full, tasks wait for memory: CRIT", then(func(h *harmHost) { h.psi = psiOf(1, 1, 5, 0) }), defaultThresh, platform.ContainerContext{}, "CRIT"},
		{"full, OOM kill: CRIT", then(func(h *harmHost) { h.oom.EventsLast24h = 2 }), defaultThresh, platform.ContainerContext{}, "CRIT"},
		{"full, no PSI: CRIT", then(func(h *harmHost) { h.psi = nil }), defaultThresh, platform.ContainerContext{}, "CRIT"},
		{"full, meminfo unreadable: CRIT", then(func(h *harmHost) { h.mem.MeminfoUnreadable = true }), defaultThresh, platform.ContainerContext{}, "CRIT"},
		{"full, paging unmeasured: CRIT", then(func(h *harmHost) { h.swap.PagesInPerSec, h.swap.PagesOutPerSec = -1, -1 }), defaultThresh, platform.ContainerContext{}, "CRIT"},
		{"full, in a container: CRIT", full, defaultThresh, inContainer, "CRIT"},
		{"full, policy sets swap thresholds: CRIT", full, policySwap, platform.ContainerContext{}, "CRIT"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := quietHost()
			tc.mutate(&h)
			wantCheck(t, analyse(h, tc.thresh, tc.ctr), "Swap", tc.want)
		})
	}
}

// The correlate rules test exact CRIT of Memory and Swap. On the harmful cases
// the levels must stay CRIT so the rules still fire.
func TestHarmCorrelateRulesStillFire(t *testing.T) {
	logsCrit := models.Insight{Level: "CRIT", Check: corrCatLogs, Message: "Out of memory: Killed process 4242 (java)"}

	t.Run("memory cascade: full RAM, stalls, swap storm", func(t *testing.T) {
		h := quietHost()
		h.mem.UsedPct, h.mem.FreeGB = 97, 0.5
		h.swap.UsedPct, h.swap.UsedGB, h.swap.PagesInPerSec, h.swap.PagesOutPerSec = 80, 3.2, 900, 1200
		h.psi = psiOf(5, 3, 40, 25)
		ins := append(analyse(h, defaultThresh, platform.ContainerContext{}), logsCrit)
		wantCheck(t, ins, "Memory", "CRIT")
		if !hasCorrelation(Correlate(ins), "Memory Pressure Cascade") {
			t.Fatalf("Memory Pressure Cascade went silent: %+v", Correlate(ins))
		}
	})
	t.Run("hard OOM: full RAM, OOM kill, swap not CRIT", func(t *testing.T) {
		h := quietHost()
		h.mem.UsedPct, h.mem.FreeGB = 97, 0.5
		h.oom.EventsLast24h = 1
		h.swap.UsedPct, h.swap.UsedGB, h.swap.PagesInPerSec = 30, 1.2, 10 // measured, WARN, not CRIT
		ins := append(analyse(h, defaultThresh, platform.ContainerContext{}), logsCrit)
		if !hasCorrelation(Correlate(ins), "Hard OOM Event") {
			t.Fatalf("Hard OOM Event went silent: %+v", Correlate(ins))
		}
	})
	// A busy CPU nothing waits for is INFO now, but the rules that ask "is the
	// box busy?" must still see it busy.
	busyRules := []struct {
		rule  string
		extra models.Insight
	}{
		{"Thermal Throttling Under Load", models.Insight{Level: "WARN", Check: corrCatCPUThermal, Message: "CPU at 88°C"}},
		{"CPU Steal Under Load", models.Insight{Level: "WARN", Check: corrCatCPUSteal, Message: "steal 12%"}},
		{"IO-Driven Load Saturation", models.Insight{Level: "WARN", Check: corrCatCPUIOwait, Message: "iowait 25%"}},
		{"Network Degraded Under System Load", models.Insight{Level: "CRIT", Check: corrCatNetwork, Message: "gateway loss 30%"}},
	}
	for _, br := range busyRules {
		t.Run(br.rule+" with a lowered busy CPU", func(t *testing.T) {
			ins := analyse(quietHost(), defaultThresh, platform.ContainerContext{})
			cpu := wantCheck(t, ins, corrCatCPULoad, "INFO")
			if cpu.UseLevel != "CRIT" {
				t.Fatalf("UseLevel = %q, want CRIT (95%% CPU)", cpu.UseLevel)
			}
			ins = append(ins, br.extra)
			if !hasCorrelation(Correlate(ins), br.rule) {
				t.Fatalf("%s went silent: %+v", br.rule, Correlate(ins))
			}
		})
	}
	t.Run("network under load with parked full swap", func(t *testing.T) {
		h := quietHost()
		h.cpu.UsagePct, h.cpu.LoadPct, h.cpu.LoadAvg1 = 5, 5, 0.2
		h.swap.UsedPct, h.swap.UsedGB = 95, 3.8
		ins := analyse(h, defaultThresh, platform.ContainerContext{})
		wantCheck(t, ins, "Swap", "WARN")
		ins = append(ins, models.Insight{Level: "CRIT", Check: corrCatNetwork, Message: "gateway loss 30%"})
		if !hasCorrelation(Correlate(ins), "Network Degraded Under System Load") {
			t.Fatalf("Network Degraded Under System Load went silent: %+v", Correlate(ins))
		}
	})
}

// CPUUsageLevel picks the busy-CPU finding, not the run-queue or offline-vCPU
// findings filed under the same check, nor the uncorroborated INFO.
func TestCPUUsageLevel(t *testing.T) {
	ins := make([]models.Insight, 0, 3)
	ins = append(ins,
		models.Insight{Level: "WARN", Check: corrCatCPULoad, Message: "2 of 4 allocated vCPUs are offline"},
		models.Insight{Level: "INFO", Check: corrCatCPULoad, Message: "97% CPU (user+sys) momentarily — could not corroborate", Unverified: true},
	)
	if got := CPUUsageLevel(ins); got != "" {
		t.Fatalf("no corroborated usage finding: got %q, want empty", got)
	}
	ins = append(ins, models.Insight{Level: "INFO", Check: corrCatCPULoad, Message: "95% CPU (user+sys) — load avg 3.80 across 4 CPUs"})
	if got := CPUUsageLevel(ins); got != "INFO" {
		t.Fatalf("got %q, want INFO", got)
	}
	if got := CPUUsageLevel(analyse(quietHost(), defaultThresh, platform.ContainerContext{})); got != "INFO" {
		t.Fatalf("quiet busy host: got %q, want INFO", got)
	}
}

func hasCorrelation(cs []Correlation, name string) bool {
	for _, c := range cs {
		if c.Name == name {
			return true
		}
	}
	return false
}
