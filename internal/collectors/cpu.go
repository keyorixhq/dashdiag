package collectors

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"math"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/platform"
)

type cpuReaders struct {
	loadAvgOpen  func() (io.ReadCloser, error)
	statOpen     func() (io.ReadCloser, error)
	selfStatOpen func() (io.ReadCloser, error)
}

type CPUCollector struct {
	readers      cpuReaders
	ContainerCtx platform.ContainerContext
}

func NewCPUCollector(ctx platform.ContainerContext) *CPUCollector {
	return &CPUCollector{
		ContainerCtx: ctx,
		readers: cpuReaders{
			loadAvgOpen:  func() (io.ReadCloser, error) { return openFile("/proc/loadavg") },
			statOpen:     func() (io.ReadCloser, error) { return openFile("/proc/stat") },
			selfStatOpen: func() (io.ReadCloser, error) { return openFile("/proc/self/stat") },
		},
	}
}

func (c *CPUCollector) Name() string { return "CPU Load" }
func (c *CPUCollector) Timeout() time.Duration {
	if runtime.GOOS == "darwin" {
		return 4 * time.Second // top -l 2 -s 1 needs ~1.5s to complete
	}
	return 2 * time.Second
}

// parseLoadAvg parses /proc/loadavg format: "0.52 0.43 0.32 3/412 8932"
func parseLoadAvg(r io.Reader) (load1, load5, load15 float64, err error) {
	scanner := bufio.NewScanner(r)
	if !scanner.Scan() {
		return 0, 0, 0, fmt.Errorf("empty loadavg")
	}
	fields := strings.Fields(scanner.Text())
	if len(fields) < 3 {
		return 0, 0, 0, fmt.Errorf("unexpected loadavg: need 3 fields, got %d", len(fields))
	}
	if load1, err = strconv.ParseFloat(fields[0], 64); err != nil {
		return 0, 0, 0, fmt.Errorf("parsing load1: %w", err)
	}
	if math.IsNaN(load1) || math.IsInf(load1, 0) {
		return 0, 0, 0, fmt.Errorf("parsing load1: not a finite number")
	}
	if load5, err = strconv.ParseFloat(fields[1], 64); err != nil {
		return 0, 0, 0, fmt.Errorf("parsing load5: %w", err)
	}
	if math.IsNaN(load5) || math.IsInf(load5, 0) {
		return 0, 0, 0, fmt.Errorf("parsing load5: not a finite number")
	}
	if load15, err = strconv.ParseFloat(fields[2], 64); err != nil {
		return 0, 0, 0, fmt.Errorf("parsing load15: %w", err)
	}
	if math.IsNaN(load15) || math.IsInf(load15, 0) {
		return 0, 0, 0, fmt.Errorf("parsing load15: not a finite number")
	}
	return load1, load5, load15, nil
}

// cpuStatSample holds raw counters from one /proc/stat read.
// Aggregate "cpu " field indices (0-based after the "cpu" label):
//
//	0=user 1=nice 2=system 3=idle 4=iowait 5=irq 6=softirq 7=steal 8=guest 9=guest_nice
//
// ctxt/procsRunning/procsBlocked come from their own single-value lines further
// down the file (ctxt is a since-boot counter; the procs_* are instantaneous).
type cpuStatSample struct {
	idle         uint64
	total        uint64
	steal        uint64
	iowait       uint64
	ctxt         uint64
	procsRunning uint64
	procsBlocked uint64
}

// parseCPUStatFull parses /proc/stat and returns all counters needed for
// accurate CPU usage, steal, and iowait rates, plus run-queue depth
// (procs_running), blocked-task count (procs_blocked), and the context-switch
// counter (ctxt). Scans the whole file since those auxiliary lines follow the
// per-CPU lines after the "cpu " aggregate.
func parseCPUStatFull(r io.Reader) (cpuStatSample, error) {
	var s cpuStatSample
	foundCPU := false
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, "cpu "):
			fields := strings.Fields(line)
			if len(fields) < 5 {
				return cpuStatSample{}, fmt.Errorf("unexpected cpu stat line: %q", line)
			}
			for i, f := range fields[1:] {
				v, err := strconv.ParseUint(f, 10, 64)
				if err != nil {
					return cpuStatSample{}, fmt.Errorf("parsing cpu field %d: %w", i, err)
				}
				s.total += v
				switch i {
				case 3:
					s.idle = v
				case 4:
					s.iowait = v
				case 7:
					s.steal = v
				}
			}
			foundCPU = true
		case strings.HasPrefix(line, "ctxt "):
			s.ctxt = parseStatUint(line)
		case strings.HasPrefix(line, "procs_running "):
			s.procsRunning = parseStatUint(line)
		case strings.HasPrefix(line, "procs_blocked "):
			s.procsBlocked = parseStatUint(line)
		}
	}
	if err := scanner.Err(); err != nil {
		return cpuStatSample{}, err
	}
	if !foundCPU {
		return cpuStatSample{}, fmt.Errorf("no cpu line in stat")
	}
	return s, nil
}

// parseStatUint extracts the integer value from a "key value" /proc/stat line
// such as "ctxt 123456" or "procs_running 2". Returns 0 if unparseable —
// these auxiliary counters are best-effort and must never fail the collector.
func parseStatUint(line string) uint64 {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return 0
	}
	v, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0
	}
	return v
}

// parseCPUStat is a compatibility shim used by cpu_test.go.
// New code should use parseCPUStatFull directly.
func parseCPUStat(r io.Reader) (idle, total uint64, err error) {
	s, parseErr := parseCPUStatFull(r)
	return s.idle, s.total, parseErr
}

// parseSelfCPUJiffies returns dsd's own CPU time — utime+stime+cutime+cstime —
// in jiffies (USER_HZ) from a /proc/<pid>/stat reader. cutime/cstime cover
// reaped child processes, so this captures the ss/journalctl/smartctl/etc.
// subprocesses dsd's collectors spawn. The comm field (field 2) is wrapped in
// parens and may itself contain spaces or ')', so fields are counted from the
// last ')': everything after it begins at 'state' (field 3), making utime
// (field 14) → index 11, stime → 12, cutime → 13, cstime → 14.
func parseSelfCPUJiffies(r io.Reader) (uint64, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return 0, err
	}
	s := string(data)
	rparen := strings.LastIndexByte(s, ')')
	if rparen < 0 || rparen+2 >= len(s) {
		return 0, fmt.Errorf("unexpected /proc/self/stat format")
	}
	fields := strings.Fields(s[rparen+2:])
	if len(fields) < 15 {
		return 0, fmt.Errorf("unexpected /proc/self/stat field count: %d", len(fields))
	}
	var total uint64
	for _, idx := range []int{11, 12, 13, 14} {
		v, err := strconv.ParseUint(fields[idx], 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parsing self cpu field %d: %w", idx, err)
		}
		total += v
	}
	return total, nil
}

// readSelfJiffies is a best-effort wrapper around parseSelfCPUJiffies. Any
// failure returns 0, which makes the self-subtraction a no-op rather than
// corrupting the usage figure.
func readSelfJiffies(open func() (io.ReadCloser, error)) uint64 {
	if open == nil {
		return 0
	}
	r, err := open()
	if err != nil {
		return 0
	}
	defer func() { _ = r.Close() }()
	v, err := parseSelfCPUJiffies(r)
	if err != nil {
		return 0
	}
	return v
}

// cpuSample holds the values derived from the two-sample /proc/stat read. It is
// recorded via Source.Cached so the rate/percentage deltas replay faithfully
// (both /proc/stat reads share one source key and cannot be replayed apart).
type cpuSample struct {
	UsagePct      float64 `json:"usage_pct"`
	StealPct      float64 `json:"steal_pct"`
	IowaitPct     float64 `json:"iowait_pct"`
	CtxSwitchRate float64 `json:"ctx_switch_rate"`
	RunQueue      int     `json:"run_queue"`
	ProcsBlocked  int     `json:"procs_blocked"`
	// OK is true only when both /proc/stat snapshots were read and parsed. A false
	// sample is all zeros — RunQueue 0 would otherwise read as "nothing queued" on
	// exactly the loaded host where the sampling window got starved or cancelled.
	OK bool `json:"ok"`
}

// cpuProcStatExpected is whether this platform has /proc/stat, i.e. whether a
// failed sample is a real "could not look" rather than the normal macOS answer.
// A variable so tests can exercise the Linux branch from any host.
var cpuProcStatExpected = runtime.GOOS == "linux"

// sampleCPUUsage takes two /proc/stat snapshots 500ms apart and returns the
// derived usage/steal/iowait percentages, context-switch rate, and the
// instantaneous run-queue/blocked counts from the second sample. Returns a zero
// sample on a read/parse error or if ctx is cancelled during the interval.
func (c *CPUCollector) sampleCPUUsage(ctx context.Context) cpuSample {
	var s cpuSample
	r1, err1 := c.readers.statOpen()
	if err1 != nil {
		return s
	}
	s1, parseErr := parseCPUStatFull(r1)
	_ = r1.Close()
	if parseErr != nil {
		return s
	}
	self1 := readSelfJiffies(c.readers.selfStatOpen)
	t1 := time.Now()

	select {
	case <-ctx.Done():
		return s
	case <-time.After(sampleGap(500 * time.Millisecond)):
	}

	r2, err2 := c.readers.statOpen()
	if err2 != nil {
		return s
	}
	s2, parseErr2 := parseCPUStatFull(r2)
	_ = r2.Close()
	if parseErr2 != nil {
		return s
	}
	self2 := readSelfJiffies(c.readers.selfStatOpen)
	delta := float64(s2.total - s1.total)
	if delta > 0 {
		idleDelta := float64(s2.idle - s1.idle)
		busyDelta := delta - idleDelta
		// Exclude dsd's own collection CPU: while this collector sleeps 500ms
		// between samples, the other parallel collectors spawn ss/journalctl/
		// smartctl/… which can saturate a small-core VM and make an idle host read
		// as ~100% busy. Subtract our own process-tree jiffies so we report the
		// host's load, not dsd's.
		if self2 >= self1 {
			if selfDelta := float64(self2 - self1); selfDelta < busyDelta {
				busyDelta -= selfDelta
			} else {
				busyDelta = 0
			}
		}
		s.UsagePct = busyDelta / delta * 100
		if s2.steal >= s1.steal {
			s.StealPct = float64(s2.steal-s1.steal) / delta * 100
		}
		if s2.iowait >= s1.iowait {
			s.IowaitPct = float64(s2.iowait-s1.iowait) / delta * 100
		}
	}
	s.OK = true
	// Run-queue depth and blocked count are instantaneous — use the most recent
	// (second) sample.
	s.RunQueue = int(s2.procsRunning)
	s.ProcsBlocked = int(s2.procsBlocked)
	// Context-switch rate over the actual elapsed sampling window.
	if elapsed := time.Since(t1).Seconds(); elapsed > 0 && s2.ctxt >= s1.ctxt {
		s.CtxSwitchRate = float64(s2.ctxt-s1.ctxt) / elapsed
	}
	return s
}

func (c *CPUCollector) Collect(ctx context.Context) (any, error) {
	// hostNumCPU is the REAL host core count — /proc/loadavg is never namespaced
	// by cgroups/containers, so it always reflects host-wide load regardless of
	// any CPU limit. numCPU (below) may be overridden to the container's cgroup
	// limit for capacity-relative fields; LoadPct must keep dividing by the host
	// count, or a load average that's normal for the HOST reads as wildly
	// amplified against a small container limit (e.g. host load 4.0 / a 1-core
	// limit = 400%), corroborating a false CPU-pressure verdict for the container.
	hostNumCPU := runtime.NumCPU()
	numCPU := hostNumCPU
	if c.ContainerCtx.CPULimitCores > 0 {
		if n := int(c.ContainerCtx.CPULimitCores); n >= 1 {
			numCPU = n
		}
	}

	// Load average
	var load1, load5, load15 float64
	r, err := c.readers.loadAvgOpen()
	if err == nil {
		load1, load5, load15, err = parseLoadAvg(r)
		_ = r.Close()
	}
	if err != nil && runtime.GOOS == "darwin" {
		load1, load5, load15, err = loadAvgDarwin(ctx)
	}
	if err != nil {
		return nil, fmt.Errorf("load average: %w", err)
	}

	// Two-sample /proc/stat for CPU usage percentage plus steal and iowait rates.
	// Steal is the percentage of time the hypervisor stole CPU from this VM.
	// IOwait is the percentage of time the CPU was idle waiting for I/O completion.
	// The two /proc/stat reads share one source key, so they cannot be replayed
	// independently — a recompute under `dsd replay` collapses the delta to 0%,
	// which then drops checkCPU into the load-ratio path and fires a spurious
	// "0% CPU — load avg N" CRIT that the live run never showed. Cache the DERIVED
	// values so they replay faithfully (same fix as CPUDeep, #399).
	var samp cpuSample
	sampErr := cachedJSON("cpu/usage-sample", func() (any, error) {
		return c.sampleCPUUsage(ctx), nil
	}, &samp)
	// A failed sample leaves RunQueue/ProcsBlocked/usage at 0. Record that instead
	// of letting the zeros read as a quiet host (Linux only: macOS has no
	// /proc/stat and takes its usage from top below).
	sampleFailed := cpuProcStatExpected && (sampErr != nil || !samp.OK)
	usagePct := samp.UsagePct
	stealPct := samp.StealPct
	iowaitPct := samp.IowaitPct
	ctxSwitchRate := samp.CtxSwitchRate
	runQueue := samp.RunQueue
	procsBlocked := samp.ProcsBlocked

	// On macOS /proc/stat is not available — read CPU usage from top instead.
	// 'top -l 2 -s 1 -n 0' takes two 1-second samples and reports the delta,
	// which matches what Activity Monitor shows.
	if runtime.GOOS == "darwin" && usagePct == 0 {
		if u := cpuUsageDarwin(ctx); u > 0 {
			usagePct = u
		}
	}

	// CPU availability (present vs online, SMT, isolcpus) — Linux sysfs; zero values
	// on other platforms. Lets the heuristic flag allocated-but-offline vCPUs.
	present, online, smt, isolated := readCPUAvailability()

	return &models.CPUInfo{
		LoadAvg1:          load1,
		LoadAvg5:          load5,
		LoadAvg15:         load15,
		NumCPU:            numCPU,
		UsagePct:          usagePct,
		LoadPct:           load1 / float64(hostNumCPU) * 100,
		StealPct:          stealPct,
		IOwaitPct:         iowaitPct,
		RunQueue:          runQueue,
		UsageSampleFailed: sampleFailed,
		ProcsBlocked:      procsBlocked,
		ContextSwitchRate: ctxSwitchRate,
		PresentCPUs:       present,
		OnlineCPUs:        online,
		SMTControl:        smt,
		CPUsIsolated:      isolated,
	}, nil
}

// loadAvgDarwin reads load averages on macOS via sysctl.
// Output format: "{ 0.52 0.43 0.32 }"
// On non-English locales the decimal separator may be a comma: "{ 2,12 0,43 0,32 }"
// runCmd sets LC_ALL=C as primary fix; comma replacement is belt-and-suspenders.
func loadAvgDarwin(ctx context.Context) (float64, float64, float64, error) {
	out, err := runCmd(ctx, "sysctl", "-n", "vm.loadavg")
	if err != nil {
		return 0, 0, 0, fmt.Errorf("sysctl vm.loadavg: %w", err)
	}
	s := strings.TrimSpace(out)
	s = strings.TrimPrefix(s, "{")
	s = strings.TrimSuffix(s, "}")
	s = strings.ReplaceAll(s, ",", ".") // normalize locale decimal separator
	return parseLoadAvg(strings.NewReader(strings.TrimSpace(s)))
}

// cpuUsageDarwin reads real CPU utilisation on macOS via top.
// Uses two samples separated by 1 second so the delta matches what Activity Monitor shows.
// Parses: "CPU usage: 8.97% user, 4.77% sys, 86.25% idle"
func cpuUsageDarwin(ctx context.Context) float64 {
	// -l 2: two log samples, -s 1: 1-second interval, -n 0: no process rows
	out, err := runCmd(ctx, "top", "-l", "2", "-s", "1", "-n", "0")
	if err != nil || out == "" {
		return 0
	}
	return parseDarwinCPUUsage(out)
}

// parseDarwinCPUUsage extracts user%+sys% from `top` output, reading the last
// "CPU usage:" line (the second sample). The first comma-separated field carries
// the "CPU usage:" prefix — e.g. "CPU usage: 8.97% user" — so the percentage is
// NOT at field index 0. Scan each field for the "NN%"-suffixed number and read
// the label that follows it; the previous code keyed off fields[0] and silently
// dropped the user component, reporting roughly half the real usage.
func parseDarwinCPUUsage(out string) float64 {
	var lastLine string
	for line := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(line, "CPU usage:") {
			lastLine = line
		}
	}
	if lastLine == "" {
		return 0
	}
	// Parse user% + sys% from "CPU usage: 8.97% user, 4.77% sys, 86.25% idle"
	var user, sys float64
	for part := range strings.SplitSeq(lastLine, ",") {
		fields := strings.Fields(part)
		for i := 0; i+1 < len(fields); i++ {
			if !strings.HasSuffix(fields[i], "%") {
				continue
			}
			val, ok := parseFiniteFloat(strings.TrimSuffix(fields[i], "%"))
			if !ok {
				continue
			}
			switch fields[i+1] {
			case "user":
				user = val
			case "sys":
				sys = val
			}
		}
	}
	if user+sys > 0 {
		return user + sys
	}
	return 0
}
