package drilldown

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// TopProcessesByIO returns the top n processes by I/O bytes/sec.
// Returns nil on macOS where /proc/PID/io is not available.
func TopProcessesByIO(ctx context.Context, n int) (*models.Details, error) {
	if runtime.GOOS == "darwin" {
		return &models.Details{
			Type:  "kv_table",
			Title: "Per-process I/O attribution",
			Note:  "Per-process I/O attribution not available on macOS without sudo + fs_usage.",
		}, nil
	}
	d, err := topProcessesByIOLinux(ctx, n)
	// name comes from procComm (already sanitized at its source), but wrap
	// anyway for consistency with every other drill-down entry point.
	return sanitizeDetails(d), err
}

type procIOSample struct {
	pid        int
	name       string
	startTime  string // /proc/PID/stat field 22 — process-instance identity
	readBytes  uint64
	writeBytes uint64
}

// procStartTime reads /proc/PID/stat's starttime field (stat field 22), which
// is fixed for the lifetime of a process instance. Returns ("", false) if it
// can't be read/parsed (process exited, permission denied, etc).
func procStartTime(procRoot string, pid int) (string, bool) {
	data, err := os.ReadFile(filepath.Join(procRoot, fmt.Sprintf("%d", pid), "stat"))
	if err != nil {
		return "", false
	}
	_, rest, ok := parseProcStatComm(string(data))
	if !ok || len(rest) < 20 {
		return "", false
	}
	return rest[19], true
}

func readProcIO(procRoot string, pid int) (readBytes, writeBytes uint64, err error) {
	path := filepath.Join(procRoot, fmt.Sprintf("%d", pid), "io")
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, err
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		switch {
		case strings.HasPrefix(line, "read_bytes:"):
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				readBytes, _ = strconv.ParseUint(fields[1], 10, 64)
			}
		case strings.HasPrefix(line, "write_bytes:"):
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				writeBytes, _ = strconv.ParseUint(fields[1], 10, 64)
			}
		}
	}
	return readBytes, writeBytes, nil
}

func sampleAllProcIO(ctx context.Context, procRoot string) (map[int]procIOSample, bool) {
	var mu sync.Mutex
	result := make(map[int]procIOSample)
	partial := false

	_ = walkProcs(ctx, procRoot, func(pid int) error {
		r, w, err := readProcIO(procRoot, pid)
		if err != nil {
			if os.IsPermission(err) {
				mu.Lock()
				partial = true
				mu.Unlock()
			}
			return nil
		}
		name := procComm(procRoot, pid)
		startTime, _ := procStartTime(procRoot, pid) // "" if unreadable — treated as a mismatch below
		mu.Lock()
		result[pid] = procIOSample{pid: pid, name: name, startTime: startTime, readBytes: r, writeBytes: w}
		mu.Unlock()
		return nil
	})
	return result, partial
}

func topProcessesByIOLinux(ctx context.Context, n int) (*models.Details, error) {
	return topProcessesByIOLinuxAt(ctx, n, "/proc")
}

// ioSampleGap is the wall-clock gap between the two /proc/<pid>/io samples.
const ioSampleGap = 500 * time.Millisecond

func topProcessesByIOLinuxAt(ctx context.Context, n int, procRoot string) (*models.Details, error) {
	return topProcessesByIOLinuxWith(ctx, n, procRoot, waitGap(ioSampleGap))
}

// topProcessesByIOLinuxWith is topProcessesByIOLinuxAt with the step between
// the two samples injected; see topProcessesByCPULinuxWith.
func topProcessesByIOLinuxWith(ctx context.Context, n int, procRoot string, betweenSamples func(context.Context) error) (*models.Details, error) {
	s0, partial0 := sampleAllProcIO(ctx, procRoot)
	if err := betweenSamples(ctx); err != nil {
		return nil, err
	}
	s1, partial1 := sampleAllProcIO(ctx, procRoot)
	partial := partial0 || partial1

	type ioEntry struct {
		pid      int
		name     string
		readBps  float64
		writeBps float64
		totalBps float64
	}
	var entries []ioEntry
	for pid, p1 := range s1 {
		p0, ok := s0[pid]
		if !ok {
			continue
		}
		// PIDs are recycled by the kernel; a PID that exited and was reused by
		// an unrelated process between the two samples must not have its two
		// halves stitched together. Require both samples to have a readable,
		// matching starttime (stat field 22, fixed for a process instance's
		// lifetime) — an empty/unreadable starttime on either side is treated
		// as a mismatch (skip) rather than a false match.
		if p0.startTime == "" || p1.startTime == "" || p0.startTime != p1.startTime {
			continue
		}
		// Skip recycled PIDs — if either counter went backwards the PID was
		// reused between samples; the unsigned subtraction would wrap to a huge
		// bogus rate and top the list.
		if p1.readBytes < p0.readBytes || p1.writeBytes < p0.writeBytes {
			continue
		}
		readBps := float64(p1.readBytes-p0.readBytes) / 0.5
		writeBps := float64(p1.writeBytes-p0.writeBytes) / 0.5
		total := readBps + writeBps
		if total > 0 {
			entries = append(entries, ioEntry{
				pid: pid, name: p1.name,
				readBps: readBps, writeBps: writeBps, totalBps: total,
			})
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].totalBps > entries[j].totalBps })
	if len(entries) > n {
		entries = entries[:n]
	}

	rows := make([][]string, 0, len(entries))
	for _, e := range entries {
		rows = append(rows, []string{
			fmt.Sprintf("%d", e.pid),
			formatBytes(int64(e.readBps)) + "/s",
			formatBytes(int64(e.writeBps)) + "/s",
			e.name,
		})
	}

	d := &models.Details{
		Type:    tableProcesses,
		Title:   "Top processes by I/O",
		Columns: []string{"PID", "READ/s", "WRITE/s", "COMMAND"},
		Rows:    rows,
	}
	switch {
	case partial && len(rows) == 0:
		// /proc/<pid>/io is gated to the owning user (or CAP_SYS_PTRACE); a
		// permission-denied read must not be reported as "no I/O" — that's a
		// false-OK if the actual I/O-heavy process belongs to another user.
		d.Note = "some processes hidden (permission denied reading /proc/<pid>/io) — run as root for full visibility"
	case partial:
		d.Note = "some processes hidden — run as root for full visibility"
	case len(rows) == 0:
		d.Note = "no active I/O detected in sampling window"
	}
	return d, nil
}
