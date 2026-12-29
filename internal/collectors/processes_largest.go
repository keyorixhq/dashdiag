package collectors

import (
	"bytes"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/keyorixhq/dashdiag/internal/baseline"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

const (
	// topCandidateMax is how many processes, the largest by resident size, the
	// scan keeps from the stat lines it already reads; only these get their
	// status file read. It bounds the extra reads to a few files on any host.
	// ProcessInfo.Largest is picked among them, so a host with more than this
	// many processes at 32 GiB or more is judged by its largest ones.
	topCandidateMax = 8
	// trackedMax is how many of them the saved snapshot keeps (ProcessInfo.Tracked).
	trackedMax = 5
)

// procCandidate is one of the largest processes by resident size, from the stat
// line the scan already reads.
type procCandidate struct {
	pid      int
	name     string
	rssBytes uint64
	startSec int64
	startOK  bool
}

// parseStatRSSPages returns field 24 of /proc/<pid>/stat, the resident set size
// in pages. The process name (field 2) may hold spaces and parentheses, so
// fields are counted from the last ')'.
func parseStatRSSPages(data []byte) (uint64, bool) {
	end := bytes.LastIndexByte(data, ')')
	if end < 0 {
		return 0, false
	}
	fields := strings.Fields(string(data[end+1:]))
	// fields[0] is field 3 (state), so field 24 is fields[21].
	if len(fields) < 22 {
		return 0, false
	}
	v, err := strconv.ParseUint(fields[21], 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// parseStatusRssAnon returns RssAnon from /proc/<pid>/status, in bytes. Kernels
// before 4.5 have no RssAnon line; then ok is false and nothing is claimed
// (VmRSS would count shared memory and file mappings as the process's own).
func parseStatusRssAnon(data []byte) (uint64, bool) {
	for line := range strings.SplitSeq(string(data), "\n") {
		v, found := strings.CutPrefix(line, "RssAnon:")
		if !found {
			continue
		}
		kb, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 10, 64)
		if err != nil || kb > (1<<64-1)/1024 {
			return 0, false
		}
		return kb * 1024, true
	}
	return 0, false
}

// parseUptimeSec returns the first field of /proc/uptime in whole seconds.
func parseUptimeSec(data []byte) (int64, bool) {
	f := strings.Fields(string(data))
	if len(f) == 0 {
		return 0, false
	}
	v, err := strconv.ParseFloat(f[0], 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > math.MaxInt64/2 {
		return 0, false
	}
	return int64(v), true
}

// parseBootID returns /proc/sys/kernel/random/boot_id when it looks like one
// (a UUID: hex digits and dashes), so nothing else is stored under that name.
func parseBootID(data []byte) (string, bool) {
	id := strings.TrimSpace(string(data))
	if len(id) < 32 || len(id) > 40 {
		return "", false
	}
	for _, r := range id {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') && r != '-' {
			return "", false
		}
	}
	return id, true
}

// considerTop keeps cands as the topCandidateMax largest processes by resident
// size, largest first. The start time is read (from the same stat line) only
// for a process that makes the list.
func considerTop(cands []procCandidate, pid int, name string, stat []byte) []procCandidate {
	pages, ok := parseStatRSSPages(stat)
	if !ok || pages == 0 {
		return cands
	}
	page := uint64(os.Getpagesize())
	rss := pages * page
	if rss/pages != page {
		return cands // overflow: not a real resident size
	}
	if len(cands) == topCandidateMax && rss <= cands[len(cands)-1].rssBytes {
		return cands
	}
	c := procCandidate{pid: pid, name: name, rssBytes: rss}
	if st, _, ok := baseline.ParseProcStart(bytes.NewReader(stat), time.Unix(0, 0)); ok {
		c.startSec, c.startOK = st.Unix(), true
	}
	i := len(cands)
	for i > 0 && cands[i-1].rssBytes < rss {
		i--
	}
	cands = append(cands, procCandidate{})
	copy(cands[i+1:], cands[i:])
	cands[i] = c
	if len(cands) > topCandidateMax {
		cands = cands[:topCandidateMax]
	}
	return cands
}

// topProcesses reads RssAnon for the candidates and returns ProcessInfo.Largest
// (the most RssAnon among those with at least LargestProcessMinBytes resident)
// and ProcessInfo.Tracked (the trackedMax largest by resident size, with the
// boot id and uptime that identify them). Either is nil when its data is
// missing.
//
// All reads go through source.ReadFileProbe: a capture records them, and a
// bundle captured before this existed gives nil instead of counting a
// recording gap against the Processes check.
func topProcesses(cands []procCandidate) (*models.LargestProcess, *models.ProcessSnapshot) {
	if len(cands) == 0 {
		return nil, nil
	}
	src := curSource()
	data, err := source.ReadFileProbe(src, "/proc/meminfo")
	if err != nil {
		return nil, nil
	}
	mi, err := parseMeminfo(bytes.NewReader(data))
	if err != nil || mi["MemTotal"] == 0 || mi["MemTotal"] > (1<<64-1)/1024 {
		return nil, nil
	}
	memTotal := mi["MemTotal"] * 1024

	var largest *models.LargestProcess
	procs := make([]models.TrackedProcess, 0, trackedMax)
	for i, c := range cands {
		var anon uint64
		anonOK := false
		if d, err := source.ReadFileProbe(src, fmt.Sprintf("/proc/%d/status", c.pid)); err == nil {
			anon, anonOK = parseStatusRssAnon(d)
		}
		if anonOK && c.rssBytes >= models.LargestProcessMinBytes && (largest == nil || anon > largest.RssAnonBytes) {
			largest = &models.LargestProcess{PID: c.pid, Name: c.name, RssAnonBytes: anon, MemTotalBytes: memTotal}
		}
		if i < trackedMax && c.startOK {
			procs = append(procs, models.TrackedProcess{PID: c.pid, Name: c.name, StartSec: c.startSec, RSSBytes: c.rssBytes, RssAnonBytes: anon})
		}
	}
	return largest, trackedSnapshot(src, memTotal, procs)
}

func trackedSnapshot(src source.Source, memTotal uint64, procs []models.TrackedProcess) *models.ProcessSnapshot {
	if len(procs) == 0 {
		return nil
	}
	b, err := source.ReadFileProbe(src, "/proc/sys/kernel/random/boot_id")
	if err != nil {
		return nil
	}
	bootID, ok := parseBootID(b)
	if !ok {
		return nil
	}
	u, err := source.ReadFileProbe(src, "/proc/uptime")
	if err != nil {
		return nil
	}
	uptime, ok := parseUptimeSec(u)
	if !ok {
		return nil
	}
	return &models.ProcessSnapshot{BootID: bootID, UptimeSec: uptime, MemTotalBytes: memTotal, Procs: procs}
}
