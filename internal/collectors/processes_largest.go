package collectors

import (
	"bytes"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// largestCandidateMax bounds how many processes get their status file read for
// ProcessInfo.Largest. Only processes with at least LargestProcessMinBytes
// resident qualify, so on most hosts there are none, and a host with more than
// a few is reported from its largest by resident size.
const largestCandidateMax = 8

// largestCandidate is a process whose resident size, from the stat line the
// scan already reads, reached LargestProcessMinBytes.
type largestCandidate struct {
	pid      int
	name     string
	rssBytes uint64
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

// considerLargest adds the process to cands when its stat RSS reached
// LargestProcessMinBytes.
func considerLargest(cands []largestCandidate, pid int, name string, stat []byte) []largestCandidate {
	pages, ok := parseStatRSSPages(stat)
	if !ok {
		return cands
	}
	rss := pages * uint64(os.Getpagesize())
	if pages > 0 && rss/pages != uint64(os.Getpagesize()) {
		return cands // overflow: not a real resident size
	}
	if rss < models.LargestProcessMinBytes {
		return cands
	}
	return append(cands, largestCandidate{pid: pid, name: name, rssBytes: rss})
}

// largestProcess picks, among the candidates the scan found, the one with the
// most RssAnon. nil means no process qualified, none had a readable RssAnon, or
// MemTotal is unknown.
//
// The status and meminfo reads go through source.ReadFileProbe: a capture
// records them, and a bundle captured before this existed (no status file for
// the candidate) gives nil instead of counting a recording gap against the
// Processes check.
func largestProcess(cands []largestCandidate) *models.LargestProcess {
	if len(cands) == 0 {
		return nil
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].rssBytes > cands[j].rssBytes })
	if len(cands) > largestCandidateMax {
		cands = cands[:largestCandidateMax]
	}
	var best *models.LargestProcess
	for _, c := range cands {
		data, err := source.ReadFileProbe(curSource(), fmt.Sprintf("/proc/%d/status", c.pid))
		if err != nil {
			continue // exited, or not readable
		}
		anon, ok := parseStatusRssAnon(data)
		if !ok || (best != nil && anon <= best.RssAnonBytes) {
			continue
		}
		best = &models.LargestProcess{PID: c.pid, Name: c.name, RssAnonBytes: anon}
	}
	if best == nil {
		return nil
	}
	data, err := source.ReadFileProbe(curSource(), "/proc/meminfo")
	if err != nil {
		return nil
	}
	mi, err := parseMeminfo(bytes.NewReader(data))
	if err != nil || mi["MemTotal"] == 0 {
		return nil
	}
	best.MemTotalBytes = mi["MemTotal"] * 1024
	return best
}
