package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/source"
)

// The process scan reports the process with the most private memory in the
// JSON, as processes.largest. Written against the JSON so it also runs (and
// fails) on a tree that predates the field.
func TestLargestProcessInJSON(t *testing.T) {
	replayProcs(t, map[int][]byte{
		100: statLine(100, "postgres", 70*gib),
		200: statLine(200, "core.test", 60*gib),
	}, map[string][]byte{
		"/proc/100/status": statusFile(1<<20, 69<<20),
		"/proc/200/status": statusFile(59<<20, 0),
		"/proc/meminfo":    []byte(memTotal256G),
	})
	info, err := NewProcessesCollector().collectLinux(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	want := `"largest":{"pid":200,"name":"core.test","rss_anon_bytes":63350767616,"mem_total_bytes":274877906944}`
	if !strings.Contains(string(data), want) {
		t.Errorf("JSON lacks %s:\n%s", want, data)
	}
}

const gib = uint64(1) << 30

// statLine is a synthetic /proc/<pid>/stat line whose field 24 (rss, in pages)
// is rssBytes on this machine's page size.
func statLine(pid int, name string, rssBytes uint64) []byte {
	pages := rssBytes / uint64(os.Getpagesize())
	return fmt.Appendf(nil, "%d (%s) S 1 %d %d 0 -1 4194304 0 0 0 0 10 5 0 0 20 0 4 0 12345 1000000 %d 18446744073709551615 1 1 0 0 0",
		pid, name, pid, pid, pages)
}

func statusFile(rssAnonKB, rssShmemKB uint64) []byte {
	return fmt.Appendf(nil, "Name:\tx\nVmRSS:\t%d kB\nRssAnon:\t%d kB\nRssFile:\t1024 kB\nRssShmem:\t%d kB\n",
		rssAnonKB+rssShmemKB+1024, rssAnonKB, rssShmemKB)
}

// replayProcs serves pid 1 plus the given stat lines, and the extra files.
func replayProcs(t *testing.T, stats map[int][]byte, files map[string][]byte) *source.Replay {
	t.Helper()
	b := source.NewBundle()
	dirs := make([]string, 0, 1+len(stats))
	dirs = append(dirs, "/proc/1")
	b.PutFile("/proc/1/stat", statLine(1, "init", 8<<20))
	for pid, st := range stats {
		dir := fmt.Sprintf("/proc/%d", pid)
		dirs = append(dirs, dir)
		b.PutFile(dir+"/stat", st)
	}
	b.PutGlob("/proc/[0-9]*", dirs)
	for p, d := range files {
		b.PutFile(p, d)
	}
	rp := source.NewReplay(b)
	prev := SetSource(rp)
	t.Cleanup(func() { SetSource(prev) })
	return rp
}

const memTotal256G = "MemTotal:       268435456 kB\nMemFree:        1000 kB\n"
