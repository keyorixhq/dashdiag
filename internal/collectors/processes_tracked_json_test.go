package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

const testBootID = "6f1c2a9e-0b4d-4c7e-9a51-3d2e8f7b1c04\n"

// statLineStart is statLine with field 22 (start time, clock ticks) set.
func statLineStart(pid int, name string, rssBytes, startTicks uint64) []byte {
	pages := rssBytes / uint64(os.Getpagesize())
	return fmt.Appendf(nil, "%d (%s) S 1 %d %d 0 -1 4194304 0 0 0 0 10 5 0 0 20 0 4 0 %d 1000000 %d 18446744073709551615 1 1 0 0 0",
		pid, name, pid, pid, startTicks, pages)
}

func trackedFiles(extra map[string][]byte) map[string][]byte {
	m := map[string][]byte{
		"/proc/meminfo":                   []byte(memTotal256G),
		"/proc/sys/kernel/random/boot_id": []byte(testBootID),
		"/proc/uptime":                    []byte("20000.57 150000.10\n"),
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

// The saved Processes check holds "tracked": the few largest processes with
// names (never command lines), start times and the boot they belong to. Uses
// only the JSON shape, so it also runs against the code before the change.
func TestTrackedInJSON(t *testing.T) {
	stats := map[int][]byte{
		500: statLineStart(500, "core (test) [x]", 60*gib, 12_345),
		501: statLineStart(501, "postgres", 2*gib, 500),
	}
	replayProcs(t, stats, trackedFiles(map[string][]byte{"/proc/500/status": statusFile(59<<20, 0)}))
	info, err := NewProcessesCollector().collectLinux(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Tracked *struct {
			BootID string           `json:"boot_id"`
			Uptime int64            `json:"uptime_s"`
			Procs  []map[string]any `json:"procs"`
		} `json:"tracked"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.Tracked == nil || got.Tracked.BootID == "" || got.Tracked.Uptime != 20000 || len(got.Tracked.Procs) != 3 {
		t.Fatalf("tracked = %s", data)
	}
	p := got.Tracked.Procs[0]
	if p["pid"] != float64(500) || p["name"] != "core (test) [x]" || p["start_s"] != float64(123) {
		t.Errorf("procs[0] = %v", p)
	}
	for _, q := range got.Tracked.Procs {
		for k := range q {
			if k != "pid" && k != "name" && k != "start_s" && k != "rss_bytes" && k != "rss_anon_bytes" {
				t.Errorf("unexpected stored field %q", k)
			}
		}
	}
}
