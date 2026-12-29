package collectors

import (
	"context"
	"fmt"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/source"
)

// The snapshot keeps the 5 largest processes by resident size, largest first,
// with start time, RssAnon where readable, boot id, uptime and MemTotal.
func TestTrackedProcesses(t *testing.T) {
	stats := map[int][]byte{}
	for i := range 9 {
		pid := 100 + i
		stats[pid] = statLineStart(pid, fmt.Sprintf("p%d", i), uint64(i+1)*gib, uint64(1000*(i+1)))
	}
	// The name holds spaces and brackets; the start time must still be field 22.
	stats[500] = statLineStart(500, "core (test) [x]", 60*gib, 12_345)
	replayProcs(t, stats, trackedFiles(map[string][]byte{"/proc/500/status": statusFile(59<<20, 0)}))

	info, err := NewProcessesCollector().collectLinux(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	tr := info.Tracked
	if tr == nil {
		t.Fatal("Tracked = nil")
	}
	if tr.BootID != "6f1c2a9e-0b4d-4c7e-9a51-3d2e8f7b1c04" || tr.UptimeSec != 20000 || tr.MemTotalBytes != 256*gib {
		t.Errorf("snapshot = %+v", tr)
	}
	if len(tr.Procs) != trackedMax {
		t.Fatalf("procs = %d, want %d", len(tr.Procs), trackedMax)
	}
	top := tr.Procs[0]
	if top.PID != 500 || top.Name != "core (test) [x]" || top.StartSec != 123 || top.RSSBytes != 60*gib || top.RssAnonBytes != 59*gib {
		t.Errorf("top = %+v", top)
	}
	wantPIDs := []int{500, 108, 107, 106, 105}
	for i, p := range tr.Procs {
		if p.PID != wantPIDs[i] {
			t.Errorf("procs[%d].PID = %d, want %d", i, p.PID, wantPIDs[i])
		}
	}
	if tr.Procs[1].RssAnonBytes != 0 || tr.Procs[1].StartSec != 90 {
		t.Errorf("procs[1] = %+v (no status file: RssAnon 0; start 9000 ticks = 90 s)", tr.Procs[1])
	}
}

func TestTrackedProcessesNone(t *testing.T) {
	stats := map[int][]byte{200: statLineStart(200, "core.test", 60*gib, 1000)}
	t.Run("bundle from before: no boot id, no gap counted", func(t *testing.T) {
		rp := replayProcs(t, stats, map[string][]byte{"/proc/meminfo": []byte(memTotal256G)})
		info, err := NewProcessesCollector().collectLinux(context.Background())
		if err != nil || info.Tracked != nil {
			t.Errorf("Tracked = %+v, err = %v", info.Tracked, err)
		}
		if rp.Gaps() != 0 {
			t.Errorf("Gaps = %d, want 0", rp.Gaps())
		}
	})
	t.Run("boot id is not a UUID", func(t *testing.T) {
		replayProcs(t, stats, trackedFiles(map[string][]byte{"/proc/sys/kernel/random/boot_id": []byte("hello world\n")}))
		info, _ := NewProcessesCollector().collectLinux(context.Background())
		if info.Tracked != nil {
			t.Errorf("Tracked = %+v", info.Tracked)
		}
	})
	t.Run("uptime unreadable", func(t *testing.T) {
		replayProcs(t, stats, trackedFiles(map[string][]byte{"/proc/uptime": []byte("NaN 1\n")}))
		info, _ := NewProcessesCollector().collectLinux(context.Background())
		if info.Tracked != nil {
			t.Errorf("Tracked = %+v", info.Tracked)
		}
	})
	t.Run("restricted listing (hidepid)", func(t *testing.T) {
		b := source.NewBundle()
		b.PutGlob("/proc/[0-9]*", []string{"/proc/200"})
		b.PutFile("/proc/200/stat", stats[200])
		for p, d := range trackedFiles(nil) {
			b.PutFile(p, d)
		}
		prev := SetSource(source.NewReplay(b))
		t.Cleanup(func() { SetSource(prev) })
		info, _ := NewProcessesCollector().collectLinux(context.Background())
		if info.Tracked != nil {
			t.Errorf("Tracked = %+v", info.Tracked)
		}
	})
}

func TestParseBootIDAndUptime(t *testing.T) {
	if id, ok := parseBootID([]byte(testBootID)); !ok || id != "6f1c2a9e-0b4d-4c7e-9a51-3d2e8f7b1c04" {
		t.Errorf("parseBootID = %q, %v", id, ok)
	}
	for _, in := range []string{"", "short", "6F1C2A9E-0B4D-4C7E-9A51-3D2E8F7B1C04", "6f1c2a9e-0b4d-4c7e-9a51-3d2e8f7b1c0;"} {
		if _, ok := parseBootID([]byte(in)); ok {
			t.Errorf("parseBootID(%q) accepted", in)
		}
	}
	if u, ok := parseUptimeSec([]byte("12.99 1.0\n")); !ok || u != 12 {
		t.Errorf("parseUptimeSec = %d, %v", u, ok)
	}
	for _, in := range []string{"", "x", "-1 0", "Inf 0", "1e300 0"} {
		if _, ok := parseUptimeSec([]byte(in)); ok {
			t.Errorf("parseUptimeSec(%q) accepted", in)
		}
	}
}
