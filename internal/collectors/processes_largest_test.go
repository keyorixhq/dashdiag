package collectors

import (
	"context"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/source"
)

// The process with the most RssAnon wins, not the one with the largest RSS: a
// PostgreSQL postmaster whose RSS is mostly shared buffers loses to a process
// with less RSS but more private memory.
func TestLargestProcessPicksMostRssAnon(t *testing.T) {
	replayProcs(t, map[int][]byte{
		100: statLine(100, "postgres", 70*gib),
		200: statLine(200, "core.test", 60*gib),
		300: statLine(300, "small", 2*gib),
	}, map[string][]byte{
		"/proc/100/status": statusFile(1<<20, 69<<20), // 1 GiB private, 69 GiB shared
		"/proc/200/status": statusFile(59<<20, 0),
		"/proc/meminfo":    []byte(memTotal256G),
	})
	info, err := NewProcessesCollector().collectLinux(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	l := info.Largest
	if l == nil || l.PID != 200 || l.Name != "core.test" || l.RssAnonBytes != 59*gib || l.MemTotalBytes != 256*gib {
		t.Fatalf("Largest = %+v", l)
	}
}

func TestLargestProcessNone(t *testing.T) {
	big := map[int][]byte{200: statLine(200, "core.test", 60*gib)}
	withStatus := map[string][]byte{
		"/proc/200/status": statusFile(59<<20, 0),
		"/proc/meminfo":    []byte(memTotal256G),
	}
	t.Run("no process reaches 32 GiB resident", func(t *testing.T) {
		replayProcs(t, map[int][]byte{200: statLine(200, "java", 12*gib)}, withStatus)
		info, _ := NewProcessesCollector().collectLinux(context.Background())
		if info.Largest != nil {
			t.Errorf("Largest = %+v", info.Largest)
		}
	})
	t.Run("bundle from before: no status file, no gap counted", func(t *testing.T) {
		rp := replayProcs(t, big, nil)
		info, err := NewProcessesCollector().collectLinux(context.Background())
		if err != nil || info.Largest != nil {
			t.Errorf("Largest = %+v, err = %v", info.Largest, err)
		}
		if rp.Gaps() != 0 {
			t.Errorf("Gaps = %d, want 0: an older bundle must not mark Processes as not recorded", rp.Gaps())
		}
	})
	t.Run("kernel without RssAnon", func(t *testing.T) {
		replayProcs(t, big, map[string][]byte{
			"/proc/200/status": []byte("Name:\tcore.test\nVmRSS:\t62914560 kB\n"),
			"/proc/meminfo":    []byte(memTotal256G),
		})
		info, _ := NewProcessesCollector().collectLinux(context.Background())
		if info.Largest != nil {
			t.Errorf("Largest = %+v, want nil (VmRSS is not used)", info.Largest)
		}
	})
	t.Run("MemTotal unknown", func(t *testing.T) {
		replayProcs(t, big, map[string][]byte{"/proc/200/status": statusFile(59<<20, 0)})
		info, _ := NewProcessesCollector().collectLinux(context.Background())
		if info.Largest != nil {
			t.Errorf("Largest = %+v", info.Largest)
		}
	})
	t.Run("restricted listing (hidepid)", func(t *testing.T) {
		b := source.NewBundle()
		b.PutGlob("/proc/[0-9]*", []string{"/proc/200"}) // no pid 1
		b.PutFile("/proc/200/stat", big[200])
		for p, d := range withStatus {
			b.PutFile(p, d)
		}
		prev := SetSource(source.NewReplay(b))
		t.Cleanup(func() { SetSource(prev) })
		info, _ := NewProcessesCollector().collectLinux(context.Background())
		if !info.ListRestricted || info.Largest != nil {
			t.Errorf("restricted = %v, Largest = %+v", info.ListRestricted, info.Largest)
		}
	})
	t.Run("scan cut short", func(t *testing.T) {
		replayProcs(t, big, withStatus)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		info, _ := NewProcessesCollector().collectLinux(ctx)
		if info.Largest != nil {
			t.Errorf("Largest = %+v", info.Largest)
		}
	})
}

// The name may hold spaces and parentheses; field 24 is counted from the last ')'.
func TestParseStatRSSPages(t *testing.T) {
	cases := []struct {
		in   string
		want uint64
		ok   bool
	}{
		{"77 (a) (b) c)) S 1 77 77 0 -1 4194304 0 0 0 0 10 5 0 0 20 0 4 0 12345 1000000 8388608 1", 8388608, true},
		{"78 (my proc [x]) R 1 78 78 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 1 1 42", 42, true},
		{"79 (short) S 1 79 79", 0, false},
		{"80 no paren S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22", 0, false},
		{"81 (x) S 1 81 81 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 1 1 -5", 0, false},
	}
	for _, c := range cases {
		got, ok := parseStatRSSPages([]byte(c.in))
		if got != c.want || ok != c.ok {
			t.Errorf("parseStatRSSPages(%q) = %d, %v; want %d, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestParseStatusRssAnon(t *testing.T) {
	if v, ok := parseStatusRssAnon(statusFile(1024, 5)); !ok || v != 1<<20 {
		t.Errorf("got %d, %v", v, ok)
	}
	for _, in := range []string{"", "VmRSS:\t10 kB\n", "RssAnon:\tlots kB\n", "RssAnon:\t18446744073709551615 kB\n"} {
		if v, ok := parseStatusRssAnon([]byte(in)); ok {
			t.Errorf("parseStatusRssAnon(%q) = %d, true", in, v)
		}
	}
}
