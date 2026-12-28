package analysis

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

const gib = uint64(1) << 30

func procWithLargest(name string, pid int, anon, total uint64) models.ProcessInfo {
	return models.ProcessInfo{Total: 300, Status: "OK",
		Largest: &models.LargestProcess{PID: pid, Name: name, RssAnonBytes: anon, MemTotalBytes: total}}
}

func TestLargestProcessInsightFires(t *testing.T) {
	p := procWithLargest("core.test", 123, 59*gib, 128*gib)
	got := checkProcesses(p, defaultThresh)
	if len(got) != 1 {
		t.Fatalf("insights = %+v", got)
	}
	in := got[0]
	want := "largest process: core.test (pid 123) holds 59.0 GB of private memory, 46% of RAM"
	if in.Level != "INFO" || in.Check != "Processes" || in.Message != want {
		t.Errorf("got %s %s %q\nwant INFO Processes %q", in.Level, in.Check, in.Message, want)
	}
	for _, h := range in.Hints {
		if strings.Contains(strings.ToLower(h), "leak") {
			t.Errorf("hint claims a leak: %q", h)
		}
	}
	if strings.Contains(strings.ToLower(in.Message), "leak") {
		t.Error("message claims a leak")
	}
	if !strings.Contains(in.Hints[0], "-p 123") {
		t.Errorf("hint = %q", in.Hints[0])
	}
}

func TestLargestProcessInsightDoesNotFire(t *testing.T) {
	cases := map[string]models.ProcessInfo{
		// RssAnon leaves out shared memory: 40 GiB of shared_buffers is not private.
		"large shared-memory process": procWithLargest("postgres", 10, 2*gib, 128*gib),
		// 12 of 16 GiB is 75% but a normal size for a small VM's one service.
		"small VM": procWithLargest("java", 11, 12*gib, 16*gib),
		// 40 GiB of 512 GiB is 8%.
		"big host, small share": procWithLargest("mysqld", 12, 40*gib, 512*gib),
		"no measurement":        {Total: 300, Status: "OK"},
		"MemTotal unknown":      procWithLargest("x", 13, 40*gib, 0),
	}
	restricted := procWithLargest("core.test", 14, 59*gib, 128*gib)
	restricted.ListRestricted = true
	cases["restricted (non-root under hidepid)"] = restricted

	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			if line, _, ok := LargestProcessLine(p); ok {
				t.Errorf("fired: %q", line)
			}
			for _, in := range checkProcesses(p, defaultThresh) {
				if strings.HasPrefix(in.Message, "largest process") {
					t.Errorf("checkProcesses fired: %q", in.Message)
				}
			}
		})
	}
}

// The finding is INFO: it never changes the level of the Processes check.
func TestLargestProcessInsightKeepsSeverity(t *testing.T) {
	for _, in := range checkProcesses(procWithLargest("core.test", 123, 100*gib, 128*gib), defaultThresh) {
		if in.Level != "INFO" {
			t.Errorf("level = %s for %q", in.Level, in.Message)
		}
	}
}
