package collectors

import (
	"context"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/source"
)

// TestProcessesRunnableCount: Total is every process in the listing; Runnable
// counts only state R from the same stat reads (no extra file read).
func TestProcessesRunnableCount(t *testing.T) {
	b := source.NewBundle()
	b.PutGlob("/proc/[0-9]*", []string{"/proc/1", "/proc/10", "/proc/11", "/proc/12", "/proc/13"})
	b.PutFile("/proc/1/stat", []byte("1 (systemd) S 0 1 1 0 -1 0"))
	b.PutFile("/proc/10/stat", []byte("10 (a b) R) R 1 10 10 0 -1 0"))
	b.PutFile("/proc/11/stat", []byte("11 (worker) R 1 11 11 0 -1 0"))
	b.PutFile("/proc/12/stat", []byte("12 (idle) S 1 12 12 0 -1 0"))
	// /proc/13/stat missing: the process exited between the glob and the read.
	prev := SetSource(source.NewReplay(b))
	defer SetSource(prev)

	info, err := NewProcessesCollector().collectLinux(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.Total != 5 {
		t.Errorf("Total = %d, want 5", info.Total)
	}
	if info.Runnable == nil || *info.Runnable != 2 {
		t.Errorf("Runnable = %v, want 2", info.Runnable)
	}
}

// TestProcessesRunnableNotMeasured: a scan cut short by its deadline does not
// report a runnable count it did not finish measuring.
func TestProcessesRunnableNotMeasured(t *testing.T) {
	b := source.NewBundle()
	b.PutGlob("/proc/[0-9]*", []string{"/proc/1"})
	b.PutFile("/proc/1/stat", []byte("1 (systemd) R 0 1 1 0 -1 0"))
	prev := SetSource(source.NewReplay(b))
	defer SetSource(prev)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	info, err := NewProcessesCollector().collectLinux(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.Runnable != nil {
		t.Errorf("Runnable = %d, want nil (not measured)", *info.Runnable)
	}
}
