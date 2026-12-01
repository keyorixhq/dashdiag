package collectors

import (
	"fmt"
	"strings"
	"testing"
)

// lxcfs trims "processor" lines to the container's CPUs but leaves the host's
// "cpu cores: 16": cores must be clamped to the visible logical CPUs.
func TestParseProcCPUInfo_CoresNeverExceedThreads(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 2; i++ {
		fmt.Fprintf(&b, "processor\t: %d\nmodel name\t: Xeon\nphysical id\t: 0\ncore id\t\t: %d\ncpu cores\t: 16\n\n", i, i)
	}
	if got := parseProcCPUInfo(b.String()); got.cores != 2 || got.threads != 2 {
		t.Errorf("cores/threads = %d/%d, want 2/2 (not 16/2)", got.cores, got.threads)
	}
}
