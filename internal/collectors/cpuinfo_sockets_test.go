package collectors

import (
	"fmt"
	"strings"
	"testing"
)

// cpuinfoBlock builds one logical-CPU stanza in the kernel's x86 field order.
func cpuinfoBlock(proc, pkg, core, cpuCores int) string {
	return fmt.Sprintf("processor\t: %d\nmodel name\t: Xeon\nphysical id\t: %d\nsiblings\t: 12\ncore id\t\t: %d\ncpu cores\t: %d\n\n",
		proc, pkg, core, cpuCores)
}

// A 2-socket box (Dell R730: 2 x 6 cores x 2 threads) must report 12 cores, not 6.
func TestParseProcCPUInfo_TwoSocketsSumsCores(t *testing.T) {
	var b strings.Builder
	n := 0
	for pkg := 0; pkg < 2; pkg++ {
		for core := 0; core < 6; core++ {
			for th := 0; th < 2; th++ {
				b.WriteString(cpuinfoBlock(n, pkg, core, 6))
				n++
			}
		}
	}
	got := parseProcCPUInfo(b.String())
	if got.cores != 12 || got.threads != 24 {
		t.Errorf("cores/threads = %d/%d, want 12/24", got.cores, got.threads)
	}
}

func TestParseProcCPUInfo_SingleSocketUnchanged(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 8; i++ {
		b.WriteString(cpuinfoBlock(i, 0, i/2, 4))
	}
	if got := parseProcCPUInfo(b.String()); got.cores != 4 || got.threads != 8 {
		t.Errorf("cores/threads = %d/%d, want 4/8", got.cores, got.threads)
	}
}
