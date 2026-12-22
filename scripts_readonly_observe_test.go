package installscript

// scripts_readonly_observe_test.go — runs the parser self-test of
// scripts/readonly-observe.sh (hand-written strace logs, positive and
// negative, plus a live planted-writer red proof when strace works here).
// The script refuses to run as root; the test skips in that case.

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestReadonlyObserveSelftest(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("scripts/readonly-observe.sh refuses to run as root")
	}
	if _, err := exec.LookPath("awk"); err != nil {
		t.Skip("awk not available")
	}
	out, err := exec.Command("bash", "scripts/readonly-observe.sh", "--selftest").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "SELFTEST PASS") {
		t.Fatalf("selftest failed: %v\n%s", err, out)
	}
}
