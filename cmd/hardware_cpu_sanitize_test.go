package cmd

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// The CPU model comes from /proc/cpuinfo, which a hypervisor controls; it must
// reach the terminal through the same sanitizer as the neighbouring fields.
func TestPrintHardwareCPUSection_SanitizesModel(t *testing.T) {
	info := &models.HardwareInfo{}
	info.CPU.Model = "Fake CPU\x1b]0;title\x07\x9b31m"
	out := captureStdout(t, func() { printHardwareCPUSection(info) })
	for i := 0; i < len(out); i++ {
		if c := out[i]; (c < 0x20 && c != '\n') || c == 0x7f || c == 0x9b {
			t.Fatalf("control byte %#x reached the terminal: %q", c, out)
		}
	}
	if !utf8.ValidString(out) {
		t.Errorf("output is not valid UTF-8: %q", out)
	}
	if !strings.Contains(out, "Fake CPU") {
		t.Errorf("model text missing: %q", out)
	}
}
