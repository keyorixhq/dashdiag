//go:build linux

package collectors

import "testing"

func TestPVETaskFailure(t *testing.T) {
	cases := []struct {
		exit, status string
		wantMsg      string
		wantFailed   bool
	}{
		{"", "OK", "", false},
		{"OK", "", "", false},
		{"", "", "", false},
		{"", "running", "", false},
		{"", "start failed: QEMU exited with code 1", "start failed: QEMU exited with code 1", true},
		{"", "job errors", "job errors", true},
		{"ERROR: x", "stopped", "ERROR: x", true},
		{"", "WARNINGS: 1", "WARNINGS: 1", true},
	}
	for _, c := range cases {
		msg, failed := pveTaskFailure(c.exit, c.status)
		if msg != c.wantMsg || failed != c.wantFailed {
			t.Errorf("pveTaskFailure(%q,%q) = (%q,%v), want (%q,%v)", c.exit, c.status, msg, failed, c.wantMsg, c.wantFailed)
		}
	}
}
