package cmd

import (
	"strings"
	"testing"
)

// The fixture header is a YAML comment built from the input's host and OS
// strings. A line break in either must not end the comment, and no terminal
// control sequence may be carried into the file.
func TestRunCapture_HeaderStaysAComment(t *testing.T) {
	withHookStdin(t, `{
		"hostname": "web\u001b]0;T\u0007\nowned: true",
		"os": "Ubuntu\nowned: true\u202e",
		"version": "1.2.3",
		"checks": [{"name": "CPU Load", "status": "OK", "inline": "12%"}]
	}`)
	cmd := newBareCaptureCmd()
	_ = cmd.Flags().Set("include-identity", "true")
	out := captureStdout(t, func() {
		if err := runCapture(cmd, nil); err != nil {
			t.Fatalf("runCapture: %v", err)
		}
	})
	for _, bad := range []string{"\x1b", "\x07", "\u202e"} {
		if strings.Contains(out, bad) {
			t.Errorf("output contains %q", bad)
		}
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "owned:") {
			t.Errorf("a value escaped the header comment: %q", line)
		}
	}
}
