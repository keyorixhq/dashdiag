package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// A ~/.dsd.yaml that exists but cannot be used must be reported, not shown as
// "No services configured yet".
func TestServicesReportsUnusableConfig(t *testing.T) {
	const empty = "No services configured"
	cases := []struct {
		name, body, wantErr string
		wantEmpty           bool
		wantExit            int
	}{
		{"malformed", "services: [\n", "services not checked", false, 1},
		{"nested too deep", strings.Repeat("a.", 100) + "a: 1\n", "nested deeper than", false, 1},
		{"no services listed", "logs:\n  since_minutes: 5\n", "", true, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			if err := os.WriteFile(filepath.Join(home, ".dsd.yaml"), []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			pendingExitCode = 0
			defer func() { pendingExitCode = 0 }()
			c := &cobra.Command{}
			c.Flags().Bool("plain", true, "")
			c.Flags().Bool("json", false, "")
			stdout, stderr := captureStdoutErr(t, func() {
				if err := runServices(c, nil); err != nil {
					t.Errorf("runServices: %v", err)
				}
			})
			if got := strings.Contains(stdout, empty); got != tc.wantEmpty {
				t.Errorf("stdout has %q = %v, want %v:\n%s", empty, got, tc.wantEmpty, stdout)
			}
			if !strings.Contains(stderr, tc.wantErr) || (tc.wantErr == "" && strings.Contains(stderr, "not checked")) {
				t.Errorf("stderr = %q, want %q", stderr, tc.wantErr)
			}
			if pendingExitCode != tc.wantExit {
				t.Errorf("exit = %d, want %d", pendingExitCode, tc.wantExit)
			}
		})
	}
}
