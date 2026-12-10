//go:build !windows

package cmd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// DD-OFFLINE-HARD-1 (F01): DSD_OFFLINE=1 is documented as "zero outbound
// connections". `dsd update` (GitHub API) and `dsd fleet` (ssh/scp) are exempt
// from --network by design (naming the command IS the opt-in), but the hard
// DSD_OFFLINE override must still win there. Both refuse before any dial/exec
// and map to exit 3 (UNKNOWN: no verdict was produced).

func TestRunUpdateRefusedWhenOfflineForced(t *testing.T) {
	t.Setenv("DSD_OFFLINE", "1")
	t.Setenv("DSD_ALLOW_NETWORK", "1") // OFFLINE must win over an opt-in

	c := newBareUpdateCmd()
	// A canceled context makes any accidental request fail before the dial, so
	// this test can never touch the network even if the guard is missing.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.SetContext(ctx)

	err := runUpdate(c, nil)
	if err == nil {
		t.Fatal("runUpdate with DSD_OFFLINE set must fail, got nil")
	}
	if !strings.Contains(err.Error(), "offline forced by DSD_OFFLINE") {
		t.Errorf("error = %q, want it to say \"offline forced by DSD_OFFLINE\"", err)
	}
	if strings.Contains(err.Error(), "checking for updates") {
		t.Errorf("error = %q: runUpdate reached the release check", err)
	}
	if got := exitCodeForExecuteError(err); got != 3 {
		t.Errorf("exit code = %d, want 3", got)
	}
	if !c.SilenceUsage {
		t.Error("the refusal must be a one-line error, not followed by the usage text")
	}
}

func TestRunFleetRefusedWhenOfflineForced(t *testing.T) {
	defer func() { pendingExitCode = 0 }()
	pendingExitCode = 0
	t.Setenv("DSD_OFFLINE", "1")
	t.Setenv("DSD_ALLOW_NETWORK", "1")

	// Fake ssh/scp that record any invocation: the proof that nothing was exec'd.
	dir := t.TempDir()
	marker := filepath.Join(dir, "ssh-was-run")
	script := "#!/bin/sh\necho \"$0 $*\" >> '" + marker + "'\nexit 255\n"
	for _, name := range []string{"ssh", "scp"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil { //nolint:gosec // test fake binary must be executable
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	c := newBareFleetCmd()
	_ = c.Flags().Set("plain", "true")
	_ = c.Flags().Set("connect-timeout", "1s")
	_ = c.Flags().Set("timeout", "3s")
	var err error
	_ = captureStdout(t, func() { err = runFleet(c, []string{"web1"}) })

	if _, statErr := os.Stat(marker); statErr == nil {
		b, _ := os.ReadFile(marker) //nolint:gosec // test-owned temp path
		t.Fatalf("ssh/scp was exec'd with DSD_OFFLINE set: %s", b)
	}
	if err == nil {
		t.Fatal("runFleet with DSD_OFFLINE set must fail, got nil")
	}
	if !strings.Contains(err.Error(), "offline forced by DSD_OFFLINE") {
		t.Errorf("error = %q, want it to say \"offline forced by DSD_OFFLINE\"", err)
	}
	if got := exitCodeForExecuteError(err); got != 3 {
		t.Errorf("exit code = %d, want 3", got)
	}
}
