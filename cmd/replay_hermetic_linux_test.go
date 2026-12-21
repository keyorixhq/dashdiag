//go:build linux

package cmd

// Replay is meant to be hermetic: every host command a collector wants is served
// from the bundle through the active source, so a replay never starts a process.
// This test pins that for the committed replay-fidelity fixtures and for the
// synthetic bundle the whole-bundle fuzz targets start from, using
// platform.ExecHook as the oracle: it sees every command that goes through
// platform.RunHardened, and it must see none.
//
// WHAT THIS DOES NOT VERIFY: it cannot see an exec that bypasses
// platform.RunHardened (internal/readonly guards that separately), and it covers
// the inputs below, not every possible bundle. It says nothing about whether the
// replayed verdicts are right, only that replay did not reach the host.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/source"
)

type replayExecSpy struct{ calls []string }

func installReplayExecSpy(t *testing.T) *replayExecSpy {
	t.Helper()
	spy := &replayExecSpy{}
	prev := platform.ExecHook
	platform.ExecHook = func(_ context.Context, name string, args []string) error {
		spy.calls = append(spy.calls, name+" "+strings.Join(args, " "))
		return errors.New("exec denied: replay must not start host commands")
	}
	t.Cleanup(func() { platform.ExecHook = prev })
	return spy
}

func TestReplayStartsNoHostCommands(t *testing.T) {
	spy := installReplayExecSpy(t)

	// Positive control: the oracle really observes a command routed through the
	// hardened exec path, so zero calls below cannot be a dead hook.
	if _, err := platform.RunHardened(context.Background(), "systemctl", "is-active", "--", "control.service"); err == nil {
		t.Fatal("control: ExecHook did not deny")
	}
	if len(spy.calls) != 1 {
		t.Fatalf("control: hook saw %d calls, want 1", len(spy.calls))
	}
	spy.calls = nil

	bundles := map[string]*source.Bundle{
		"synthetic-whole-bundle": buildWholeBundle("", "MemTotal: 1024 kB\nMemAvailable: 512 kB\n", "0.10 0.10 0.10 1/100 1\n"),
	}
	for _, fx := range dd2CommittedFixtures(t) {
		b, err := loadBundle(fx)
		if err != nil {
			t.Fatalf("load %s: %v", fx, err)
		}
		bundles[baseName(fx)] = b
	}

	for name, b := range bundles {
		results, _, _ := replayBundle(b, false, true, false, false)
		if len(results) == 0 {
			t.Fatalf("%s: replay produced no results — pipeline vacuous", name)
		}
		if len(spy.calls) != 0 {
			t.Fatalf("%s: replay started %d host command(s), first: %q", name, len(spy.calls), spy.calls[0])
		}
	}
}
