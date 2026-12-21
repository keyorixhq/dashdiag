//go:build linux

package collectors

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/source"
)

func recordExecHook(t *testing.T) *[]string {
	t.Helper()
	var calls []string
	prev := platform.ExecHook
	platform.ExecHook = func(_ context.Context, name string, args []string) error {
		calls = append(calls, filepath.Base(name)+" "+strings.Join(args, " "))
		return errors.New("denied")
	}
	t.Cleanup(func() { platform.ExecHook = prev })
	return &calls
}

// Detect() is where the unit probes come from. Under replay (every
// SteamOSAvailable() call and the profile fallback end up here) it must start
// no command, whether or not the bundle recorded the probes.
func TestDetectUnderReplayStartsNoCommand(t *testing.T) {
	calls := recordExecHook(t)
	prev := SetSource(source.NewReplay(source.NewBundle()))
	defer SetSource(prev)

	_ = platform.Detect()
	_ = SteamOSAvailable()
	_ = ProfileViaSource()

	if len(*calls) != 0 {
		t.Fatalf("replay started host commands: %v", *calls)
	}
}

// Off replay the same Detect() still runs the same three probes, with the same
// arguments, through the hardened exec path (observed by ExecHook, which denies
// them so nothing is started). Skipped where systemctl is absent, because the
// probe is then never attempted.
func TestDetectLiveStillRunsSameUnitProbes(t *testing.T) {
	if _, err := exec.LookPath("systemctl"); err != nil {
		t.Skip("systemctl not installed: Detect() never attempts the probes")
	}
	calls := recordExecHook(t)
	prev := SetSource(source.Live{Exec: localeSafeExec})
	defer SetSource(prev)

	_ = platform.Detect()

	want := []string{
		"systemctl is-active -- NetworkManager",
		"systemctl is-active -- systemd-networkd",
		"systemctl is-active -- systemd-resolved",
	}
	if len(*calls) != len(want) {
		t.Fatalf("live Detect() ran %v, want %v", *calls, want)
	}
	for i := range want {
		if (*calls)[i] != want[i] {
			t.Errorf("probe %d = %q, want %q", i, (*calls)[i], want[i])
		}
	}
}
