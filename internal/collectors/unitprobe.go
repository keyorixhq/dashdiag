package collectors

import (
	"context"

	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/source"
)

func init() { platform.UnitActiveSeam = unitActiveViaReplay }

// unitActiveViaReplay answers platform's `systemctl is-active -- <unit>` probe
// from the replay bundle while a replay is active, so replay never starts the
// command on the replaying host. A command the bundle did not record fails
// closed (not active), the same ErrNotRecorded every unrecorded command gets,
// but is not counted as a recording gap: the probe is platform detection, not
// an input of whichever collector happened to trigger it.
//
// On any source other than a Replay (live, capture) it reports served=false and
// platform runs the probe exactly as it always did. It does not check that a
// recorded answer matches the captured host's real state.
func unitActiveViaReplay(ctx context.Context, unit string) (active, served bool) {
	src := curSource()
	if _, ok := source.Unwrap(src).(*source.Replay); !ok {
		return false, false
	}
	res, err := source.RunProbe(ctx, src, "systemctl", "is-active", "--", unit)
	return err == nil && res.ExitCode == 0, true
}
