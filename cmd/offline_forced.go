package cmd

import (
	"errors"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/dashdiag/internal/platform"
)

// errOfflineForced is returned by commands that are exempt from --network /
// DSD_ALLOW_NETWORK (update, fleet: naming the command is the opt-in) when
// DSD_OFFLINE is set. DSD_OFFLINE is the hard "zero outbound connections"
// override and has to win there too. It maps to exit 3 (UNKNOWN: no verdict
// produced), the same code a broken --policy file gets, so a script can tell
// "refused to go online" apart from a WARN/CRIT finding.
var errOfflineForced = fatalPreflight(errors.New("offline forced by DSD_OFFLINE"))

// refuseIfOfflineForced returns errOfflineForced when DSD_OFFLINE is set. Call
// it first in any command that dials or execs ssh without going through
// platform.NetworkAllowed().
func refuseIfOfflineForced(cmd *cobra.Command) error {
	if platform.OfflineForced() {
		// A policy refusal, not a usage mistake: print the one-line error only.
		cmd.SilenceUsage = true
		return errOfflineForced
	}
	return nil
}
