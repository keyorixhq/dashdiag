package cmd

import (
	"errors"
	"testing"

	"github.com/spf13/cobra"
)

// F27 (DD-CONSISTENCY-1): `dsd health --report somepath` accepted the stray
// argument and ignored it, and the hidden --share flag was accepted and never
// read, so a script believed a share URL had been produced.

func TestHealthRejectsStrayArgument(t *testing.T) {
	if healthCmd.Args == nil {
		t.Fatal("healthCmd has no Args validator; a stray argument is silently ignored")
	}
	if err := healthCmd.Args(healthCmd, []string{"somepath"}); err == nil {
		t.Error("`dsd health somepath` must be rejected")
	}
	if err := healthCmd.Args(healthCmd, nil); err != nil {
		t.Errorf("`dsd health` with no arguments must be accepted: %v", err)
	}
}

func TestHealthShareFlagIsNotSilentlyIgnored(t *testing.T) {
	c := &cobra.Command{}
	c.Flags().Bool("share", true, "")
	if err := runHealth(c, nil); !errors.Is(err, errShareNotImplemented) {
		t.Errorf("runHealth with --share = %v, want errShareNotImplemented", err)
	}
}
