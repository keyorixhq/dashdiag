//go:build linux

package cmd

// TestScaleLadderEnumerate runs every variant FuzzScaleLadder can reach, once each:
//
//	ladder    every collector x every top rung (8, 16, 32, 64)
//	deadline  every victim command the fuzz target can pick x both stall modes
//
// The fuzz input space is exactly this set (byte 0 mod collectors, byte 1 mod 4, the deadline
// command and stall mode), so enumerating it is a complete check of that space, which mutation
// can only approximate. FuzzScaleLadder stays for repo tooling that expects a fuzz target per
// oracle. Gated like the other long scale tests (skipped with -short).

import (
	"sort"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/runner"
)

func TestScaleLadderEnumerate(t *testing.T) {
	if testing.Short() {
		t.Skip("scale ladder enumeration: long")
	}
	base := scaleBaseTree(t)
	bundles := scaleBundles(t, base, scaleRungs())
	build, names, restore := scaleEnv(bundles[1])
	defer restore()

	ladders := 0
	for _, name := range names {
		for top := 8; top <= 64; top *= 2 {
			var rungs []int
			for n := 1; n <= top; n *= 2 {
				rungs = append(rungs, n)
			}
			v := runLadder(name, func() ladderCollector { return build()[name] }, bundles, rungs)
			ladders++
			for _, x := range v.Violations {
				t.Errorf("%s up to n=%d: %s", name, top, x)
			}
		}
	}

	h := &deadlineHarness{b: bundles[1], build: build, names: names, restore: func() {}}
	victims := h.victims()
	cmds := pickVictims(victims, 8)
	sort.Strings(cmds)
	deadlines := 0
	for _, cmd := range cmds {
		for _, mode := range []stallMode{0, 1} {
			deadlines++
			for _, b := range h.checkDeadline(runner.RunAll, cmd, victims[cmd], mode) {
				t.Errorf("deadline %q mode=%d: %s", cmd, mode, b)
			}
		}
	}
	t.Logf("enumerated %d ladder variants (%d collectors x 4 top rungs) and %d deadline variants", ladders, len(names), deadlines)
}
