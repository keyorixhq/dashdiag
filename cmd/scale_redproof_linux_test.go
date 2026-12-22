//go:build linux

package cmd

// DDSCALE-1 items 3-5 — red proofs and the fuzz target.
//
// A guard nobody has watched fail is not a guard, so the two oracles are run
// against planted defects and must FAIL on them:
//
//	quadratic loop   a collector that compares every pid with every earlier pid
//	                 and copies the growing result list — caught by the ladder
//	                 (exponent above 1.3 over >= 3 rungs, bytes per record grows)
//	missing timeout  a runner with the per-collector deadline removed — caught
//	                 by the deadline oracle (run outlives timeout+grace+margin and
//	                 the slow collector is reported healthy)
//
// The controls (a linear collector, the real runner) must pass, so the oracles
// are not simply failing everything. The fuzz target picks the collector, the
// rung and the check from its input bytes.
//
// WHAT THIS DOES NOT VERIFY: the plants are two defect shapes, not the space of
// scale bugs; a quadratic cost behind a constant that dominates at every rung
// tested, or a hang that needs real I/O, would not be caught by these proofs.

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/collectors"
	"github.com/keyorixhq/dashdiag/internal/runner"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// plantedCollector reads the /proc listing through the active source.
type plantedCollector struct {
	name      string
	quadratic bool
}

func (p plantedCollector) Name() string { return p.name }

func (p plantedCollector) Collect(ctx context.Context) (any, error) {
	names, err := collectors.ActiveSource().ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var pids []string
	for _, n := range names {
		if _, e := strconv.Atoi(n); e == nil {
			pids = append(pids, n)
		}
	}
	if !p.quadratic {
		out := make([]string, 0, len(pids))
		for _, a := range pids {
			out = append(out, "pid:"+a)
		}
		return out, nil
	}
	// PLANTED DEFECT: duplicate detection by pairwise compare, and the running
	// result is re-copied for every pid.
	var kept []string
	dup := 0
	for i, a := range pids {
		for j := 0; j < i; j++ {
			if strings.HasPrefix(pids[j], a) && len(pids[j]) == len(a) {
				dup++
			}
		}
		kept = append(append([]string(nil), kept...), a)
	}
	return struct{ N, Dup int }{len(kept), dup}, nil
}

func TestScaleLadderRedProof(t *testing.T) {
	if testing.Short() {
		t.Skip("long")
	}
	base := scaleBaseTree(t)
	rungs := scaleRungs()
	bundles := scaleBundles(t, base, rungs)
	_, _, restore := scaleEnv(bundles[1])
	defer restore()

	red := runLadder("planted-quadratic", func() ladderCollector { return plantedCollector{"planted-quadratic", true} }, bundles, rungs)
	if len(red.Violations) == 0 {
		t.Fatalf("RED: the planted quadratic collector was NOT caught\n%s", ladderTable([]ladderVerdict{red}))
	}
	t.Logf("red proof caught the planted quadratic loop:\n%s", ladderTable([]ladderVerdict{red}))

	green := runLadder("planted-linear", func() ladderCollector { return plantedCollector{"planted-linear", false} }, bundles, rungs)
	if len(green.Violations) != 0 {
		t.Fatalf("control: linear collector flagged: %v\n%s", green.Violations, ladderTable([]ladderVerdict{green}))
	}
}

// noTimeoutRun is RunAll with the per-collector deadline removed (PLANTED DEFECT).
func noTimeoutRun(ctx context.Context, cols []runner.Collector) <-chan runner.Result {
	ch := make(chan runner.Result, len(cols))
	var wg sync.WaitGroup
	for _, c := range cols {
		wg.Add(1)
		go func(c runner.Collector) {
			defer wg.Done()
			data, err := c.Collect(ctx) // no timeout context, no select
			ch <- runner.Result{Name: c.Name(), Data: data, Err: err}
		}(c)
	}
	go func() { wg.Wait(); close(ch) }()
	return ch
}

func TestScaleDeadlineRedProof(t *testing.T) {
	h := newDeadlineHarness(t)
	defer h.restore()
	byCmd := h.victims()
	cmds := pickVictims(byCmd, 1)
	if len(cmds) == 0 {
		t.Fatal("no attributable command")
	}
	// slow mode: the planted runner returns after the stall, reporting a healthy result.
	bad := h.checkDeadline(noTimeoutRun, cmds[0], byCmd[cmds[0]], stallSlow)
	if len(bad) == 0 {
		t.Fatalf("RED: a runner without a timeout was NOT caught for stalled command %q", cmds[0])
	}
	t.Logf("red proof caught the missing timeout: %v", bad)
	if good := h.checkDeadline(runner.RunAll, cmds[0], byCmd[cmds[0]], stallSlow); len(good) != 0 {
		t.Fatalf("control: the real runner was flagged: %v", good)
	}
}

var (
	fuzzOnce    sync.Once
	fuzzBundles map[int]*source.Bundle
	fuzzNames   []string
	fuzzBuild   func() map[string]collectors.Collector
	fuzzHarness *deadlineHarness
	fuzzVictims map[string][]string
	fuzzCmds    []string
)

// FuzzScaleLadder: byte 0 picks the collector, byte 1 the top rung (8..64), byte 2
// the check (7 of 8: ladder fit up to that rung; 1 of 8: deadline oracle on the
// stall mode / command picked by the following bytes). Any violation fails.
func FuzzScaleLadder(f *testing.F) {
	if testing.Short() {
		f.Skip("long")
	}
	for _, s := range [][]byte{{0, 3, 0}, {7, 6, 1}, {20, 5, 7, 0, 0}, {3, 4, 7, 1, 1}} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 3 {
			t.Skip()
		}
		fuzzOnce.Do(func() {
			base := scaleBaseTree(t)
			fuzzBundles = scaleBundles(t, base, scaleRungs())
			fuzzBuild, fuzzNames, _ = scaleEnv(fuzzBundles[1])
			fuzzHarness = &deadlineHarness{b: fuzzBundles[1], build: fuzzBuild, names: fuzzNames, restore: func() {}}
			fuzzVictims = fuzzHarness.victims()
			fuzzCmds = pickVictims(fuzzVictims, 8)
			sort.Strings(fuzzCmds)
		})
		if data[2]%8 == 7 && len(data) >= 5 && len(fuzzCmds) > 0 {
			cmd := fuzzCmds[int(data[3])%len(fuzzCmds)]
			mode := stallMode(data[4] % 2)
			for _, b := range fuzzHarness.checkDeadline(runner.RunAll, cmd, fuzzVictims[cmd], mode) {
				t.Errorf("deadline %q mode=%d: %s", cmd, mode, b)
			}
			return
		}
		name := fuzzNames[int(data[0])%len(fuzzNames)]
		top := 8 << (int(data[1]) % 4) // 8..64
		var rungs []int
		for n := 1; n <= top; n *= 2 {
			rungs = append(rungs, n)
		}
		v := runLadder(name, func() ladderCollector { return fuzzBuild()[name] }, fuzzBundles, rungs)
		for _, x := range v.Violations {
			t.Errorf("%s up to n=%d: %s", name, top, x)
		}
	})
}
