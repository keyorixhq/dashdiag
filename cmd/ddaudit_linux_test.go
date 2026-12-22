//go:build linux

package cmd

// Unverified-honesty oracle (DDAUDIT-2), part 6: the tests.
//
// Short mode (the default) runs the matrix over the non-root fixture; it is
// deterministic, offline and takes well under a minute. Long mode
// (DDAUDIT_LONG=1) runs every fixture in fixtures/replay-fidelity. See
// docs/fuzzing/unverified-honesty.md.

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

// Non-vacuity floors, set below the measured numbers (31 collectors, 171 input
// classes, 1232 cells, about 490 changed, about 320 honesty-asserted).
const (
	ddFloorCollectors = 28
	ddFloorInputs     = 150
	ddFloorCells      = 1100
	ddFloorChanged    = 400
	ddFloorAsserted   = 250
	ddFloorSurface    = 400
	ddFloorPerMode    = 10
)

func ddFixtures(t *testing.T) []string {
	if os.Getenv("DDAUDIT_LONG") == "" {
		return []string{fxNonroot}
	}
	all, err := filepath.Glob("../fixtures/replay-fidelity/*.tar.gz")
	if err != nil || len(all) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	return all
}

func TestDDAuditUnverifiedHonesty(t *testing.T) {
	root := os.Geteuid() == 0
	for i, fx := range ddFixtures(t) {
		out, cnt := ddRunMatrix(t, goldenTree(t, fx), realRenderers(), nil)
		t.Logf("%s root=%v counts=%+v failing=%d", filepath.Base(fx), root, cnt, len(out))

		unexpected, stale := ddCompareExclusions(ddExclusions, out, root)
		for _, u := range unexpected {
			if i == 0 {
				t.Errorf("cell %s fails and is not in the exclusion table", u)
			} else { // the table is recorded over the first fixture; others are research output
				t.Logf("cell %s fails (fixture %s) and is not in the exclusion table", u, filepath.Base(fx))
			}
		}
		if i == 0 {
			for _, s := range stale {
				t.Errorf("exclusion %s no longer fails: delete it from the table", s)
			}
		}

		// Non-vacuity: the matrix must actually have injected, changed and asserted.
		if cnt.Collectors < ddFloorCollectors || cnt.Inputs < ddFloorInputs || cnt.Cells < ddFloorCells {
			t.Errorf("matrix too small: %+v", cnt)
		}
		if cnt.Changed < ddFloorChanged || cnt.Asserted < ddFloorAsserted {
			t.Errorf("too few faults changed a result: %+v", cnt)
		}
		for m := faultMode(0); m < numModes; m++ {
			if cnt.ByMode[m.String()] < ddFloorPerMode {
				t.Errorf("mode %s injected %d times, floor %d", m, cnt.ByMode[m.String()], ddFloorPerMode)
			}
		}
		for _, s := range []string{"json", "text", "markdown", "html", "share", "prometheus", "nagios", "yaml"} {
			if cnt.Surfaces[s] < ddFloorSurface {
				t.Errorf("surface %s checked %d times, floor %d", s, cnt.Surfaces[s], ddFloorSurface)
			}
		}
	}
}

// ddCleanBaseline finds a collector whose unfaulted run reports nothing unchecked.
func ddCleanBaseline(t *testing.T) (string, ddRun, inputID) {
	b := ddFixtureBundle(t, fxNonroot)
	for _, n := range ddCollectorNames(b) {
		bl, ok := ddMakeBaseline(b, n)
		if !ok || len(bl.inputs) == 0 || bl.plain.res.Err != nil {
			continue
		}
		if len(ddReasonSet(pmodel{results: []runner.Result{bl.plain.res}, insights: bl.plain.ins}, n)) == 0 {
			return n, bl.plain, bl.inputs[0]
		}
	}
	t.Fatal("no clean baseline collector")
	return "", ddRun{}, inputID{}
}

func ddHas(vs []ddViolation, kind string) bool {
	for _, v := range vs {
		if v.Kind == kind {
			return true
		}
	}
	return false
}

// Positive control: a collector that hides the injected failure (its result and
// insights equal the unfaulted run's) must be flagged for every honesty mode.
func TestDDAuditControlDishonestCollector(t *testing.T) {
	name, base, in := ddCleanBaseline(t)
	for m := faultMode(0); m < numModes; m++ {
		if !ddHonestyMode(m) {
			continue
		}
		vs := ddAssert(ddCell{name, in, m}, base, base, realRenderers(), os.Geteuid() == 0)
		if !ddHas(vs, "honesty") {
			t.Errorf("mode %s: a collector hiding the failure was not flagged: %v", m, vs)
		}
	}
	// And one that reports an error but a reason that does not fit the mode.
	r := base
	r.res.Err = errors.New("boom")
	r.ins = append(append([]models.Insight(nil), base.ins...), models.Insight{Check: name, Unverified: true, Message: "x"})
	if vs := ddAssert(ddCell{name, in, modeTimeout}, base, r, realRenderers(), false); !ddHas(vs, "reason") {
		t.Errorf("a generic error reported for a timeout was not flagged: %v", vs)
	}
}

// ddCleanFault finds a real faulted run that the oracle passes and whose collector
// reports an error, to use as the honest side of a renderer control.
func ddCleanFault(t *testing.T) (ddCell, ddRun, ddRun) {
	tree := goldenTree(t, fxNonroot)
	b := tree.bundle(t)
	world := newDDWorld(t, tree)
	for _, n := range ddCollectorNames(b) {
		bl, ok := ddMakeBaseline(b, n)
		if !ok {
			continue
		}
		for _, in := range bl.inputs {
			fb, found := world.bundleWith(in, modeIOError)
			if !found || in.Kind == "cmd" {
				continue
			}
			r, _ := ddReplayPlain(fb, n)
			c := ddCell{n, in, modeIOError}
			if r.res.Err != nil && len(r.ins) > 0 && len(ddAssert(c, bl.plain, r, realRenderers(), os.Geteuid() == 0)) == 0 {
				return c, bl.plain, r
			}
		}
	}
	t.Fatal("no passing faulted run with an error")
	return ddCell{}, ddRun{}, ddRun{}
}

// Positive control: a renderer that reports a failed check as healthy must be flagged
// on each surface it lies on, and the real renderers must not be.
func TestDDAuditControlDishonestRenderer(t *testing.T) {
	c, base, r := ddCleanFault(t)
	root := os.Geteuid() == 0
	lies := map[string]func(*parityRenderers){
		"nagios": func(rr *parityRenderers) {
			rr.nag = func(pmodel) (string, int, error) { return "OK - all checks passed", 0, nil }
		},
		"text": func(rr *parityRenderers) {
			rr.text = func(pmodel) (string, error) { return "All checks passed\n", nil }
		},
		"markdown": func(rr *parityRenderers) {
			rr.md = func(pmodel) (string, error) { return "System healthy\n", nil }
		},
		"prometheus": func(rr *parityRenderers) {
			rr.prom = func(pmodel) (string, error) { return "", nil }
		},
	}
	for surface, lie := range lies {
		rr := realRenderers()
		lie(&rr)
		if got := ddAssert(c, base, r, rr, root); len(got) == 0 {
			t.Errorf("dishonest %s renderer not flagged", surface)
		}
	}
}

// Red proof for the exclusion table: both directions fail when the table is wrong.
func TestDDAuditExclusionTableChecksBothWays(t *testing.T) {
	o := ddOutcome{cell: ddCell{"X", inputID{"file", "/p"}, modeDeny}, v: []ddViolation{{"honesty", "d"}}}
	h := o.cell.hash()
	good := map[string]ddExclusion{h: {"class-a", scopeAny}}
	if u, s := ddCompareExclusions(good, []ddOutcome{o}, false); len(u)+len(s) != 0 {
		t.Fatalf("a matching table must pass: %v %v", u, s)
	}
	if u, _ := ddCompareExclusions(map[string]ddExclusion{}, []ddOutcome{o}, false); len(u) != 1 {
		t.Errorf("a failing cell missing from the table must be reported")
	}
	if _, s := ddCompareExclusions(good, nil, false); len(s) != 1 {
		t.Errorf("a listed cell that no longer fails must be reported")
	}
	if u, _ := ddCompareExclusions(map[string]ddExclusion{h: {"class-b", scopeAny}}, []ddOutcome{o}, false); len(u) != 1 {
		t.Errorf("a listed cell under the wrong class must be reported")
	}
	if _, s := ddCompareExclusions(map[string]ddExclusion{h: {"class-a", scopeRoot}}, nil, false); len(s) != 0 {
		t.Errorf("a root-only entry must not be stale for an unprivileged run")
	}
}
