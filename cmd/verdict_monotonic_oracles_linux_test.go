//go:build linux

package cmd

// DDMONO-1 oracles. Each oracle returns a list of violation strings (so the red proof can
// assert a planted defect IS caught) and a thin Test wrapper fails on any violation.
//
// What none of these verify is stated per oracle below and in
// docs/fuzzing/verdict-monotonic.md.

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// monoTree builds a fresh tree for the knob's fixture.
func monoTree(t testing.TB, k monoKnob) *bundleTree {
	t.Helper()
	if k.fixture == "seam" {
		return seamTree(t)
	}
	return goldenTree(t, fxNonroot)
}

// scaled returns the field value at scale s in [0,1]: s=0 is the fixture's own value, s=1
// the knob's extreme (maxV). Linear in between, so a larger s is never a better input.
func scaled(k monoKnob, bt *bundleTree, s float64) float64 {
	o := k.orig(bt)
	if s < 0 {
		s = 0
	}
	if s > 1 {
		s = 1
	}
	return o + s*(k.maxV-o)
}

// renderVerdict renders field value v on a fresh tree and returns the family verdict.
func renderVerdict(t testing.TB, k monoKnob, v float64) (rank int, unverified bool, ins []models.Insight) {
	t.Helper()
	bt := monoTree(t, k)
	k.apply(bt, v)
	ins = monoReplay(t, bt)
	rank, unverified = familyVerdict(ins, k.family)
	return rank, unverified, ins
}

// monoPairViolations — ORACLE A (pair monotonicity). For every pair s_i < s_j of the scale
// ladder, verdict(worse) >= verdict(less-worse) in severity, for the knob's own family.
//
// Does NOT verify: that the verdict at any single point is CORRECT (only the order between
// points); other families; text of the message; knobs not in the table; non-linear
// interactions between two fields (see the combination oracle).
func monoPairViolations(t testing.TB, k monoKnob, ladder []float64) []string {
	var out []string
	ranks := make([]int, len(ladder))
	vals := make([]float64, len(ladder))
	bt0 := monoTree(t, k)
	for i, s := range ladder {
		vals[i] = scaled(k, bt0, s)
		ranks[i], _, _ = renderVerdict(t, k, vals[i])
	}
	for i := range ladder {
		for j := i + 1; j < len(ladder); j++ {
			if ranks[j] < ranks[i] {
				out = append(out, fmt.Sprintf("%s: verdict improved when input got worse: %s=%g -> %s, %s=%g -> %s",
					k.name, k.unit, vals[i], rankName(ranks[i]), k.unit, vals[j], rankName(ranks[j])))
			}
		}
	}
	return out
}

// monoBoundaryViolations — ORACLE B (documented-threshold boundary). Values just below, at
// and just above each threshold (thresholds read from production constants via k.bound)
// must give the documented class, folded with the family's floor verdict at field value 0.
//
// Does NOT verify: thresholds that are not in k.bound (e.g. policy overrides, container or
// cloud-adjusted thresholds, `dsd` config file thresholds); hysteresis; that the documented
// class is the RIGHT product decision.
func monoBoundaryViolations(t testing.TB, k monoKnob) []string {
	var out []string
	// floor: the family's verdict with the field at 0 (no threshold-driven finding), i.e.
	// whatever unrelated insights of the same family the fixture carries.
	floor, _, _ := renderVerdict(t, k, 0)
	for _, c := range k.bound() {
		want := c.want
		if floor > want {
			want = floor
		}
		got, _, _ := renderVerdict(t, k, c.v)
		if got != want {
			out = append(out, fmt.Sprintf("%s: %s (%s=%g): got %s, documented %s", k.name, c.desc, k.unit, c.v, rankName(got), rankName(want)))
		}
	}
	return out
}

var monoLadder = []float64{0, 0.1, 0.25, 0.4, 0.5, 0.6, 0.75, 0.9, 1}

func TestMonoPairMonotonicity(t *testing.T) {
	for _, k := range monoKnobs() {
		t.Run(k.name, func(t *testing.T) {
			for _, v := range monoPairViolations(t, k, monoLadder) {
				t.Error(v)
			}
		})
	}
}

func TestMonoBoundary(t *testing.T) {
	for _, k := range monoKnobs() {
		t.Run(k.name, func(t *testing.T) {
			for _, v := range monoBoundaryViolations(t, k) {
				t.Error(v)
			}
		})
	}
}

// monoCombinationViolations — ORACLE C (combination).
//
//	C1: adding an extra failing check never lowers the OVERALL verdict: for every ordered
//	    pair (k1,k2) of golden-fixture knobs, overall(base+k1+k2) >= overall(base+k1) >=
//	    overall(base).
//	C2: removing a check's data (the recording is dropped) never lets that check read as
//	    clean: with the knob at its worst, dropping the input leaves the family at
//	    >= unknown (rank >= INFO) and with an Unverified insight, or keeps the real finding.
//
// Does NOT verify: that other families keep their own verdicts (cross-family movement is
// only logged, because correlation suppression legitimately lowers a derived finding);
// drop of an input the fixture never recorded; fallbacks to live host reads (the
// replay boundary tests elsewhere own those).
// monoDropGapQuarantine lists inputs whose "not recorded" state is KNOWN to read as a clean
// verdict, by the documented design of the DD3 gap gate (analysis.gapLeftNothingVerified
// only turns a silent gap into an Unverified INFO for some data shapes; a presence probe an
// older bundle may legitimately lack must not make a healthy host read as unknown).
// Quarantined, not weakened: the entry is an expected failure, and the oracle fails if the
// gap ever stops being silent so the entry is removed. Classification: HARDENING (see the
// DDMONO1 report); not a security finding.
var monoDropGapQuarantine = map[string]string{
	"cpu-temp-c":         "thermal sensor glob not recorded reads as 'no thermal data on this platform'",
	"smart-media-errors": "smartctl -A not recorded while smartctl -H is recorded leaves the drive health at PASSED",
}

func monoCombinationViolations(t testing.TB, ks []monoKnob) (viol []string, cross []string) {
	var golden []monoKnob
	for _, k := range ks {
		if k.fixture == "nonroot" {
			golden = append(golden, k)
		}
	}
	base := overallVerdict(monoReplay(t, goldenTree(t, fxNonroot)))
	baseIns := monoReplay(t, goldenTree(t, fxNonroot))
	for _, k1 := range golden {
		bt1 := goldenTree(t, fxNonroot)
		k1.apply(bt1, k1.maxV)
		ins1 := monoReplay(t, bt1)
		o1 := overallVerdict(ins1)
		if o1 < base {
			viol = append(viol, fmt.Sprintf("combo: worsening %s lowered overall %s -> %s", k1.name, rankName(base), rankName(o1)))
		}
		for _, k2 := range golden {
			if k2.name == k1.name {
				continue
			}
			bt2 := bt1.clone()
			k2.apply(bt2, k2.maxV)
			ins2 := monoReplay(t, bt2)
			if o2 := overallVerdict(ins2); o2 < o1 {
				viol = append(viol, fmt.Sprintf("combo: adding failing %s on top of %s lowered overall %s -> %s", k2.name, k1.name, rankName(o1), rankName(o2)))
			}
		}
		// cross-family movement (informational)
		fams := map[string]bool{}
		for _, i := range baseIns {
			fams[strings.SplitN(i.Check, "/", 2)[0]] = true
		}
		for f := range fams {
			if f == k1.family {
				continue
			}
			rb, _ := familyVerdict(baseIns, f)
			ra, _ := familyVerdict(ins1, f)
			if ra < rb {
				cross = append(cross, fmt.Sprintf("worsening %s lowered family %s: %s -> %s", k1.name, f, rankName(rb), rankName(ra)))
			}
		}
	}
	for _, k := range ks {
		bt := monoTree(t, k)
		k.apply(bt, k.maxV)
		worst, _ := familyVerdict(monoReplay(t, bt), k.family)
		if !k.drop(bt) {
			continue
		}
		ins := monoReplay(t, bt)
		r, unv := familyVerdict(ins, k.family)
		if _, ok := monoDropGapQuarantine[k.name]; ok && r >= rankUnknown && (unv || r >= worst) {
			viol = append(viol, fmt.Sprintf("drop: %s is quarantined as a known gap but no longer shows it: remove it from monoDropGapQuarantine", k.name))
		}
		if r < rankUnknown || (!unv && r < worst) {
			if why, ok := monoDropGapQuarantine[k.name]; ok {
				t.Logf("quarantined (xfail) drop gap for %s: %s", k.name, why)
				continue
			}
			viol = append(viol, fmt.Sprintf("drop: %s: input not recorded reads %s (unverified=%v); with data it was %s", k.name, rankName(r), unv, rankName(worst)))
		}
	}
	sort.Strings(cross)
	return viol, cross
}

func TestMonoCombination(t *testing.T) {
	viol, cross := monoCombinationViolations(t, monoKnobs())
	for _, c := range cross {
		t.Logf("cross-family (informational): %s", c)
	}
	for _, v := range viol {
		t.Error(v)
	}
}
