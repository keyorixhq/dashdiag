//go:build linux

package cmd

// DDMONO-1 fuzz target and red proof.
//
// FuzzVerdictMonotonic picks the collector knob, the field scale(s) and (optionally) a second
// failing check from the input bytes, renders them into a golden/synthetic bundle, replays it
// and asserts the pair and combination oracles. Input layout (missing bytes read as 0):
//
//	b[0]     knob index (mod len)
//	b[1:3]   scale A (uint16 / 65535)       b[3:5] scale B
//	b[5]     second knob index (mod golden knobs), b[6:8] its scale
//
// The corpus stores only these bytes (never host data); registry rule: crash inputs are
// recorded as path + sha256 only.
//
// Does NOT verify: anything about WHICH verdict is right; values outside [orig, maxV] (e.g.
// the implausible-sensor range, see the survey); inputs other than the knobs in monoKnobs().

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/analysis"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

func u16(b []byte, i int) float64 {
	var v uint16
	if i < len(b) {
		v = uint16(b[i])
	}
	if i+1 < len(b) {
		v |= uint16(b[i+1]) << 8
	}
	return float64(v) / 65535
}

func byteAt(b []byte, i int) int {
	if i < len(b) {
		return int(b[i])
	}
	return 0
}

// monoFuzzOnce is the fuzz body, returning violations (so the red proof can reuse it).
func monoFuzzOnce(t testing.TB, data []byte) []string {
	ks := monoKnobs()
	k := ks[byteAt(data, 0)%len(ks)]
	sa, sb := u16(data, 1), u16(data, 3)
	lo, hi := sa, sb
	if lo > hi {
		lo, hi = hi, lo
	}
	bt0 := monoTree(t, k)
	vLo, vHi := scaled(k, bt0, lo), scaled(k, bt0, hi)

	var golden []monoKnob
	for _, c := range ks {
		if c.fixture == "nonroot" {
			golden = append(golden, c)
		}
	}
	// Every further 3 bytes move one more knob of the same host, equally in both renders.
	type setKnob struct {
		k monoKnob
		v float64
	}
	var others []setKnob
	if k.fixture == "nonroot" {
		gold := goldenTree(t, fxNonroot)
		used := map[string]bool{k.name: true}
		for i := 5; i < len(data); i += 3 {
			o := golden[byteAt(data, i)%len(golden)]
			if used[o.name] {
				continue
			}
			used[o.name] = true
			others = append(others, setKnob{o, scaled(o, gold, u16(data, i+1))})
		}
	}
	render := func(v float64) []models.Insight {
		bt := monoTree(t, k)
		for _, o := range others {
			o.k.apply(bt, o.v)
		}
		k.apply(bt, v)
		return monoReplay(t, bt)
	}
	insLo, insHi := render(vLo), render(vHi)
	var out []string
	rLo, _ := familyVerdict(insLo, k.family)
	rHi, _ := familyVerdict(insHi, k.family)
	if rHi < rLo {
		out = append(out, k.name+": family verdict improved with a worse input: "+rankName(rLo)+" -> "+rankName(rHi))
	}
	if oLo, oHi := overallVerdict(insLo), overallVerdict(insHi); oHi < oLo {
		out = append(out, k.name+": overall verdict improved with a worse input: "+rankName(oLo)+" -> "+rankName(oHi))
	}
	return out
}

func FuzzVerdictMonotonic(f *testing.F) {
	for i := range monoKnobs() {
		f.Add([]byte{byte(i), 0, 0, 0xff, 0xff, byte(i + 1), 0xff, 0xff})
		f.Add([]byte{byte(i), 0x40, 0, 0x80, 0})
		// up to eight golden knobs set in one input
		f.Add([]byte{byte(i), 0, 0x80, 0xff, 0xff, 0, 0, 0xf0, 1, 0, 0x80, 2, 0, 0xf0, 3, 0, 0x80, 4, 0, 0xf0, 5, 0, 0xf0, 6, 0, 0xf0})
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 26 {
			data = data[:26]
		}
		for _, v := range monoFuzzOnce(t, data) {
			t.Error(v)
		}
	})
}

// ── red proof ──────────────────────────────────────────────────────────────────

// invertedPipeline replays like production but then flips the comparison direction of one
// metric before the analysis step: used% becomes (100 - used%), which is what a `<=` typo
// in levelPct would do to a "higher is worse" metric. mutate==nil is the green control: the
// same pipeline with no defect planted.
func invertedPipeline(mutate func(runner.Result)) func(testing.TB, *bundleTree) []models.Insight {
	return func(t testing.TB, bt *bundleTree) []models.Insight {
		t.Helper()
		b := bt.bundle(t)
		results, _, _ := replayBundle(b, false, true, false, false)
		if mutate != nil {
			for _, r := range results {
				mutate(r)
			}
		}
		env := platform.EnvVirtualized
		return analysis.ApplyThresholds(results, analysis.DefaultThresholds(env), env, platform.ContainerContext{})
	}
}

func invertUsedPct(r runner.Result) {
	switch d := r.Data.(type) {
	case *models.MemoryInfo:
		if d != nil {
			d.UsedPct = 100 - d.UsedPct
		}
	case *models.FDInfo:
		if d != nil {
			d.UsedPct = 100 - d.UsedPct
		}
	case *models.DiskInfo:
		if d != nil {
			for i := range d.Filesystems {
				d.Filesystems[i].UsedPct = 100 - d.Filesystems[i].UsedPct
			}
		}
	}
}

func withMonoReplay(fn func(testing.TB, *bundleTree) []models.Insight, body func()) {
	prev := monoReplay
	monoReplay = fn
	defer func() { monoReplay = prev }()
	body()
}

// TestMonoRedProof: the oracles are watched failing. Green control first (the replacement
// pipeline with no defect passes for the three knobs), then the planted wrong-direction
// comparison must be caught by BOTH the pair oracle and the boundary oracle, per knob.
func TestMonoRedProof(t *testing.T) { runMonoRedProof(t) }

func runMonoRedProof(t *testing.T) {
	want := map[string]bool{"mem-used-pct": true, "fd-used-pct": true, "disk-used-pct": true}
	for _, k := range monoKnobs() {
		if !want[k.name] {
			continue
		}
		t.Run(k.name, func(t *testing.T) {
			withMonoReplay(invertedPipeline(nil), func() {
				if v := monoPairViolations(t, k, monoLadder); len(v) != 0 {
					t.Fatalf("green control (no defect) failed the pair oracle: %v", v)
				}
				if v := monoBoundaryViolations(t, k); len(v) != 0 {
					t.Fatalf("green control (no defect) failed the boundary oracle: %v", v)
				}
			})
			withMonoReplay(invertedPipeline(invertUsedPct), func() {
				if v := monoPairViolations(t, k, monoLadder); len(v) == 0 {
					t.Errorf("planted wrong-direction comparison NOT caught by the pair oracle")
				}
				if v := monoBoundaryViolations(t, k); len(v) == 0 {
					t.Errorf("planted wrong-direction comparison NOT caught by the boundary oracle")
				}
				// the fuzz body catches it too, on a seed that spans the ladder
				seed := []byte{0, 0, 0, 0xff, 0xff}
				for i, c := range monoKnobs() {
					if c.name == k.name {
						seed[0] = byte(i)
					}
				}
				if v := monoFuzzOnce(t, seed); len(v) == 0 {
					t.Errorf("planted wrong-direction comparison NOT caught by the fuzz body")
				}
			})
		})
	}
}
