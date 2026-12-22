//go:build linux

package cmd

// DDSCALE-1 item 3 — the scale-ladder oracle.
//
// Each collector the health registry builds is run through source.Replay over
// scaleTree(base, n) for n = 1, 2, 4, ... scaleMaxRung. Per rung it records CPU
// time (getrusage user+system, process-wide), heap allocations (runtime.MemStats
// Mallocs and TotalAlloc deltas) and the wall time, then fits the growth
// exponent between consecutive rungs, e = log2(cost(2n) / cost(n)).
//
// A collector FAILS when
//   - the exponent of one metric is above scaleMaxExp (1.3) for at least
//     scaleMinStreak (3) consecutive rung pairs whose smaller cost is above that
//     metric's floor (so constant overhead and timer noise never count), or
//   - it responds to scale at all (cost(max) > 2*cost(1)) and its marginal
//     allocated bytes or mallocs per extra copy at the top rung exceed
//     scaleMaxPerRecord (1.6) times those at the n=4 rung ("allocations per
//     record grow").
//
// Thresholds are deliberately generous; the table is printed with -v and is
// written to $DDSCALE_TABLE when set.
//
// WHAT THIS DOES NOT VERIFY: it measures replay of one golden recording scaled
// up in the dimensions scaleTree knows, with uniform records. It cannot see
// cost that is paid only against a live system (a real /proc walk, a real
// exec, a real log file), super-linear behaviour that needs record variety
// (e.g. one very long line, deep nesting), growth hidden under the constant
// part of the cost, or a dimension with no records in the recording (packages,
// containers). The exponent is a fit between two points, not a proof of a
// complexity class. CPU time is process-wide and noisy, so it is only judged
// above a floor; allocation counts are the stable signal.

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/keyorixhq/dashdiag/internal/collectors"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/source"
)

const (
	scaleMaxRung     = 64
	scaleMaxExp      = 1.3
	scaleMinStreak   = 3
	scaleMaxPerRec   = 1.6
	scaleCPUFloor    = 4 * time.Millisecond
	scaleMallocFloor = 2000
	scaleBytesFloor  = 256 << 10
	scaleRunTimeout  = 30 * time.Second
)

func scaleRungs() []int {
	var r []int
	for n := 1; n <= scaleMaxRung; n *= 2 {
		r = append(r, n)
	}
	return r
}

type ladderCell struct {
	N       int
	CPU     time.Duration
	Mallocs uint64
	Bytes   uint64
	Wall    time.Duration
	Gaps    int    // recording gaps the replay source counted
	Err     string // collector error, if any
}

func cpuNow() time.Duration {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// ladderCollector is what the oracle needs of a collector.
type ladderCollector interface {
	Name() string
	Collect(ctx context.Context) (any, error)
}

// measureCell runs one collector once over bundle b and meters it.
func measureCell(c ladderCollector, b *source.Bundle, n int) ladderCell {
	rp := source.NewReplay(b)
	prev := collectors.SetSource(rp)
	defer collectors.SetSource(prev)
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	c0, w0 := cpuNow(), time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), scaleRunTimeout)
	_, err := c.Collect(ctx)
	cancel()
	cell := ladderCell{N: n, CPU: cpuNow() - c0, Wall: time.Since(w0), Gaps: rp.Gaps()}
	if err != nil {
		cell.Err = err.Error()
	}
	runtime.ReadMemStats(&m1)
	cell.Mallocs, cell.Bytes = m1.Mallocs-m0.Mallocs, m1.TotalAlloc-m0.TotalAlloc
	return cell
}

// ladderVerdict is the oracle decision for one collector's measured cells.
type ladderVerdict struct {
	Name       string
	Cells      []ladderCell
	ExpCPU     []float64
	ExpMallocs []float64
	ExpBytes   []float64
	Violations []string
}

func exps(cells []ladderCell, get func(ladderCell) float64, floor float64) (e []float64, streak int) {
	cur := 0
	for i := 0; i+1 < len(cells); i++ {
		a, b := get(cells[i]), get(cells[i+1])
		if a <= 0 || b <= 0 {
			e = append(e, math.NaN())
			cur = 0
			continue
		}
		x := math.Log2(b/a) / math.Log2(float64(cells[i+1].N)/float64(cells[i].N))
		e = append(e, x)
		if x > scaleMaxExp && a >= floor {
			cur++
			if cur > streak {
				streak = cur
			}
		} else {
			cur = 0
		}
	}
	return e, streak
}

func ladderJudge(name string, cells []ladderCell) ladderVerdict {
	v := ladderVerdict{Name: name, Cells: cells}
	var s int
	metrics := []struct {
		label string
		get   func(ladderCell) float64
		floor float64
		out   *[]float64
	}{
		{"cpu", func(c ladderCell) float64 { return float64(c.CPU) }, float64(scaleCPUFloor), &v.ExpCPU},
		{"mallocs", func(c ladderCell) float64 { return float64(c.Mallocs) }, scaleMallocFloor, &v.ExpMallocs},
		{"bytes", func(c ladderCell) float64 { return float64(c.Bytes) }, scaleBytesFloor, &v.ExpBytes},
	}
	for _, m := range metrics {
		*m.out, s = exps(cells, m.get, m.floor)
		if s >= scaleMinStreak {
			v.Violations = append(v.Violations, fmt.Sprintf("%s grows with exponent > %.1f over %d consecutive rungs (%s)", m.label, scaleMaxExp, s, fmtExps(*m.out)))
		}
	}
	// allocations per record: marginal cost per extra copy, n=4 vs the top rung.
	first, top := cells[0], cells[len(cells)-1]
	var at4 *ladderCell
	for i := range cells {
		if cells[i].N == 4 {
			at4 = &cells[i]
		}
	}
	if at4 != nil && top.N > 4 {
		for _, m := range []struct {
			label string
			get   func(ladderCell) float64
			floor float64
		}{{"mallocs", metrics[1].get, scaleMallocFloor}, {"bytes", metrics[2].get, scaleBytesFloor}} {
			if m.get(top) <= 2*m.get(first) || m.get(top) < 4*m.floor {
				continue // does not respond to scale (or too small to judge)
			}
			p4 := (m.get(*at4) - m.get(first)) / 3
			pt := (m.get(top) - m.get(first)) / float64(top.N-1)
			if p4 > 0 && pt > scaleMaxPerRec*p4 {
				v.Violations = append(v.Violations, fmt.Sprintf("%s per record grows: %.0f at n=4 -> %.0f at n=%d (x%.2f)", m.label, p4, pt, top.N, pt/p4))
			}
		}
	}
	return v
}

func fmtExps(e []float64) string {
	var p []string
	for _, x := range e {
		if math.IsNaN(x) {
			p = append(p, "-")
		} else {
			p = append(p, fmt.Sprintf("%.2f", x))
		}
	}
	return strings.Join(p, " ")
}

// runLadder measures mk() across the ladder; trees are scaled once per rung and
// shared by all collectors through bundles.
func runLadder(name string, mk func() ladderCollector, bundles map[int]*source.Bundle, rungs []int) ladderVerdict {
	cells := make([]ladderCell, 0, len(rungs))
	for _, n := range rungs {
		best := measureCell(mk(), bundles[n], n)
		if best.Wall < 2*time.Second { // second run: keep the lower CPU, damps noise on cheap cells
			if c2 := measureCell(mk(), bundles[n], n); c2.CPU < best.CPU {
				best.CPU = c2.CPU
			}
		}
		cells = append(cells, best)
	}
	return ladderJudge(name, cells)
}

// ---- fixtures and registry -------------------------------------------------

func scaleBaseTree(t testing.TB) map[string][]byte {
	t.Helper()
	b, err := source.LoadTarball(dd2MutationFixture())
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	dir := t.TempDir()
	if err := b.Save(dir); err != nil {
		t.Fatalf("save: %v", err)
	}
	tree, err := readTree(dir)
	if err != nil {
		t.Fatalf("readTree: %v", err)
	}
	return tree
}

func scaleBundles(t testing.TB, base map[string][]byte, rungs []int) map[int]*source.Bundle {
	t.Helper()
	out := map[int]*source.Bundle{}
	for _, n := range rungs {
		dir := t.TempDir()
		if err := writeTree(dir, scaleTree(base, n)); err != nil {
			t.Fatal(err)
		}
		b, err := source.Load(dir)
		if err != nil {
			t.Fatalf("load rung %d: %v", n, err)
		}
		out[n] = b
	}
	return out
}

// scaleEnv puts the process in the same replay posture as replayBundle (identity
// and platform of the recorded host) and returns the registry factory plus a
// restore func. Identity is taken from the rung-1 bundle.
func scaleEnv(b *source.Bundle) (reg func() map[string]collectors.Collector, names []string, restore func()) {
	rp := source.NewReplay(b)
	prev := collectors.SetSource(rp)
	r1 := platform.SetIdentity(b.Manifest.Host, b.Manifest.OS)
	r2 := platform.SetReplayPlatform(b.Manifest.DistroID, b.Manifest.InitSystem, b.Manifest.GOOS)
	ctr, profile := collectors.ContainerContextViaSource(), collectors.ProfileViaSource()
	build := func() map[string]collectors.Collector {
		cols, _ := buildHealthRegistry(ctr, profile, healthRunOpts{Terse: true, IncludePackages: true})
		m := map[string]collectors.Collector{}
		for _, c := range cols {
			m[c.Name()] = c
		}
		return m
	}
	for n := range build() {
		names = append(names, n)
	}
	sort.Strings(names)
	return build, names, func() { r2(); r1(); collectors.SetSource(prev) }
}

func ladderTable(vs []ladderVerdict) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%-22s %-8s", "collector", "metric")
	for n := 1; n <= scaleMaxRung; n *= 2 {
		fmt.Fprintf(&sb, " %10s", fmt.Sprintf("n=%d", n))
	}
	sb.WriteString("   exponents (n->2n)\n")
	for _, v := range vs {
		row := func(label string, get func(ladderCell) string, e []float64) {
			fmt.Fprintf(&sb, "%-22s %-8s", v.Name, label)
			for _, c := range v.Cells {
				fmt.Fprintf(&sb, " %10s", get(c))
			}
			fmt.Fprintf(&sb, "   %s\n", fmtExps(e))
		}
		row("cpu_us", func(c ladderCell) string { return fmt.Sprint(c.CPU.Microseconds()) }, v.ExpCPU)
		row("mallocs", func(c ladderCell) string { return fmt.Sprint(c.Mallocs) }, v.ExpMallocs)
		row("bytes", func(c ladderCell) string { return fmt.Sprint(c.Bytes) }, v.ExpBytes)
		if top := v.Cells[len(v.Cells)-1]; top.Gaps > 0 || top.Err != "" {
			e := top.Err
			if len(e) > 90 {
				e = e[:90]
			}
			fmt.Fprintf(&sb, "  note %s: gaps=%d err=%q (input shape may not be exercised)\n", v.Name, top.Gaps, e)
		}
		for _, x := range v.Violations {
			fmt.Fprintf(&sb, "  VIOLATION %s: %s\n", v.Name, x)
		}
	}
	return sb.String()
}

// TestScaleLadder is the green run: every real collector, whole ladder.
func TestScaleLadder(t *testing.T) {
	if testing.Short() {
		t.Skip("scale ladder: long")
	}
	base := scaleBaseTree(t)
	rungs := scaleRungs()
	bundles := scaleBundles(t, base, rungs)
	build, names, restore := scaleEnv(bundles[1])
	defer restore()

	all := make([]ladderVerdict, 0, len(names))
	for _, name := range names {
		name := name
		v := runLadder(name, func() ladderCollector { return build()[name] }, bundles, rungs)
		all = append(all, v)
		for _, x := range v.Violations {
			t.Errorf("%s: %s", name, x)
		}
	}
	table := ladderTable(all)
	t.Log("\n" + table)
	if p := os.Getenv("DDSCALE_TABLE"); p != "" {
		_ = os.MkdirAll(filepath.Dir(p), 0o750)
		_ = os.WriteFile(p, []byte(table), 0o600)
	}
}
