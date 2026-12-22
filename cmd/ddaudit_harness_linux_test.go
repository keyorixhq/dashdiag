//go:build linux

package cmd

// Unverified-honesty oracle (DDAUDIT-2), part 2: replaying one collector over a
// golden bundle with a fault armed, and the baseline each faulted run is compared with.

import (
	"context"
	"encoding/json"
	"reflect"
	"regexp"
	"sort"
	"testing"
	"time"

	"github.com/keyorixhq/dashdiag/internal/analysis"
	"github.com/keyorixhq/dashdiag/internal/collectors"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/runner"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// ddDigits collapses per-pid / per-device paths into one input class.
var ddDigits = regexp.MustCompile(`[0-9]+`)

// ddRun is one collector replayed once, plus the analysis of its result.
type ddRun struct {
	res  runner.Result
	ins  []models.Insight
	fsrc *faultSource
}

// ddCollectorNames lists the collectors `dsd replay` would run over b, in order.
func ddCollectorNames(b *source.Bundle) []string {
	var names []string
	rp := source.NewReplay(b)
	ddWithSource(b, rp, rp.Gaps, func(cols []collectors.Collector, _ analysis.Thresholds, _ platform.ContainerContext, _ platform.CloudEnvironment) {
		for _, c := range cols {
			names = append(names, c.Name())
		}
	})
	return names
}

// ddWithSource installs src as the active source with the same identity and platform
// replayBundle uses, builds the registry exactly as replayBundle does, and calls fn.
func ddWithSource(b *source.Bundle, src source.Source, gaps func() int, fn func([]collectors.Collector, analysis.Thresholds, platform.ContainerContext, platform.CloudEnvironment)) {
	prev := collectors.SetSource(src)
	defer collectors.SetSource(prev)
	runner.GapCount = gaps
	defer func() { runner.GapCount = nil }()
	defer platform.SetIdentity(b.Manifest.Host, b.Manifest.OS)()
	defer platform.SetReplayPlatform(b.Manifest.DistroID, b.Manifest.InitSystem, b.Manifest.GOOS)()
	prevGap := collectors.SampleGapOverride
	collectors.SampleGapOverride = time.Millisecond
	defer func() { collectors.SampleGapOverride = prevGap }()

	ctrCtx := collectors.ContainerContextViaSource()
	cloudEnv := collectors.CloudEnvironmentViaSource()
	profile := collectors.ProfileViaSource()
	cols, _ := buildHealthRegistry(ctrCtx, profile, healthRunOpts{Terse: true, IncludePackages: true})
	thresh := analysis.DefaultThresholds(cloudEnv)
	if ctrCtx.InContainer {
		analysis.ApplyContainerThresholds(&thresh)
	}
	fn(cols, thresh, ctrCtx, cloudEnv)
}

// ddRunWith replays the collector called name alone over src and runs the real
// analysis over its result. ok is false when the registry has no such collector.
func ddRunWith(b *source.Bundle, src source.Source, gaps func() int, name string) (run ddRun, ok bool) {
	ddWithSource(b, src, gaps, func(cols []collectors.Collector, thresh analysis.Thresholds, ctrCtx platform.ContainerContext, cloudEnv platform.CloudEnvironment) {
		for _, c := range cols {
			if c.Name() != name {
				continue
			}
			for r := range runner.RunAll(context.Background(), []runner.Collector{c}) {
				run.res = r
			}
			run.ins = analysis.ApplyThresholds([]runner.Result{run.res}, thresh, cloudEnv, ctrCtx)
			ok = true
			return
		}
	})
	return run, ok
}

// ddReplayPlain is the collector replayed over b by the real Replay, no fault.
func ddReplayPlain(b *source.Bundle, name string) (ddRun, bool) {
	rp := source.NewReplay(b)
	return ddRunWith(b, rp, rp.Gaps, name)
}

// ddReplayWrapped is the collector replayed through faultSource over b. With a nil
// target it only records what the collector reads.
func ddReplayWrapped(b *source.Bundle, name string, target *inputID, mode faultMode) (ddRun, bool) {
	fsrc := newFaultSource(source.NewReplay(b), target, mode)
	run, ok := ddRunWith(b, fsrc, fsrc.gapCount, name)
	run.fsrc = fsrc
	return run, ok
}

// ddBaseline is one collector's unfaulted replays: what it read, and whether its
// result is stable enough to compare data with.
type ddBaseline struct {
	plain   ddRun     // real Replay
	wrapped ddRun     // through faultSource (also holds the read trace)
	inputs  []inputID // input classes read successfully, in first-read order
	stable  bool      // two unfaulted replays gave equal data and insights
	// faithful: the wrapped baseline equals the plain one, so a wrapper-only fault
	// can be compared with it.
	faithful bool
}

func ddInsightsKey(ins []models.Insight) string {
	sorted := append([]models.Insight(nil), ins...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Check != sorted[j].Check {
			return sorted[i].Check < sorted[j].Check
		}
		return sorted[i].Message < sorted[j].Message
	})
	b, _ := json.Marshal(sorted)
	return string(b)
}

func ddSame(a, b ddRun) bool {
	return (a.res.Err == nil) == (b.res.Err == nil) && a.res.NotRecorded == b.res.NotRecorded &&
		reflect.DeepEqual(a.res.Data, b.res.Data) && ddInsightsKey(a.ins) == ddInsightsKey(b.ins)
}

func ddMakeBaseline(b *source.Bundle, name string) (ddBaseline, bool) {
	p0, ok := ddReplayPlain(b, name)
	if !ok {
		return ddBaseline{}, false
	}
	p1, _ := ddReplayPlain(b, name)
	w0, _ := ddReplayWrapped(b, name, nil, 0)
	bl := ddBaseline{plain: p0, wrapped: w0, stable: ddSame(p0, p1), faithful: ddSame(p0, w0)}
	seen := map[inputID]bool{}
	for _, t := range w0.fsrc.trace {
		if !t.ok || t.seg < 0 {
			continue
		}
		cls := inputID{t.id.Kind, ddDigits.ReplaceAllString(t.id.Key, "#")}
		if !seen[cls] {
			seen[cls] = true
			bl.inputs = append(bl.inputs, t.id)
		}
	}
	return bl, true
}

// ddChanged says whether a faulted run reports anything different from the baseline
// it is compared with: an error that was not there, other data, or other insights.
// It is how "the injection removed data this check depends on" is decided without
// knowing the collector: a read nobody depends on changes nothing.
func ddChanged(bl ddBaseline, base, r ddRun) bool {
	if (r.res.Err != nil) != (base.res.Err != nil) || r.res.NotRecorded != base.res.NotRecorded {
		return true
	}
	if ddInsightsKey(r.ins) != ddInsightsKey(base.ins) {
		return true
	}
	return bl.stable && !reflect.DeepEqual(r.res.Data, base.res.Data)
}

// ddFixtureBundle loads the golden bundle the oracle runs over.
func ddFixtureBundle(t testing.TB, path string) *source.Bundle {
	t.Helper()
	return goldenTree(t, path).bundle(t)
}
