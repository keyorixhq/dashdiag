//go:build linux

package cmd

// DDSCALE-1 item 4 — the deadline oracle.
//
// A Replay-like source (stallSource) whose Run blocks for one chosen command:
//
//	hung  never returns (until the test releases it), and ignores its context —
//	      the stand-in for a tool stuck in an uninterruptible wait;
//	slow  sleeps scaleSlowFor, ignoring its context, then answers normally —
//	      a tool that returns after the deadline.
//
// The registry's collectors run with a short per-collector timeout through the
// runner under test. The oracle asserts, for the collector(s) that use the
// stalled command:
//   - the whole run finished within timeout + runner grace + margin
//     (bounded by the longest timeout, not by the stall),
//   - that collector's Result carries an error wrapping context.DeadlineExceeded
//     and no Data (never a healthy result),
//   - analysis turns that Result, alone, into at least one Unverified insight,
//
// and for every OTHER collector: the result equals the baseline replay result.
//
// The runner under test is a parameter so the red proof can feed a runner with
// the timeout removed (see scale_redproof_linux_test.go).
//
// WHAT THIS DOES NOT VERIFY: no real process hangs and no real filesystem or
// mount blocks (see docs/fuzzing/hung-mount-runbook.md for that). The stall is
// injected at the source.Run seam only, so a collector that blocks in a direct
// os/syscall call that bypasses the source is not exercised. Collectors are
// wrapped with a shorter Timeout() than production, so the production timeout
// values themselves are not checked here. The wrapper is not a *source.Replay,
// so collectors that branch on that type take their non-replay path in both the
// baseline and the stalled run; only the difference between the two is judged. "Other collectors unchanged" is judged
// on the collectors whose three baseline runs agree with each other (a collector
// that keeps state between calls, such as a counter delta, is left out).

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/keyorixhq/dashdiag/internal/analysis"
	"github.com/keyorixhq/dashdiag/internal/collectors"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/runner"
	"github.com/keyorixhq/dashdiag/internal/source"
)

const (
	scaleDeadline     = 400 * time.Millisecond
	scaleRunnerGrace  = 500 * time.Millisecond // runner.collectGrace (unexported)
	scaleDeadlineSlop = 1200 * time.Millisecond
	scaleSlowFor      = 3 * time.Second
)

type stallMode int

const (
	stallHung stallMode = iota
	stallSlow
)

// stallSource serves everything from Replay except Run of one command name.
type stallSource struct {
	*source.Replay
	cmd     string
	mode    stallMode
	release chan struct{}

	mu   sync.Mutex
	seen map[string]bool // command names run through this source
	hit  int
}

func (s *stallSource) Run(ctx context.Context, name string, args ...string) (source.Result, error) {
	s.mu.Lock()
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	s.seen[name] = true
	stall := name == s.cmd
	if stall {
		s.hit++
	}
	s.mu.Unlock()
	if stall {
		switch s.mode {
		case stallHung:
			<-s.release // ignores ctx on purpose
		case stallSlow:
			select {
			case <-time.After(scaleSlowFor): // ignores ctx on purpose
			case <-s.release:
			}
		}
	}
	return s.Replay.Run(ctx, name, args...)
}

// shortTimeout shortens a collector's deadline; everything else is delegated.
type shortTimeout struct{ collectors.Collector }

func (shortTimeout) Timeout() time.Duration { return scaleDeadline }

// runFn is the runner under test.
type runFn func(ctx context.Context, cols []runner.Collector) <-chan runner.Result

func scaleCollect(run runFn, cols []runner.Collector) (map[string]runner.Result, time.Duration) {
	start := time.Now()
	out := map[string]runner.Result{}
	for r := range run(context.Background(), cols) {
		out[r.Name] = r
	}
	return out, time.Since(start)
}

func resultKey(r runner.Result) string {
	b, err := json.Marshal(r.Data)
	if err != nil {
		return "unmarshalable"
	}
	e := ""
	if r.Err != nil {
		e = r.Err.Error()
	}
	return string(b) + "|" + e
}

func unverifiedCount(res map[string]runner.Result) int {
	rs := make([]runner.Result, 0, len(res))
	for _, r := range res {
		rs = append(rs, r)
	}
	ins := analysis.ApplyThresholds(rs, analysis.DefaultThresholds(platform.EnvUnknown), platform.EnvUnknown, platform.ContainerContext{})
	n := 0
	for _, i := range ins {
		if i.Unverified {
			n++
		}
	}
	return n
}

// deadlineHarness holds the replay environment of the rung-1 bundle.
type deadlineHarness struct {
	b       *source.Bundle
	build   func() map[string]collectors.Collector
	names   []string
	restore func()
}

func newDeadlineHarness(t testing.TB) *deadlineHarness {
	b, err := source.LoadTarball(dd2MutationFixture())
	if err != nil {
		t.Fatal(err)
	}
	build, names, restore := scaleEnv(b)
	return &deadlineHarness{b: b, build: build, names: names, restore: restore}
}

func (h *deadlineHarness) cols() []runner.Collector {
	m := h.build()
	out := make([]runner.Collector, 0, len(h.names))
	for _, n := range h.names {
		out = append(out, shortTimeout{m[n]})
	}
	return out
}

// victims maps each command name to the collectors that ran it (each collector
// run alone, serially, so attribution is exact).
func (h *deadlineHarness) victims() map[string][]string {
	byCmd := map[string][]string{}
	for _, n := range h.names {
		tr := &stallSource{Replay: source.NewReplay(h.b), cmd: "\x00none"}
		prev := collectors.SetSource(tr)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = h.build()[n].Collect(ctx)
		cancel()
		collectors.SetSource(prev)
		for c := range tr.seen {
			byCmd[c] = append(byCmd[c], n)
		}
	}
	return byCmd
}

// checkDeadline runs the oracle for one (command, mode) with run as the runner.
// It returns the violations found (empty = the runner honoured its deadline).
func (h *deadlineHarness) checkDeadline(run runFn, cmd string, owners []string, mode stallMode) []string {
	var bad []string
	// Baselines go through the same wrapper type (no stall): collectors that branch
	// on the source being a *source.Replay then see the same posture in both runs.
	collectors.SetSource(&stallSource{Replay: source.NewReplay(h.b), cmd: "\x00none"})
	base1, _ := scaleCollect(run, h.cols())
	base2, _ := scaleCollect(run, h.cols())
	base3, _ := scaleCollect(run, h.cols())

	ss := &stallSource{Replay: source.NewReplay(h.b), cmd: cmd, mode: mode, release: make(chan struct{})}
	prev := collectors.SetSource(ss)
	res, wall := scaleCollect(run, h.cols())
	close(ss.release) // let abandoned goroutines finish
	collectors.SetSource(prev)

	if limit := scaleDeadline + scaleRunnerGrace + scaleDeadlineSlop; wall > limit {
		bad = append(bad, "run took "+wall.String()+", over timeout+grace+margin "+limit.String())
	}
	if len(res) != len(h.names) {
		bad = append(bad, "missing results")
	}
	isOwner := map[string]bool{}
	for _, o := range owners {
		isOwner[o] = true
	}
	for _, n := range h.names {
		r, ok := res[n]
		if !ok {
			continue
		}
		if isOwner[n] {
			if r.Err == nil || !errors.Is(r.Err, context.DeadlineExceeded) || r.Data != nil {
				bad = append(bad, n+": stalled collector not reported as timed out (err="+errStr(r.Err)+")")
			}
			continue
		}
		if resultKey(base1[n]) == resultKey(base2[n]) && resultKey(base2[n]) == resultKey(base3[n]) && resultKey(r) != resultKey(base1[n]) {
			bad = append(bad, n+": result changed because another collector stalled")
		}
	}
	for _, o := range owners {
		if r, ok := res[o]; ok && unverifiedCount(map[string]runner.Result{o: r}) == 0 {
			bad = append(bad, o+": timed-out collector alone yields no unverified insight")
		}
	}
	sort.Strings(bad)
	return bad
}

func errStr(err error) string {
	if err == nil {
		return "nil"
	}
	return err.Error()
}

// pickVictims returns up to max commands that exactly one collector runs.
func pickVictims(byCmd map[string][]string, max int) (cmds []string) {
	for c, own := range byCmd {
		if len(own) == 1 && c != "\x00none" {
			cmds = append(cmds, c)
		}
	}
	sort.Strings(cmds)
	if len(cmds) > max {
		cmds = cmds[:max]
	}
	return cmds
}

func TestScaleDeadline(t *testing.T) {
	h := newDeadlineHarness(t)
	defer h.restore()
	byCmd := h.victims()
	cmds := pickVictims(byCmd, 3)
	if len(cmds) == 0 {
		t.Fatalf("no command is used by exactly one collector; cannot attribute a stall (%v)", byCmd)
	}
	for _, cmd := range cmds {
		for _, mode := range []stallMode{stallHung, stallSlow} {
			bad := h.checkDeadline(runner.RunAll, cmd, byCmd[cmd], mode)
			for _, b := range bad {
				t.Errorf("stall %q mode=%d owners=%v: %s", cmd, mode, byCmd[cmd], b)
			}
		}
	}
	t.Logf("stalled commands: %v", cmds)
}

// TestScaleDeadlineSerialReplayPath covers the serial (GapCount) runner path.
func TestScaleDeadlineSerialReplayPath(t *testing.T) {
	h := newDeadlineHarness(t)
	defer h.restore()
	byCmd := h.victims()
	cmds := pickVictims(byCmd, 1)
	if len(cmds) == 0 {
		t.Skip("no attributable command")
	}
	rp := source.NewReplay(h.b)
	runner.GapCount = rp.Gaps
	defer func() { runner.GapCount = nil }()
	for _, b := range h.checkDeadline(runner.RunAll, cmds[0], byCmd[cmds[0]], stallHung) {
		t.Errorf("serial path, stall %q: %s", cmds[0], b)
	}
}
