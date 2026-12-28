package collectors

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"sync/atomic"
	"time"

	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// Collector matches runner.Collector exactly.
type Collector interface {
	Name() string
	Timeout() time.Duration
	Collect(ctx context.Context) (any, error)
}

// truncateRunes caps s at max runes (not bytes), appending an ellipsis when it
// truncates. Slicing a string by byte (s[:n]) can cut a multi-byte UTF-8 rune in
// half and emit invalid UTF-8 in a verdict/report line; converting to runes
// first never does. Returns s unchanged when it already fits.
func truncateRunes(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "…"
}

// localeSafeCmd is platform.RunHardened (PATH-trust resolved, ExecHook
// observed, C locale forced, force-kill on context cancel) under this
// package's established name. Use it for any external command whose OUTPUT is
// parsed when you need the raw *exec.Cmd (e.g. .Output() into []byte) rather
// than runCmd's string return. It keeps every parsed command locale-safe and
// PATH-hijack-safe by construction; the guard in exec_locale_test.go enforces
// that collectors reach exec only through this / runCmd / runCmdTimeout.
func localeSafeCmd(ctx context.Context, name string, args ...string) (*exec.Cmd, error) {
	return platform.RunHardened(ctx, name, args...)
}

// activeSource is the system-input backend every collector reads through:
// external commands via the runCmd family here, file/sysfs reads via the
// fsaccess.go helpers. The default reads the live system with locale-safe exec.
// `dsd capture --raw` swaps in a source.Recorder; `dsd replay` swaps in a
// source.Replay. See docs/adr/0003-raw-input-capture-replay.md.
//
// It is accessed atomically because some collectors legitimately abandon a
// goroutine that is still reading through the source: nfsCheckMount runs statFs
// in a goroutine it CANNOT join (a stale NFS statfs blocks forever in D-state),
// so on the 2s-timeout path the goroutine outlives the call and keeps reading
// the source. In production the source never changes, but tests (and capture/
// replay startup) swap it via SetSource — an atomic load/swap keeps that
// abandoned read from data-racing the swap. Read through curSource().
var activeSource atomic.Pointer[source.Source]

func init() {
	s := source.Source(source.Watch{Inner: source.Live{Exec: localeSafeExec}})
	activeSource.Store(&s)
}

// curSource returns the current input backend with an atomic load.
func curSource() source.Source { return *activeSource.Load() }

// sourceIsReplaying reports whether the active source is a source.Replay —
// i.e. Cached()/Run() never touch the live system, they only ever serve
// bytes already in the bundle (source.Source's doc comment: "Replay ...
// NEVER invokes produce"). Network-gated collectors (NFS/DNS/connectivity/
// SteamOS reachability probes) must check this BEFORE applying
// platform.NetworkAllowed()'s off-by-default policy: that policy governs
// whether THIS PROCESS makes a live network call, and replay never does
// regardless, so gating the call site itself (rather than letting Cached's
// own produce-vs-replay branching decide) would incorrectly turn a captured
// "unreachable"/"resolves fine" result into a fabricated "skipped" one on
// replay — the exact cross-env replay-fidelity bug TRIAGE §H exists to
// prevent (see replay_optin_linux_test.go). Only Live/Recorder sources are
// subject to the network gate; Replay always proceeds into Cached().
func sourceIsReplaying() bool {
	_, ok := source.Unwrap(curSource()).(*source.Replay)
	return ok
}

// SampleGapOverride, when positive, replaces the wait between the two samples
// of every rate collector (CPU, I/O, swap). It is a test/fuzz knob, like
// DiskIOSampleGap: production leaves it zero and keeps the real intervals.
// Set it once before collectors run; it is not synchronised.
var SampleGapOverride time.Duration

// sampleGap returns the effective inter-sample wait for a nominal d.
func sampleGap(d time.Duration) time.Duration {
	if SampleGapOverride > 0 {
		return SampleGapOverride
	}
	return d
}

// sampleGapWait pauses d between the two samples of a rate collector, honouring
// ctx cancellation. On a replay source both samples serve the same recorded
// bytes, so the delta is 0 whatever the wait: skip it so replay stays a prompt,
// wall-clock-independent function of the bundle.
func sampleGapWait(ctx context.Context, d time.Duration) error {
	d = sampleGap(d)
	if sourceIsReplaying() {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// SetSource swaps the active input backend and returns the previous one so the
// caller can restore it (defer collectors.SetSource(prev)).
//
// The active source is always wrapped in a source.Watch, so every failed read
// or exec is recorded on the collector run that made it (source.Begin, see
// runner.runOne); the caller passes and gets back the unwrapped source.
func SetSource(s source.Source) source.Source {
	w := source.Source(source.Watch{Inner: source.Unwrap(s)})
	prev := activeSource.Swap(&w)
	if prev == nil {
		return nil
	}
	return source.Unwrap(*prev)
}

// ActiveSource returns the current input backend. `dsd capture --raw` wraps it in
// a source.Recorder so the recorder tees the live, locale-safe exec/read path
// rather than a bare source.Live that would lose LC_ALL=C.
func ActiveSource() source.Source { return source.Unwrap(curSource()) }

// localeSafeExec is the live exec backend: LC_ALL=C, the same force-kill-after-
// cancel semantics runCmd always had, and stdout+stderr+exit captured into a
// source.Result. A non-zero exit is reported via ExitCode with a nil error; only
// a genuine spawn failure (tool absent, ctx cancelled) returns a non-nil error.
// This is the production exec path for every collector (runCmd/runCmdOutput/
// runCmdCombined all route here via curSource().Run) — hardened via
// platform.RunHardened (trusted-dir resolution, since dsd routinely runs as
// root; forced C locale; force-kill on context cancel).
func localeSafeExec(ctx context.Context, name string, args ...string) (source.Result, error) {
	cmd, err := platform.RunHardened(ctx, name, args...)
	if err != nil {
		return source.Result{}, err
	}
	so, se := source.NewCapWriter(source.MaxCapturedOutput), source.NewCapWriter(source.MaxCapturedOutput)
	cmd.Stdout, cmd.Stderr = so, se
	// cmd.Run() calls Wait() internally on every path, so the child is always
	// reaped — no zombie can leak (see BUG-021).
	err = cmd.Run()
	res := source.Result{Stdout: so.Bytes(), Stderr: se.Bytes()}
	if err != nil {
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			res.ExitCode = ee.ExitCode()
			return res, nil
		}
		return res, err
	}
	return res, nil
}

// cmdError reports a non-zero exit from runCmd, preserving the long-standing
// contract that any non-zero status comes back as an error (callers only ever
// check err != nil, never the exit code on this path).
type cmdError struct {
	name string
	code int
}

func (e *cmdError) Error() string { return fmt.Sprintf("%s exited %d", e.name, e.code) }

// runCmd runs name through the active source and returns stdout, treating a
// non-zero exit as an error (use runCmdOutput when the exit code itself carries
// findings). The process is killed, not just abandoned, when ctx is cancelled.
func runCmd(ctx context.Context, name string, args ...string) (string, error) {
	res, err := curSource().Run(ctx, name, args...)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", &cmdError{name: name, code: res.ExitCode}
	}
	return string(res.Stdout), nil
}

// runCmdOutput is runCmd that KEEPS stdout even when the command exits non-zero.
// Some tools signal FINDINGS via a non-zero exit while writing them to stdout —
// `rpm --verify` (exit 1 = discrepancies/tampering), `dnf check` (exit non-zero =
// broken deps). Use this when a tool reports problems through its exit code and
// parse the returned stdout regardless of err.
func runCmdOutput(ctx context.Context, name string, args ...string) (string, error) {
	res, err := curSource().Run(ctx, name, args...)
	if err != nil {
		return string(res.Stdout), err
	}
	if res.ExitCode != 0 {
		return string(res.Stdout), &cmdError{name: name, code: res.ExitCode}
	}
	return string(res.Stdout), nil
}

// runCmdCombined runs name with args via the source, returning stdout+stderr
// combined (like exec.Cmd.CombinedOutput) — for tools that emit findings on stderr
// (e.g. resolvectl SERVFAIL/timeout messages). Routed through Source so the output
// is captured and replayed rather than re-run live. Like runCmdOutput, it returns
// the output even on a non-zero exit.
//
//nolint:unused // generic Source helper; used by linux collectors (dns_resolver, bind) that need stderr diagnostics
func runCmdCombined(ctx context.Context, name string, args ...string) (string, error) {
	res, err := curSource().Run(ctx, name, args...)
	combined := string(res.Stdout) + string(res.Stderr)
	if err != nil {
		return combined, err
	}
	if res.ExitCode != 0 {
		return combined, &cmdError{name: name, code: res.ExitCode}
	}
	return combined, nil
}
