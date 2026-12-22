# Unverified-honesty oracle (DDAUDIT-2)

A check that could not run must never read as OK or clean. This oracle injects
failures at the source layer, runs every collector with every failure that can apply
to each input it reads, and asserts that no output surface presents the unreadable
check as healthy.

Files: `cmd/ddaudit_*_linux_test.go` (test and research code only; no production code
is changed).

## The matrix

- **Collectors**: every collector `dsd replay` builds over a recorded bundle
  (31 over the non-root fixture).
- **Inputs**: what each collector actually reads, learned by replaying it once
  unfaulted and recording its reads (file, cached command output, command, stat,
  statfs, link, glob, directory), attributed to the collector by the runner's call
  boundary. Paths that differ only in digits (per-pid, per-device) are one class.
  171 classes over the non-root fixture.
- **Modes**: permission denied, not found, I/O error, error part-way through a read,
  timeout, empty, first half only, garbage bytes, tool not installed. A mode is
  injected only where it can physically happen to that kind of input (a stat has no
  half-written content).
- **Injection**: modes a bundle can express are written into a copy of the recorded
  bundle and replayed by the real `source.Replay`, so every replay-specific branch in
  the collectors behaves exactly as under `dsd replay`. Timeouts, an error part-way
  through a read and a failing glob cannot be recorded, so those go through a
  wrapper source (`faultSource`) over the same replay; they run only for collectors
  whose wrapped baseline equals the plain one.
- **Cells**: 1232 over the non-root fixture, about 490 of which change the
  collector's result (a read nobody depends on changes nothing and is not asserted).

## What is asserted

Per faulted run, rendered through every surface (text, JSON, YAML, Markdown, HTML,
share text, Prometheus, Nagios) with the exit code:

1. **Surfaces agree** (all modes). The render-parity extractors
   (`cmd/render_parity_test.go`) parse each surface back into facts; JSON and YAML must
   carry the same checks, coverage and verdict.
2. **Baseline diff** (honesty modes). A transition into or out of Unverified is never
   reported as an improvement, in either direction.
3. **Honesty** (deny, I/O error, part-way, timeout, garbage). The check is reported
   not-checked in coverage, and no surface carries an all-clear sentence once the
   verdict is floored.
4. **Reason** (same modes). The coverage reason fits the mode: timeout for a timeout;
   unreadable, collector error or parse for the read failures; parse or collector
   error for garbage; needs-root only for permission-denied, and only when not root.
   Reasons the unfaulted run already had are ignored.
5. **Floor** (same modes). The verdict and exit code are at least WARN unless the only
   cause is needs-root, which by the documented rule does not floor.

### Why this is sound

The oracle asserts only in the direction that cannot misfire. Not-found, an absent
tool, an empty or a shortened read can be a normal host state for an optional input,
so those modes get only the agreement assertions (1) and (2). The honesty modes
describe an input that exists but could not be read or measured, where reporting the
check as checked is never right. Assertions 3 to 5 are made only when the fault
changed the collector's result, so an input the collector does not depend on cannot
fail it. The exit-code contract is not touched: the oracle reads it, it does not
define it.

## Exclusion table

`ddaudit_exclusions_linux_test.go` lists the cells that fail today, by a hash of the
cell, under a neutral class name (`class-a`, `class-b`, ...). The table is checked both
ways:

- a failing cell that is not listed fails the test;
- a listed cell that no longer fails fails the test, so an entry is removed in the
  change that fixes it.

An entry also carries a scope (`any`, `root`, `nonroot`) for cells whose outcome
depends on the identity. What each class stands for is kept outside this repository.

## Controls and proofs

- `TestDDAuditControlDishonestCollector`: a collector result equal to the unfaulted
  run (the failure hidden), and one whose reason does not fit the mode, must be
  flagged.
- `TestDDAuditControlDishonestRenderer`: a nagios, text, markdown or prometheus
  renderer that reports a failed check as healthy must be flagged.
- `TestDDAuditExclusionTableChecksBothWays`: the table check fails for a missing, a
  stale and a wrongly classed entry.
- Non-vacuity floors in `ddaudit_linux_test.go`: collectors, input classes, cells,
  cells that changed a result, cells asserted, cells per mode, and checks per surface.
  Measured over the non-root fixture: 31, 171, 1232, 491, 322, at least 16 per mode.

## Running

Short mode (default, offline, deterministic, about 35 s with `GOMAXPROCS=2`):

    ~/.claude/scripts/gotest.sh ./cmd -run 'DDAudit' -v

or `GOMAXPROCS=2 go test ./cmd -run DDAudit -v`. It passes as root and as an unprivileged
user; cells whose outcome depends on the identity carry a scope in the table.

Long mode, for a rig (all fixtures in `fixtures/replay-fidelity`):

    DDAUDIT_LONG=1 GOMAXPROCS=2 go test ./cmd -run DDAuditUnverifiedHonesty -v -timeout 20m

The exclusion table is recorded over the first fixture (the non-root one), so there a
failing cell that is not listed fails the test. Cells found on the other fixtures are
logged, not failed, in the form `cell <hash> <class> fails (fixture <name>) and is not in
the exclusion table`; they are the long run's output to be triaged and added.
