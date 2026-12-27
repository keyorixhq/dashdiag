# Verdict monotonicity oracles (DDMONO-1)

Making an input worse must never make the verdict better. This page documents the
replay-level oracles that check that, the severity order they use, and the knob table
(which recorded input drives which check, and which direction is "worse").

It complements, and does not replace:

- `internal/analysis` `VI1-MONO` (struct-level: one step per registered metric, no replay);
- the replay fuzzers in `cmd/` (neutral mutation, drop-one, count-delta, prefix) described in
  `docs/fuzz/`.

The new oracles work one level up: they re-render ONE numeric field of a recorded bundle in
the tool's own text format, replay it through the real pipeline (every collector over a
`source.Replay`, then the real analysis) and compare verdicts.

## Severity order

`OK (0) < INFO / unknown (1) < WARN (2) < CRIT (3)`

An unverified INFO ("could not look") is deliberately above a clean OK: a gap must never read
as a confident green. The verdict of a check family is the maximum over every insight whose
`Check` is the family name or starts with `family/`. The overall verdict is the maximum over
all insights.

## Files

| File (package `cmd`) | Role |
| --- | --- |
| `verdict_monotonic_helper_linux_test.go` | bundle tree (edit, add, remove recorded entries), severity ranks, replay helper |
| `verdict_monotonic_knobs_linux_test.go` | the knob table (this page, below) |
| `verdict_monotonic_oracles_linux_test.go` | pair, boundary and combination oracles |
| `verdict_monotonic_fuzz_linux_test.go` | `FuzzVerdictMonotonic` and the red proof |

`verdict_monotonic_reuse_linux_test.go` holds the scratch-directory reuse described next.

## Scratch directory reuse

A rendered bundle tree has about 450 files. Writing it into a fresh temporary directory
for every render and deleting it again was most of the cost of one fuzz input. During
`FuzzVerdictMonotonic` every render goes through one `matDir`: one directory for the whole
run, where each render rewrites only the files whose bytes differ from what the directory
holds and removes files the new tree no longer has. The bundle is then built by the
production loader, `source.Load`, which reads every blob eagerly, so the returned bundle
never aliases the directory and no state carries over between inputs.

Ordinary unit tests keep the fresh-directory-per-render path. Tests pin that both paths
load the same bundle for trees of different shape (`TestMatDirMatchesFreshLoad`), and that
the planted wrong-direction comparison is still caught by the pair, boundary and fuzz-body
oracles when every render goes through `matDir` (`TestMonoRedProofThroughMatDir`).

The directory is created with `TempDir`, so on a long run put `TMPDIR` on a memory-backed
filesystem (tmpfs): the remaining writes are small and frequent.
Measured under other load, with the same parallelism: about 35 executions
per second before the change and about 67 after (two runs each, 40 s).

Fixtures: the two golden VM bundles in `fixtures/replay-fidelity/` (`nonroot`), and the
synthetic seam bundle of the verdict-flip fuzzer for inputs the golden VMs never recorded
(pending security updates, SMART attributes, ECC counters).

## Knob table

Thresholds are read from the production constants or default struct at run time
(`analysis.DefaultThresholds`, `analysis.DefaultDiskWarnPct`, `analysis.CPUTempCritC`), so a
changed constant is noticed. A threshold that is a bare literal in production code is copied
once, named, and pinned by the boundary oracle.

| Knob | Family | Field (recorded input) | Worse = | Documented thresholds |
| --- | --- | --- | --- | --- |
| `mem-used-pct` | Memory | `/proc/meminfo` `MemAvailable` | lower available, higher used % | WARN >= `RAMWarnPct` (80), CRIT >= `RAMCritPct` (95) |
| `swap-used-pct` | Swap | `/proc/swaps` Used column | higher used % | CRIT >= `SwapCritPct` (60); WARN (`SwapWarnPct` 20) only with paging activity, so a static capture has no WARN band |
| `fd-used-pct` | FDLimits | `/proc/sys/fs/file-nr` open / max | higher | WARN >= `FDSystemWarnPct` (80), CRIT >= `FDSystemCritPct` (90) |
| `clock-offset-ms` | Clock | cached `clock/state` `offset_ms` | larger absolute offset | WARN >= `NTPOffsetWarnMs` (100), CRIT >= `NTPOffsetCritMs` (500) |
| `cpu-load-pct` | CPU Load | `/proc/loadavg` first field / host CPUs | higher | WARN >= 0.7 x 100, CRIT >= 0.9 x 100 (`CPULoad*Multiplier`) |
| `disk-used-pct` | Disk | `statfs` `bavail` of `/` | lower free space (higher used %) | WARN >= `DefaultDiskWarnPct` (80), CRIT >= `DefaultDiskCritPct` (90) |
| `cpu-temp-c` | CPU Thermal | `thermal_zone0/temp` | hotter | WARN >= 85 (bare literal), CRIT >= `CPUTempCritC` (95); readings above `TempCeilSilicon` are rejected as implausible |
| `failed-units` | Systemd | `systemctl list-units --state=failed` | more failed units | each non-benign failed unit is its own CRIT |
| `dnf-important-updates` | Packages | `dnf advisory list --security` | more Important advisories | any pending Important advisory is WARN |
| `dnf-critical-updates` | Packages | same | more Critical advisories | any Critical advisory is CRIT |
| `ecc-corrected-count` | Memory | EDAC `ce_count` | higher | WARN when the total corrected count is > 100 (bare literal, strict) |
| `smart-media-errors` | Disk | `smartctl -A` reallocated / pending sector raw value | higher | any non-zero is WARN |

Rendering caveats (each is also in the knob's `note`):

- the golden VM fixtures record `clock synced=false`, which is an independent CRIT; the clock
  knob forces `synced=true` so the offset thresholds are what is measured;
- the load ratio divides by `runtime.NumCPU()` of the replaying host; the load knob scales the
  recorded load by that count, and zeroes the instantaneous usage sample (which would
  otherwise override the load ratio);
- the golden fixtures record no thermal sensor and no `/run/systemd/system` stat; the thermal
  and failed-unit knobs add those entries as render prerequisites;
- `file-nr` is re-rendered with a finite max (the fixture records an unlimited max, which pins
  the ratio at 0).

## Oracles and what they do NOT verify

**A. Pair monotonicity** (`TestMonoPairMonotonicity`). For a ladder of scales `s` in
`[0, 1]` (`s = 0` is the fixture's own value, `s = 1` the knob's extreme), the family verdict
never decreases as `s` grows. Does not verify that any single verdict is correct, other
families, message text, fields outside the table, or interactions of two fields.

**B. Boundary** (`TestMonoBoundary`). Values just below, at and just above each documented
threshold give the documented class, folded with the family's floor at value 0. Does not
verify policy / config / container / cloud adjusted thresholds, or that the documented class
is the right product decision.

**C. Combination** (`TestMonoCombination`).
C1: adding an extra failing check never lowers the overall verdict (every ordered pair of
golden knobs at their extreme). C2: dropping a check's recorded input never lets the family
read as clean: it stays at >= unknown with an Unverified insight, or keeps the real finding.
Does not verify other families keep their own verdicts (movement is logged, since
correlation suppression can legitimately lower a derived finding), fallbacks to live reads,
or inputs the fixture never recorded. Two inputs are quarantined as expected failures
(`monoDropGapQuarantine`): the oracle fails if they ever stop being silent.

**D. Fuzz** (`FuzzVerdictMonotonic`). Chooses knob, two scales and an optional second failing
check from the bytes; asserts the family and the overall verdict never improve with the worse
input. Same blind spots as A and C1, plus: values are limited to `[orig, maxV]`.

**Red proof** (`TestMonoRedProof`). For memory, FD and disk a wrong-direction comparison is
planted (the used % is flipped before analysis). The green control (same pipeline, no defect)
passes; with the defect the pair oracle, the boundary oracle and the fuzz body each fail.

## Collectors that cannot be rendered back

Collectors with thresholds that have no knob, and why:

- IO (await / utilisation): derived from two `/proc/diskstats` samples taken over time; one
  numeric field is not a single recorded number.
- DNS / gateway latency and packet loss, TIME_WAIT: measured live (`ping`, resolver, socket
  table), the bundle holds sampled results in a nested cache format; no single field.
- CPU usage %: derived from two `/proc/stat` samples, same reason.
- Journal size, SELinux denials per hour: depend on a time window recorded in the command
  arguments, so re-rendering a number also changes the replay key.
- LVM thin pool / VG fill, PVE storage: recorded by tool-specific multi-column output that
  needs the matching device set; not in the golden fixtures.
- Per-drive temperature and NVMe SMART percentages: not in the golden fixtures; would need a
  synthetic bundle per drive type.
