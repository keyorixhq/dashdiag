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

`verdict_monotonic_inmemory_linux_test.go` holds the tests of the in-memory loading described next.

## In-memory bundle loading

A rendered bundle tree has about 450 files. Writing it into a temporary directory and reading
it back with `source.Load` for every render was most of the cost of one fuzz input. A tree is
now decoded where it is: `source.Loader.Load` (and `source.LoadFiles`, without the memo) takes
the file layout `source.Save` writes, as a map from slash path to bytes, and decodes it with
the same code as `source.Load`: same format check, a missing blob or a blob path that escapes
the bundle is an error, optional index files stay optional. Every byte is copied, so a
collector cannot change the tree, and the tree cannot change a bundle after it was loaded.

`source.Loader` also remembers the decoded larger index files. An entry is reused only when
its bytes compare equal to the bytes it was decoded from, and what a bundle takes from it is
copied, so a render that left an index alone does not parse it again and no state carries
over between inputs. The test helper keeps the same kind of memo for the index lists it
edits, and replaces the blob of an entry that is a plain success instead of rewriting the
index.

Tests pin that the in-memory and the disk path load the same bundle for every committed
fixture and for trees of different shape (`TestLoadFilesMatchesLoadOnFixtures`,
`TestBundleTreeInMemoryMatchesDisk`), that an edit in place and a drop-and-add give the same
bundle (`TestSetFileSetCmdFastPathMatchesSlowPath`), that a replay cannot change what the
next load of the same tree returns (`TestLoaderReplayCannotChangeNextInput`), and that the
planted wrong-direction comparison is still caught by the pair, boundary and fuzz-body
oracles (`TestMonoRedProof`).

Input bytes of `FuzzVerdictMonotonic`: byte 0 picks the knob, bytes 1-4 the two values of
the pair, and every further 3 bytes (knob, 2 bytes of value) set one more golden knob of the
same host equally in both renders, up to all 8 knobs (26 bytes). Earlier corpus entries keep
their meaning.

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
