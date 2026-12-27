# Scale ladder and deadline oracle (DDSCALE-1)

A diagnostic tool is run on hosts that are already in trouble: very large process
tables, thousands of units and mounts, very large logs. Two properties matter
there and are checked in-process, through the replay source, without touching the
host:

1. cost grows no faster than linearly with host size;
2. one slow tool cannot stall the whole run.

Code: `cmd/scale_scaler_linux_test.go` (scaler), `cmd/scale_ladder_linux_test.go`
(ladder oracle), `cmd/scale_deadline_linux_test.go` (deadline oracle),
`cmd/scale_redproof_linux_test.go` (red proofs, fuzz target `FuzzScaleLadder`).
Hung real mounts are a manual test: see `hung-mount-runbook.md`.

## How a run is bounded today

- `runner.RunAll` starts one goroutine per collector; each runs under its own
  `context.WithTimeout(c.Timeout())` (1 s to 15 s across the registry).
- `runOne` waits for the collector, or for its deadline plus `collectGrace`
  (500 ms), then synthesises a result with an error wrapping
  `context.DeadlineExceeded` and no data. The result channel is buffered, so an
  abandoned collector goroutine can finish later without blocking. The run is
  bounded by the longest `Timeout() + collectGrace`, not by the collector count.
- On `dsd replay` (`runner.GapCount` set) collectors run one at a time; each is
  still bounded the same way.
- Every external command goes through `source.Source.Run`. `Live` runs it through
  `platform.RunHardened` (kill on context cancel, `WaitDelay`), output is capped
  at 64 MiB per stream (`source.NewCapWriter`). `Replay` serves a recorded result
  from a map and never blocks or sleeps.
- Direct file reads (`ReadFile`, `ReadDir`, `Stat`, `Statfs`) have no context and
  are not killed; a read that blocks in the kernel (stale network mount) is only
  bounded by the runner's deadline, which abandons the goroutine. Some collectors
  (for example the NFS mount check) already run the probe in their own goroutine.

## Enumeration is the main check

The input space is small and finite: every collector at every top rung (8, 16, 32 and 64),
plus the stall-mode deadline checks. `TestScaleLadderEnumerate` runs every one of them once
(124 ladder variants, 31 collectors x 4 top rungs, and 16 deadline variants). That
enumeration is the main check of this oracle; it is deterministic and does not depend on
coverage guidance finding the variants. It runs behind the existing long-test gate
(skipped under `-short`) and takes about two minutes (115 s measured, on a machine that was
under other load).

`FuzzScaleLadder` is kept. It adds the random choice of collector and rung combined with
the other fuzz dimensions, but each input costs a full ladder run, so its throughput is low
and a campaign over it should not be read as coverage of the variants: the enumeration test
is what shows every variant was exercised.

## Input dimensions

| Dimension | Where it enters | Scaled by the fixture scaler |
| --- | --- | --- |
| processes | `/proc` listing, `/proc/<pid>/{stat,comm,limits,...}` | yes (pid shifted by k * 1,000,000) |
| units | `systemctl list-units`, `systemd-analyze blame` rows | yes (name `x.service` becomes `x-sK.service`) |
| mounts | `/proc/mounts` rows, statfs of every mount point | yes (mount point gets `/sK`) |
| disks | `/proc/diskstats` rows | yes (name gets `zK`, minor shifted) |
| interfaces | cached gopsutil interface list | yes (name gets `zK`, index shifted) |
| connections | `/proc/net/tcp{,6}`, cached gopsutil connection list | yes (inode and local port shifted) |
| kernel modules | `/proc/modules` rows | yes (name gets `_sK`) |
| journal lines | `journalctl` output | synthesised: the golden recording holds no journal text, so n * 40 made-up lines are written |
| package count | package manager listings | not scaled: no records in the golden recording |
| containers | container runtime listings | not scaled: no records in the golden recording |

## Expected growth class per collector

"Expected" is what the code reading suggests, "measured" is the exponent fitted
from the ladder in the run report (allocation counts, the stable signal). A
collector that does not read a dimension is constant in it.

| Collector | Reads | Expected | Measured on the ladder |
| --- | --- | --- | --- |
| Processes | process table | O(P) | linear |
| Hardening | per-process and per-file inventory | O(P) | linear |
| Sysctl | per-process / sysctl walk | O(P) | linear |
| VMware | process scan | O(P) | linear |
| Auth | process and session scan | O(P) | linear |
| OOM | kernel log, process scan | O(P + L) | flat on this fixture |
| Disk | mount table, statfs per mount | O(M) | linear, sub-linear below ~8 copies |
| IO | diskstats | O(D) | linear |
| Network | interfaces, connection list | O(I + C) | linear |
| Systemd | failed units, boot-time blame | O(U) | flat: the golden recording lets it read only a few rows (see limits) |
| Logs | journal / log files | O(L) | flat: reads hit recording gaps on this fixture |
| everything else (CPU, memory, swap, clock, entropy, firewall, ...) | fixed small inputs | O(1) | flat |

Anything quadratic in the number of processes, mounts or units would be a defect:
a 50,000-process host would turn it from milliseconds into minutes.

## Oracles

**Ladder.** Each collector runs through `source.Replay` over the scaled recording
for n = 1, 2, 4, ..., 64. Per rung: CPU time (getrusage), `Mallocs`, `TotalAlloc`.
The exponent between consecutive rungs is `log2(cost(2n)/cost(n))`. Fails when one
metric is above 1.3 for at least three consecutive rung pairs whose smaller cost
is above a noise floor, or when the marginal bytes or mallocs per extra copy at
n=64 are more than 1.6 times those at n=4 (for collectors that respond to scale).

Does NOT verify: costs paid only against a live system (real `/proc` walk, real
exec, real log file); behaviour that needs record variety (one very long line,
deep nesting, skewed ids); growth hidden under a large constant; a dimension with
no records in the recording (packages, containers) or one a collector never
reaches on that recording (recording gaps are listed per collector in the table).
Two points give an exponent, not a proof of a complexity class.

**Deadline.** A source whose `Run` blocks (hung: never returns; slow: returns
after 3 s) for one command that exactly one collector uses, with every collector
wrapped to a 400 ms timeout. The run must end within timeout + grace + 1.2 s; the
owning collector must be reported with `DeadlineExceeded` and no data and must
yield an unverified insight; every other collector's result must equal its
baseline. Both the concurrent and the serial (replay) runner paths are covered.

Does NOT verify: real hung processes or mounts; a block inside a direct file read
that bypasses the source; the production timeout values; collectors whose result
keeps state between calls (excluded from the equality check).

**Fuzz target** `FuzzScaleLadder`: bytes choose the collector, the top rung and
whether to run the ladder fit or the deadline check. **Red proofs**: a planted
quadratic collector and a planted runner without a timeout are caught; a planted
linear collector and the real runner pass.

## Limits of the golden recording

The recording is a small VM. On it some collectors hit recording gaps and so
never read the dimension they are expected to scale in (the table prints
`gaps=` and `err=` per collector). A collector flat on this recording is not shown
to be flat in general. A larger or additional recording would extend coverage.
