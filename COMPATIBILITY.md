# Compatibility & Stability Policy

DashDiag follows [Semantic Versioning](https://semver.org/). Starting at **1.0.0**,
this document defines exactly what is covered by that promise — what you can build
against and rely on across the entire `2.x` series, and what you can't. (The `1.x`
promise ended at `2.0.0`, which shipped the breaking changes described in this
document's "Covered" section below — see CHANGELOG.md's `[2.0.0]` entry for the
full migration list.)

The short version: **`dsd health --json` is the stable platform API.** Everything
listed under "Covered" below will not change in a breaking way without a major
version bump (`3.0.0`). Everything under "Not covered" may change in any release.

---

## What "breaking" means

For the covered surface, a **breaking change** is any of:

- Removing a field, command, flag, or exit code
- Renaming a field or changing its type
- Changing the meaning of an existing field or an exit code
- Narrowing an enum (removing a possible value) or tightening accepted input
- Changing default behaviour in a way that alters output a consumer already parses

The following are **not** breaking and may ship in any `2.x` minor or patch:

- **Adding** a new field to an existing JSON object
- **Adding** a new enum value (consumers must tolerate unknown values — see below)
- **Adding** a new command, subcommand, or flag
- Adding a new insight, check, or correlation rule
- Changing wording of human-readable `message` / `hints` text
- Changing the content or shape of any `raw` object (see Not covered)

> **Consumer rule:** treat enums as open. A `status` or `level` you don't recognize
> should degrade gracefully (e.g. map unknown → treat as at least WARN), not crash.
> New severity-adjacent values may be added under `2.x`.

---

## Covered by the 2.x promise

### 1. `dsd health --json` top-level object

These top-level keys, their types, and their meanings are stable:

| Field       | Type     | Guarantee |
|-------------|----------|-----------|
| `hostname`  | string   | Always present |
| `os`        | string   | Always present |
| `timestamp` | string (RFC 3339 UTC) | Always present |
| `version`   | string   | Always present |
| `verdict`   | enum `OK` \| `WARN` \| `CRIT` | Always present; mirrors exit code |
| `counts`    | object `{crit,warn,info}` (integers) | Always present; keys stable |
| `checks`    | array    | Always present (may be empty) |
| `insights`  | array    | Always present (may be empty) |
| `coverage`  | object `{checked,not_checked,not_applicable}` (integers) | Always present (added in 2.6.0, additive); see §2 |
| `demo`      | boolean  | Optional: present and `true` only in `dsd demo --json` (simulated host), absent from `dsd health --json` (additive, after 2.8.0) |

The authoritative machine-readable definition is `schema/dsd-output.json`, generated
from the `JSONOutput` struct in `internal/render/json.go`. The struct is the source
of truth; the schema tracks it.

### 2. `checks[]` entries

Stable fields per check: `name`, `status`, `duration`, `error`.

- `status` is one of `OK` \| `WARN` \| `CRIT` \| `INFO` \| `ERROR`.
- `ERROR` means the collector itself failed to run; `error` carries the message.
- `WARN`/`CRIT`/`INFO` are rolled up from the worst insight for that collector,
  **including subsystem-qualified insights** (a `CPU/Steal` CRIT correctly raises
  the `CPU` check's status).
- A collector that is not applicable to the host is **omitted**, not shown as `OK`.
  Consumers must not assume a fixed set of checks is always present.
- Since `2.0.0`, outbound network calls are off by default (see PRIVACY.md and the
  `[2.0.0]` CHANGELOG entry for the full list of affected calls). Two effects on
  this covered surface follow, both stable as of `2.x`: without `--network` /
  `DSD_ALLOW_NETWORK=1`, the `Network` and `NFS` checks' `status` degrades to
  `INFO` instead of a real verdict, and — on an actual cloud instance — the
  `CloudMeta` check is **omitted from `checks[]` entirely** rather than degraded
  (the same "not applicable" omission rule above, since cloud detection itself
  needs the network call it's gating).

#### Coverage (added in 2.6.0, additive)

`status` says what a check found; it cannot say whether the check looked. Every
`checks[]` entry now also carries `coverage`, and the top level a `coverage`
summary. Nothing existing changes: the `status` enum, the verdict and the exit
code keep their meaning (a not-checked item floors the verdict exactly as before:
see §4).

- `coverage` is `checked` \| `not_checked` on a `checks[]` entry.
- `coverage_reason` (present when not checked) is one of `needs_root` (a root-only
  read on a non-root run: re-run with sudo), `timeout` (a deadline passed),
  `unreadable` (a read failed: permission or I/O error), `collector_error` (the
  collector failed for another reason), `parse` (a tool ran but its output was not
  recognised), `not_recorded` (`dsd replay` only: the bundle never recorded the
  input, a recording gap and not a finding on the captured host) or `unverified`
  (fallback: no finer cause is known, e.g. a snapshot from an older dsd). `parse`
  and `not_recorded` are new in 2.7.0, and `timeout`/`unreadable`/`collector_error` now also
  appear where `unverified` used to: additive, a consumer sees a finer value where
  it saw `unverified`. The same values are `not_checked_subchecks[].reason`, and an
  insight with `unverified: true` carries its own `unverified_reason` (omitted when
  unknown; added in 2.7.0).
- **Partial rule.** A collector that ran and returned data is `checked`. Whatever
  part of it could not be read (an `unverified` insight it owns) is listed in
  `not_checked_subchecks` (`check`, `reason` = any not-checked reason above,
  `message`), and the collector counts in `coverage.partial`. A collector is
  `not_checked` only when it errored, timed out or panicked, or reports itself
  absent while an `unverified` insight says it could not look. "Nothing meaningful
  ran" is never inferred from insights. (`not_checked_subchecks` also appears on
  such an absent-but-unverified `not_checked` entry, listing why.)
- **Non-finite numbers.** A collector result that holds a NaN or infinite number is
  not passed on as data: the check is `not_checked` with an `unverified` insight
  (the same as a collector that errored), never a `0`. If a JSON or YAML report still
  cannot be written, `dsd health` writes nothing to stdout, prints the reason to
  stderr and exits 3 (no verdict), as the other `--json` commands do.
- **Not applicable.** A collector with nothing to check on the host (no GPU, no
  Docker, not a cloud VM; nil data, or `Available=false`, and no insight) is
  `not_applicable`. It stays **out of `checks[]`** (the omission rule above is
  unchanged, so there is no phantom `OK`) and is listed in
  `coverage.not_applicable_checks[]` with `coverage_reason` `not_present` (the host
  has nothing of this kind) or `not_supported_platform` (the collector does not
  exist on this platform). A collector `dsd health` gates on a probe and the probe
  left out (no InfiniBand, no PSI, not a cloud VM) never runs, but is counted and
  listed here with `not_present` (or `not_supported_platform` for a kernel/CPU
  feature probe). A collector that reports absence with `Detected=false` (or
  `Present=false`) instead of `Available=false` is classified the same way, not as
  an `OK` check.
- Top-level `coverage`: `checked` (checks that ran, partial ones included),
  `not_checked` (things not looked at: whole checks that did not run plus the
  sub-checks of partial ones, one per distinct check name; it equals what the
  terminal summary calls `NotRun + Skipped`), `not_applicable`, and the optional
  `partial`, `not_checked_reasons` (`{reason: count}`) and `not_applicable_checks`.
- The reason list is closed per release: adding a value is a minor change,
  renaming or removing one is breaking. `internal/render/coverage_guard_test.go`
  fails when a collector cannot resolve to exactly one coverage value.
- The same numbers reach every other output: the terminal summary line
  (`N checked · M not checked (reasons) · K not applicable`, with a Not checked
  group naming each item and the action), the Markdown and HTML reports,
  `dsd share` (all formats), Nagios (perfdata `checked=` `not_checked=`
  `not_applicable=` plus `NOT CHECKED:` long text) and Prometheus
  (`dsd_checks_coverage{coverage}`, `dsd_checks_not_checked{reason}`,
  `dsd_check_checked{check}`). Human-readable wording is not part of the contract.

### 3. `insights[]` entries

Stable fields per insight: `level`, `check`, `message`, `hints`, `details`.

- `level` is one of `INFO` \| `WARN` \| `CRIT`. OK-level insights are not emitted.
- `check` may be a bare collector name (`CPU`) or subsystem-qualified
  (`CPU/Steal`, `Network/DNS`, `Disk /var`). Consumers matching on collector
  should match by prefix, not equality.
- `message` and `hints` are human-readable; their **presence** is stable, their
  **exact text is not** — do not parse them.
- `details`, when present, has a stable envelope (`type`, `title`, `columns`,
  `rows`, `kv`, `note`) and a stable set of `type` discriminators.
- A `log_tail` details entry (the journal of a failed systemd unit) holds its
  lines in `kv.log_tail` separated by `\n` (control bytes are removed inside
  each line, the line breaks are kept). A message repeated in the tail appears
  once, as its latest line followed by `  (repeated N times)`. Two additive,
  optional keys say how the unit ended: `kv.result` (systemd `Result`, e.g.
  `exit-code`) and `kv.exit_status` (`ExecMainStatus`). They are absent when
  `systemctl show` failed and in bundles captured before they were added.
- `processes.runnable` (additive, `omitempty`): how many processes were in
  state R when the scan read them. Absent when not measured (a scan cut short
  by its timeout, older reports). `processes.total` is unchanged and still
  counts every process in the listing; the terminal row now says
  `510 processes, 3 runnable` (it said `510 running`, which was the total).
- `unverified` (added in this release) is `true` when `level` reflects a
  downgrade because the underlying data could NOT be read/measured this run
  (permission denied, an unreadable file, a collector error) — not a genuine
  "nothing wrong here" finding. Additive, `omitempty`: existing consumers
  validating against the frozen schema are unaffected when it's absent.
- New "could not read" sentinels (DD-COLLECTOR-GAPS-1 task 2), all additive and
  `omitempty`, `true` only when that specific read failed — absent means no
  caveat: `disk.unreachable_mounts[]` (`mount`, `device`, `fstype`, `error`; a
  mount whose statfs hung or failed), `k8s.events_unreadable` /
  `k8s.pvcs_unreadable` / `k8s.workloads_unreadable`, and
  `tls.uncheckable[].needs_root`. Each also produces an `unverified` insight
  (or, for `dsd tls`, a non-ok status).
- Task 2b adds, same rules: `services_deep.masked_units_queried` (`true` when the
  masked-unit query ran, the opposite polarity of the others, like the existing
  `failed_units_queried`), and `logs.crash_loops_unverified` /
  `logs.crash_files_unreadable` / `logs.journal_size_unreadable` /
  `logs.journal_corrupt_unverified`. A permission-denied TLS scan root is now an
  `tls.uncheckable[]` entry instead of being dropped. Also additive:
  `services_deep.journal_verify_unverified` (`true` when the archived journals
  could not be verified; `journal_healthy` stays `true`). Capture bundles may
  contain an optional `direrrs.json`; readers that do not know it ignore it.
- Task 3 adds, same rules (`true` only when that read failed): `network.interfaces_unreadable`,
  `network.connections_unreadable`, `processes.list_restricted`,
  `processes.list_unreadable`, `rancher.server_unreadable`,
  `rancher.webhook_unreadable`, `cpu.usage_sample_failed`. `pve.ha_verified` is now
  `false` for a pvesh failure other than an explicit 501 (previously `true`). Each
  produces an `unverified` insight.
- Task 4 adds, same rules (`true`/non-empty only when that read failed):
  `kdump.state_unverified`, `tuned.state_unverified`, `thermal.sensor_unreadable`,
  `containerd.namespaces_unreadable`, `containerd.container_counts_unreadable`,
  `timeline.unread_sources[]`, `kvm_guest.steal_unreadable`, `swap.swaps_unreadable`,
  `swap.zram_unreadable`, `nfs.stats_unreadable`, `health_deep.mem_detail_unreadable`,
  `pressure.unreadable_metrics[]`. On macOS, `security.ssh_config_unreadable` is now
  set when no sshd_config could be read, and `packages` reports `checked: false`,
  `status: "query-failed"` when `brew outdated` fails (previously `checked: true`,
  0 updates).
- Task 5 adds, same rules: `cron.quality_scan_unreadable`. `cloud.spot_check_failed` is
  now also set when the termination probe was not recorded, `network.interfaces_unreadable`
  also when the I/O counters could not be read, and a macOS `FDLimits` sysctl failure is
  now a collector error (previously an empty result).
- Failed systemd units stay **one insight per unit** in `insights[]` (`unit X has
  failed`), and `checks[].raw.failed_units` stays complete. Only the text views
  (terminal summary and Systemd row, `--report` markdown, `dsd share` text and
  markdown, HTML, `dsd decode`, the text Top catch line) fold three or more plain
  failed units into one finding: `14 units have failed: a, b, c, d, e, ...
  (+9 more)`, with `systemctl --failed` / `journalctl -u <unit>` hints. Units with
  their own message or a rule that reads them by name (boot filesystem units,
  zfs-import, D-Bus, mdmonitor, kdump) keep their own finding. JSON stays per
  unit because the correlation rules, the baseline, `--diff`, story, fleet,
  compare, Nagios and metrics all match or count single units, and a JSON
  consumer can address each unit. Level and exit code are unchanged. The JSON
  `top_catch` still names one unit.
- `processes.largest` (additive, omitted when empty): `pid`, `name`,
  `rss_anon_bytes`, `mem_total_bytes` for the process with the most anonymous
  (private) memory among those with at least 32 GiB resident. Omitted when no
  process reaches that, when RssAnon cannot be read (kernels before 4.5), when
  the process list is restricted (hidepid) or the scan was cut short, on macOS,
  and in reports and bundles from older versions. `dsd health` adds an `INFO`
  `Processes` insight when `rss_anon_bytes` is at least 32 GiB and at least 20%
  of `mem_total_bytes`; it never changes the level or the exit code.
- `processes.tracked` (additive, omitted when empty): `boot_id`, `uptime_s`,
  `mem_total_bytes` and `procs`, the up to 5 largest processes by resident size,
  each with `pid`, `name` (never the command line), `start_s` (start time in
  seconds since boot), `rss_bytes` and `rss_anon_bytes` (omitted when not
  readable). Omitted when the boot id, uptime or MemTotal cannot be read, when
  the process list is restricted or the scan was cut short, on macOS, and in
  reports, bundles and saved baselines from older versions. A plain
  `dsd health` compares it with the previous run's saved baseline of the same
  host and adds an `INFO` `Processes` insight ("NAME (pid N) grew from 59.0 GB
  to 83.1 GB in 32 min") only for the same process (same boot id, pid and start
  time) that grew by at least 4 GiB and 25%, now holds at least 10% of RAM, was
  at least an hour old at the previous run, with the runs at least 10 minutes
  apart. The insight is in that run's output and JSON but not in the saved
  baseline, so `--diff` does not show it as a change. It never changes the
  level or the exit code. Replay, `dsd share`, capture and watch do not compare.

### 4. Exit codes

**Changed in this release** — a new code (3) was added; 0/1/2 keep their
existing meaning unchanged. Previously, a tool-internal failure (a panic, a
config load error, every collector erroring) had no distinct signal and
could read as exit 0 (looked healthy) or collide with exit 1 (looked like an
ordinary WARN) — see BUGS.md/CHANGELOG.md for the specific defect this
closes. Anything gating on exit code should treat `>= 1` as "look at it" and
`== 3` as "the tool itself did not produce a verdict" (config/policy error,
zero collectors ran, an unrecovered panic in a collector) rather than a
finding about the host.

A usage error is not a verdict and is not `3`: an unknown flag or command, a
bad `--output` value or a missing replay bundle exits `1`, the same as WARN
(cobra's dispatch error; `exitCodeForExecuteError` in `cmd/exitcode.go`,
pinned by `TestExitCodeForExecuteError`). Only a `fatalPreflightError` is `3`.

| Code | Meaning |
|------|---------|
| `0`  | OK — all checks ran, nothing found |
| `1`  | WARN — at least one WARN or CRIT finding, or one or more checks could not determine something (an `unverified` insight, other than a root-only read skipped by a non-root run, below) with no CRIT present |
| `2`  | CRIT — at least one CRIT finding |
| `3`  | **New.** UNKNOWN — no meaningful verdict at all: an unparseable or invalid `--policy` file (unknown key, a threshold written as `0`, a warn level above its crit level, an empty file, a second YAML document), zero collectors ran, or another fatal error before any check ran. Matches the Nagios plugin spec's reserved `UNKNOWN` code; `dsd health --nagios` already followed this convention and previously just never produced it. |

`--json`'s `verdict` field only ever reads `OK`/`WARN`/`CRIT` (a `checks[].status`
of `ERROR`, or any `unverified` insight, forces `verdict` to at least `WARN`
when it would otherwise read `OK` — see `counts.errored`/`counts.unverified`
to distinguish these from a genuine WARN finding without iterating
`insights[]`). Exit code 3 is a command-level failure (the process couldn't
produce a report at all) and has no corresponding `verdict` value. These
mappings, including the new code, are stable going forward.
Monitoring integrations (`--nagios`) follow the Nagios convention (0/1/2/3)
and are likewise stable — 3 there has always been reserved, per Nagios's own
spec, even though this dsd version is the first to ever produce it.

**Root-only reads skipped by a non-root run do not floor the verdict (2.5.0).**
An `unverified` insight that carries `needs_root: true` (a root-only file, log or
ioctl that a non-root `dsd` could not read) is shown as
`needs root: N checks skipped - re-run with sudo` but does not by itself turn an
otherwise OK run into WARN/exit 1. `needs_root` is only ever set when `dsd` is not
root; the same read failing as root is a plain `unverified` and floors. Any other
`unverified` insight and any errored collector still floors. `counts.unverified`
stays the truthful total; `counts.needs_root` is how many of them are root-only.
`dsd tls` follows the same rule: a root-only scan directory seen by a non-root run
stays in `uncheckable[]` with `needs_root: true` but does not raise `status` or the
exit code. Before 2.5.0 (2.4.0) every unverified insight floored, so a non-root
`dsd health` with no finding exited 1.

**All outputs agree with the exit code, except two.** `--prometheus` and
`--blob` are export formats for a scraper or an archive: they always exit `0`
(a non-zero exit would make the scrape job look down), and carry the verdict in
their body (`dsd_health_status 0|1|2`; the blob's verdict field). Everything
else below follows the verdict. The "a run that could not verify itself
is not OK" floor above applies to every rendering of the verdict, not only
`--json`/exit/`--nagios`. For a run in which a collector errored or an insight is
`unverified` and nothing is WARN/CRIT (so exit code 1):

| Output | Before | Now |
|--------|--------|-----|
| terminal summary (human) | `✅ System healthy. Checks passed` | `⚠ Not fully verified: N checks could not run — see INFO below` |
| `--plain` / CI summary | `OK: All checks passed` | `WARN: Not fully verified: N checks could not run — see INFO below` |
| `--report` (Markdown) | `✅ **All checks passed** — system is healthy.` | `⚠️ **Not fully verified** — N checks could not run; see Issues below.` |
| `--report-html` badge | `HEALTHY` (class `ok`) | `NOT VERIFIED` (class `warn`) |
| `dsd share --format text` | `Verdict: OK — all checks passed` | `Verdict: WARN — not fully verified: N checks could not run` |
| `--prometheus` | `dsd_health_status 0` | `dsd_health_status 1` (and `dsd_check_status{check="x"} 1` for the affected check) |
| `--persist` history entry | `"verdict":"OK"` | `"verdict":"WARN"` (closed vocabulary unchanged) |

A run where every collector ran and nothing is WARN/CRIT prints exactly the
strings it always did. A script that greps for `All checks passed`/`healthy` and
treats a match as "all good" will no longer match on a run that could not verify
itself — that is the intent; gate on the exit code or `--json` `verdict` instead.

**What a count means per format.** `--json` `counts.crit`/`counts.warn`, the
Markdown/HTML report and the terminal banner count insights (one check can raise
several). `--nagios` counts distinct checks, the names it prints on the same
line, and `dsd share --format text` counts the per-check statuses of the stored
snapshot, so it also reads as distinct checks. The verdict level and the exit
code are the same in every format. Pinned by
`TestNagiosLineCountsDistinctChecksNotInsights`.

**The per-subcommand closing lines agree too.** `dsd cpu`, `db`, `disk`, `docker`,
`gpu`, `k8s`, `kvm`, `logs`, `net`, `processes`, `pve`, `security`, `steamos` and
`thermal` each end with a one-line summary. They used to derive "healthy" from the
subcommand's own per-section counts; they now ask the same `render.Verdict` and
the exit code is that verdict's. For a run whose collector errored or whose check
is `unverified`, with no finding of its own:

| Subcommand | Before | Now |
|------------|--------|-----|
| `dsd <sub>` closing line (human / `--plain`) | `✅ <X> healthy. Checks passed` (e.g. `Disk`, `Docker`, `CPU`, `Databases`, `Cluster`, `Proxmox VE`) | `⚠️ <X>: Not fully verified: N check(s) could not run — re-run with sudo / see the INFO lines above` |
| `dsd <sub>` exit code, collector errored with partial data | `0` (`pve`, `processes`: always `0`) | `1` |
| `dsd pve`, `dsd processes` whose collector returned no data and an error | exit `0`, no output | the collector's error, non-zero |
| `dsd pve`, `dsd processes` with a real WARN/CRIT finding | exit `0` | `1` / `2`, as every other subcommand (BUG-022 contract) |
| `dsd disk` unverified-read line | `Disk: checks passed, but some state could not be verified — run as root` | `Disk: no finding, but some state could not be verified — run as root` |

A fully verified run prints the same strings and exits with the same codes as
before. `--json` output of every subcommand is unchanged.

**The exit code follows the verdict for `aws`, `azure`, `gcp`, `oci`, `vmware`,
`guest`, `cis` and `timeline` too (BUG-022 list).** They record the code with the
same helper as the other subcommands: a WARN or a check that could not be
performed is `1`, a CRIT is `2`, otherwise `0`. Scripts that relied on these
commands always exiting `0` now see `1` or `2` when a check warns, is critical or
could not be performed. A needs-root check skipped by a non-root run is shown but
does not change the code. `dsd cis` has no CRIT level: a failed or unverified
control is `1`. `dsd replay` keeps exit `0`: it re-displays a recorded run and
does not produce a verdict of its own.

**GPU verdicts (DD-AMD-2, behaviour change).** `dsd health` and `dsd gpu` give the
same GPU verdict, and the exit code follows it:

| Situation | Before | Now |
|-----------|--------|-----|
| NVIDIA or AMD GPU on the PCI bus with no driver bound (not vfio, not nouveau) | `dsd health` INFO, exit `0` (`dsd gpu` already warned) | WARN in both, exit `1` |
| NVIDIA GPU driven by nouveau | `dsd gpu` warn-styled line, exit `0` | INFO in both, exit `0` |
| GPU at its power cap where the cap is the hardware maximum (`power1_cap` = `power1_cap_max`) and every temperature is below WARN | WARN "TDP throttling", exit `1` | INFO, exit `0` |
| GPU memory (HBM/GDDR) temperature at or above 95 °C / 105 °C, or implausible | not scored | WARN / CRIT / unverified WARN, exit `1` / `2` / `1` |

A power cap below the hardware maximum, a hot sensor or an unknown maximum keeps the
WARN. VRAM pressure is now one finding (WARN from 85 %, CRIT from 95 %) instead of
two; the verdict level is unchanged.

**GPU RAS counters (DD-AMD-3, behaviour change).** On AMD cards with RAS (Instinct and
other datacenter parts), both commands read `device/ras/<block>_err_count` and
`device/ras/gpu_vram_bad_pages`:

| Situation | Before | Now |
|-----------|--------|-----|
| Any uncorrectable (UE) error since driver load, or any retired VRAM page | not read, exit `0` | WARN in both, exit `1` |
| Corrected (CE) or deferred (DE) errors only | not read | INFO, exit `0` |
| RAS file in an unexpected format, or "Query currently inaccessible" | not read | unverified INFO, exit `0` |
| No `ras` directory, unreadable file, or all counters zero | not read | no finding |

**GPUs the vendor stack does not serve (DD-GPU-MISSING-1, behaviour change).** Both
commands compare the GPUs the kernel has bound to the vendor driver with the GPUs
the vendor stack serves, by PCI address:

| Situation | Before | Now |
|-----------|--------|-----|
| NVIDIA display-class card bound to `nvidia` that nvidia-smi does not list (not an SR-IOV VF, not inside a container) | the listed GPUs only, exit `0` | CRIT naming the address, exit `2` |
| AMD GPU bound to `amdgpu` with no DRM card | not seen, exit `0` | CRIT naming the address, exit `2` |
| nvidia-smi exits `0` but prints no line dsd can read ("No devices were found", "Unable to determine the device handle…"), with a card bound to `nvidia` | no GPU, exit `0` | unverified WARN with nvidia-smi's first line, exit `1` |
| nvidia-smi lists GPUs but also prints lines dsd cannot read, or exits non-zero after rows | unreadable lines dropped (or every row dropped on a non-zero exit), exit `0` | the readable GPUs plus an unverified WARN, exit `1` |

A missing card is CRIT like a GPU that fell off the bus: the driver claimed it, no
workload can use it and nothing monitors it. A GPU drained on purpose
(`nvidia-smi drain`) is not listed either; the hint says so. Findings on a host with
several GPUs now name the card by PCI address: `GPU3 0000:07:00.0 (name)` for NVIDIA
(nvidia-smi's index), `GPU 0000:83:00.0 (name)` for AMD and Intel (instead of the DRM
card number, `GPU33`). A replayed bundle recorded before this change has no bus-id
answer and no PCI listing for these checks and gets no new finding from them.

**Full VRAM judged by who holds it, power cap verdicts (DD-GPU-MISSING-1, behaviour
change).** At or above the VRAM thresholds (85 % / 95 %), both commands first read
which processes hold the card's memory: AMD from `/sys/class/kfd/kfd/proc/<pid>/vram_<gpu_id>`
(mapped to the card by the topology node's PCI location), NVIDIA from
`nvidia-smi --query-compute-apps`. The verdict follows the holders, never the
percentage alone:

| Situation (VRAM at or above 85 %) | Before | Now |
|-----------|--------|-----|
| Most of it held by a recognised inference server (vLLM, SGLang, TGI, llama.cpp `llama-server`, Ollama, Triton, TensorRT-LLM `trtllm-serve`, LMDeploy) | WARN, or CRIT from 95 %, exit `1` / `2` | INFO naming the server, pid and size, exit `0` |
| Most of it held by other processes | WARN / CRIT, exit `1` / `2` | WARN naming the top holders (never CRIT), exit `1` |
| At least 2 GiB and 25 % of it held by no listed process, on a complete list (re-read once) | WARN / CRIT | WARN "no owner", exit `1` |
| Holder list unreadable (no kfd, nvidia-smi query failed, dsd in a container) | WARN / CRIT | INFO "holder unknown" with how to look, exit `0` |
| GPU at a power cap below the hardware maximum | WARN "TDP throttling", draw and cap | WARN naming both the cap and the hardware maximum, with how to raise it |

A card that drives a display has graphics clients that neither list shows, so its
list is partial and never gives "no owner". Recognition uses the process comm,
whole argv elements (`vim vllm.log` is not a server), the process title
(`VLLM::…`, `sglang::…`) and up to four parents; the names come from each
project's own source. **Trust:** a process that names itself `vllm` only turns a
VRAM WARN into an INFO; it cannot hide any other finding and cannot raise a
verdict. The command line is never printed or stored (text, JSON or bundles);
only the sanitized comm (at most 32 characters) and the server name are. A
replayed bundle recorded before this change has none of these reads and keeps
the old VRAM verdict without a gap.

NVIDIA now reads `power.max_limit` (`nvidia-smi --help-query-gpu`) for the hardware
maximum, so an H100 at its 700 W maximum cap with normal temperatures gives the
INFO AMD cards already gave, not a WARN.

### 5. The `--blob` / `decode` round-trip

`dsd health --blob` emits a gzip+base64 report block; `dsd decode` reads it back.
The format is versioned internally; a `2.x` `dsd decode` will read any blob produced
by a `2.x` `dsd`. The blob is **encoded, not encrypted or redacted** — this is a
documented property, not a bug (see PRIVACY.md). That contract is stable.

**`dsd decode` input (DD-FUZZ-GAPS-2, behaviour change).** `dsd decode` now exits non-zero,
with or without `--json`, for a payload that decodes to valid JSON but is not a `dsd health`
report (it needs a `verdict` and a `checks` key). `{}`, `null` and `{"error":"..."}` used to
print an empty report. Every report `dsd health --json` writes carries both keys.

---

## NOT covered — may change in any release

### `checks[].raw`

**This is the most important exclusion.** Each check's `raw` object is the collector's
full internal model, serialized as-is. It exists for debugging, `dsd capture`/`replay`,
and exploratory use — **not** as an API. Its fields may be added, renamed, retyped, or
removed in any release, including patch releases, with no notice and no changelog entry.

If you are building automation, read `verdict`, `counts`, `checks[].status`, and
`insights[]`. **Do not build consumers against `raw.*` fields.** If you need a value
from `raw` to be stable, open an issue requesting it be promoted to a first-class
insight or check field — that's the supported path to making it durable.

### `checks[].inline`

Pre-rendered human-readable drill-down text. Presence and content may change freely.

### Per-subcommand JSON (everything except `dsd health --json`)

`--json` output from other commands — `dsd fleet`, `dsd timeline`, `dsd tls`,
`dsd db`, `dsd net`, `dsd disk`, `dsd k8s`, etc. — is **best-effort**, not part of
the frozen platform API. These shapes (`incidents[]`, `issues[]`, `uncheckable[]`,
and the rest) are useful and we try not to churn them, but they are not bound by the
2.x promise. If you depend on one and want it frozen, open an issue and we'll
consider promoting it.

The single designated platform API surface is **`dsd health --json`**.

**Input checks (DD-FUZZ-GAPS-2, behaviour change).** These inputs were accepted and
gave a wrong or empty answer; each is now an error (non-zero exit), because there
are no released consumers of the old behaviour:

- `dsd compare` needs a `checks` array in every document. `{}`, `null` and
  `{"error":"..."}` are no longer snapshots. A stray `]` or `}` between reports is an
  error instead of silently ending the host list. A check name listed twice in one
  report shows its worst status.
- `dsd tls <file>`: a certificate whose `NotBefore` is in the future is `CRIT`
  (`not_yet_valid` in `certs[]`, `status` `critical`). The worst certificate in
  the chain of the first one is reported, so an expired intermediate in a full
  chain is seen and named (`certificate 2 of 3 in the file`). Certificates outside
  that chain (the other roots of a CA bundle) and the root above it are not judged. A key followed by a cut-off certificate is
  `ERR`. OpenSSL `TRUSTED CERTIFICATE` blocks are read. The same worst-of-chain
  rule applies to certificates presented by `--endpoint`; the not-yet-valid check
  applies to files only. `--endpoints-file` that is missing, unreadable or lists no
  endpoint is an error instead of scanning the local paths.
- `--policy` file: see the exit code `3` row above. An `--io-await` pair with only
  one side set is checked against the host's default at run time.
- `dsd fleet --hosts-file` ignores a leading byte order mark and a trailing
  `# comment`; an IPv6 zone (`[fe80::1%eth0]`) may hold only letters, digits, `.`,
  `_` and `-`.
- `dsd update` does not treat a version with a sign (`v1.+2.3`) as a clean release.

**GPU device JSON (DD-AMD-2, behaviour change).** In `dsd gpu --json` and the
`gpu` check's `raw`, a device's `temp_c` (edge temperature) is now omitted when it
was not measured, for every vendor, instead of reading `0`. AMD Instinct parts
have no edge sensor (only `temp_junction_c` and `temp_mem_c`), and a `0` there
read as a real 0 °C. A consumer should treat a missing `temp_c` as "no edge
reading". `schema/dsd-output.json` is unchanged: it leaves `raw` unconstrained.

**GPU RAS JSON (DD-AMD-3, additive).** An AMD device may carry a `ras` object:
`blocks` (one `{block, ue, ce, de?}` per parsed `<block>_err_count`; `de` only where
the kernel prints it), `bad_pages` (retired-page count, present only when the list
was read and parsed) and `unparsed` (file names read but not in the kernel format).
A missing `ras` means the counters were not read; it never means zero errors. A
present `ras` with zero counts means they were read and are zero.

**GPU PCI address and unserved GPUs JSON (DD-GPU-MISSING-1, additive).** A device
may carry `pci_addr` (sysfs form, `0000:83:00.0`; omitted when not read). `index` is
unchanged: nvidia-smi's index for NVIDIA, the DRM card number for AMD and Intel.
`GPUInfo` may carry `missing` (`{name, vendor, pci_addr}` per card bound to its driver
but not served), `smi_unparsed` (first unreadable nvidia-smi line, sanitized, at most
160 characters) with `smi_unparsed_lines`, and `status` `nvidia-smi-unparsed`.
`dsd gpu --json` prints `[]` only when nothing at all was found; before, a status
without devices also printed `[]`.

**GPU power and VRAM holders JSON (DD-GPU-MISSING-1).** `throttling` changes
meaning (breaking for a consumer that read it as "at the cap"): it is now the
verdict, true only when the power cap holds the card back. It is false at a cap
that is the hardware maximum with every temperature normal, where `dsd health`
gives INFO. The old fact moves to the new `at_power_limit` (draw at least 95 % of
the cap). NVIDIA devices now carry `tdp_max_w` from `power.max_limit`. Additive per
device, present only when VRAM use reached 85 % and the holders were looked at:
`holders` (`{pid, name, server?, bytes?}`, largest first; `bytes` absent when the
driver reports `[N/A]`), `holders_status` (`complete`, `partial` or `unreadable`)
and `holders_reason`.

### Hidden / experimental flags

Flags hidden from `--help` (currently including `--share` and `--qr`, which are
unimplemented stubs) carry **no** stability guarantee and may change or disappear.
Only documented, visible flags are covered. A flag becomes covered when it ships
documented in a release.

### Internal packages

Everything under `internal/` is, by Go convention, private. There is no API
guarantee for importing DashDiag as a library. The supported interface is the CLI.

---

## Deprecation policy

When a covered surface must change incompatibly, we will, where practical:

1. Add the replacement alongside the old surface in a `2.x` minor.
2. Document the old surface as deprecated in the changelog and `--help`.
3. Keep the deprecated surface working until the next major (`3.0.0`).

Some changes (a genuine correctness fix to a wrong exit code, say) may not allow a
gentle path; those are called out explicitly in the changelog under **Breaking
Changes** and are reserved for major versions except where a field was actively
misreporting.

---

## Reporting a compatibility break

If a `2.x` release breaks something listed under "Covered" above, that's a bug —
please open an issue tagged `compat`. If you're relying on something under "Not
covered" and want it stabilized, open an issue and make the case; promotion from
best-effort to covered is exactly how this surface is meant to grow.
