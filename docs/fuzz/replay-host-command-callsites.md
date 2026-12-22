# Replay fuzz targets: host commands started during replay

Task DDSPAWN-2. Written in English; no measurements are quoted in this note.

## Why this list exists

The four replay fuzz targets (`FuzzWholeBundleReplay`, `FuzzWholeBundleReplayVerdictFlip`,
`FuzzReplayDropOneSweep`, `FuzzCaptureReplayMutationRobustness`, all in `cmd/`) run the
replay pipeline in process. Replay is meant to answer every input from the bundle through
the replay source (`internal/source.Replay`). Any code that starts a host command without
going through that source makes an execution cost a process spawn, and makes the replayed
verdict depend on the host the fuzzer runs on.

Two tools in this repo make this visible without touching production code:

- `cmd/replay_noexec_switch_linux_test.go`: test-only switch. `DD_FUZZ_NOEXEC=1` refuses
  every call that reaches `platform.ExecHook` (the call site sees an exec failure) and logs
  the binary name only. `DD_FUZZ_EXEC_RECORD=<file>` logs binary names to a file and runs
  the command as usual. With neither variable set `platform.ExecHook` stays nil.
- `scripts/fuzz-noexec-equiv.sh` (Linux only): replays every committed seed of the four
  targets in record mode and in deny mode and compares the oracle outcome and the number of
  hook calls per seed. Its record-mode run also prints which binary names were started, which
  is the authoritative runtime answer to "what still spawns on this tree"; the static list
  below is what can be read from the source.

## How the list was built

Static search of production Go files (no `_test.go`) for `exec.Command`,
`exec.CommandContext`, `platform.RunHardened`, `localeSafeCmd`, then each hit followed to its
callers from `replayBundle` (`cmd/replay.go`, which the four targets call with
`deep=false, pkg=true, gpu=false, cve=false`). `internal/fleet` (ssh/scp, outside the
`ExecHook` contract by design) and `internal/readonly` (test harness) are out of scope.

`platform.RunHardened` is the one exec primitive: it resolves the tool from trusted
directories, calls `platform.ExecHook`, forces the C locale and kills on cancel. Raw
`exec.Command` is not used in production code outside it (`internal/platform/trustedexec.go:85`);
every site below therefore goes through `platform.RunHardened`.

## Call sites that bypass the replay source and can run during `dsd replay`

These start a host command directly through `platform.RunHardened` and never ask the
replay source. All of them are reachable from `replayBundle` only when `deep` is true
(`runHealthOnce` calls `drilldown.PopulateAll` when `!opts.Terse`, `cmd/health.go:641`), so
none is reached by the four fuzz targets (they pass `deep=false`); `dsd replay --deep` does
reach them.

All commands run through the package variable `runCmd`, defined at
`internal/drilldown/drilldown.go:282` (`platform.RunHardened`, via `exec.Cmd.Run`):

| file:line | function | command |
|---|---|---|
| `internal/drilldown/clock.go:22` | `clockTrackingLinux` | `chronyc tracking` |
| `internal/drilldown/clock.go:25` | `clockTrackingLinux` | `timedatectl show` |
| `internal/drilldown/clock.go:80` | `clockTrackingMac` | `pgrep timed` |
| `internal/drilldown/clock.go:94` | `clockTrackingMac` | `sntp` |
| `internal/drilldown/disk.go:43` | `LargestDirs` | `du` |
| `internal/drilldown/systemd.go:23` | `FailedUnitLogs` | `journalctl -u` |
| `internal/drilldown/kernelsec.go:39` | `selinuxEnforceMode` | `getenforce` |
| `internal/drilldown/kernelsec.go:116`, `:123` | `appArmorComplainProfiles` | `aa-status` |
| `internal/drilldown/network.go:47` | `tcpStatesLinux` | `ss` |
| `internal/drilldown/network.go:228` | `tcpStatesMac` | `netstat` |
| `internal/drilldown/fdlimits.go:129`, `:167` | `topProcessesByFDMac` | `lsof`, `ps` |
| `internal/drilldown/cpu.go:169` | `topProcessesByCPUMac` | `ps` |
| `internal/drilldown/memory.go:131` | `topProcessesByRSSMac` | `ps` |
| `internal/drilldown/processes.go:148` | `zombiesWithParentMac` | `ps` |

Linux-only call sites in this table matter for the Linux fuzz rigs; the `Mac` functions only
run on darwin captures replayed on a darwin host.

## Other direct call sites, not reached from replay

| file:line | function | via | reached from replay? |
|---|---|---|---|
| `internal/baseline/since_deploy.go:37` | deploy-time detection | `platform.RunHardened` (`systemctl show`) | No: `dsd diff --since-deploy` path, not `replayBundle`. |
| `internal/cvedata/rpm.go:29` | `QueryInstalledRPM` | `platform.RunHardened` (`rpm -qa`) | No: only from `collectors.trySnapshotFallback`, reached by `dsd cve <id>` (`cmd/cve.go:163`). |
| `internal/cvedata/oval_debian.go:339` | `QueryInstalledDPKG` | `platform.RunHardened` (`dpkg-query`) | No: `dsd cve` path. |
| `internal/inventory/inventory.go:246` | `countRPM` | `platform.RunHardened` (`rpm -qa`) | No: `dsd inventory`. |
| `internal/init/detector.go:34` | `newPSCmd` (`ps aux`, process list for server-profile detection) | `platform.RunHardened` | No: `dsd init` first run. |
| `internal/collectors/network_quick.go:474`, `:747` | `sysPing`, `detectGatewayDarwin` | `localeSafeCmd` (`platform.RunHardened`) | Not as a bypass: the caller runs the probes through the source cache, so replay serves the recorded result (`network_quick.go:199` calls `runConnectivityProbes`, defined at `:226`). |

## Already routed through the replay source

- `internal/platform/profile.go:437` (`systemctl is-active`, used for NetworkManager,
  systemd-networkd and systemd-resolved): since #1324/#1325 `platform.UnitActiveSeam`
  (`internal/collectors/unitprobe.go`) answers from the bundle under replay. The
  `RunHardened` call at `profile.go:437` is reached only when the seam declines (live source).
- `localeSafeExec` (`internal/collectors/collector.go:141`) is the live backend of the
  source, not a bypass: collectors call `runCmd`, which goes through the active source.

## Candidate production change (not made here)

"Route these through the replay source so replay never spawns."

Smallest first step: make the drilldown package's `runCmd` variable
(`internal/drilldown/drilldown.go:282`) ask the active source before it falls back to
`platform.RunHardened`, the same shape as `platform.UnitActiveSeam` (a nil-by-default hook
installed by `collectors`, answering `served=false` on the live source and failing closed
on a command the bundle did not record). One variable covers every row of the first table.
It is also the only direct call site that `replayBundle` can reach, so it would make the
claim "replay never spawns a host command" true for the replay entry point.

Caveat on priority: the four fuzz targets pass `deep=false`, so that step does not change
what they spawn. If the equivalence script still lists a binary name in its record-mode
summary on the current tree, that spawn comes from a site this static reading did not find,
and it is the first thing to chase; the list above then needs one more row.
