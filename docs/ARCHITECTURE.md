# DashDiag Architecture

This document explains the *why* behind architectural decisions.

## The Core Constraint

Single static binary, zero runtime dependencies. `curl` it to a production server,
run it immediately. No Go runtime, no Python, no shared libraries. CGO disabled.

## The Pipeline

```
cmd → runner → collectors → models ← analysis ← render ← output
                    ↑                              ↑
                platform                        platform
```

Data flows **left to right, never backwards**. The import rules are written
down in `.cursorrules` and match the tree; the Go compiler enforces the part
that would form an import cycle.

Actual imports between the internal packages today (read from `go list`):

| Package | Imports (internal) |
|---|---|
| `models`, `output`, `platform`, `config`, `tui`, `runner` (only `debug`) | no pipeline package |
| `source` | `platform` |
| `collectors` | `config`, `cvedata`, `debug`, `models`, `platform`, `source` |
| `analysis` | `baseline`, `collectors`, `cvedata`, `models`, `platform`, `runner`, `yamlsafe` |
| `baseline` | `models`, `output`, `platform`, `runner`, `source`, `version` |
| `render` | `analysis`, `baseline`, `models`, `output`, `platform`, `runner`, `store`, `tips`, `version` |

`models` imports `source` for the coverage types in `models/coverage.go`.
`collectors` never imports `analysis` or `render`; that is the rule that
matters.

## Why Collectors Return Facts, Not Verdicts

Thresholds change:
- A 4-core server with load 3.5 is WARN; a 64-core server is healthy
- Cloud VMs have different IO limits than bare metal
- Operators gate on their own limits with `dsd health --policy FILE`
  (`dsd policy init` prints a starter file; `internal/analysis/policy.go`)

`~/.dsd.yaml` is not a threshold file: it holds the `services:` list for
`dsd services` and the profile comment written by the first-run wizard. A
`thresholds:` block in it is validated but never read by the analysis layer,
so use `--policy`.

If thresholds live in collectors, every threshold change touches every collector.
In the analysis layer, one change in `heuristics*.go` covers all cases.

The rule is not absolute. These collectors set a status or apply a cut-off
themselves and are the known exceptions: `services.go` (a probe result is
its own status), `firmware.go`, `kvm_linux.go` (guest usage cut-off) and
`k8s.go` (certificate days-left cut-off). New code should return raw values
and let `analysis` judge.

## Concurrency Model

One goroutine per collector. Each bounded by `collector.Timeout()`.
Results stream through a channel to the renderer.

`dsd health` feels instantaneous because memory/CPU results (fast, ~50ms)
start rendering while the IO collector (slow, 1s sample) is still running.
This streaming is the primary technique that makes a 5-second check feel fast.

## Platform Abstraction

```
internal/platform/
├── container.go       (all platforms — cgroup v1/v2 detection)
├── cloud.go           (all platforms — DMI files + metadata fallback)
├── network_policy.go  (the single answer to "may dsd touch the network?")
├── trustedexec.go     (hardened exec: fixed tool directories, pinned locale)
├── profile.go         (init system / server profile detection)
└── identity.go, sysinfo.go, unitname.go
```

OS-specific behaviour lives next to the collector that needs it, selected by
file suffix and build tag (`foo_linux.go`, `foo_darwin.go`, `foo_notlinux.go`),
not in one per-OS platform file.

Cloud detection uses DMI file reads (< 1ms, no network) with the
`169.254.169.254` metadata endpoint as a 150ms-timeout last resort.
On non-cloud servers, detection adds < 5ms total.

## The TUI Boundary

`bubbletea` is used in exactly TWO places:
- the first-run profile selection wizard (`internal/init`, SingleSelect)
- `dsd hook install` multi-select

Both go through `internal/tui`; nowhere else. DashDiag is a snapshot tool that exits. A persistent TUI
dashboard would make it a different product (`btop`, `lazydocker` already exist).

## Output to stderr vs stdout

All progress, tips, milestones, and NPS prompts go to **stderr**.
Health check results go to **stdout**.

```bash
dsd health --json | jq '.checks[] | select(.status == "CRIT")'
```

Progress bar appears on terminal (stderr) without contaminating the JSON (stdout).

## Exit Codes (public contract — never change)

```
0 = all checks OK or INFO
1 = at least one WARN (or a check that could not determine something)
2 = at least one CRIT
3 = the tool itself produced no verdict (fatal preflight error: bad --policy file,
    DSD_OFFLINE forced; or no collector ran)
```

A usage error (unknown flag or command) is not a verdict and exits 1. The full
table, including the unverified rules, is in `COMPATIBILITY.md` §4.

## JSON Schema Stability

`schema/dsd-output.json` is a public contract. Rules:
- Never remove a field from a published schema version
- Never change the type of an existing field
- Adding new optional fields is backward compatible
- New required fields require a major version bump

*For running commands, read `Makefile`.*
