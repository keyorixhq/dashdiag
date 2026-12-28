# DashDiag Privacy Policy

**Version:** 1.1  
**Last updated:** 2026-12-09  
**Applies to:** `dsd` CLI tool (all versions)

---

## The short version

dsd reads your system. It tells you what it found. Nothing leaves your machine.

No telemetry. No cloud. No account. **Network calls are off by default and
require explicit opt-in** — see "Network calls" below for the full list and
how to enable them.

---

## What dsd reads

dsd reads local system data to perform diagnostics:

- `/proc/*` — CPU load, memory, swap, entropy, file descriptors, processes
- `/sys/class/*` — hardware sensors (thermals, NIC speeds, disk stats)
- `/etc/systemd/*` — journald configuration, systemd unit status
- `/var/log/journal/` — journal size, integrity (archived files only)
- Package manager metadata — pending security advisories and updates (Linux:
  dnf, tdnf, apt, zypper, pacman, apk, xbps, Portage tools; macOS: Homebrew)
- `sshd_config` — SSH hardening posture (root login, password auth)
- `/etc/sudoers` — NOPASSWD entries
- `smartctl` output — drive SMART data (if smartmontools installed)
- `ss` / `netstat` output — open ports and listening processes
- SELinux / AppArmor status

All reads are **local and read-only**. dsd never modifies system
configuration. A plain `dsd health` run writes only under `~/.dsd/` (see
below) and needs write access to nothing else. The files dsd writes
elsewhere are the ones you ask for by name or by flag (`--report`,
`--report-html`, `--out`, `dsd capture`, `dsd share`, and the option you
pick in `dsd hook install`, which can append to your shell profile or write a
git hook, script or workflow file). One option writes outside your home: the
systemd timer writes `/etc/systemd/system/dsd-health.{timer,service}`.

---

## What dsd stores locally

Everything dsd keeps between runs lives under `~/.dsd/` (mode `0600` files in
a `0750` directory). Nothing in it is ever sent anywhere. A first
`dsd health --plain` run with an empty home directory creates exactly these
files, and nothing else on disk:

| Path | Written by | Contents |
|---|---|---|
| `~/.dsd/state.json` | every run | Local counters and flags for tips and streaks: total runs, shown milestones, tip index and date, streak lengths, last run date, last dsd version seen, `command_counts` (how many times each dsd command ran), the counters `error_exits` and `piped_runs` (present in the file; the current code never increments them, so they stay 0), hook-installed and trial-offered flags, legacy NPS fields (never sent anywhere). No system data, no hostnames, no IPs. About 0.5 KB. |
| `~/.dsd/baselines/<host>-<YYYYMMDD-HHMMSS>.json` | every `dsd health` run | A full snapshot of that run, one file per run: **the hostname** and the raw data of every check that ran (which can include IP addresses and other system details). The Processes check keeps the names, pids, start times and memory sizes of up to 5 of the largest processes (names only, never command lines), so the next run can tell whether the same process grew. Tens of KB each. |
| `~/.dsd/baselines/<host>-latest.json` | every `dsd health` run | Copy of the newest snapshot, same contents. Used for `--diff`. |
| `~/.dsd/baselines/<host>-prev.json` | from the second run on | The previous `-latest.json`, same kind of contents. |

So the baseline snapshots **do** contain the hostname and system data,
unlike `state.json`. Treat `~/.dsd/baselines/` like a report file: do not copy
it into a ticket or public repository without reviewing it.

**Retention.** dsd keeps the newest 48 timestamped snapshots per host and
deletes older ones after each save. It only deletes files in
`~/.dsd/baselines/` whose name is exactly
`<host>-<YYYYMMDD-HHMMSS>.json`; `-latest.json`, `-prev.json`, other hosts'
files and anything else are never touched. To remove everything dsd has
stored, delete `~/.dsd/`.

Other files exist only when you ask for the feature:

- `~/.dsd/golden/` — named golden baselines from `dsd baseline save <name>`.
- `~/.dsd/store.jsonl` — run history appended by `dsd health --persist`.
- `~/.dsd/security-baseline.json` — from `dsd security --save-baseline`.
- `~/.dsd/update-check.json` — the latest release version and check time,
  cached by the update nudge. Only written when network calls are allowed
  (see "Network calls").
- `~/.dsd.yaml` — your own configuration. dsd reads it if you create it;
  `dsd health` never writes it.

---

## What dsd never does

| Action | Status |
|--------|--------|
| Send data to any remote server | ❌ Never |
| Phone home on install or run | ❌ Never |
| Send usage analytics anywhere (the local counters in `state.json` stay on the machine) | ❌ Never |
| Collect crash reports | ❌ Never |
| Require an account or registration | ❌ Never |
| Read files outside system paths and dsd's own `~/.dsd/` files | ❌ Never |
| Modify system configuration | ❌ Never |
| Start a daemon or background process on its own | ❌ Never. Only on request: `dsd health --watch` (foreground refresh loop), `dsd mcp` (stdio server your AI client starts) and the systemd-timer option of `dsd hook install` (runs `dsd health` hourly) |
| Require internet access | ❌ Never |
| Work differently on air-gapped systems | ✅ Works identically |

---

## The --report flag

`dsd health --report` generates a **local markdown file** on disk:
`dsd-report-<hostname>-<date>.md`

This file contains:
- Health check results
- Pending CVE advisories
- System findings and fix commands

The report file is written to the current directory and **never uploaded
automatically**. The admin chooses if and how to share it.

**What the report contains:** hostname, kernel version, distro, pending
CVEs, open ports, package versions, SMART data. Treat it as sensitive —
it is a complete attack surface map of the system.

---

## The --blob report block (shipped)

`dsd health --blob` emits the full report as a compressed, base64-encoded text
block (`-----BEGIN DSD REPORT-----`) for the network-broken support-offload case:
you paste it into your support channel and support runs `dsd decode`.

Be clear on what this is and isn't:

- **Encoded, not encrypted.** The block is gzip + base64. Anyone who has it can run
  `dsd decode` (or decode it by hand) and read the whole report. The `BEGIN/END`
  markers resemble an encrypted PGP block, but there is no key and no encryption.
- **Not redacted.** It carries everything `dsd health --json` does — hostname,
  IP/MAC addresses, open ports and their processes, package and SMART data.
- **So:** send it only through a trusted support channel. Do not paste it into a
  public issue, forum, or chat. The redaction and encryption guarantees below apply
  to the planned `--share` upload, **not** to `--blob`.

---

## The dsd share command (shipped)

`dsd share` is a **local, redacted, shareable diagnosis — no backend, no
upload, no network.** It is a different, already-implemented feature from
the `--share` flag described below (that flag is still a hidden, unwired
stub). After `dsd health` finds something, `dsd share` writes one artifact —
markdown, self-contained HTML, a short ticket-form text summary, or the
existing `--blob` encoding — designed to leave the machine (pasted into a
ticket, Slack, a vendor support case, or an LLM chat).

**Redacted by default.** Secrets (the same rules `dsd capture --sanitize`
uses — passwords, tokens, API keys, private keys, AWS credentials, JWTs,
`/etc/shadow` hashes) and identifiers (hostname, IPv4/IPv6, MAC addresses,
usernames in `/home/<user>` paths, labeled serial numbers, AWS EC2-family
instance/volume/interface IDs, email addresses) are stripped before the
artifact is written. A `redactions:` summary line reports what was removed.
`--keep-hostnames`/`--keep-ips` opt out of just those two classes (for
sharing within your own team); `--no-redact` disables the pass entirely,
printing a visible warning.

**Best-effort, not a guarantee** — the same standing caveat
`internal/source/sanitize.go`'s capture sanitizer already makes: free-text
log lines quoted inside a finding can still carry something the pattern
rules don't recognize as sensitive. Review the artifact before sharing it
somewhere sensitive. Full detail: `docs/THREAT_MODEL.md`'s "Local share"
section.

**Unlike `--blob` (above), which is deliberately NOT redacted** (a
support-offload tool that needs full fidelity), `dsd share --format blob` IS
redacted by default — same command family, different artifact, different
default, because the destination is different: `dsd health --blob` goes to
your own support team through a trusted channel; `dsd share` is designed for
wider distribution.

`dsd share --from <snapshot.json|bundle.tar.gz>` and `dsd share --last`
share a past run instead of collecting live data — no new network or file
access beyond reading the named file. The MCP tool `dsd_share` runs the same
pipeline for an AI agent, with redaction always on (no `--no-redact`
equivalent exposed over MCP) and the same CWD-confined path handling as
`dsd_capture`/`dsd_replay`/`dsd_diff`'s path arguments.

## The --share flag (planned, not yet implemented)

`--share` is currently a stub (hidden flag, no implementation).

When implemented, the following privacy decisions are locked in:

1. **Explicit consent prompt** — before any upload, dsd will display
   exactly what will be shared and require confirmation.

2. **Redaction by default** — hostname, IP addresses, and MAC addresses
   will be stripped or hashed before upload. Including them will need an
   explicit opt-in flag (name not yet decided).

3. **Link expiry** — shared links will expire after 24 hours by default,
   maximum 7 days. No permanent public pastes.

4. **No account required** — anonymous upload only.

5. **EU data residency** — if a share backend is built, data will be
   stored in the EU (GDPR compliance).

6. **End-to-end encrypted** — the report is encrypted locally with
   AES-256-GCM before upload. The decryption key lives only in the
   URL fragment (`#key`) which is never sent to the server. dashdiag.sh
   operators cannot read shared reports. A server breach yields only
   encrypted blobs — no keys, no plaintext, no identity data.

7. **Air-gap alternative** — `--report` (local file) will always remain
   the zero-network alternative for air-gapped environments.

Full technical design: `docs/share-e2e-encryption-design.md`

These decisions are final and will not be changed without a major version
bump and changelog notice.

---

## Network calls

**Off by default.** Every network call dsd can make **on its own initiative —
without you naming a target on the command line** — is gated behind one
policy, `platform.NetworkAllowed()`, which defaults to false. Opt in per-run
with `dsd health --network`, or persistently with `DSD_ALLOW_NETWORK=1` (e.g.
for a cron job). `DSD_OFFLINE=1` is a hard override in the other direction: it
forces offline even if `--network`/`DSD_ALLOW_NETWORK` are also set — an
explicit request to go offline always wins over a request to allow network, so
a script that already sets `DSD_OFFLINE=1` cannot be made to phone out by an
environment that also happens to export `DSD_ALLOW_NETWORK=1` (e.g. a shared
CI image).

A separate, smaller category is **not** gated, deliberately: commands whose
entire purpose is a network action you invoked directly, naming the target
yourself, right now — `dsd fleet <host>` (SSH, your `~/.ssh/config`), `dsd tls
--endpoint <host:port>` (a TLS handshake to the address you just typed), and
`dsd update` (checks/downloads a release because you ran `dsd update`). These
are not "dsd phoning out on its own" — they're the direct effect of a command
whose name says what it does, the same way `--network` gating `curl` itself
would make no sense. Gating them behind an additional flag would be friction
with no privacy benefit: you already named the target in the same breath.

The one exception is `DSD_OFFLINE=1`, which still wins here: `dsd fleet` and
`dsd update` refuse to run (exit 3, "offline forced by DSD_OFFLINE") and `dsd
tls --endpoint` refuses to dial, without ever starting `ssh`/`scp` or opening a
connection.

With the default left alone, dsd behaves exactly as this document has always
promised: no telemetry, no DNS lookups, no update checks, no outbound call of
any kind. Every call site below degrades to an explicit "not measured" signal
(never a fabricated pass/fail) when network is disallowed.

The full list, opted into with `--network`/`DSD_ALLOW_NETWORK`:

| Call | Contacts | When |
|---|---|---|
| Connectivity/DNS probe | `8.8.8.8` (ping), `github.com` (resolve) | default `dsd health` network section |
| Cloud-metadata detection | link-local instance metadata service | most standalone subcommands (picks accurate cloud IO thresholds for the exit code) — not commands that don't reach a diagnostic result, e.g. `dsd tls`, `dsd update`, `dsd diff`, `dsd sanitize`, `dsd mock`, `dsd capture` (without `--raw`) |
| Update nudge | `api.github.com` | interactive runs, at most once per 24h |
| CVE enrichment | `access.redhat.com` (discloses the CVE ID) | `dsd cve` on RHEL-family distros only |
| NFS reachability | the NFS server from your mount table | default NFS collector, non-loopback mounts |
| SteamOS CDN/update checks | `steamdeck-images.steamos.cloud`, `steamdeck-atomupd.steamos.cloud` | SteamOS only |
| macOS clock drill-down | `time.apple.com` (sntp) | the inline drill-down under a Clock WARN/CRIT finding in `dsd health`, macOS only |
| Configured service probes | the host:port entries under `services:` in `~/.dsd.yaml` | `dsd services`, `dsd services deep` |

Package-manager reads remain local-cache-only regardless of the network
setting — they were never gated by this policy because they were never a
network call to begin with:
- `apt-get -s upgrade` (simulated, reads local cache only — no network)
- `dnf updateinfo` (reads local metadata cache — no network if cache is current)
- `pro security-status` (reads local Ubuntu Pro state — no network if not attached)

If your environment blocks all outbound traffic, dsd works correctly with the
default left alone — nothing above runs unless you opt in.

---

## GDPR / data protection

dsd does not process personal data in the legal sense — it reads
technical system metrics. No individual can be identified from dsd output
alone.

If you use `--report` to generate a file and share it with a third party,
you are responsible for ensuring that sharing complies with your
organisation's data handling policies.

---

## Reporting privacy concerns

If you find a behaviour that contradicts this policy, please open an
issue at https://github.com/keyorixhq/dashdiag/issues with the label
`privacy`.

Security vulnerabilities should be reported via `SECURITY.md`.
