# DashDiag (`dsd`)

[![CI](https://github.com/keyorixhq/dashdiag/actions/workflows/ci.yml/badge.svg)](https://github.com/keyorixhq/dashdiag/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/keyorixhq/dashdiag/badge)](https://scorecard.dev/viewer/?uri=github.com/keyorixhq/dashdiag)

**OBD diagnostics for your Linux server.**

Your car has had a health scanner since 1996. Plug it in, get:
*"cylinder 3 misfire, coolant temp sensor reading high."* No guessing.

`dsd` does the same for Linux. One command. Full picture. A few seconds.
No agents. No cloud. No registration required. Single binary over SSH.

---

## Try it in 10 seconds

```bash
curl -fsSL https://raw.githubusercontent.com/keyorixhq/dashdiag/main/install.sh | sh
```

No target machine yet? `dsd demo` renders a real diagnosis of a simulated
broken host — same render pipeline as a live run, zero setup, no network,
always exits `0`:

![dsd demo](docs/assets/demo.gif)

```
$ dsd demo

⚡ DashDiag (dsd) v0.6.10 — DEMO: simulated host, not this machine. Run `sudo dsd health` for yours.
db-prod-02 · Rocky Linux 9.4
────────────────────────────────────────────────────────
CPU Load     ✅  44% (load avg 7.2 across 16 CPUs)
Memory       ✅  58/64 GB (90%)
Swap         ✅  1.2 GB used
Disk         ✅  / 61%
IO           ⚠️  nvme0n1 await 24 ms — elevated disk latency
Drives       ❌  /dev/sdb SMART health FAILED — drive may be failing, back up immediately
Network      ✅  bond0 2x10Gbps  gw <1 ms
Systemd      ✅  boot 21s
Logs         ⚠️  12 disk I/O errors in dmesg in the last hour (sdb)
Hardening    ✅  sshd hardened
Firewall     ✅  firewalld  running
Top catch: /dev/sdb SMART health FAILED — drive may be failing, back up immediately (drives) → to inspect: smartctl -a /dev/sdb
────────────────────────────────────────────────────────
❌  Drives: /dev/sdb SMART health FAILED — drive may be failing, back up immediately
   → note: a FAILED self-assessment means the drive predicts its own failure — replace it
   → to inspect:
     smartctl -a /dev/sdb
     dmesg | grep -i 'error\|failed\|reset'
⚠️  IO: nvme0n1 await 24 ms — elevated disk latency
   → to inspect: iostat -x 1 5
⚠️  Logs: 12 disk I/O errors in dmesg in the last hour (sdb)
   → to inspect: dmesg -T | grep -i 'I/O error'

/dev/sdb's SMART self-check has moved from pass to FAILED — the drive is now predicting its own failure, not just running slow.
Rising I/O latency (24ms await) and a burst of I/O errors in dmesg over the last hour are the drive's death throes, not routine noise.
Back up whatever's on sdb right now, then replace the drive — don't wait for it to go fully dark.
```

That's the thing a healthy box can never show you: the causal chain from
symptom (elevated I/O latency) to structural cause (a failing drive) to fix
(back it up now). `dsd demo --list` shows four more scenarios (a Proxmox
backup gap, a VMware SCSI-timeout gotcha, a Docker host meltdown, an
actively-exploited CVE); `dsd demo <name>` renders any of them.

---

## Diagnose your own host

Point it at a real machine — read-only, no agent, no config required:

```bash
sudo dsd health
```

```
$ sudo dsd health

CPU Load     ✅  3%
CPU Thermal  ✅  44°C
Memory       ✅  0.6/13 GB (4%)
Swap         ✅  0 MB used
Disk         ✅  4 mounts, max 28% (/boot)
IO           ✅  0.6 ms (nvme1n1)
Drives       ✅  2 drives  healthy
LVM          ✅  1 VG
Network      ✅  bond0 1Gbps  gw <1 ms
Bonding      ✅  bond0  2/2 slaves up  active-backup
Systemd      ✅  boot 30s
Processes    ✅  304 processes, 2 runnable
FDLimits     ✅  1k open
Entropy      ✅  256/256 bits
Clock        ✅  ±0 ms
Logs         ⚠️  journald volatile — logs lost on reboot
Sysctl       ⚠️  vm.swappiness=60 (recommended: ≤10 for servers)
KernelSec    ℹ️  SELinux enforcing
Hardening    ✅
Battery      ✅  100%
OOM          ✅  0 events
Sessions     ✅  2 sessions  1 remote
CPUFreq      ✅  performance  3820/4465 MHz
Top catch: vm.swappiness=60 is high for a server (sysctl) → to fix: sysctl -w vm.swappiness=10
────────────────────────────────────────────────────────
⚠️  Sysctl: vm.swappiness=60 is high for a server
   → to fix:    sysctl -w vm.swappiness=10
   → to persist: echo 'vm.swappiness=10' >> /etc/sysctl.d/99-dsd.conf
done in 1.3s
```

`Top catch` is the single most important line on a busy host: the highest-
severity finding, with a correlated root cause preferred over one of the
symptoms it explains — so on a bad day you read one line, not twenty-two.

---

## Share the diagnosis

Found something? `dsd share` turns it into one pasteable artifact — with
secrets, tokens, hostnames, and IP addresses redacted by default. Paste it
into a ticket, a Slack thread, or hand it straight to your AI agent:

```
$ dsd share --format text --stdout

<host> · Ubuntu 24.04 LTS · dsd v2.10.0
2026-09-23 16:21:24 UTC

Verdict: CRIT — 1 critical, 2 warning
Top catch: container "payments-api" is crash looping (restarted >5 times); 3 container OOM kill(s) in the last hour (docker) → to inspect: docker logs payments-api --tail 50

[CRIT] docker — container "payments-api" is crash looping (restarted >5 times); 3 container OOM kill(s) in the last hour → fix: to inspect: docker logs payments-api --tail 50 (https://dashdiag.sh/checks/docker)
[WARN] hardening — container "ci-runner" mounts /var/run/docker.sock — full host root from inside the container → fix: note: a compromised container with the socket = host takeover (https://dashdiag.sh/checks/hardening)
[WARN] memory — memory at 92% — OOM kill risk → fix: to inspect: docker stats --no-stream (https://dashdiag.sh/checks/memory)

— dsd v2.10.0 · https://github.com/keyorixhq/dashdiag · https://dashdiag.sh/?src=share
```

No backend, no upload, no network — just a local file (or stdout with
`--stdout`). `--format md|html|blob` produce the full markdown/HTML report or
the existing `--blob` encoding instead; `dsd share --from bundle.tar.gz` or
`--last` shares a past run. `--no-redact` opts out (with a warning);
`--keep-hostnames`/`--keep-ips` opt out selectively. Redaction is
best-effort — see [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md#6-local-share--dsd-share--dsd_share)
for what it does and doesn't catch.

---

## Use it from your AI agent

```bash
claude mcp add dsd -- dsd mcp
```

`dsd mcp` starts a Model Context Protocol server over stdio, giving an agent
five tools: `dsd_health` (the full pipeline as JSON), `dsd_capture` (record a
bundle for offline replay), `dsd_replay`/`dsd_diff` (replay or diff a
captured bundle), and `dsd_share` (a redacted, pasteable summary — the same
artifact the section above produces, on demand). Works with any MCP client,
not just Claude Code.

An agent reasoning about a broken host needs *deterministic, citable* ground
truth, not its own guess dressed up as one — and every `dsd` tool is
read-only, so pointing an agent at them never risks it "fixing" its way into
a worse outage.

---

## Install

The quickest way — detects your OS and architecture, grabs the latest release:

```bash
curl -fsSL https://raw.githubusercontent.com/keyorixhq/dashdiag/main/install.sh | sh
```

Or pick a package:

```bash
# Debian / Ubuntu — .deb attached to every release
sudo dpkg -i dsd_*_amd64.deb

# RHEL / Fedora / Rocky / AlmaLinux / openSUSE — .rpm attached to every release
sudo rpm -i dsd-*.x86_64.rpm

# AppImage — single self-contained file, survives immutable-rootfs distros
chmod +x dsd-*-x86_64.AppImage && ./dsd-*-x86_64.AppImage health
# No FUSE / libfuse2 on the box (common on minimal & immutable distros)? Run
# without it — no mount needed:
#   ./dsd-*-x86_64.AppImage --appimage-extract-and-run health
```

Or grab the raw binary directly:

```bash
# Linux (amd64)
curl -sSL https://github.com/keyorixhq/dashdiag/releases/latest/download/dsd-linux-amd64 \
  -o /usr/local/bin/dsd && chmod +x /usr/local/bin/dsd

# macOS (Apple Silicon)
curl -sSL https://github.com/keyorixhq/dashdiag/releases/latest/download/dsd-darwin-arm64 \
  -o /usr/local/bin/dsd && chmod +x /usr/local/bin/dsd

# macOS (Intel)
curl -sSL https://github.com/keyorixhq/dashdiag/releases/latest/download/dsd-darwin-amd64 \
  -o /usr/local/bin/dsd && chmod +x /usr/local/bin/dsd

# No curl on the box? swap it for wget:
wget -qO /usr/local/bin/dsd \
  https://github.com/keyorixhq/dashdiag/releases/latest/download/dsd-linux-amd64 \
  && chmod +x /usr/local/bin/dsd
```

Or build from source (requires Go 1.27+):

```bash
git clone https://github.com/keyorixhq/dashdiag
cd dashdiag && make install
```

Or run the container image (multi-arch, signed, distroless):

```bash
docker run --rm ghcr.io/keyorixhq/dashdiag health
```

**A container only sees itself.** By default that image diagnoses the
*container* it runs in, not the host underneath it — dsd says so with a
one-line notice. To diagnose the host instead, share the host's process,
network, and filesystem views with the container; see
[`docs/CONTAINER.md`](docs/CONTAINER.md) for the exact `docker run` flags and
a table of which checks work, degrade, or stay unavailable in each mode.

---

## Commands

| Command | What it does | Time |
|---|---|---|
| `dsd demo` | Simulated broken-host diagnosis — no hardware, no network needed | instant |
| `dsd health` | Full system snapshot — CPU, memory, disk, network, security | ~5s |
| `dsd cpu` | Load, frequency, temperature, top processes | ~1s |
| `dsd disk` | Filesystems, SMART, ZFS, LVM RAID, btrfs health | ~3s |
| `dsd net` | Interfaces, bond slaves, latency, DNS, TCP states | ~5s |
| `dsd gpu` | GPU temperature, VRAM, utilisation (NVIDIA + AMD) | ~5s |
| `dsd hardware` | Physical drives, thermals, memory, NVMe | ~5s |
| `dsd cve` | CVE scan via dnf/apt/zypper advisories | ~3s |
| `dsd cve --oval-scan` | CVSS-scored scan against OVAL feed | ~10s |
| `dsd docker` | Container health, volumes, crash loops | ~5s |
| `dsd k8s` | Kubernetes nodes, pods, restarts, OS-layer checks | ~15s |
| `dsd kvm` | libvirt VMs, networks, storage pools, disk errors | ~5s |
| `dsd pve` | Proxmox VE — VMs/CTs, storage, cluster quorum, backups | ~15s |
| `dsd guest` | Tenant health — auto-detects container/VM/cloud; splits what you fix vs. evidence for your provider | ~5s |
| `dsd aws` | EC2 guest — ENA/EBS silent throttles, IMDS posture, spot rebalance, SSM | ~10s |
| `dsd azure` | Azure VM — Accelerated Networking, waagent, host caching, temp disk | ~10s |
| `dsd gcp` | GCE guest — guest agent, host-maintenance policy, OS Login, time sync | ~10s |
| `dsd oci` | OCI instance — IMDS v2 posture, cloud agent, time sync, VNIC ring health | ~10s |
| `dsd timeline` | Unified incident timeline — journal + dmesg + load | ~5s |
| `dsd fleet` | Run `dsd health` across many hosts over SSH — one aggregated table | varies |
| `dsd security` | SSH config, SELinux/AppArmor, sudoers, failed logins | ~3s |
| `dsd cis` | CIS/STIG compliance benchmark (Ubuntu/RHEL/SUSE) | ~5s |
| `dsd tls` | TLS certificate expiry — local files + remote endpoints | ~3s |
| `dsd services` | Check TCP/HTTP endpoints are actually reachable | ~5s |
| `dsd logs` | OOM kills, segfaults, crash loops, journal errors | ~3s |
| `dsd proc <pid>` | Deep process inspect — memory map, FDs, connections | ~3s |
| `dsd explain <topic>` | What a check means, how it's judged, how to fix it (offline reference) | instant |
| `dsd share` | Redacted, shareable diagnosis — markdown/HTML/text/blob | ~1–3s |
| `dsd inventory` | Hardware/software inventory export for a CMDB (JSON/CSV) | ~5s |
| `dsd baseline` | Save, list and diff golden baselines for drift detection | instant |
| `dsd capture` | Convert `dsd health --json` output into a replayable fixture YAML | instant |
| `dsd compare` | Compare health snapshots across multiple hosts | varies |
| `dsd containerd` | Standalone containerd health — socket, service state, namespaces, container counts | ~5s |
| `dsd cron` | Cron daemon status, job failures, anacron staleness | ~5s |
| `dsd db` | Local PostgreSQL, MySQL/MariaDB and Redis/Valkey health | ~5s |
| `dsd decode` | Decode a shared report blob into a readable diagnosis | instant |
| `dsd diff` | Diff two capture bundles — what changed between them (offline) | instant |
| `dsd examples` | Real-world usage workflows | instant |
| `dsd history` | Recent health-run history from the local state store | instant |
| `dsd hook` | Install login, git, CI and systemd-timer hooks (`dsd hook install`) | instant |
| `dsd mcp` | MCP server — expose dsd tools to AI agents over stdio | long-running |
| `dsd migrate` | Certify a Linux guest came across a hypervisor/cloud migration clean | varies |
| `dsd mock` | Render a health output from a YAML fixture — no hardware needed | instant |
| `dsd policy` | Manage policy files for CI gates (`dsd policy init`, `dsd health --policy FILE`) | instant |
| `dsd processes` | Zombies, hung processes, top CPU and memory | ~3s |
| `dsd replay` | Re-run the full health check against a raw capture bundle (offline) | instant |
| `dsd sanitize` | Redact secrets from an existing capture bundle (best-effort) | instant |
| `dsd steamos` | Steam Deck / SteamOS health — RAUC slots, rootfs, session, /var, Wi-Fi | ~5s |
| `dsd story` | Narrative incident timeline from captured health snapshots | instant |
| `dsd thermal` | CPU temperature, core temps, sensor details | ~3s |
| `dsd tips` | All DashDiag tips and shortcuts | instant |
| `dsd update` | Self-update to the latest release (minisign-signed checksums, then SHA-256 of the binary) | varies |

Every diagnostic command supports `--json` for scripting and `--plain` for CI output. `dsd tips` and `dsd examples` are static text and ignore `--json`.

**Useful `dsd health` flags:**

| Flag | What it does |
|---|---|
| `--watch` | Refresh on an interval and highlight what changed since the last tick (🆕 new / ✅ resolved / ↕ severity) |
| `--explain` | After the verdict, explain each flagged subsystem and how to fix it |
| `--nagios` | One-line monitoring-plugin output (Nagios/Icinga/check_mk), exit 0/1/2 |
| `--prometheus` | Prometheus exposition metrics for node_exporter's textfile collector or scraping |

---

## When things break

When a check fires WARN or CRIT, `dsd` tells you what's causing it — not just that something is wrong:

```
$ sudo dsd health

Memory       CRIT  RAM at 94% (1.0 GB free of 16 GB)
   Top processes by memory:
   PID    MEM%  RSS     COMMAND
   12345  31.4  5.0 GB  postgres
   23456  18.2  2.9 GB  java

Disk         CRIT  /var/log at 97% (2.1 GB of 50 GB used)
   Largest directories:
   18 GB   /var/log/nginx
    3 GB   /var/log/syslog.1

LVM          CRIT  volume group data-vg is 100% full — 1 missing PV(s), data at risk
   → to add PV: pvcreate /dev/sdb && vgextend data-vg /dev/sdb
```

No "check your logs." No copy-paste detour. The cause is where the verdict is.

---

## Incident timeline

After an overnight incident, `dsd timeline` reconstructs what happened:

```
$ sudo dsd timeline

02:17  Memory ↓ CRIT — RAM at 97% (0.3 GB free)
02:17  IO     ↓ CRIT — disk latency 28.5ms (10× baseline)
02:17  Logs   ↓ CRIT — 5 OOM kills: postgres, coredns, traefik
02:18  Logs   ↓ CRIT — kernel: EXT4 error on sda1 (I/O error)
02:31  Memory ↑ OK — recovered after OOM kills
02:31  IO     ↑ OK
03:15  Disk   ↓ WARN — /var/log at 89% (OOM logs accumulated)
```

One command. No log diving. Full post-mortem in seconds.

---

## CVE scanning

```bash
# Check pending advisories via package manager
sudo dsd cve --all

# CVSS-scored scan against OVAL feed (air-gap friendly)
sudo dsd cve --oval-scan

# Check a specific CVE
sudo dsd cve CVE-2024-3094
```

Works on RHEL, Fedora, Rocky, AlmaLinux, CentOS (dnf), Debian, Ubuntu (apt/dpkg),
openSUSE, SLES (zypper). Supports RHEL, Ubuntu/Debian, and SUSE OVAL feeds.

---

## Disk health

```bash
$ sudo dsd disk

Filesystems (4)
  ✅  /              xfs    14.0G / 100.0G   (14%)
  ✅  /boot          xfs     0.3G /   1.0G   (28%)
  ⚠️  /var/log       xfs    44.8G /  50.0G   (90%)  ← high usage
  ✅  /data          ext4    2.1G / 200.0G    (1%)

LVM (2 VGs)
  ✅  data-vg        200.0GB total  197.9GB free  (99%)
  ❌  root-vg        100.0GB total    0.0GB free  (0%)  ← CRIT: VG full
  RAID/mirror LVs (1):
  ❌  root-vg/mirror_root  raid  DEGRADED
       ❌ 1 missing PV(s) — data at risk

NVMe drives (2)
  ✅  nvme0n1  SK Hynix  1TB   SMART: healthy  temp: 38°C  written: 12.4 TB
  ✅  nvme1n1  SK Hynix  1TB   SMART: healthy  temp: 36°C  written: 11.2 TB
```

Detects: LVM RAID degradation, missing PVs, thin pool saturation, btrfs missing
devices, ZFS pool faults, SMART pre-failure, high I/O latency.

---

## Network bonding

```bash
$ sudo dsd net

Interfaces (1)
  ✅  bond0   192.168.1.100   1000 Mbps  ← primary

Bond interfaces (1)
  ⚠️   bond0   active-backup   DEGRADED — 1/2 slaves up
      ❌  eno1          MII:down  1000 Mbps  18 link failures
      ✅  enp6s0f3u1   MII:up    1000 Mbps  [USB]  ← active

Connectivity
  ✅  Gateway ping:     0.8 ms
  ✅  Internet ping:    6.0 ms
  ✅  DNS resolution:   3.0 ms
```

Detects RAID1 bonding degradation, missing slaves, USB NICs in production bonds,
link failure counts, active slave tracking.

---

## Tenant-side: containers, VMs & cloud

Inside a container, a VM, or a cloud instance, the real question is *"am I a healthy
tenant — and what's the host's fault?"* `dsd guest` answers it. It auto-detects the layer
(Docker/Podman/LXC/Kubernetes · VMware/KVM/Proxmox · **AWS / Azure / GCE**) and splits
findings into **what you can fix** vs. **evidence to hand whoever runs your platform**:

```bash
$ dsd guest    # on a VMware VM, an EC2 instance, a container — auto-detected

🟧 EC2 guest — m5.large

── Your instance — you can fix these ───────────────────────
  ⚠️  IMDSv1 is enabled — instance credentials reachable via a token-less request
       → aws ec2 modify-instance-metadata-options --http-tokens required

── AWS-imposed limits — evidence to share with AWS support ──
  ⚠️  EBS nvme1n1: volume IOPS limit exceeded — IO is being throttled right now
       → raise provisioned IOPS (gp3/io2), or use a larger / EBS-optimized instance
```

The split is the point: you self-serve what you own, and the tickets you *do* open arrive
pre-attributed to the host, with proof. Platform-specific entry points exist too —
`dsd guest` (auto-detects VMware, KVM, Proxmox and container guests; `dsd vmware` still works but is hidden), `dsd aws`, `dsd azure`, `dsd gcp`, `dsd oci` — each catching the *silent* failures the
provider's own console won't surface (a CPU/memory limit throttling you, EBS/ENA throttles,
Azure Accelerated-Networking that reads "enabled" but never attached). `dsd guest
--report-html` writes a self-contained, printable report to share.

Detection is automatic and silent on bare metal, and the same guest-side checks fold into
`dsd health` so a full snapshot flags them in context.

---

## Fleet — many hosts at once

Run `dsd health` across an entire fleet over plain SSH and get one aggregated verdict
table — no agent, no backend, no central server. It shells out to the SSH you already have:

```bash
$ dsd fleet web1 web2 db1

HOST   STATUS  CRIT  WARN  TIME    TOP ISSUE
web1   OK      0     0     1240ms
web2   WARN    0     2     1310ms  Sysctl: vm.swappiness=60 high for a server
db1    CRIT    1     3     1880ms  Disk: /var/log at 97% (2.1 GB of 50 GB used)

3 host(s): 1 OK · 1 WARN · 1 CRIT · 0 unreachable
```

`--hosts-file prod.txt` reads one host per line. `--bin ./dsd` scp's the binary to hosts
that don't have it yet. `--json` feeds dashboards; `--concurrency` tunes parallelism.

---

## CI / scripting

`dsd` follows Unix conventions by design:

```bash
# Gate a deploy on server health
ssh deploy@$SERVER 'dsd health' || exit 1

# Parse CRIT checks from JSON
ssh $SERVER 'dsd health --json' | jq '.checks[] | select(.status == "CRIT")'

# Multi-server sweep (or just: dsd fleet web1 web2 db1 db2)
for host in web1 web2 db1 db2; do
  echo "=== $host ==="
  ssh $host 'dsd health --plain'
done
```

**Exit codes:** `0` = healthy, `1` = warnings (or one or more checks couldn't
determine something), `2` = critical issues, `3` = the tool itself couldn't
produce a verdict (bad `--policy` file, etc.) — see COMPATIBILITY.md. A usage
error (unknown flag or command, bad `--output`, missing replay bundle) exits `1`,
the same as a warning, so do not gate on the exit code alone when a typo is
possible. `--prometheus` and `--blob` always exit `0`; read `dsd_health_status`
or the blob's verdict instead.

No agent. No port. No registration required. Works wherever SSH works.

Running in GitHub Actions? `keyorixhq/dashdiag` is also a composite Action —
install + policy gate + a redacted report artifact in one step. See
[`docs/CI.md`](docs/CI.md).

---

## Monitoring integration

Drop `dsd` into an existing monitoring stack — the exit codes already match the
Nagios spec, so there's no wrapper script:

```bash
# Nagios / Icinga / check_mk / Sensu — one-line status + exit 0/1/2
dsd health --nagios
# → DASHDIAG WARNING - 2 warning: Swap, Hardening

# Prometheus — write metrics for node_exporter's textfile collector
dsd health --prometheus > /var/lib/node_exporter/textfile_collector/dsd.prom
# → dsd_check_status{check="disk"} 0
#   dsd_health_status 1

# Watch an incident unfold — refresh and show only what changed
dsd health --watch --watch-interval 5s
```

---

## Distro support

Tested on **24 Linux distributions** plus macOS: every major package manager,
four init systems (systemd, OpenRC, sysvinit, runit), glibc and musl.

| Family | Distributions |
|---|---|
| Debian / apt | Debian 12 and 13, Ubuntu 24.04 and 26.04, Linux Mint 22, Kali Rolling, Devuan 6 (sysvinit) |
| RHEL / dnf | RHEL 10, AlmaLinux 9 and 10, Rocky Linux 10, CentOS Stream 8 and 10, Fedora 43 and 44, Oracle Linux 9 and 10, Amazon Linux 2023 |
| SUSE / zypper | openSUSE Leap 16, openSUSE Tumbleweed, SLES 16 |
| Immutable | Fedora CoreOS 44, openSUSE Leap Micro 6.2 (transactional-update), NixOS 25.05 |
| Independent | Arch Linux, Artix Linux (OpenRC), Gentoo (Portage), Alpine 3.22 and 3.23 (musl, OpenRC), Void Linux (runit), VMware Photon OS 5 (tdnf) |

Environments: bare metal (Intel, AMD, Apple Silicon), Proxmox VE (LXC and KVM),
VMware guests, AWS EC2 (x86_64 and Graviton), Azure, Oracle Cloud (Ampere A1),
Scaleway (AMD EPYC and Arm Neoverse), and Kubernetes nodes (kubeadm, k0s, RKE2, MicroK8s).

SteamOS (Steam Deck): the SteamOS checks are validated on a Debian UEFI VM built
to present as a Steam Deck (real `rauc`, Jupiter DMI); a run on physical Deck
hardware is still pending.

Per-platform evidence and validation depth (real hardware, VM or container):
[`docs/PLATFORM_COVERAGE.md`](docs/PLATFORM_COVERAGE.md).

Requires: Linux kernel 4.18+ or macOS 12+. Single binary, no dependencies.

---

## Design principles

- **Observes and explains. Never changes the host.**
- **Read-only** — no writes to the system, ever
- **No agent** — binary runs on demand, nothing stays resident
- **No cloud** — all data stays on the machine
- **Fast** — most commands complete in a few seconds
- **Distro-aware** — detects package manager, init system, container runtime, and hypervisor automatically
- **Composable** — `--json`, `--plain`, exit codes designed for scripting

---

## Network access

**Off by default.** A handful of checks (connectivity/DNS probes, cloud-metadata
detection, the update nudge, CVE enrichment on RHEL, NFS/SteamOS reachability,
`dsd services`' configured port probes) are more accurate with a network call —
dsd never makes one unless you ask:

```bash
dsd health --network          # opt in for this run
DSD_ALLOW_NETWORK=1 dsd health  # opt in via env, e.g. for a cron job
```

`DSD_OFFLINE=1` always forces offline — it overrides `--network` and
`DSD_ALLOW_NETWORK` even if both are also set; `dsd update` and `dsd fleet`
refuse to run under it (exit 3). See `PRIVACY.md` for the full
list of network-adjacent call sites and what each one is for.

---

## Built by

[Keyorix S.L.](https://keyorix.io) — Valencia, Spain.

---

## License

MIT — see [LICENSE](LICENSE).
