# Changelog

All notable changes to DashDiag are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

> Note: this file was not maintained between v0.2.0 and v0.6.8 — those releases
> are documented in [GitHub Releases](https://github.com/keyorixhq/dashdiag/releases)
> (auto-generated notes). Resumed at v0.6.9.

---

## [Unreleased]

## [2.11.0] - 2026-12-31

### Behaviour changes (read before upgrading)

These change an exit code, a verdict or a JSON value that a script may read. Details and the before/after tables are in `COMPATIBILITY.md` §4.

- **A GPU the vendor stack does not serve is now a finding** (`dsd health --gpu`, `dsd gpu`): a card bound to its driver that nvidia-smi does not list, or that has no DRM device, is CRIT (exit `2` instead of `0`); nvidia-smi output dsd cannot read is an unverified WARN (exit `1` instead of `0`) (#1386).
- **Full GPU memory is judged by who holds it.** Held mostly by a recognised inference server: INFO, exit `0` instead of `1` or `2`. Held by other processes or by no listed process: WARN, no longer CRIT from 95 %. Holder list unreadable: INFO (#1388).
- **`throttling` in the GPU JSON changes meaning**: true only when the power cap holds the card back. It is no longer true at a cap that is the hardware maximum; `at_power_limit` carries the old meaning (#1388).
- **An NVIDIA GPU at its power cap is INFO, not a WARN**, when the cap is the hardware maximum and the temperatures are normal, as AMD cards already were (#1388).
- **Input that was silently accepted is now an error** (`dsd compare`, `dsd decode`, `dsd tls`, `--policy`, `dsd fleet`). `dsd compare` and `dsd decode` reject a JSON document that is not a dsd report (`{}`, `null`, `{"error":"..."}`), also with `--json`; `dsd compare` rejects a stray `]`/`}` between reports instead of dropping the later hosts. A `--policy` file with an unknown key, a threshold or count written as `0`, a negative count, a warn level above its crit level, an empty file or a second YAML document exits 3. `dsd tls --endpoints-file` that is missing, unreadable or empty is an error. See COMPATIBILITY.md. (#1366)
- **`dsd tls <file>`**: a certificate that is not valid yet is CRIT, and the worst certificate of the chain decides, so an expired intermediate behind a good leaf now raises the exit code (#1366).
- **`dsd disk`** follows the worse of the space and inode level, with the thresholds of `dsd health`: a filesystem out of inodes is no longer OK (#1372).
- **`dsd health --deep`**: a slice or unit above 90 % of its memory limit is WARN, not CRIT, because the usage includes reclaimable page cache (#1373).
- **A JSON or YAML report that cannot be written exits `3`** with the reason on stderr, instead of an empty output behind a normal exit code (#1367).

### Added
- `dsd health` now checks every memory-limited container, VM scope and service (LXC and Proxmox VE containers, `qemu.slice` VMs, systemd services, Docker and Podman containers) on cgroup v2 hosts. A new `CgroupMemory` finding reports a group that is at its limit with almost no page cache left and is stalling now (memory "full" pressure, or program pages re-read from disk at a rate measured during the run), for example "container 123 (app-ct) is out of memory (4.0 of 4.0 GB, swap full) and keeps re-reading its programs from disk (40 MB/s); 57 of 57 hung processes are in it". Its hints give the command that raises that limit (`pct set`, `qm set`, `systemctl set-property … MemoryMax=`, `docker update`, `podman update`). A limit full of reclaimable cache, lifetime counters alone, cgroup v1 and older replay bundles give no finding. (#1373)
- A new `Memory-Limit Thrashing` correlation joins such a group with hung processes or an IO/memory stall on the host, so the top catch names the container instead of the symptoms. (#1373)
- The hung-process finding says which cgroup holds most of the hung processes, and `hung_procs[].cgroup` carries each one's cgroup v2 path in `--json`. (#1373)
- `dsd health` and `dsd processes` name the largest process when its private memory (RssAnon) is at least 32 GiB and at least 20% of RAM: "largest process: NAME (pid N) holds 59.0 GB of private memory, 46% of RAM". It is INFO only and never changes the exit code. Shared memory is not counted, so a database's shared buffers do not trigger it. `processes.largest` is new in the JSON. (#1374)
- `dsd health` says when one of the largest processes grew a lot since the previous run on the same host: "core.test (pid 123) grew from 59.0 GB to 83.1 GB in 32 min". It is INFO only and never changes the exit code. It compares only the same process (same boot, pid and start time) and stays quiet unless the process grew by at least 4 GiB and 25%, now holds at least 10% of RAM, had been running for at least an hour, and the runs are at least 10 minutes apart. `processes.tracked` is new in the JSON and in saved baselines: up to 5 process names (never command lines), with start times and memory sizes. (#1375)

### Changed
- Full GPU memory is judged by who holds it. From 85 % VRAM use, `dsd health` and `dsd gpu` read the processes holding the card's memory (AMD: `/sys/class/kfd`, NVIDIA: `nvidia-smi --query-compute-apps`). Memory held mostly by a recognised inference server (vLLM, SGLang, TGI, llama.cpp, Ollama, Triton, TensorRT-LLM, LMDeploy) is an INFO naming the server, pid and size, because these servers reserve memory by design (exit `0` instead of `1`/`2`). Memory held by other processes is a WARN naming the top holders, never CRIT. A large share held by no listed process is a WARN "no owner". An unreadable list is an INFO "holder unknown" with how to look. Command lines are never printed or stored. (#1388)
- `throttling` in the GPU JSON is now the verdict: false at a cap that is the hardware maximum with normal temperatures. The new `at_power_limit` keeps the old meaning (draw at 95 % of the cap or more). New per-device `holders`, `holders_status` and `holders_reason`. (#1388)
- A power cap set below the hardware maximum names both numbers in `dsd health` and `dsd gpu`, with how to raise it. NVIDIA reads `power.max_limit`, so an NVIDIA GPU at its maximum cap is the same INFO AMD cards give. (#1388)
- With three or more failed systemd units, the `dsd health` summary, the Systemd row, `--report` and `dsd share` print one finding ("14 units have failed: a, b, c, d, e, ... (+9 more)") with one set of hints, instead of one identical finding per unit. Units with their own advice (boot filesystems, zfs-import, D-Bus, mdmonitor, kdump) keep their own finding, and transient `run-u*`/`run-r*` units are listed last. JSON still has one insight per unit, and the level and exit code are unchanged. (#1374)

### Fixed
- A GPU the vendor stack does not serve no longer reads as healthy. `dsd health` and `dsd gpu` compare the cards the kernel has bound to `nvidia` or `amdgpu` with what nvidia-smi lists and with the DRM cards, by PCI address. A card bound but not listed (or with no DRM device) is a CRIT naming its address: exit code `2` where the host read `0` before. SR-IOV virtual functions, vfio-pci, nouveau and containers (which see only part of the host's GPUs) are left out. (#1386)
- nvidia-smi output dsd cannot read is no longer "no GPU". An exit `0` with no readable line ("No devices were found", "Unable to determine the device handle…") on a host with a card bound to `nvidia` is an unverified WARN carrying nvidia-smi's first line (exit `1` instead of `0`). Unreadable lines among readable ones, and rows followed by a non-zero exit, keep the readable GPUs and add the same WARN. (#1386)
- GPU findings on multi-GPU hosts name the card by PCI address (`GPU3 0000:07:00.0 (…)` for NVIDIA, `GPU 0000:83:00.0 (…)` for AMD and Intel instead of the DRM card number `GPU33`), and the `dsd gpu` block header shows it. JSON adds `pci_addr` per device and `missing`, `smi_unparsed`, `smi_unparsed_lines` per host; `index` is unchanged. (#1386)
- A check whose input could not be read no longer reads OK. When a file, directory or command a check needs fails with permission denied, an I/O error, a timeout, a command error, or is missing from a replay bundle, and the check found nothing else, `dsd health` now adds an INFO line "<check> not verified — could not read <input> (<why>)". It carries `unverified: true` and the matching `unverified_reason` (`needs_root`, `unreadable`, `timeout`, `collector_error` or `not_recorded`). A command that exits non-zero with only an error message counts as failed too (for example `dmesg` run without permission, or a BusyBox `dmesg` without `--time-format`). An absent file or tool is still a normal state and adds nothing. (#1381)
- `dsd replay` of a bundle recorded by an older `dsd` now names the inputs that bundle never recorded instead of reading those checks as OK. (#1381)
- The huge pages check no longer reads OK when `/sys/kernel/mm/transparent_hugepage/enabled` exists but cannot be read (permission denied, I/O error, or an input missing from a replay bundle). It now reports that the THP status was not verified and names the file. A kernel without transparent huge pages (no such file) still reports nothing. (#1380)
- The huge pages check no longer reads a transparent huge pages setting it could not parse (an empty or cut-off `/sys/kernel/mm/transparent_hugepage/enabled`) as "never". It now reports that the THP status was not verified, and keeps reporting the static huge page findings next to that note. (#1376)
- One NaN or infinite number from a collector no longer makes `dsd health --json` print nothing. A result that holds such a number is reported as an unverified check instead of a measured 0, and if a JSON or YAML report still cannot be written, dsd prints the reason to stderr and exits 3 instead of leaving an empty output behind a normal exit code. The same exit 3 applies to the other `--json` commands. (#1367)
- `ipmitool` sensors reading `nan` or `inf` are skipped as not read; `nan` and `inf` in the load average, the thermal files, cpu MHz, pressure (PSI), postgres replay lag, ping RTT and dmesg offsets are rejected instead of stored. (#1367)
- The unique remote IPs of `dsd sessions` are listed in sorted order instead of a different order on every run. (#1367)
- The `--deep` cgroup check no longer calls a slice or unit at more than 90% of its memory limit CRIT with "at 100% the kernel will OOM-kill processes": the usage includes page cache, which is reclaimed first, so it is now WARN with a note pointing to the `CgroupMemory` check. The deep check also never visited Proxmox containers (`lxc/<id>`) or individual VM scopes; the new check does. (#1373)
- A filesystem that runs out of inodes now points at the cause. The `dsd health` details list directories by file count with their share of the used inodes and descend to the directory that explains the total, instead of the largest directories by size. A count that hit the time or entry limit shows as "more than N" and is listed first. (#1372)
- The largest-directories table (space findings) lists a directory `du` could not finish in the time limit first, as "too big to measure in the time limit", instead of counting it among the entries that could not be measured. (#1372)
- The "could not be measured" note says what happened: permission denied, vanished, or the time limit. "run as root" is shown only for permission denied on a run that is not root. (#1372)
- `dsd disk` shows one verdict for a filesystem: the row follows the worse of the space and inode level with the thresholds `dsd health` uses (a filesystem at 100% of inodes was "OK" over "WARN inodes at 100%" while `dsd health` said CRIT), and the closing line counts the critical findings. (#1372)
- An inode CRIT hint explains that "No space left on device" with free space means inodes, how to find the consumers, and that ext4 cannot gain inodes without growing or recreating the filesystem. (#1372)
- The "Recent journal output" block under a failed systemd unit prints one line per journal line again; it printed the whole tail as one glued line. Escape sequences, carriage returns and bidi characters inside a line are still removed. (#1371)
- A message repeated in that tail is printed once with "(repeated N times)", so it no longer pushes the line that says why the unit failed out of the tail. The block also shows how the unit ended (systemd result and exit status) above the log. (#1371)
- The Processes row of `dsd health` says "510 processes, 3 runnable" instead of "510 running": the number was always every process, not the running ones. `processes.runnable` is new in the JSON. (#1371)
- CVE checks now match the whole CVE id: a host that only has `CVE-2024-12345` is no longer reported as affected by `CVE-2024-1234` (tdnf, pacman, SUSE OVAL). A dnf advisory whose text says "no match", or a zypper row whose summary says "no patch", is no longer mistaken for dnf's or zypper's own "nothing found" message, and dnf output that is only the "Last metadata expiration check" line is reported as not affected instead of vulnerable. (#1364)
- The sudoers audit now honours `Defaults !use_pty` and `Defaults !logfile`, ignores `NOPASSWD` in a trailing comment, reads `#1000` as a user id, joins backslash-continued rules, and lists rules for `ALL` such as `NOPASSWD:SETENV: ALL` and `NOPASSWD: /bin/ls, ALL`. Rules with option words in front of the tags (`TYPE=`, `ROLE=`, `CWD=`, `TIMEOUT=` and the like) and host specs joined by a bare colon (`h1=/bin/a:h2=NOPASSWD: ALL`) are still listed. A sudoers line it cannot read to the end is reported as unverified. The macOS sudoers audit uses the same reader. (#1364)
- The firewall audit no longer treats a ruleset that only declares named nftables objects (counter, quota, limit, ct helper, secmark, synproxy) as an active firewall, and no longer stops reading at a single line over 64 KiB. Rules that jump to chains named `num...` or `target...`, and VLAN interfaces named `Name...`, are no longer dropped, and a ping loss outside 0 to 100% is not accepted. (#1364)
- `dsd tls <file>`: a certificate whose `NotBefore` is in the future is reported `CRIT` (`not_yet_valid`); the worst certificate of a chain is reported (an expired intermediate no longer hides behind a good leaf, locally and for `--endpoint`); the other certificates of a CA bundle and the root of the chain are not judged; a key followed by a cut-off certificate is `ERR`; OpenSSL `TRUSTED CERTIFICATE` blocks are checked. (#1366)
- `dsd compare`: a check name listed twice in a report shows its worst status. (#1366)
- `dsd fleet --hosts-file`: a UTF-8 byte order mark and a trailing `# comment` are ignored; an IPv6 zone with characters other than letters, digits, `.`, `_`, `-` is rejected. (#1366)
- `dsd update`: a version with a sign (`v1.+2.3`) is not a clean release. (#1366)
- `dsd services` no longer prints "No services configured yet" when `~/.dsd.yaml` exists but cannot be used (malformed, unreadable, rejected): it prints the reason to stderr, also with `--json`. The exit code was and stays `1`. (#1369)
- A `~/.dsd.yaml` with settings nested deeper than 64 levels is refused right away, like any other config that cannot be parsed. A dot in a key counts as a level. A file of about 10 KB with one very deep path could take 10 seconds and 2.9 GB of memory before. The settings `dsd` knows are at most 3 levels deep. (#1369)

### Security
- **Every HTML report now discloses an external (`https://`) logo, not only the guest report.** The health, fleet and migration-wave reports printed a plain `<img>`; they now share one brand bar (`internal/render/brand.go`) with the guest report: `referrerpolicy="no-referrer"`, `loading="lazy"` and a visible note naming the third-party host that opening the report contacts. A file or `data:` logo gets no note, as before. (#1385)
- **SVG is now rejected in a `data:` logo URI too**, in any letter case and with parameters (`data:image/svg+xml;...`), with the same error as an SVG file. It already was for a file path; the documented promise ("SVG rejected") now holds for all three forms. `DATA:` and `data:IMAGE/PNG` are now read as data URIs instead of being tried as file names. (#1385)
- Release tooling that CI downloads (mcp-publisher, appimagetool, Go) is pinned and checked against a checksum (#1384).
- Secret scanning now catches passwords in connection strings. `.gitleaks.toml` adds the credential rules shared with the other keyorixhq repos: a password inside a database, broker or HTTP URL, `PGPASSWORD`-style variables, keyword DSNs, `CREATE ROLE ... PASSWORD`, and files that must never be committed (`.scratch/`, `.claude/`, `*.pw`, `.pgpass`, private keys, `.env`). Historical findings that are not credentials are pinned in `.gitleaksignore`. `scripts/ci/gitleaks-samples.py` checks the rules against positive and negative samples. (#1383)

### Tests and tooling
- `scripts/fake-gpu-matrix.py` runs a dsd binary against fake GPUs (root, Linux); see docs/RELEASE.md. (#1386)
- `source.LoadFiles` and `source.Loader`: load a saved bundle from memory instead of a directory, with the same decoder, checks and errors as `source.Load`. No change to `dsd`; used by tests and fuzz targets that build bundles in memory. (#1368)
- Test and fuzz speed only: bundle-driven tests and fuzz targets no longer write a bundle to a temporary directory to load it again. `FuzzVerdictMonotonic` now sets up to all 8 golden knobs in one input (26 bytes); earlier corpus entries keep their meaning. (#1368)
- Fuzz targets `FuzzGap2FleetHost`, `FuzzGap2Versions`, `FuzzGap2Policy`, `FuzzGap2PackedRefs`, `FuzzGap2CompareDecode`, `FuzzGap2CertFile`. (#1366)
- The CI test timeout is 1200 s (it was 600 s; the cmd package takes 400 to 500 s with the race detector). (#1367)

### Known limits of the GPU checks
- The NVIDIA checks new in this release (a card that is not listed, unreadable nvidia-smi output, memory holders, the maximum power cap) were tested with synthetic data only. Output formats follow `nvidia-smi --help-query-gpu` and NVIDIA's documentation; MIG and vGPU hosts were not available.
- On AMD, the memory holders (also a process inside a container), full load, a lowered power cap and full VRAM were checked on one real MI300X (1 GPU, a virtual function in a KVM guest). The holder was a test process named like an inference server; no real vLLM or llama.cpp server was run. Several GPUs in one host were tested with synthetic data only.

## [2.10.0] - 2026-12-27

### Behaviour changes (read before upgrading)

These change an exit code, a verdict or a JSON/YAML value that a script may read. Details and the before/after tables are in `COMPATIBILITY.md` §4.

- **Exit codes of `dsd aws`, `azure`, `gcp`, `oci`, `vmware`, `guest`, `cis` and `timeline` now follow the verdict**, like every other subcommand: `1` for a WARN or a check that could not be performed, `2` for a CRIT, otherwise `0`. They used to exit `0` in all cases. A needs-root check skipped by a non-root run is shown but does not change the code. `dsd cis` has no CRIT level (a failed or unverified control is `1`); `dsd replay` still exits `0` (#1353).
- **A needs-root check skipped by a non-root run no longer raises the exit code** of `dsd disk`, `tls`, `processes`, `pve` and the other subcommands that record a verdict. It is still shown. `dsd health` already behaved this way, so all commands now agree (#1346).
- **GPU verdicts and exit codes** (`dsd health --gpu`, `dsd gpu`; #1359, #1360, #1362):
  - A GPU with no driver bound (NVIDIA or AMD; nothing bound, or a stub such as `pci-stub`) is now a WARN in `dsd health` as it already was in `dsd gpu`: exit `1` instead of `0`. An NVIDIA card driven by nouveau stays INFO in both commands (exit `0`).
  - A GPU running at its power cap is INFO (exit `0`), not a WARN, when the cap is the hardware maximum and every temperature is below its warning level. A lower cap, a hot sensor or an unknown maximum keeps the WARN.
  - GPU memory (HBM/GDDR) temperature is now scored: WARN from 95 °C, CRIT from 105 °C, an implausible reading is an unverified WARN. A hot memory sensor can raise the exit code to `1` or `2`.
  - AMD RAS counters are now read (see Added): an uncorrectable error or a retired VRAM page is a WARN, exit `1`.
  - `dsd health --gpu` on a host with no GPU of any vendor lists GPU as not applicable (`not_present`) instead of GPU OK.
- **`temp_c` is left out of `dsd gpu --json` and the `gpu` check's `raw` when the edge temperature was not measured** (no edge sensor, as on AMD Instinct, or an unreadable one), for every vendor. It used to read `0`. Treat a missing `temp_c` as "no edge reading".
- **JSON and YAML `checks[].status` changed for some checks.** The status is now the worst level over the collector's own insight and its subsystem insights, and an INFO insight reads INFO, not OK (#1337). An insight counts toward one collector only, so `DNS` no longer reads INFO when the `DNS resolver` collector fails (#1357). Findings of the cgroup v2 checks show on `CPUDeep` instead of leaving it at OK (#1352). A check can therefore read WARN, CRIT or INFO where it used to read OK or INFO.
- **Checks that could not read their input now say so instead of showing clean, and count toward the verdict (exit `1`)**: the AWS ENA allowance counters (#1349), the VLAN configuration and the Kubernetes pod list (#1348), and the OOM and Logs checks when the kernel log or journal read times out or the tool is missing or failing. "needs root" is now shown only for a real permission failure (#1351). In coverage output, Prometheus now includes the `not_recorded` and `unverified` series of `dsd_checks_not_checked{reason}`, and a check whose input a replay bundle never recorded is reported with the reason `not_recorded` in the coverage summary, JSON checks and the Nagios line (#1350).

### Added
- **AMD Instinct and unbound AMD GPUs** (#1359, #1360, #1362):
  - An AMD GPU with no driver bound (amdgpu not installed, not loaded, or loaded but not bound) is reported as a GPU without a driver by `dsd gpu` (with an amdgpu hint, not NVIDIA advice) and as a finding by `dsd health --gpu`, live and in replay, instead of "no GPU detected". In `--json` it appears in the existing `no_driver` array with `"vendor": "amd"`. `dsd capture --raw` records such a GPU, NVIDIA or AMD.
  - GPUs on DRM card numbers above 9 are now seen. An 8-GPU Instinct node (amdgpu adds a card per partition) showed only the first GPUs before.
  - `dsd gpu` and `dsd health --gpu` read the amdgpu RAS error counters and the retired VRAM page list. Uncorrectable errors since driver load, or any retired page, are a WARN; corrected or deferred errors alone are INFO. No `ras` directory, an unreadable file or all-zero counters give no finding; a file in an unexpected format is an unverified INFO, never "0 errors". In JSON a device may carry an optional `ras` object (a missing `ras` means the counters were not read).
  - Known Instinct accelerators are named by product (for example `AMD Instinct MI300X VF`) instead of `AMD GPU (74B5)`.
- `dsd` marks host data in MCP tool results: `dsd_health`, `dsd_replay`, `dsd_diff` and `dsd_share` end with a second text block saying that the values were read from the host or a bundle and are data, not instructions. The first block is unchanged (#1333).

### Changed
- VRAM pressure on a GPU is one finding (WARN from 85%, CRIT from 95%) instead of two at 90% and above. The advice names the vendor's tool (`amd-smi process` or `rocm-smi --showpids` for AMD, `nvidia-smi --query-compute-apps` for NVIDIA) and gives texture/resolution advice only for cards with less than 40 GB of VRAM.
- The "GPU Sustained Compute Load" correlation no longer fires on an idle GPU whose VRAM is merely full, or on a GPU with no driver.
- The GPU edge-temperature advice names the vendor's tool (`amd-smi metric --temperature`, `rocm-smi --showtemp` or `sensors` for AMD; the hwmon file for Intel) instead of `nvidia-smi`, and the `dsd health --gpu` help no longer says the check runs only through `nvidia-smi`.
- `dsd replay` no longer starts `systemctl` while detecting the host profile; the service-state probes are answered from the bundle, and a probe the bundle did not record reads as not active. A replay of a GPU host with no driver gives the driver hint from the captured host, not the replaying machine (#1325).

### Fixed
- `dsd health` and `dsd net` no longer report a Wi-Fi interface as a flapping link: suspend/resume and access-point roaming raise the carrier-change counter. Wired interfaces are unchanged (#1338).
- The SSH config audit reads each `sshd_config` file at most once and stops after 256 files. When the limit is hit, the audit is reported as incomplete ("couldn't audit SSH") instead of a verdict; on macOS an unreadable `Include`d file is reported the same way (#1338).
- MCP tool handlers return an error to the client instead of ending the server when a handler fails internally (#1326).

### Security
Hardening of how text that comes from the host, files and the network is handled before it is shown or stored.
- Collector results are sanitized once, where the runner receives them: control characters, escape sequences and bidirectional formatting characters are removed from every string and error text; line breaks and tabs are kept. A result that cannot be sanitized is dropped and shown as an unverified check (#1328).
- The same sanitizing applies to text read back from saved baselines, CVE and KEV feed files, the update check and its cache, fleet host reports, and the report and snapshot files read by `decode` and `compare`. A document that cannot be sanitized is rejected (#1329).
- Further outputs strip the same characters: the `k8s`, `db`, `kvm-guest` and `diff` outputs, the markdown, HTML and share-text reports, the CPU model in `dsd cpu` and `dsd hardware` (#1326, #1330).
- `dsd capture` sanitizes the report it reads from standard input and writes the host and OS values in the fixture header on one line (#1332).
- A `services` entry in `.dsd.yaml` whose name or host contains a control or bidirectional formatting character is rejected when the file is loaded, and policy-file error text is stripped of control characters (#1334).
- Dependency updates: `modelcontextprotocol/go-sdk` 1.9.0 → 1.9.1, `golang.org/x/crypto` 0.60.0 → 0.61.0, `golang.org/x/net` 0.64.0 → 0.65.0, `golang.org/x/text` 0.44.0 → 0.45.0, `go-runewidth` 0.0.31 → 0.0.33 (#1324).

### Known limits of the AMD Instinct support
- Checked on one real AMD Instinct MI300X (1 GPU, a virtual function in a KVM guest, amdgpu 7.1.3, ROCm 10.2): idle, full load, VRAM at 92% and 97%, driver unloaded, device unbound.
- A card number above 9 was checked on a second host of the same type, with its one GPU moved to `card10`. Nodes with 8 GPUs were tested with synthetic data only.
- Non-zero RAS counters and retired pages were never observed on hardware; the parsers follow the kernel's documented format and are tested with synthetic input. On the one host measured, every counter was 0.
- Bare-metal MI300X hosts, other Instinct models and MI-series physical functions were not tested.

## [2.9.0] - 2026-12-16

### Added
- **More Proxmox checks in `dsd pve` and `dsd health`.** A stopped `pve-cluster`, `pvedaemon`, `pveproxy`, `pvestatd` or (on a clustered node) `corosync` is listed under `[Services]`; a guest holding a config lock shows `[locked: ...]` with the unlock command (#1290). Corosync link-downs, token losses and retransmits from the last hour, a forced quorum (`pvecm expected` lowered) and a single corosync link are reported (#1289). Node clocks are compared across the cluster (WARN from 5s, CRIT from 120s) (#1291). A dead `/etc/pve` mount, a hostname that resolves only to 127.x, `corosync.conf` `config_version` drift against `/etc/pve/corosync.conf`, a two-node cluster without a QDevice and `ringN_addr` given as a hostname are flagged (#1295). Leftover vzdump snapshots (LVM `snap_*_vzdump`, ZFS `@vzdump`) and Ceph health problems, one finding per failing `ceph health` check, are flagged (#1296).
- `dsd cpu` in a Proxmox/LXC guest hints at a CPU limit set outside the container when CPU pressure is high but no quota or throttling is visible (#1292).

### Changed
- `DSD_OFFLINE` now also refuses `dsd update` and `dsd fleet`: both exit 3 (`offline forced by DSD_OFFLINE`) before any request or `ssh`/`scp`; the macOS packages collector no longer runs `brew` with the network off ("not checked (network off)") and runs it with Homebrew analytics, auto-update and env hints disabled (#1303).
- `zypper` and `tdnf` are queried cache-only (`--no-refresh`, `-C`), like `dnf`, so a package check never refreshes repository metadata (#1304).
- `dsd` keeps at most the 48 newest timestamped baseline snapshots per host (the window `dsd story` reads); `-latest`, `-prev`, other hosts and other files are never pruned (#1305). `PRIVACY.md` and `SECURITY.md` describe the files `dsd` really writes (`~/.dsd/state.json`, `~/.dsd/baselines/`), and the release docs state how `dsd update`, `install.sh` and the cosign-signed container image verify a release.
- A PVE backup older than 30 days is CRIT in `dsd health`, matching `dsd pve`; a SUSE subscription expiry is judged once (by the Subscription check) and days remaining round up, so under 24 hours reads 1 instead of EXPIRED; the closing line of `dsd cpu` uses the analysis steal and temperature boundaries.
- The RabbitMQ collector no longer runs `sudo -n -u rabbitmq` when `dsd` runs as root (the same policy as the Postgres collector: `dsd` never switches OS user). Without the Erlang cookie the check reports "not checked" and asks to run `dsd` as the `rabbitmq` user.
- Documentation sweep (DD-CONSISTENCY-1): README command table lists every visible command and the current version and Go requirement; `docs/ARCHITECTURE.md`, `.cursorrules`, `docs/THREAT_MODEL.md`, `docs/PLATFORM_COVERAGE.md` and the closure ledger match the code; `schema/example-output.json` is a valid current document; `docs/CHECKS.md` no longer claims to list every check. New guards fail on a doc that cites a missing file or test, a README missing a command, or an example that violates the schema.
- First-run wizard and `dsd services` no longer claim that the profile affects thresholds or that `dsd init` exists; the generated `~/.dsd.yaml` points at `dsd health --policy FILE`.

### Fixed
- `dsd demo --json` validates against `schema/dsd-output.json`: its top-level `"demo": true` was not declared and the schema forbids unknown top-level keys. The schema now declares `demo` as an optional boolean (additive; `dsd health --json` output and every existing field are unchanged, the schema has no version string to bump). A test validates the real `dsd demo --json` output of every scenario against the schema.
- `config.Load` no longer crashes `dsd` when the config parser panics on a malformed config file; the panic becomes an ordinary load error and `dsd` falls back to defaults with the error disclosed, like any other unparsable config.
- `--json` no longer prints human text or nothing on the "nothing to report" paths: `dsd history`, `dsd baseline list` print `[]`; `dsd pve` off a Proxmox node prints `{"is_pve": false, ...}`; `dsd tls` with no certificates prints the usual TLS object; `dsd db` with no running server prints `{"stopped": [...]}`; `dsd story` prints `{"status", "snapshots", "story"}`. `dsd tips` and `dsd examples` stay text-only (README says so).
- `dsd health` rejects a stray argument (`dsd health --report somepath` used to ignore `somepath`) and the hidden `--share` flag returns "not implemented" instead of being silently ignored.
- `dsd health --explain` maps `CPU Thermal` to the thermal topic, no longer explains the endpoint `Services` check with the systemd topic, and resolves `Network/DNS` and `Memory/Slab` to their base topic.
- `dsd gpu` prints a pending ECC mode change it already counted (#1285), and reports a "no driver" verdict when the `nvidia` module is loaded without a working driver, with an install hint per distribution family (#1286). `dsd health` gives Ubuntu `ubuntu-drivers install` instead of the Debian `apt-get install nvidia-driver` text (#1294).
- `dsd net` prints the carrier-flap and TX-drop findings it counted (#1287).
- `dsd docker` prints the loopback-resolver DNS trap (under `[Daemon]`, INFO when daemon DNS is configured) and counts it and the Compose v1 warning, so "2 warning finding(s)" matches what is printed (#1293).
- Cloud block volumes (Scaleway Block Storage, GCP Persistent Disk) are no longer shown as HDD and no SMART read is attempted; when the only unverified read is a missing `smartctl`, `dsd disk` says to install `smartmontools` instead of "run as root" (#1294).
- `dsd pve` no longer reports an HA service in `error` as a fencing-device fault, prints the `[HA]` section on a node with no guests, treats a dead `lrm` as CRIT, no longer prints "Cluster: OK Quorate: yes" for a standalone node, and `dsd health` no longer says Pacemaker is not running on a Proxmox node (#1289).
- The Nagios output line no longer counts a check twice (once as a failed collector and once as an unverified insight).

### Security
- Go toolchain 1.27.4 → 1.27.5 and `golang.org/x/net` 0.63.0 → 0.64.0, fixing GO-2026-7038, GO-2026-7049, GO-2026-7051 and GO-2026-7052 (#1306). Release binaries are built with the toolchain pinned in `go.mod`.
- Other dependency updates: `golang.org/x/crypto` 0.60.0, `modelcontextprotocol/go-sdk` 1.9.0, `gopsutil/v4` 4.26.11, `charmbracelet/x/ansi` 0.12.0, `bubbletea` 1.3.11, `lipgloss` 1.1.1 and indirect updates (#1300, #1306, #1308, #1317).

### Release process (for maintainers)
- A release now fails before publishing when `checksums.txt.minisig` is missing (new "Refuse unsigned release" step; `MINISIGN_SECRET_KEY` must be set), instead of publishing an unsigned release that `dsd update` rejects. The `.deb` and `.rpm` checksums are now appended to `checksums.txt`, so it covers every artifact (#1315).

## [2.8.0] - 2026-12-04

### Added

- **Container awareness in `dsd cpu`.** Inside a container the cgroup CPU quota, throttling
  and OOM kills are shown, plus the cgroup's own CPU pressure (PSI avg60). The load average
  there is the host's, so it is shown as host-wide and no longer rated against the
  container's cores (a half-idle host no longer reads "79% of capacity") (#1258, #1277).
- **More network signals.** High TCP retransmit rate (WARN at 2%, CRIT at 10%), carrier
  flaps, TX drops, a narrow ephemeral port range and a low conntrack maximum (#1259, #1263).
- **More Proxmox signals.** Snapshot counts and age per guest, HA error/fence/freeze state,
  and a critical count in the `dsd pve` summary (#1257, #1264).
- **GPU.** A pending NVIDIA ECC mode change is flagged (#1270).
- **`dsd migrate certify`** reports resource changes between baseline and target, and says
  how to fetch the owner-only baseline bundle (#1260, #1266).
- **Whole-bundle replay "+1" metamorphic oracle (DD-VERDICT-2).** `FuzzWholeBundleReplayCountDelta`
  — oracle 4, the positive half of the replay verdict metamorphic pair (oracle 3 is the
  verdict-neutral `FuzzWholeBundleReplayVerdictFlip`). From the fixed baseline bundle it
  adds exactly one well-formed record to a seam (dnf advisory, EDAC corrected and
  uncorrected ECC counters, SMART SATA media-error attribute) and asserts the seam's
  reported count rises by exactly one and the verdict class never decreases. Red-proven
  against a per-record overcount and a dropped-record miscount.
- **Story-narration terminal-escape fuzz (DD-VERDICT-2).** `FuzzRenderStoryNoTerminalInjection`
  drives the in-memory story builders (`renderStorySinglePoint` / `renderStoryFromHistory`)
  — the paths DL1's funnel fuzz excluded for disk I/O — with a hostile-byte corpus and
  asserts no raw terminal control (ESC/CSI/OSC/C1/bidi) reaches the output, including a
  hostile `CheckResult.Status` in a stored baseline history.
- **JSON-vs-text verdict differentials for DRBD, cloud-init and smartctl
  (DD-JSONTEXT-DIFF-2).** Three new `//go:build linux` fuzz targets render one
  abstract machine state into both output formats of the same tool and assert the
  two existing parsers give the same verdict. `FuzzDRBDJSONTextDifferential` and
  `FuzzCloudInitJSONTextDifferential` (`internal/analysis/`) drive the real
  collectors and `ApplyThresholds` (DRBD 8.x `/proc/drbd` vs 9.x
  `drbdsetup status --json`; `cloud-init status --format=json` vs plain text, with
  the faithful non-zero exit codes). `FuzzSmartctlJSONTextDifferential`
  (`internal/collectors/`) compares the smartctl JSON and text parsers at the
  parser level (health verdict, temperature, failure counters, power-on hours).
  Known format differences are an explicit, commented allowlist, not skips. Test-only.
- **Cross-distribution package-update verdict differential (DD-CROSSDISTRO-1).**
  A new `//go:build linux` fuzz target `FuzzPackagesCrossDistroVerdictDifferential`
  (`internal/analysis/`) renders one abstract fact set (N pending non-critical
  security updates) into four real package-manager dialects — dnf, apt, zypper and
  **tdnf** — drives each through the real `PackagesCollector.Collect` (distro chosen
  via the replay `<tool> --version` detection seam) and the real `ApplyThresholds`,
  and asserts the four agree on the security-update count, verdict class and insight
  count. First target to include tdnf in the cross-distro comparison and to compare
  at the analysis/verdict layer (not just collector fields). Test-only; critical
  severity and DB-health/stale-metadata insights are excluded by construction and
  documented. Invariant: `INVARIANTS.d/dd-crossdistro-1-verdict.md`.

### Fixed

- **No more "healthy" for a host with no address.** An up interface with no IP and no default
  route (link-local IPv6 only) printed `Interfaces (0)` and "Network healthy". `dsd net` and
  `dsd health` now both warn (#1276).
- **SATA SMART was read as a virtual volume.** Temperature, power-on hours and power cycles
  from the SATA attribute table were never parsed, so physical SATA drives were reported as
  "virtual/cloud volume". They are parsed now, and a drive with a real ATA table is never
  called virtual (#1278).
- **GPU driver/library mismatch and a missing driver** are reported instead of "no GPU
  detected" with a clean exit (#1262).
- **`dsd logs`** no longer blocks on `/dev/kmsg` (OOM kills and segfaults were never seen),
  OOM is read from the journal when kmsg is unreadable, crash loops include `activating`
  units, and irqbalance EPERM and scaleway-vmagent warnings are treated as benign noise
  (#1246, #1254, #1257, #1265).
- **`dsd net` on IPv6-only hosts** and offline runs ("not measured" instead of CRIT)
  (#1246, #1252).
- **Multi-socket core count** (2-socket hosts printed per-socket cores), and `smartctl`
  output is kept on a non-zero exit status (#1248).
- **Container/LXC hardware view** (cores, host disks), md-rebuild noise, drive sensors,
  RAID members, QEMU disk type (#1249, #1250).
- **Policy changes.** Proxmox "no subscription" and a stopped Pacemaker are INFO. "No backup"
  is WARN when no backup job exists and CRIT only when one does. An empty host packet filter
  and a stock auditd are INFO on cloud guests (Scaleway, Hetzner, DigitalOcean, Vultr and OVH
  are now recognised) (#1247, #1271, #1272).
- **Failed SSH logins** are counted from `sshd-session` (OpenSSH 9.8 and later) (#1267).
- **`dsd cve info`** shows the OVAL hint for the host's OS family, not always SUSE's (#1275).
- **Smaller fixes.** The steal hint appears only at WARN and an unknown DIMM speed is shown
  instead of `0 MT/s` (#1255). `dsd diff` rejects non-capture tarballs and `dsd k8s` shows
  real pod reasons (#1253). The thin-pool "OK" explanation in `dsd disk` (#1261). Failed PVE
  tasks are counted and baselines ignore uptime (#1252). Host filter read timeout, stopped
  databases and cron daemon, Debian 13 in `dsd cve`, MTU, SUID and world-writable checks
  (#1256).
- **Story narration printed a stored check status without control-character
  sanitisation.** `storyEvents` now passes `CheckResult.Status` through
  `output.SanitizeControl` like every other host-derived string in that renderer. The
  value is normally a closed enum, so only a tampered baseline history could carry
  control bytes.

## [2.7.2] - 2026-11-21

### Added

- **Library-level fuzz harnesses** under `internal/fuzzlibs/` covering third-party
  dependencies DashDiag drives with untrusted input: gopsutil/v4 `/proc` parsers
  (meminfo, diskstats, mountinfo, mounts, net/dev) via the documented fake-root
  `common.EnvMap` API, `golang.org/x/net/icmp`/`ipv4`/`ipv6` packet parsers,
  the MCP JSON-RPC decoder, `go-qrcode` encode, `pelletier/go-toml/v2`,
  `spf13/viper` config decode, and `charmbracelet/x/ansi` width/strip functions.
  All committed targets are crash-only and pass; the sweep also surfaced three
  upstream library defects reported out-of-tree (not reachable in DashDiag).

- **Replay robustness targets (DRP1).** A drop-one sweep and fuzz target that damage
  each recorded blob in a capture bundle and assert no check flips CRIT/WARN to OK
  (lost input must surface as not_recorded), plus connectivity-gap and
  sample-gap-replay tests. Findings are written up in
  `docs/fuzz/dd3-replay-gap-verdict.md`.

### Fixed

- **`dsd replay` no longer waits out the live sample gap, and a missing `clock/state`
  is no longer reported healthy.** The I/O and swap collectors slept the 1 s
  inter-sample gap on replay although both samples read the same recorded bytes
  (delta 0), making replay wall-clock dependent; the gap is now skipped on a replay
  source. The Clock collector fell back to a live `adjtimex` read when `clock/state`
  was absent from a bundle, presenting the replaying machine's clock as the captured
  host's (false-OK); it now reports `not_recorded`. Live runs are unchanged.
- **NFS/disk stale-mount goroutine leak in the long-running MCP server (NFL1).**
  `nfsCheckMount` (`internal/collectors/nfs_linux.go`) and `statfsToFS`
  (`internal/collectors/disk.go`) each run `syscall.Statfs` in a goroutine they
  cannot join — a stale NFS/CIFS/FUSE mount parks that syscall in uninterruptible
  D-state forever, so on the 2 s-timeout (or ctx) path the goroutine is abandoned
  and never exits. For one-shot `dsd health` this leaked one goroutine per wedged
  mount until the process exited (bounded). In the long-running `dsd mcp` server
  (`cmd/mcp.go` `toolHealth` → `runHealthOnce` → `runner.RunAll`) the process
  persists across many `dsd_health` calls, so every re-probe of the same wedged
  mount abandoned *another* goroutine + OS thread — unbounded growth. Added a
  per-collector per-mount in-flight guard (`internal/collectors/statfs_inflight.go`):
  while a mount's previous `Statfs` probe is still parked, a new probe does not
  spawn a second goroutine — it reports the mount unresponsive immediately (the
  same conclusion the parked probe already reached). The guard is keyed by mount
  path, bounded by the number of distinct live wedged mounts, and self-heals when
  a mount recovers. No fd was ever leaked (`Statfs` opens no descriptor).
- **Replay recording-gap false-OK (DD2 fuzzer finding, DD3).** A replayed collector
  that touched an input the bundle never recorded (`Result.NotRecorded`) but produced
  no insight — e.g. the package manager detected as `"unknown"` because the
  `apt-get --version` probe was dropped — left its check silently reading `OK`:
  `markNotRecorded` can only relabel insights that already exist, so an empty verdict
  stayed empty. `ApplyThresholds` now synthesizes an Unverified `INFO`
  (`unverified_reason: not_recorded`) when the collector's data shows it could not
  identify what it was checking (today: Packages with an unknown manager), so a lost
  input surfaces as unknown rather than healthy. A gap alone is not enough: healthy
  collectors also emit nothing, and older bundles miss presence probes they tolerate,
  which would flip verified checks to INFO. Replay-only (`NotRecorded` is never
  set on a live run), so live `dsd health` output is unchanged.

### Security

- **Strip Unicode bidi-override/isolate runes in terminal-output sanitization
  (DH1).** `output.SanitizeControl` — and its documented mirrors
  `source.SanitizeControl` and `inventory.stripControl` — now also remove the
  bidirectional formatting runes U+202A–202E, U+2066–2069, U+200E/U+200F and
  U+061C. These are Unicode category Cf, which `unicode.IsControl` does not
  catch, so a hostile hostname or process name carrying a right-to-left override
  previously survived into pasted markdown/share/post-mortem reports and could
  visually reorder a line — making a `FAIL` read `OK` to a human (the
  Trojan-Source / CVE-2021-42574 class). The legitimate ZERO WIDTH JOINER
  (U+200D) and emoji variation selectors are untouched.
- **Sanitize host-influenced check names in the remaining render sinks (DH1).**
  `RenderStory` (`ins.Check` / `CheckResult.Name`), the `--post-mortem` incident
  title, and the Nagios plugin line (`--nagios`) now run check names through
  `SanitizeControl` like every other funnel; the Nagios line additionally maps a
  check-name `|` to `/` so it cannot inject or truncate perfdata. The
  `--prometheus` path was already safe by construction (label values are reduced
  to `[a-z0-9_]`). The `--json` machine format is unchanged: its raw DEL/C1
  passthrough is now documented as not terminal-safe (pipe through a sanitizer
  before display) rather than altered, since consumers compare the exact bytes.

### Testing

- **XD1 cross-distro verdict & CIS fail-closed fuzzing.** Added two fuzz targets
  on `internal/cis`, both carrying the shared DL1 resource oracle
  (`internal/testutil/resource`): `FuzzCISFileHelpersFailClosed` proves the
  shared file-reading check helpers (`checkSysctl`, `checkSysctlGE`,
  `checkFilePerm`, `checkBannerContent`, `checkLoginDefsField`) are fail-closed —
  an unreadable path never PASSes, and a PASS is independently re-derived as
  genuinely compliant (no false-clean on garbage/partial input) — plus a
  read-only filesystem fingerprint; `FuzzCISEvaluateCrossDistroVerdictStable`
  proves `cis.Evaluate`'s per-rule Status/Finding is identical across the
  apt/dnf/yum/tdnf/zypper/pacman/apk distro families (only remediation text may
  differ, and only for the documented adaptable FAIL rules), with verdict
  validity and allocation/time bounds. Both carry deterministic seed + red/green
  guards that run on every `go test ./internal/cis`.
- **VI1 generalised verdict integrity.** Added a table-driven verdict-integrity
  fuzz generator over `internal/analysis` check functions
  (`FuzzVerdictIntegrity`, `internal/analysis/vi1_verdict_integrity_fuzz_test.go`):
  each registered check is driven through four oracles that hold for any correct
  verdict function — (a) metamorphic monotonicity (worsening a monotone metric
  never improves the verdict), (b) false-OK (a measurement-gap input must surface
  an Unverified insight, never a silent confident OK), (c) idempotence + order
  independence of aggregation, (d) the shared DL1 per-input resource bound. Adding
  a check is one registry entry; CloudInit, Memory, Swap, DiskUsage and Drive are
  registered. Every oracle has a committed red/green proof
  (`vi1_verdict_integrity_redgreen_test.go`). Surfaced a determinism lead
  (`checkNVMe` lists unread-drive names in input order in its aggregated INFO) as
  an issue-ready proposal.
- **NFL1 stale-mount leak oracle.** Extended the shared resource helper with a
  unix goroutine+open-fd leak meter (`internal/testutil/resource/leak_unix.go`)
  and added a leak oracle + fuzz target
  (`internal/collectors/nfl1_nfs_leak_fuzz_linux_test.go`): driving the probes
  through a fake source whose `Statfs` blocks forever (never a real mount), it
  proves goroutine growth stays flat (Δ=1, not Δ=N) across 1000 repeat probes of a
  wedged mount for both the NFS and disk call sites, and fuzzes mount-set shapes.
- **DH1 render sanitize hardening, test-first.** The DL1 render-funnel oracle
  `FuzzRenderFunnelNoTerminalInjection` now ASSERTS the no-bidi guarantee it
  previously only reported (re-deriving the rune set independently of
  `SanitizeControl`), with a red→green proof. Added per-sink table tests:
  `SanitizeControl` bidi stripping, `RenderStory` (single-point and history
  paths), `RenderPostMortem` title, `NagiosLine`/`nagiosText`, and the Prometheus
  label safety property.

- **MC1 third-party-library fuzzing (MCP / viper / x/ansi).** Three fuzz targets,
  one directory per library, each carrying the shared `internal/testutil/resource`
  oracle: `FuzzMCPServerHostileJSONRPC` (drives the real `mcp.Server` over an
  in-memory `IOTransport` with hostile raw JSON-RPC — malformed/batched frames,
  huge/wrong-typed ids, unknown methods, injection and out-of-schema tool
  arguments, partial frames; oracles: no panic, bounded work, terminal-safe
  output framing, in-schema dispatch), `FuzzViperConfigDifferential` (the
  `config.Load` decode→unmarshal→validate pipeline across yaml/json/toml/ini/env;
  oracle: viper's key store agrees with the decoded+validated `config.Config` the
  collectors use, bounded/typed-error), and `FuzzAnsiWidthTruncateWrap` (the
  x/ansi width/truncate/wrap layer reached through lipgloss on host-derived text;
  oracles: width-bound, idempotent, no ESC introduced). Invariants in
  `INVARIANTS.d/mc1-thirdparty-{mcp,viper,ansi}.md`. Surfaced one lead: the viper
  YAML config backend decodes a flat mapping in O(n²) in sibling-key count (JSON
  is linear) — a bounded-work CANDIDATE reachable via `config.Load`'s 1 MiB
  implicit-config path and the uncapped `--config` path.

- **DL1 dependency-and-claims fuzzing.** Added a shared per-input resource oracle
  (`internal/testutil/resource`: `TotalAlloc`/time/goroutine budget + unix
  filesystem fingerprint for the read-only claim) and three fuzz targets that
  carry it: `FuzzRenderFunnelNoTerminalInjection` (host strings through the
  markdown/share/post-mortem/JSON builders emit no raw ESC/C1/control),
  `FuzzMCPSafeBundlePathContainment` (every accepted MCP path stays inside the
  cwd subtree — the read-only/no-escape boundary), and `FuzzYAMLSafeDiffAndBound`
  (yamlsafe-accepted documents decode identically under plain `yaml.Unmarshal`,
  and yamlsafe stays within budget — the standing guard on the go-yaml #510
  mitigation). Surfaced
  hardening leads (bidi-override passthrough in `SanitizeControl`; raw DEL/C1 in
  JSON output; unsanitized `RenderStory` check names) as issue-ready proposals.

- **TU1 TUI render-frame escape fuzzing.** Added
  `FuzzTUIStyledFrameNoHostEscape` (`internal/render`): drives the real
  lipgloss-styled `dsd health` terminal frame (rows, Details, summary, hints,
  coverage) with host-derived bytes planted in every field and proves the host
  contributes no ESC of its own — rendered under a forced `termenv.Ascii` profile
  (dsd emits zero styling ESC, so any surviving ESC/control is a sanitize gap) and
  cross-checked against the `termenv.TrueColor` frame with dsd's own CSI-SGR
  stripped. Carries the DL1 `resource` oracle. Companion
  `FuzzTUISelectModelKeyStream` (`internal/tui`) fuzzes the bubbletea
  Single/Multi-select `Update`/`View` under a hostile key stream and arbitrary
  option counts (incl. empty), asserting no panic and the cursor never leaves
  bounds. Recorded that the lipgloss/cellbuf display-width path and the raw
  ICMP-reply parser are not reachable from a live dsd caller (see the TU1 report).
### Tests / CI

- **Resource oracle carried on the DS1, DD2 and DV1 fuzz targets (PD1).** The
  shared `resource.Check` allocation/time/goroutine oracle now bounds the TLS-cert,
  config, self-update URL, brand-logo, RHEL OVAL, replay-mutation and DV1 verdict
  targets, with per-target alloc factors calibrated from measured amplification
  (including a bzip2 block-buffer allowance for OVAL), plus a unit test of the
  oracle helper.
- **Capture-replay & cross-distro differential harness (DD2).** A test-only harness
  drives the existing `dsd replay` seam over a directory of real `dsd capture --raw`
  bundles and over the committed `fixtures/replay-fidelity` bundles: a capture×check
  verdict matrix, a determinism/no-panic oracle (three replays identical), a
  sibling-parity check (sanitize-vs-raw twins asserted verdict-identical), and a new
  `FuzzCaptureReplayMutationRobustness` fuzz target that applies one
  information-destroying mutation to a single captured file or command output and
  requires no panic, bounded work, and no non-OK check silently flipping to `OK`.
  The 49-capture tests skip unless a capture dir is provided, so CI stays green on the
  committed fixtures. Surfaced a replay fail-open when a derived-state cache
  (`clock/state`, `net/connectivity`) is absent from a bundle.
- **Verdict-integrity fuzzing of the analysis-layer health verdict (DV1).** Three
  new fuzz targets whose oracle is the VERDICT (`models.Insight.Level`), not a
  panic, aimed at the "false OK" defect class in `BUGS.md` — the tool rendering a
  system healthy when it has not verified. They exercise the live
  `checkNVMe`/`checkDisk`/`checkCloudInit` heuristics dispatched by
  `applyOne`: `FuzzDriveVerdictMonotonic` (a failing SMART attribute or an unread
  drive must never read as a silent OK — the BUG-048 smartctl/nvme family),
  `FuzzDiskUsageVerdictMonotonic` (disk-full is monotone; a writable fs remounted
  read-only is not OK), and `FuzzCloudInitVerdictFalseOK` (a failed cloud-init is
  CRIT, an unreadable status is disclosed). Each ships an INVARIANT note, a seed
  corpus, and a documented red/green proof (false-OK planted → oracle fires →
  reverted; no plant committed).
- **Reachability-first fuzzing of untrusted third-party / stdlib sinks (DS1).**
  Five new verdict-aware fuzz targets for parsers that take attacker-influenced
  bytes and had no coverage: TLS certificate expiry
  (`FuzzParseCertFileExpiryVerdict` — `pem.Decode`/`x509.ParseCertificate`, no
  silent drop + correct expired sign), the Red Hat OVAL feed path
  (`FuzzParseRHELOVALVerdict` — `bzip2`/`xml`, fails loudly on a definition-less
  feed), config loading (`FuzzConfigLoadFailClosed` — viper/yaml, `Load` never
  accepts a config its own `Validate()` rejects), the self-update asset URL
  (`FuzzValidateAssetURLFailClosed` — `net/url`, validated host matches the dial
  host), and the HTML report's `html/template.URL` logo bypass
  (`FuzzBrandLogoNoAttrInjection` — no `src="..."` attribute break-out).

### Security

- **Package integrity (apt): the dependency check is now strictly read-only and no
  longer reads a non-root failure as a clean system.** `pkgIntegrityAPT` previously
  ran a bare `apt-get check`, which rebuilds `/var/cache/apt/pkgcache.bin` (a write on
  the diagnosed host) and takes the dpkg frontend lock — so as a non-root user it
  exited 100 with `E: Could not open lock file ... Permission denied`, which matched
  no unmet-dependency text and left broken dependencies reading as **clean** (a
  deep-mode false-OK, the same class as the `dnf check` and `zypper verify` fixes). It
  now runs `apt-get -s -o Debug::NoLocking=true -o Dir::Cache::pkgcache= -o
  Dir::Cache::srcpkgcache= check` (no cache write, no lock, works unprivileged) and
  treats any apt error line or unrecognised non-zero exit as `CheckFailed` rather than
  a silent clean. The read-only argv is pinned in the exec-allowlist contract.

## [2.7.1] - 2026-11-15

### Security

- **Hardened argument handling when invoking host tools**, and unit-name
  validation now accepts the root mount and slice units.
- **Go toolchain bumped to 1.27.4** (GO-2026-6859, `net/http` HTTP/1 server crash);
  also used by the Docker build image, Makefile and Azure helper.

### Changed

- **YAML parsing migrated to `go.yaml.in/yaml/v4`** (`gopkg.in/yaml.v3` is archived).
- **gopsutil migrated from v3 to v4.26.10**; `xo/terminfo` bumped to v1.3.1.

### Fixed

- **`SanitizeControl` replaces invalid UTF-8** instead of passing it through.

### Tests / CI

- Exec-allowlist contract lists `ethtool -S`, and the AWS not-on-EC2 test skips on
  real EC2 hosts, so the suite passes on EC2-hosted runners.
- New redaction-canary oracle, locale/format metamorphic fuzzing, cgo guard,
  and opt-in taint fuzz harnesses; the dropped macOS 14 runner is gone from CI.

### Security

- **Duplicate keys in a `--policy` or mock fixture file are rejected in linear time.** The
  YAML library takes O(n²) time and memory on a mapping that repeats a key and reports the
  error only afterwards: a 20 KB file allocated about 1.4 GB, and the 1 MiB file-size cap does
  not bound that (reported upstream at yaml/go-yaml#510). The files are now parsed to a node
  tree first and the first duplicate key fails the load. Files without duplicate keys behave
  as before (#1179).

### Changed

- **YAML parsing moves to the maintained `go.yaml.in/yaml/v4`.** `gopkg.in/yaml.v3` was
  archived upstream in April 2025 and receives no fixes; v3 of the YAML organization's fork
  gets security fixes only, and development is on v4. `--policy` files, `share`, `capture`,
  `mock` and `demo` now use `go.yaml.in/yaml/v4` v4.0.0 through the classic API, which keeps
  v3-compatible settings. Output and policy handling are unchanged.

## [2.7.0] - 2026-10-29

### Added

- **Probe-gated collectors are counted as not applicable** (DD-COVERAGE-2).
  Collectors `dsd health` skips because a probe finds nothing (no InfiniBand, no
  Ceph, not a cloud VM, no database) used to be invisible, so "K not applicable"
  undercounted. They are now reported in `coverage.not_applicable_checks[]` and every
  other output with `not_present` (`not_supported_platform` for PSI, MTE and
  cpufreq). Collectors that signal absence with `Detected`/`Present` instead of
  `Available` (Redis, Postgres, K8s, KVM, Battery and 17 others) are classified not
  applicable instead of a phantom `OK` check. `checks[]`, the verdict and the exit
  code are unchanged.
- **Finer "not checked" reasons** (DD-COVERAGE-2). Every real not-checked item
  used to read `unverified`. An `unverified` insight now carries `unverified_reason`
  (`needs_root`, `timeout`, `unreadable`, `collector_error`, `parse`,
  `not_recorded`; JSON/YAML `insights[]`, omitted when unknown) and `coverage_reason`
  / `not_checked_subchecks[].reason` use it; `unverified` stays only as the
  fallback. Whole-collector failures are classified with `errors.Is`
  (`context.DeadlineExceeded`, `fs.ErrPermission`, `source.ErrNotRecorded`), never
  by message text; the runner's synthesized timeout now wraps
  `context.DeadlineExceeded`. A guard
  (`internal/analysis/unverified_reason_test.go`) fails when an Unverified insight
  is created without a reason. Additive: the verdict, exit codes and `status` are
  unchanged.
- **`dsd replay` tells recording gaps from findings.** InfiniBand, CPU Load/RunQueue,
  Hardening and Logs showed as not checked on every old bundle because the bundle
  never recorded their inputs. They now read `not_recorded`, and replay prints one
  line saying so. Replay runs collectors one at a time to attribute a gap to its
  collector.

### Changed

- **Building from source needs Go 1.26.10 or newer.** The `go` directive in `go.mod`
  and `go.work` was raised from 1.26.4 so a source build (`go install`) cannot pick up
  a 1.26 standard library without the `crypto/x509` fixes below. A toolchain that is
  too old is upgraded automatically (`GOTOOLCHAIN=auto`, the default). Release
  binaries are unaffected: they were already built with the newest 1.26.x.

### Security

- **Hardened: tar extraction of capture bundles** (CodeQL "Zip Slip" alert #138).
  `dsd replay` and bundle loading extract into a temp dir; entry names are now
  checked with `filepath.IsLocal` and every file is created through an `os.Root` on
  the destination, so neither a crafted name nor a symlink already present in the
  destination can write outside it. The previous `..`-prefix check was not
  exploitable but also skipped legitimate names such as `..foo`.
- **Fixed: local path traversal and disclosure through a hostile `.git/HEAD` with
  `dsd health --since-deploy`** (DD-GITREF-1, gosec G703). `--since-deploy` reads the
  last commit time straight from `.git` (no `git` exec), walking up from the
  current directory. The ref in `.git/HEAD` (`ref: <ref>`) was joined onto the git
  dir unchecked, so a checkout with `ref: ../../../../etc/shadow` made dsd, often
  run as root, read any file, and the rejection error then printed the first line
  of it. A `.git` file's `gitdir:` pointer was also used as-is (a relative one was
  not resolved against the `.git` file's directory, which was wrong for worktrees
  and submodules). Now: only well-formed `refs/...` names are accepted, HEAD and
  loose refs are read through an `os.Root` on the git dir (so a symlinked ref
  cannot leave it either), errors report only `malformed HEAD/ref (N bytes)` and
  never file content, and a `gitdir:` pointer is resolved against the `.git`
  file's directory and must be a directory holding a `HEAD` file. Absolute
  `gitdir:` pointers still work (worktrees, submodules).
- **Fixed: the container image was built with an outdated Go toolchain.** The
  `ghcr.io/keyorixhq/dashdiag` image compiles `dsd` in a `golang:1.26` stage pinned
  by digest, and that pin had gone stale: the 2.6.0 image's `dsd` was built with
  Go 1.26.8, while the 2.6.0 release binaries (which use the newest 1.26.x) were
  built with 1.26.10. The pin now resolves to Go 1.26.10, which carries the
  standard-library fixes of 1.26.9 and 1.26.10, among them GO-2026-6809
  (`crypto/x509`: distrust of compromised intermediate certificates) and
  CVE-2026-56857 (`os.Root.Mkdir` following junctions on Windows only).
- **Updated: `golang.org/x/net` v0.60.0 to v0.62.0** (GO-2026-6860, GO-2026-6866).
  An indirect dependency; `govulncheck` reports that `dsd` does not call the
  affected code. Updated to clear the advisories in every binary and in the image.

## [2.6.0] - 2026-10-28

No behaviour changes: verdict, exit code and `status` are identical to 2.5.0.
Replaying all 49 recorded host bundles with 2.5.0 and with this release gave the
same verdict, exit code, insights and counts on every one, and a live run on a
Debian 13 host (non-root and root) did the same.

### Added

- **Every check now says whether it was looked at: `checked`, `not_checked` (with a
  reason) or `not_applicable`** (DD-COVERAGE-1). `status` could not tell "looked,
  fine" from "did not look" (needs root, timeout, unreadable) from "nothing to look
  at" (no GPU, no Docker, not a cloud VM). Additive and derived in one place
  (`render.Coverage`, next to `render.Verdict`):
  - `checks[]` entries gain `coverage`, `coverage_reason` (`needs_root`, `timeout`,
    `unreadable`, `collector_error`, `unverified`) and `not_checked_subchecks` for
    a partially checked collector; the top level gains `coverage`
    (`checked`/`not_checked`/`not_applicable`, reasons, the not-applicable
    collectors). `schema/dsd-output.json` is updated; `status`, the verdict and the
    exit code are unchanged.
  - `dsd health` (terminal human and `--plain`, `--report`, `--report-html`) and every
    `dsd share` format print a Not checked group (reason and action, e.g. "re-run
    with sudo") and `N checked · M not checked (reasons) · K not applicable`. The
    area subcommands (`dsd disk`, `dsd security`, ...) keep their own output and do
    not print the group yet.
    Nagios gets perfdata and long text; Prometheus gets
    `dsd_checks_coverage{coverage}`, `dsd_checks_not_checked{reason}` and
    `dsd_check_checked{check}` (a 0 `dsd_check_status` no longer has to mean
    "looked").
  - A guard (`internal/render/coverage_guard_test.go`) fails when a collector
    cannot resolve to exactly one coverage value (normal, all-errored, non-root and
    not-present runs) and when any output shows a not-checked check as passed. The
    verdict rules are pinned unchanged: not applicable never raises the exit code,
    a non-root needs-root skip does not by itself, any other not checked keeps the
    WARN floor, and a root run where a needs-root read fails still floors.
  See `COMPATIBILITY.md` for the field list, the reason list and the partial-check
  rule.

## [2.5.0] - 2026-10-28

### Behaviour changes

Every exit-code, Prometheus and field-meaning change in this release, with the
misreporting it fixes. All are allowed in a minor by `COMPATIBILITY.md`: they make
a run that could not look stop reading as "fine"; none renames or removes a
covered field, and the `verdict` vocabulary (`OK`/`WARN`/`CRIT`) and exit codes
0/1/2/3 keep their meaning. Before/after rows: `COMPATIBILITY.md` §4. Measured on
49 real captures and live hosts: `docs/validation-v2.5.0.md`.

- **`dsd <sub>` exits 0 -> 1 when its collector errored or a check is
  unverified** (`cpu`, `db`, `disk`, `docker`, `gpu`, `k8s`, `kvm`, `logs`, `net`,
  `processes`, `pve`, `security`, `steamos`, `thermal`). They used to exit 0 and
  print "healthy" over a collector that failed, so a CI gate on the exit code read
  a host it never looked at as fine. They now take the exit code of the same
  verdict `dsd health` uses.
- **`dsd pve` and `dsd processes` now follow the 0/1/2 contract.** They never set
  an exit code (always 0, even with a CRIT finding, and 0 with no output when the
  collector returned an error). A real WARN is now 1, a CRIT 2, a collector error
  non-zero (BUG-022).
- **Prometheus `dsd_health_status` (and that check's `dsd_check_status`) is 1,
  not 0, for a run that could not verify itself.** The metric was derived from
  CRIT/WARN counts only, so an alert on `dsd_health_status > 0` never fired for a
  host whose checks had not run.
- **"System healthy" / "All checks passed" -> "Not fully verified: N checks could
  not run"** in the terminal summary, `--plain`, `--report`, the `--report-html`
  badge (`HEALTHY` -> `NOT VERIFIED`), `dsd share` text and the story, and the
  `--persist` history entry records `WARN`, not `OK`, for such a run. A script
  that greps for the old all-clear strings no longer matches; gate on the exit code
  or `--json` `verdict`.
- **`pve.ha_verified` (new, additive) changes what "no HA" means.** A `pvesh`
  failure used to be read as "this node has no HA". Only an explicit 501 / not
  implemented is "no HA" now; any other failure sets `ha_verified: false` and an
  unverified insight.
- **`dsd tls` reports a directory it was denied** (for example the Debian/Ubuntu
  `/etc/ssl/private`, mode 0710) in `uncheckable[]` instead of silently scanning
  nothing. As root an unreadable scan directory raises the status and the exit
  code to WARN/1; as a non-root user it is `needs root: could not read <dir>
  (re-run with sudo)` and, per the next entry, does not change the exit code.
- **A skipped root-only check on a non-root run does not floor the verdict.**
  Measured on the e2e VM and on a Proxmox host: a non-root `dsd health` carries
  9-22 unverified insights, almost all root-only reads (`/etc/shadow`, auth logs,
  `/dev/kmsg`, the journal), against 2-4 as root, and `dsd tls`/`processes`/`pve`
  went 0 -> 1 for a non-root user on a stock host. Such an insight is now shown
  (`needs root: N checks skipped - re-run with sudo`) but does not by itself make
  the run WARN/exit 1; any other unverified insight and any errored collector
  still does. As root the same read failing is a plain unverified and still
  floors. `unverified` counts stay truthful; `counts.needs_root` and
  `insights[].needs_root` are additive. **Relative to v2.4.0, a non-root
  `dsd health` with no other finding is now `OK`/exit 0, not `WARN`/exit 1.**

### Fixed

- **A bundle recorded before the CPU sample's `ok` field replays as a successful
  sample.** The sample gained `ok` in this release; every older recording lacks
  it, so all 49 bundles in the corpus replayed with "CPU usage sample failed" and
  a healthy captured host would have read as "Not fully verified". A recording
  without `ok` is a success unless it is the all-zero struct a failed sample used
  to be; an explicit `ok` always wins.
- **A subcommand whose collector failed or returned Unverified no longer prints
  "healthy".** `dsd cpu`, `db`, `disk`, `docker`, `gpu`, `k8s`, `kvm`, `logs`,
  `net`, `processes`, `pve`, `security`, `steamos` and `thermal` derived their
  closing "<X> healthy. Checks passed" line from their own per-section counts.
  They now ask `render.Verdict` (`VerdictInfo.SubcommandSummary`) and say
  `Not fully verified: N check(s) could not run — re-run with sudo / see the INFO
  lines above`; their exit code is that verdict's (WARN floor). `dsd pve` and
  `dsd processes` previously never set an exit code and swallowed a collector
  error as exit 0; both follow the 0/1/2 contract now. `TestGuardB_NoSecondVerdictDerivation`
  covers all of `cmd/`, and `TestGuardA_SubcommandsNeverHealthyWhenNotVerified`
  feeds every subcommand renderer an errored and an Unverified run. Before/after
  rows: COMPATIBILITY.md §4.
- **Swallowed errors outside the collectors surface or say why they are
  swallowed** (`errorlint` + `nilerr`, 20 of the 39 findings on main). CIS
  rule 4.2.7 returned PASS over a `/var/log` path it could not read; it is now
  Unverified. `dsd health --since-deploy` reported "No pre-deploy baseline" when
  the baseline directory was unreadable; it now returns the error. `dsd hook
  install` reported "No hooks selected" when the prompt itself failed, and the
  first-run wizard returned silently; both now say so. `dsd fleet` matches
  `*exec.ExitError` with `errors.As`. The deliberate swallow sites carry a
  `nolint:nilerr` comment with the reason. The 19 findings in
  `internal/collectors` and `internal/source` are left to DD-COLLECTOR-GAPS-1,
  which enables both linters.

- **Three more collectors no longer read "could not look" as a clean result
  (COLLECTOR-SWEEP.md High #3-#5).**
  - `TLSCollector`: a permission-denied scan directory (for example the
    Debian/Ubuntu default `/etc/ssl/private`, mode 0710) is an `uncheckable[]`
    entry instead of vanishing from the scan.
  - `ServicesDeepCollector`: `masked_units_queried`; `dsd services deep` prints
    `Masked units: not queried` rather than a green `none` when the query failed.
  - `LogsCollector`: `crash_loops_unverified`, `crash_files_unreadable`,
    `journal_size_unreadable`, `journal_corrupt_unverified`, summarised in one
    Unverified INFO that names each unread sub-check.
  - `dsd services deep` no longer prints `Journal: healthy` when the archived
    journals could not be verified: new additive `journal_verify_unverified`, and
    the line reads `not verified`.
  - A capture-time permission error on a directory now replays as unreadable
    (`source.Recorder.ReadDir` records failures like `Stat`/`Statfs`; bundles gain
    an optional `direrrs.json`, older bundles still load), and a permission-denied
    subdirectory of a readable scan root is reported by the TLS walker instead of
    being skipped as if it were a file.
- **The remaining "could not look" gaps are closed (COLLECTOR-SWEEP.md Low #13-#22
  and `PressureCollector`).** Additive, `omitempty` fields, each with an
  `unverified` insight:
  - `KdumpCollector` / `TunedCollector`: `state_unverified` (an unanswered
    `systemctl is-enabled`/`is-active`, or an unreadable tuned profile).
  - `ThermalCollector`: `sensor_unreadable` (driver found, temperature input
    unreadable) instead of being skipped as "no thermal data".
  - `ContainerdCollector`: `namespaces_unreadable`, `container_counts_unreadable`.
  - `TimelineCollector`: `unread_sources` names a single failed source (the common
    non-root `dmesg_restrict=1` case); `dsd timeline` prints which source is missing
    and "Timeline incomplete" instead of "Timeline clean".
  - `KVMGuestCollector`: `steal_unreadable`.
  - `SwapCollector`: `swaps_unreadable`, `zram_unreadable`.
  - `NFSCollector`: `stats_unreadable`.
  - `HealthDeepCollector`: `mem_detail_unreadable`.
  - `PressureCollector`: `unreadable_metrics` lists each PSI file that failed.
  - macOS `SecurityCollector`: `ssh_config_unreadable` when no `sshd_config` could
    be read (as on Linux). macOS/generic `PackagesCollector`: a failed
    `brew outdated` is `status: query-failed`, `checked: false`, not "0 updates".
- **The "unknown read as pass" class is closed and guarded.** No collector is
  registered as a known bug any more (the `trackedBug` kind and its ratchet are
  gone, so a new collector can only be `sentinel` or `exempt`). New guard tests:
  `TestNoErrorDiscardInProduction` fails on `x, _ := readFile(...)`, `_ = cachedJSON(...)`
  and the other source/exec/read helpers in `internal/collectors` (the helper set is
  derived from `internal/source`; 64 existing sites are baselined with a reason each).
  `errorlint` and `nilerr` are enabled in `.golangci.yml`. Four more silent paths
  found while baselining are fixed: the cron root/user crontab scan reports
  `quality_scan_unreadable`; the AWS spot-termination probe reports `spot_check_failed`
  when it was not recorded; `NetworkCollector` also flags unreadable I/O counters
  (`interfaces_unreadable`); the Kali apt path is `status: query-failed`, not 0 updates;
  and macOS `FDLimits` returns an error instead of an empty result when `sysctl` fails.
- **Seven more collectors no longer read "could not look" as a clean result
  (COLLECTOR-SWEEP.md Medium #6-#12).** Additive, `omitempty` fields, each with an
  `unverified` insight:
  - `NetworkCollector`: `interfaces_unreadable`, `connections_unreadable` (a failed
    read no longer leaves an empty interface list and CLOSE_WAIT 0).
  - `CloudMetaCollector`: the registration gate retries once, and a host whose DMI
    says AWS/GCP/Azure/OCI stays registered after a transient IMDS miss, so the
    existing "metadata could not be read" insight appears instead of nothing.
    Offline runs (the default) are unchanged.
  - `ProcessesCollector`: `list_restricted` (hidepid / `ProtectProc=invisible`:
    PID 1 absent from `/proc`) and `list_unreadable` (macOS `ps` failure).
  - `GrafanaCollector` / `MemcachedCollector`: a service that accepts connections
    and whose own cmdline names it, but stalls its handshake, is reported as
    present with unread health/stats instead of "not installed".
  - `RancherCollector`: `server_unreadable`, `webhook_unreadable` (kubectl
    `NotFound` is still "absent"; forbidden/timeout is "unreadable").
  - `PVECollector`: only an explicit 501/not-implemented from `pvesh` means "no HA";
    any other failure sets `ha_verified: false`.
  - `CPUCollector`: `usage_sample_failed` when the `/proc/stat` sample fails or is
    cancelled, instead of RunQueue/steal/iowait reading 0.
- **An unreadable directory no longer reads as "nothing found".** `filepath.Glob`
  returns an empty, nil-error result for a directory it may not read, so several
  scans reported a clean "none" for a directory they were denied. The fix helper
  moved to `internal/source` as `source.GlobChecked` and is now used by
  `dsd tls` (an unreadable cert directory such as a root-only
  `/etc/letsencrypt/live` is reported as `could not read <dir>`, appears in
  `uncheckable[]` in `--json`, and forces a non-ok status), by the
  KernelRetention check (new additive `boot_unreadable` in its raw model; a
  permission-denied `/boot` yields an Unverified insight instead of
  "0 kernels / not applicable"), and by baseline history lookups
  (`could not read baseline dir`).
- A new AST guard test (`TestNoRawGlobInProduction`) fails on any production
  call to `filepath.Glob` or the collectors' raw `glob()` helper outside
  `internal/source`; the remaining uses are an explicit exemption list with a
  reason per row. A ratchet test (`TestTrackedBugRatchetOnlyShrinks`) stops new
  "known bug" rows from being added to the unknown-vs-pass registry.
- **`dsd tls` as non-root no longer reports a generic error for a root-only scan
  directory.** The Debian/Ubuntu default `/etc/ssl/private` (0710 root:ssl-cert)
  is reported as `needs root: could not read /etc/ssl/private (re-run with sudo)`,
  with an additive `needs_root` flag on its `uncheckable[]` entry in `--json`
  (Unverified, non-ok status). As root an unreadable directory stays a plain
  `could not read <dir>` error.
- **Two more collectors no longer read "could not look" as a clean result
  (COLLECTOR-SWEEP.md High #1-#2).** Each gets an additive, `omitempty` field and
  an `unverified` insight instead of a silent zero:
  - `DiskCollector`: a hung or stale NFS/CIFS/FUSE mount (statfs timeout/error)
    is listed in `unreachable_mounts[]` with an Unverified WARN, instead of being
    dropped from `filesystems[]` so that no usage alert could ever fire for it.
  - `K8sCollector`: `events_unreadable`, `pvcs_unreadable`, `workloads_unreadable`
    are set independently of `api_reachable`, so an RBAC-scoped kubeconfig no
    longer reads as 0 unbound PVCs / 0 down workloads.
- **One verdict for every output (DEFECT-CLASSES.md C1).** The C1 fix had reached
  only the exit code, the `--json`/`--yaml` verdict and `--nagios`; the terminal
  summary, `--report` (Markdown), `--report-html`, `dsd share` text, the story
  (`dsd story`, `dsd health --story`), `--prometheus` and the `--persist` history
  entry each re-derived the verdict from CRIT/WARN counts. A run in which
  collectors errored (exit 1, JSON `WARN`) printed "✅ System healthy. Checks
  passed", wrote "All checks passed — system is healthy" to the shareable report
  and recorded `OK` in history. All of them now ask one function,
  `render.Verdict`, and a run that could not verify itself says so — the terminal
  prints `⚠ Not fully verified: N checks could not run — see INFO below` (plain
  mode: `WARN: Not fully verified: ...`), the HTML badge reads `NOT VERIFIED`,
  Prometheus `dsd_health_status` (and that check's `dsd_check_status`) is `1`, and
  history records `WARN`. Exit codes, the JSON schema and the history file
  vocabulary are unchanged. See `COMPATIBILITY.md` §4.
- **`--persist` pruning no longer deletes history lines it cannot parse.** Past
  365 entries the prune rewrote `~/.dsd/store.jsonl` from a reader that skips
  malformed, oversized and newer-version lines, deleting them permanently (and
  re-serialising kept lines, dropping fields a newer `dsd` had added). Prune now
  removes only the oldest parseable entries of the host, keeps every other line
  byte-for-byte, and prints how many it kept.
- **`dsd health --diff` and `--persist` no longer call an unreadable file "absent".**
  A corrupt or unreadable baseline now prints the error and what happens next
  instead of "No previous baseline"; an unreadable history warns on stderr
  instead of reading as a silent first run.

### Added

- **Guards:** `TestGuardA_*` renders every output mode (and fails when a new
  `OutputMode` or renderer is added without a row) for a run whose checks could
  not run and forbids any "healthy"/OK; `TestGuardB_*` (go/ast) fails if any file
  other than `internal/render/verdict.go` derives an overall verdict or spells
  all-clear wording. `TestGuardA_NeedsRootOnlyRunIsOKWithVisibleSkip` pins the
  other half: a non-root run whose only unverified insights are root-only reads
  is OK with the skip named in every output and never "healthy", while the same
  run plus any other unverified insight stays WARN.
- **`docs/validation-v2.5.0.md`:** the v2.4.0 vs main replay (49 captures) and
  live-host record behind this release.

## [2.4.0] - 2026-09-23

### Added

- **Container image** — `ghcr.io/keyorixhq/dashdiag`, a distroless multi-arch
  (linux/amd64 + linux/arm64) image built and pushed on every release, tagged
  `<semver>`, `<major.minor>`, and `latest`. Signed with cosign (keyless/OIDC)
  and carries an SBOM plus a SLSA-style build-provenance attestation, verified
  the same way as every other release artifact (`gh attestation verify`).
  `dsd health` now detects it's running in a container and prints a one-line
  notice pointing at the new [`docs/CONTAINER.md`](docs/CONTAINER.md), which
  documents the two supported modes — container self-diagnosis (default) and
  host diagnosis via `--host-root` plus read-only host mounts — and an honest
  per-check table of what works, degrades, or stays unavailable in each.
  Registered in `server.json` as an `oci` package so MCP clients can run
  `docker run -i --rm ghcr.io/keyorixhq/dashdiag mcp` directly. New `make
  image`/`image-run`/`image-mcp` targets build and exercise the image locally;
  CI builds the host-arch image and Trivy-scans it on every PR.

- **Top catch** — after the health table, `dsd health` (human/`--plain`/
  `--layered`), `dsd demo`, and `dsd share` (md/html/text) now print one line
  naming the single most salient finding: `Top catch: <summary> (<topic>) →
  <fix or inspect command>`, or `Top catch: none — N checks passed.` on a
  clean run — always present, never omitted. Selection: highest severity
  first (CRIT beats WARN); a correlated root cause (`dsd health`'s DIAGNOSIS
  block) beats a lone symptom insight at the same severity; among ties with
  no correlation, an insight with a fix hint beats one without; remaining
  ties break alphabetically by check for run-to-run determinism. `--json`
  (and the `dsd_health` MCP tool) get an additive top-level `"top_catch":
  {"topic","severity","summary","fix"}` field, `null` when there's no
  CRIT/WARN.
- README restructured around the try → diagnose → share → AI-agent loop:
  "Try it in 10 seconds" (`dsd demo`, install one-liner, recorded GIF),
  "Diagnose your own host" (`sudo dsd health`), "Share the diagnosis"
  (`dsd share`), and "Use it from your AI agent" (`dsd mcp`) are now the
  first four sections, ahead of the full install/commands reference. New
  `make demo-gif` target (`hack/demo.tape`, requires `vhs` — skips with an
  install hint when it isn't present) regenerates `docs/assets/demo.gif`.
- `dsd share` — the local, redacted, shareable diagnosis (no backend, no
  upload, no network): after `dsd health` finds something, one command
  produces an artifact fit to paste into a ticket, Slack, a vendor support
  case, or an LLM chat. `--format md|html|text|blob` (default `md`); `text`
  is a new ≤40-line ticket-form summary. Redacted by default — secrets (the
  same rules `dsd capture --sanitize` uses) plus hostnames, IPv4/IPv6, MACs,
  usernames, serial numbers, cloud instance IDs, and emails
  (`--keep-hostnames`/`--keep-ips` opt out selectively, `--no-redact`
  disables the whole pass with a warning). `--from <snapshot.json|bundle.tar.gz>`
  and `--last` share a past run instead of collecting live data. Every check
  name links to `https://dashdiag.sh/checks/<id>`. `--json` adds additive
  `redacted`/`redactions` fields to the standard `dsd health --json` schema.
  New MCP tool `dsd_share` (CWD-confined `from_path`, redaction always on).
- `dsd demo` — renders a simulated broken-host diagnosis with zero setup (no
  hardware, no files, no network): `dsd demo` for the flagship scenario (a
  failing drive), `dsd demo --list` to browse, `dsd demo <name>` for a specific
  one. Reuses the exact `dsd mock` render pipeline against five scenarios
  embedded in the binary; supports `--json` (adds a top-level `"demo": true`
  field to the standard `dsd health --json` schema) and always exits `0`.

## [2.3.2] - 2026-09-14

### Security

- Bump `github.com/modelcontextprotocol/go-sdk` 1.7.0 → 1.8.0, hardening the
  `dsd mcp` stdio server against malformed/oversized client input: JSON-RPC
  frames are now length-capped (`StdioTransport.MaxLineLength`), JSON nested
  past 1000 levels is rejected before the parser recurses, every buffered
  decode path is bounded, and several decode-path panic conditions are fixed.
  `dsd mcp` is a local, same-user stdio server, so exposure is low, but the
  bounds close the resource-exhaustion surface regardless. (#1088)

### Changed

- Bump `golang.org/x/sync` 0.22.0 → 0.23.0. (#1088)

## [2.3.1] - 2026-09-05

### Fixed

- `dsd cve check <CVE-ID> --oval`'s single-CVE lookup always parsed a staged
  OVAL feed with the RHEL/SUSE rpminfo schema and cross-referenced it via
  `rpm -qa`, regardless of the host's actual distro. A staged Ubuntu/Debian
  OVAL feed was therefore silently ignored — the command always reported the
  CVE as "not found in feed" — even though the bulk `dsd cve --oval-scan`
  path already vendor-dispatched correctly and found the same CVE. Both paths
  now share a single vendor-detection helper (`detectOVALVendor`), so they
  can no longer disagree about which parser owns a feed. (BUG-101)

## [2.3.0] - 2026-09-04

### Added

- `dsd capture --no-sanitize`: explicit opt-out for the new sanitize-by-default
  behavior below, for the case that genuinely needs raw bytes.
- `dsd fleet`'s per-host result gains `cleanup_error` (`--json`) /
  `Result.CleanupError`: set when a `--bin` deploy's post-run binary removal
  fails, so the failure is visible rather than silently swallowed. The
  health verdict itself is never masked by a cleanup failure.

### Fixed

- `dsd fleet --bin` now removes the binary it uploads after every run —
  success, WARN/CRIT, or a failed/timed-out remote command — via a fresh SSH
  connection using the caller's own timeout budget, not the (possibly
  already-exhausted) per-host run deadline. Previously the binary was left in
  place on `/tmp` indefinitely; "no persistent agent" is now actually true
  rather than merely defensible.
- `internal/source`'s bundle sanitizer could corrupt a captured JSON document:
  its line-scan secret-redaction pass ran on raw JSON text *before* the
  JSON-structural pass, so a single-line array element whose string value was
  itself `"KEY=SECRET"`-shaped (e.g. a container's `Env` array entry like
  `POSTGRES_PASSWORD=...`) had its value-match swallow the value's closing
  quote and the array's closing bracket, leaving invalid JSON. A downstream
  collector re-parsing the corrupted document (e.g. Docker's container
  inspection) silently lost data rather than erroring — found while building
  the capture→sanitize→replay-both equivalence test below, replaying a
  bundle captured from a real running container. The structural pass now
  always runs first and is used exclusively whenever the document parses; the
  line-scan pass only ever runs on genuinely non-JSON content.

### Security

- `dsd capture --raw`'s bundle — explicitly designed for sharing — now
  defaults `--sanitize` to `true`. Previously an operator capturing a bundle
  under time pressure with the documented command got every secret in the
  bundle verbatim unless they remembered the flag; the common "run it, email
  it" path is now safe by default. `sanitizeDisclosureNote`'s reporting of a
  bundle's actual redaction state is unchanged on both paths.

### Breaking Changes

- `dsd capture --raw`'s default output is now sanitized (see Security above).
  Scripts that relied on the previous unredacted-by-default behavior should
  pass `--no-sanitize` explicitly. No change to the CLI flag surface's
  shape, JSON schema, or exit codes.

### Internal

- Ported a closure-verification guard from the sibling Keyorix repo
  (`scripts/check-closures.sh`, `docs/product-closures.tsv`): a ledger
  mapping a product-claim closure to a named test, CI-enforced so a claimed
  fix can't quietly regress without a red build. Not user-facing.

**Hardware smoke test explicitly skipped this cycle** — pve01
unreachable from the dev session at release time (network-level timeout, not
an auth failure). Per docs/RELEASE.md: noted here rather than silently
treated as passed; the hardware-collector code paths (SMART/thermal/battery)
are unchanged from v2.2.0 in this release.

## [2.2.0] - 2026-09-03

### Added

- `dsd mcp --allow-absolute-paths`: opts out of the new default CWD
  constraint on `dsd_capture`/`dsd_replay`/`dsd_diff` path arguments (see
  Security below), for operators who want the previous behavior — e.g. a
  fixed capture-archive directory outside the project tree.

### Fixed

- `dsd fleet`: a host token containing `/` or a bare `:` could make `scp`
  misinterpret its destination — a host of `/tmp/evil` was silently copied
  to the *orchestrating* machine instead of any remote host (no network
  call, no error), and `attacker.com:/tmp/x` could redirect an upload to a
  host never listed in `--hosts-file`. `ValidateHost` now parses
  `[user@]host` structurally instead of via a character allowlist; IPv6
  literals must now be bracketed (`[2001:db8::1]`, optionally `%zone`).
- Six write sites (`dsd hook install`'s GitHub Actions/SSH-login
  generators, `dsd health --report`'s markdown/HTML output,
  `dsd inventory --out`, an internal capture-bundle blob writer) used a
  plain file write that follows an existing symlink at the destination
  instead of refusing it — exploitable only from a shared/multi-tenant
  working directory, where another local user could pre-plant a symlink to
  redirect the write. All now refuse to write through a symlink. A new
  build-time check prevents a future call site from reintroducing this
  class.
- `install.sh`'s symlink-attack guard (`--prefix`) is now re-checked
  immediately before each privileged step instead of only once, narrowing
  (not eliminating — no atomic check-then-act primitive exists in portable
  POSIX sh) the window between the check and the actual write; a redundant
  `chmod` in the sudo-install fallback was also removed.

### Security

- `dsd mcp`'s `dsd_capture`/`dsd_replay`/`dsd_diff` path arguments
  (`out_path`, `bundle_path`, `baseline_path`, `current_path`) now default
  to resolving under the server's current working directory. In agentic
  use these arguments are LLM-generated from context that can include
  prompt-injected content, so treating any absolute path as trustworthy
  made `out_path` an arbitrary-file-write primitive steerable by a
  document the agent happened to read, not by the operator. Use
  `--allow-absolute-paths` to restore the previous behavior.
- Bumped `golang.org/x/crypto` to v0.56.0, fixing two upstream DoS
  advisories (`GO-2026-6354`, `GO-2026-6355`) in `x/crypto/ssh`. Not
  reachable from dsd's own code (dsd shells out to the system `ssh`/`scp`
  binaries rather than importing `x/crypto/ssh`), but taken as a
  supply-chain hygiene fix regardless.

### Breaking Changes

- `dsd mcp`'s `out_path`/`bundle_path`/`baseline_path`/`current_path`
  arguments no longer accept a path outside the server's current working
  directory by default (see Security above) — pass `--allow-absolute-paths`
  to `dsd mcp` at startup to restore the previous behavior. No change to
  the CLI flag surface, JSON schema, or exit codes elsewhere.

> **Note:** the LAN-only hardware smoke test (`scripts/hardware-smoke.sh`,
> real SMART/thermal/battery sanity checks against the pve01 bare-metal
> testbed) was not run for this release — the testbed was unreachable while
> the maintainer was traveling. This release's changes (fleet host
> validation, symlink-follow write-site hardening, MCP path constraint,
> `x/crypto` bump) don't touch hardware collector paths, but per
> `docs/RELEASE.md`, noted explicitly here rather than left silent.

## [2.1.0] - 2026-08-31

### Changed

- **Exit code contract**: added a new exit code, `3` (UNKNOWN), reserved for
  when the tool itself could not produce a verdict at all (an unparseable
  `--policy` file, or another fatal error before any check ran) — distinct
  from `0`/`1`/`2`, which are unchanged and keep describing the health
  verdict. Matches the Nagios plugin spec's reserved `UNKNOWN` code, which
  `dsd health --nagios` always claimed to follow but never actually
  produced. See COMPATIBILITY.md.
- `dsd health --json`'s `insights[]` now carries an `unverified` field
  (additive) and `counts.unverified` tallies how many — the internal signal
  already existed (baseline diffing already used it) but never reached the
  public JSON contract, so a machine consumer had no way to see "this check
  couldn't determine something" distinct from a genuine clean/WARN/CRIT
  finding without also inferring it from `counts.errored`.

### Fixed

- A run where every check either errored or hit an `unverified` state (data
  present but the specific measurement failed — permission denied, an
  unreadable file, a collector error) could previously exit `0`, reading as
  a clean, healthy host. The exit code, the `--json` `verdict` field, and
  `--nagios`'s status line now all floor at WARN when any check could not be
  determined, matching the existing precedent for a collector that errors
  outright.
- A panicking collector (a bug in a single collector's parsing logic) could
  previously crash the entire `dsd health` process, discarding every other
  collector's already-good results. It's now recovered and surfaces as an
  ordinary per-collector error, same as a timeout.
- `/dev/kmsg` unreadability was previously inferred from `os.Getuid() != 0`
  alone — a root run where the kernel ring buffer is blocked for another
  reason (a seccomp/LSM policy inside a container, for instance) reported
  zero OOM kills/segfaults with no caveat, identical to a genuinely quiet
  host. Now derived from the actual read result.
- `NetworkdConfigCollector`'s systemd-networkd config-file permission audit
  could report a clean "0 unreadable files" on a permission-denied
  `/etc/systemd/network` (e.g. a hardened 0750 directory) — `filepath.Glob`
  silently treats a directory it can't read as "no matches", identical to a
  genuinely empty, fully-readable one. A new shared helper (`globChecked`)
  distinguishes the two; any other collector hitting the same
  `filepath.Glob` shape gets the fix by using it.
- `dsd timeline`'s dmesg/journal event merge could order events wrongly on
  any non-UTC host: `dmesg -T`'s timestamp text carries no UTC offset (it's
  the kernel's local wall-clock rendering), and Go's parser silently
  defaulted the offset-less layout to UTC — invisible in UTC-only
  environments, where local time IS UTC and the bug produced a
  coincidentally correct result. Now reads `dmesg -x --time-format iso`
  (an explicit offset dmesg computes itself), with a fallback to raw
  monotonic offsets anchored to boot time for a dmesg build supporting
  neither flag (busybox, or a util-linux predating `--time-format=iso`).
- Two subprocess call sites (`internal/cvedata`'s RPM CVE scan,
  `internal/platform`'s systemd service-active check) executed a bare tool
  name, letting Go's `os/exec` fall back to the inherited `$PATH` — a
  hijack vector for a process that routinely runs as root. Two more
  (`internal/cvedata`'s dpkg CVE scan, `internal/inventory`'s package
  count) resolved the trusted path correctly but never forced the C
  locale, leaving their output parsing locale-fragile. All four now go
  through the same primitives every other subprocess call in dsd already
  used. The trusted-tool resolver itself is hardened further: as root, a
  directory on the trusted list that isn't ITSELF root-owned and locked
  down (no group/other write bit) is no longer trusted — closing a
  real gap for e.g. Homebrew's `/opt/homebrew` on macOS, which is owned
  by the installing user, not root, by Homebrew's own design.
- `dsd capture --raw --sanitize`'s secret redaction missed netrc-style
  credential lines (`login USER` / `password PASS`, space-separated, no
  `=`/`:`) — the grammar `/etc/apt/auth.conf.d/*.conf` uses for the PVE
  subscription credential dsd itself reads. Found via a live canary sweep
  (planted a fake credential, ran a real capture, confirmed it survived
  sanitization unredacted in the resulting bundle) rather than inferred.
  Fixed with a new, line-anchored redaction rule scoped to the real
  netrc/auth.conf line shape, so it can't fire on ordinary prose that
  happens to contain both words.

### Internal

- Moved the trusted-exec primitives (`ResolveTrustedTool`, `HardenedEnv`,
  `ExecWaitDelay`) from `internal/source` to `internal/platform` — the
  code was already pure stdlib with no coupling to `source`'s own
  machinery, and `internal/platform` (contractually stdlib-only) needed
  direct access to fix its own bypass above without violating that
  constraint. No re-exported alias kept in `source`: every caller was
  updated to the new location directly, so there's exactly one name per
  primitive.
- The locale/PATH-trust enforcement test (previously scoped to
  `internal/collectors` only, `os.ReadDir(".")`) is now repo-wide — the two
  real bypasses above both lived outside `internal/collectors` and were
  invisible to the old, narrower guard.
- Added two probe-turned-regression tests confirming `--policy` and `--oval`
  are not vulnerable to nested-document expansion attacks, and pinning the
  reason why: `LoadPolicy`'s YAML anchor/alias handling is safe today only
  because `PolicyFile` is a flat struct of named scalars and
  `gopkg.in/yaml.v3` discards unrecognized keys (the bomb's anchors) without
  walking their aliased content — a future `map[string]any`/`[]any` field
  would silently reopen the vector, which is what
  `TestLoadPolicy_YAMLAnchorExpansionBounded` now guards against. `loadOVAL`
  is protected against a deeply-nested (not large) `<criteria>` document by
  Go's `encoding/xml` stdlib decoder's own max-depth limit, not by anything
  dsd added — `TestLoadOVAL_DeeplyNestedCriteriaRejected` pins that inherited
  behavior so a future stdlib change wouldn't silently remove it unnoticed.
- `dsd capture --raw --sanitize` now also redacts netrc-style `login`/
  `password` credential lines (`/etc/apt/auth.conf.d/*.conf`'s grammar),
  found via a live canary sweep that planted a fake credential and
  confirmed it previously survived sanitization unredacted.

> **Note:** the LAN-only hardware smoke test (`scripts/hardware-smoke.sh`,
> real SMART/thermal/battery sanity checks) was not run for this release —
> no hardware collectors changed this cycle. Per `docs/RELEASE.md`, noted
> explicitly here rather than left silent.

## [2.0.3] - 2026-08-25

### Fixed

- Two test-suite correctness bugs where tests were vacuously passing
  regardless of whether the code under test worked: `internal/cvedata`'s Red
  Hat Security API enrichment tests, and `internal/platform`'s cloud
  metadata-server (IMDS) anti-SSRF/timeout tests — both never opened the
  `DSD_ALLOW_NETWORK` gate the code under test checks, so the network-off
  default short-circuited before ever reaching the behavior each test was
  named for.
- `LoadTarball`'s `ErrRejected` error-classification contract — a caller
  falling back to a different bundle parser on any error, rather than
  specifically `ErrNotNativeBundle`, would defeat the entry-count/size caps
  a crafted archive is meant to trip — was previously only exercised
  against an internal helper, never through the public entrypoint.
- Routine dependency bumps: `golang.org/x/crypto` (SSH client fixes) and
  several pinned GitHub Actions versions.

### Internal

- Test coverage raised across every package with room to improve —
  `internal/store`, `cmd`, `internal/cis`, `internal/cvedata`,
  `internal/drilldown`, `internal/baseline`, `internal/source`,
  `internal/tips`, `internal/platform`, `internal/fleet`,
  `internal/selfupdate`, `internal/analysis`, `internal/init`, and
  `internal/render` — closing real, previously-untested error and edge-case
  branches (symlink/path-traversal guards, size-cap enforcement, secret-
  redaction paths, and more). No behavior changes; test-only.

## [2.0.2] - 2026-08-21

### Fixed

- `dsd replay`/`dsd diff`'s `loadBundle` discarded `LoadTarball`'s error
  unconditionally and fell back to `FromSnapshot` on ANY failure — including
  `LoadTarball`'s own hostile-input rejections (entry-count, total-bytes, and
  per-entry-size caps). A crafted archive tripping one of those caps was
  silently retried against `FromSnapshot` instead of being rejected.
  `internal/source` now distinguishes `ErrNotNativeBundle` ("not our format,
  try a different parser" — the only signal `loadBundle` treats as license to
  fall back) from `ErrRejected` ("recognised but refused for tripping a
  limit" — now propagated as a real failure). As defence in depth,
  `FromSnapshot` also gets its own, smaller, in-memory total-bytes bound
  (`maxSnapshotIngestBytes`, 256 MiB) instead of reusing `LoadTarball`'s
  disk-sized one (`maxUntarTotalBytes`, 2 GiB).
- `internal/config`'s implicit `~/.dsd.yaml` lookup had no symlink check at
  all, and its existing root-only ownership guard used `os.Stat` (which
  resolves symlinks) — an attacker who controls `$HOME` could symlink
  `.dsd.yaml` at a root-owned-but-group/world-writable file elsewhere and
  pass the ownership check on the target's owner alone. The implicit lookup
  now refuses a symlinked, group/world-writable, or oversized config
  outright, via `Lstat` throughout. An explicit `--config` path remains a
  trusted, unrestricted operator choice, as before.

### Changed

- `docs/THREAT_MODEL.md` §1 updated to reflect the `loadBundle` fix above and
  `FromSnapshot`'s now-separate memory bound; `CONTRIBUTING.md`'s PR
  checklist now requires updating `THREAT_MODEL.md` in the same commit as any
  security-boundary change.

## [2.0.1] - 2026-08-21

### Fixed

- `strconv.ParseFloat` treats `"NaN"`/`"Inf"` as a *successful* parse, not an
  error — a garbled numeric field (a CVSS score, a `/proc/<pid>/stat`
  starttime tick count, a metrics-endpoint timestamp, a sysctl/hardware
  sensor value) could silently produce a non-finite result that then fed
  into severity/exit-code decisions or a `time.Duration` conversion, an
  implementation-defined garbage value rather than an error. Found by the
  continuous fuzzing rig; hardened across the 12 parse sites this pattern
  actually appears at (`cmd/cve.go`, `internal/baseline`,
  `internal/collectors` alertmanager/hardware/kvm/network/sysctl/systemd/zfs,
  `internal/cvedata` OVAL parsing, `internal/platform` container detection),
  plus a governance test guarding against a new NaN/Inf-unguarded
  `ParseFloat` call reappearing.
- `dsd cis --bsi`/`--nis2 --plain`/`--json` rendered a **passing** requirement
  as `"UNKNOWN"` instead of `"OK"` — `bsiIcon`/`nis2Icon` passed the
  machine-readable-mode formatter a level string with trailing whitespace
  baked in (`"ok  "` instead of `"ok"`), which matched no recognized token.
  Default human (TTY) output, which always renders the emoji regardless of
  this token, was unaffected — only the ASCII token `--plain`/`--json`/
  `--yaml` emit was wrong.
- `dsd health --report`/`dsd replay --report` linked the generated markdown
  report's footer to `dashdiag.dev`, a domain the project doesn't own (the
  apex returns NXDOMAIN) — the last `dashdiag.dev` reference in the tree;
  every other renderer already pointed at `dashdiag.sh`. These reports are
  documented as "shareable" and travel to support channels and third
  parties, so the dead link went out with every report generated by v2.0.0.

---

## [2.0.0] - 2026-08-17

### Breaking Changes

- **Network calls are now off by default.** Every outbound call dsd can make
  on its own initiative — cloud-metadata detection, the connectivity/DNS
  probe, NFS reachability, CVE enrichment, the update nudge, SteamOS
  update/CDN checks, macOS clock sync, and `dsd services`' configured port
  probes — now requires explicit opt-in. Previously these fired
  unconditionally with no way to disable them short of an undocumented env
  var, contradicting PRIVACY.md's long-standing "no network calls, ever"
  promise.

  **Opt in:**
  - Per-run: `dsd health --network`
  - Persistently (e.g. a cron job): `DSD_ALLOW_NETWORK=1`
  - `DSD_OFFLINE=1` is a hard override in the other direction — it forces
    offline even if `--network`/`DSD_ALLOW_NETWORK` are also set, so an
    existing `DSD_OFFLINE=1` script's behavior is unchanged by this release.

  **Migration — check your automation against this list.** With no flags
  changed, `dsd health --json` now reports these differently than before:

  | `checks[].name` | What changes without `--network` |
  |---|---|
  | `Network` | `checks[].status` degrades from a real verdict to `INFO`; the check's `raw` object (`gateway_ping_ms`, `internet_ping_ms`, `dns_resolves_ms`, `dns_failed`) stops being populated and `raw.connectivity_probe_disabled: true` is set instead |
  | `NFS` | Same INFO degrade for non-loopback mounts; `raw.server_reachable`/`raw.nfs_port_open` stop being populated, `raw.server_check_skipped: true` instead |
  | `CloudMeta` | On a real cloud instance, this check is **absent from `checks[]` entirely** (not degraded) — cloud detection itself needs the network call it's gating, so it never registers without `--network` |

  (`checks[].raw`'s shape is explicitly not covered by `COMPATIBILITY.md`'s
  1.x stability promise; the `status`/`counts`/`insights[]` changes above are
  on the covered surface.) Separately, `dsd services --json`'s
  `results[].status` degrades to `WARN` with `results[].error: "port probe
  skipped — network is off by default; pass --network or set
  DSD_ALLOW_NETWORK=1"` for every configured probe; `dsd services deep`'s
  systemd-health fields are unaffected (they never touched the network).

  If you don't run on a cloud host, don't have non-loopback NFS mounts, and
  don't configure `dsd services`, this release changes nothing for you.

### Added

- `dsd mcp`'s `dsd_capture` tool response now discloses sanitization state
  (`sanitized` bool, human-readable `note`) — previously only the CLI's
  stderr warning carried this; the MCP JSON response was silent about it.
- `dsd decode` now discloses that a decoded report's authenticity is not
  verified (an INFO insight, both `--json` and text output) — a hand-crafted
  blob renders identically to a genuine one, and this was previously
  undisclosed.
- `dsd mcp`'s `dsd_diff` tool response is now redacted (secret-shaped
  strings in before/after diff values), matching the redaction already
  applied to `dsd_health` and `dsd_capture`.

### Fixed

- **`--network` didn't reach every command this release's headline flag was
  supposed to control.** `dsd mcp --network` had no effect at all — an MCP
  client could not get network-gated data through the flag; the only route
  was setting `DSD_ALLOW_NETWORK=1` in the environment before launch. `dsd
  capture --raw` and `dsd migrate baseline` had the same gap: both run the
  live collector pipeline, so the network-off-by-default gates above were
  genuinely evaluated, but `--network` never reached them either — a raw
  capture or migration baseline silently recorded "not measured" for every
  gated collector even when `--network` was passed. Root cause: cobra
  replaces, not chains, a subcommand's own `PersistentPreRun`, and none of
  the affected commands' had been wired to apply the flag. Fixed, with a
  guard so this class of gap can't reappear on a future command silently.
- `--network` no longer appears in `--help` for `dsd fleet`, `dsd tls`, and
  `dsd update` — these commands contact operator-named targets you pass on
  the command line (or invoke explicitly, for `update`), not the kind of
  on-your-behalf network activity `--network` gates, and the flag never had
  any effect on them; showing it implied otherwise.

A large adversarial-review remediation campaign (~100 PRs since 1.23.1),
summarized by class of issue closed rather than enumerated:

- **False-OK / silent-clean verdicts** (the majority of this release):
  dozens of collectors across storage, systemd, cloud, security, and
  hardware checks that previously read a probe failure, a missing tool, or
  a permission error as a clean "OK" now disclose the failure explicitly —
  never a fabricated pass. Includes a self-maintaining completeness guard
  so a new check can't silently ship without this discipline.
- **Injection hardening**: terminal-escape sequences, shell metacharacters,
  and control bytes reaching rendered output (CLI printers, hint strings,
  markdown reports) are now sanitized at every identified sink.
- **Path traversal / filesystem safety**: closed in bundle-blob extraction,
  golden-baseline handling, `--out` symlink following, and a batch of other
  filesystem-safety findings.
- **Subprocess execution**: PATH-hijack fallbacks removed or hardened across
  `install.sh`, package-manager (`dpkg-query`/`rpm`), and diagnostic tool
  (`smartctl`/`arch-audit`/`ldd`) invocations; a git-alias subprocess-
  execution class closed.
- **Resource exhaustion**: unbounded reads bounded, context cancellation
  propagated through previously-uncancelable goroutines, an abandoned-
  goroutine race closed.
- **Secret/identifier redaction**: leaks closed across sanitize/capture/MCP
  paths (in addition to the MCP disclosure work above).
- **Process-identity verification**: PID-reuse / spoofed-name race
  conditions closed for CPU/IO attribution and for service-identity checks
  (Alertmanager, Envoy, Grafana, Vault, and others).
- **Network-egress disclosure**: previously-undisclosed, default-on network
  calls identified and disclosed ahead of the systemic gate described above.

Plus routine Sonar/code-quality cleanup (duplicate-literal extraction,
redundant variable removal) across the same files.

---

## [1.23.1] - 2026-07-29

### Fixed
- `dsd health`: LVM thin pool `lvs` read failures now escalate to WARN (was INFO)
  when the host has active VGs — a full thin pool can itself cause `lvs` I/O
  errors, so the tool that would catch exhaustion was being silenced by the
  exhaustion. Disk drilldown's largest-directories scan now stays on one
  filesystem (`du -xsh`) instead of crossing mountpoints, which previously
  misattributed an entire separately-mounted volume's size to the mountpoint
  directory. (#911)

### Changed
- Fuzz corpus CI: crash-triggered runs now open (or comment on) a GitHub PR with
  the failing target, a reproduce command, and a failure snippet, instead of
  silently committing the crasher. (#909)

---

## [1.23.0] - 2026-07-24

### Added
- `dsd inventory`: GPU identity (name, vendor, VRAM, DRM driver, Mesa version) for all
  detected GPUs including sysfs-detected devices with no driver loaded. Cloud placement
  (provider, instance type, region) populated from the cloud metadata collector on
  AWS/Azure/GCP; `cloud` section absent on bare-metal. Both sections reuse collectors
  already run by `dsd` — no new probes, no new network calls. CSV renderer gains
  `gpu.N.*` and `cloud.*` flat keys. (#898)

### Fixed
- `dsd cis --bsi`: extracted BSI IT-Grundschutz requirement ID string literals to named
  constants, eliminating SonarCloud S1192 duplicate-literal warnings. No functional
  change. (#897)

---

## [1.22.0] - 2026-07-19

### Added
- `dsd cis --bsi`: BSI IT-Grundschutz Kompendium (Edition 2023) evidence report.
  Maps the existing 327 CIS rules to 24 requirements across three building blocks —
  SYS.1.3 (Linux/Unix servers), SYS.1.1 (General server), and OPS.1.1 (Operations).
  Renders a requirement-grouped view with PASS/PARTIAL/FAIL/SKIP/UNMAPPED status per
  requirement, grouped under building-block section headers. Six requirements with no
  OS-level CIS equivalent (SYS.1.3.A16/A17 seccomp/grsecurity, SYS.1.1.A9/A33/A34/A36
  AV/root-CA/LUKS/Secure-Boot) are correctly flagged UNMAPPED. `--bsi --json` emits a
  `[]BSIReqGroup` schema; each `CISResult` gains a `bsi_refs` field. `--bsi --fail-only`
  suppresses PASS/SKIP rows within each requirement group. Pure reporting layer over
  existing checks — no new collectors. (#894)

### Fixed
- `dsd cis --nis2`: extracted seven NIS2 Article 21(2) ID string literals to named
  constants, eliminating SonarCloud S1192 duplicate-literal warnings. No functional
  change. (#895)

## [1.21.0] - 2026-07-19

### Added
- `dsd cis --nis2`: NIS2 Directive Article 21(2) evidence report. Maps all 327
  existing CIS rules to the 10 Article 21(2) sub-items and renders an
  article-grouped view with PASS/PARTIAL/FAIL/SKIP/UNMAPPED status per article.
  Articles (a) risk analysis, (c) business continuity, and (f) effectiveness
  assessment are correctly flagged UNMAPPED — no OS-level technical controls
  exist for organisational requirements. Articles (b) incident handling,
  (d) supply chain, (e) acquisition security, (g) cyber hygiene, (h) cryptography,
  (i) access control, and (j) secured communications are fully mapped. `--nis2
  --json` emits a `[]NIS2ArticleGroup` schema; each `CISResult` gains a
  `nis2_refs` field. `--nis2 --fail-only` suppresses PASS/SKIP rows within each
  article group while keeping per-article summary counts accurate. Compatible with
  `--stig` (NIS2 refs annotated from CIS ID before the STIG ID swap). (#892)

## [1.20.1] - 2026-07-19

### Fixed
- HTML reports: SVG logos are now rejected at ingest (can embed `<script>`);
  `data:` URIs validated as `image/*`; `http://` logos rejected (break
  self-contained-report invariant); `filepath.Clean` applied to file logo paths.
  (#879)
- Fleet: `--remote-cmd` is now validated before any SSH connection is opened;
  shell metacharacters (`;`, `|`, `&`, backtick, `$`, `<`, `>`, newlines) are
  rejected to prevent remote-command injection. (#879)
- `install.sh`: `chmod +x` moved to after checksum verification passes, so an
  unverified binary is never made executable; temp dir is cleaned on all exit
  paths. (#879)
- `dsd cis`: 12 rule logic bugs corrected — false-OK verdicts, silent non-root
  passes, wrong AND/OR semantics, incorrect SKIP/FAIL decisions. Affected rules:
  1.6.2 (AppArmor cmdline token), 4.1.3 (audit AND semantics), 4.2.7 (rsyslog.d
  recursion), 5.1.8/5.1.9 (cron/at deny-only), 5.2.18 (MaxStartups parse),
  5.4.10 (pwquality malformed), 5.4.17 (all pam.d files), 5.5.2 (pam_wheel
  control field + use_uid), 5.5.3 (all-unparseable PAM → SKIP), 6.2.2
  (unreadable shadow → SKIP), 6.2.13–6.2.16 (zero-accessible-files → SKIP).
  Also: exact `login.defs` field matching prevents prefix collisions;
  `auditLineMatchesPattern` enforces word-boundary; `parseMaxStartups` was
  reading `full` from the wrong position. (#880)
- `dsd cis`: SSH rules 5.2.17, 5.2.20, 5.2.22 produced false-OK under non-root
  (unreadable `sshd_config` fell through to PASS instead of SKIP). (#875)
- `dsd mcp`: tool-invocation paths are now sanitized with `filepath.Clean` before
  use; store scanner cap raised to 1 MiB to handle large JSONL entries; baseline
  hostname traversal hardened. (#877)
- `dsd cve`: `CompareDpkg` now treats `"(none)"` (dpkg sentinel for packages in
  config-files or half-installed state) as lower than any real version, so a
  `"(none)"` installed version is never considered "already patched". (#876)
- `dsd health` (Vault): HTTP status code is now captured alongside the response
  body; a non-JSON Vault response now reports WARN instead of silently
  succeeding. (#878)

---

## [1.20.0] - 2026-07-19

### Added
- `dsd cis` — CIS Ubuntu 22.04 LTS Level 1/2 + DISA-STIG benchmark; 327 rules
  across all benchmark sections: filesystem modules & mount options, kernel
  hardening (ASLR, BPF, mmap, hardlinks, symlinks, dmesg, perf_event,
  kptr_restrict, ptrace_scope, sysrq, SYN cookies, ARP hardening, and more),
  network sysctls, services (NIS, LDAP, rsync, MTA local-only, NFS, etc.),
  SSH hardening (crypto suites, MACs, KEX, ownership, bool flags), cron/at
  permissions and access controls, auditd configuration and audit rules suite,
  logging (rsyslog, journald), PAM/auth (faillock, pwquality, nullok, umask,
  TMOUT, pam_faildelay), warning banners, file permissions and ownership (logs,
  sudoers, cron, sshd, env files, gshadow, login.defs), user/group integrity
  (dup UIDs/GIDs/names, root UID, PATH, home dir ownership, dot/forward/netrc
  files), UFW firewall, AppArmor, and STIG-specific checks (V-238221
  ClientAliveCountMax, V-238383 PASS_WARN_AGE, V-238384 pam_faildelay ≥ 4s).
- `dsd mcp` — MCP server (JSON-RPC 2.0 over stdio); register with
  `claude mcp add dsd -- dsd mcp`; exposes four tools (`dsd_health`,
  `dsd_capture`, `dsd_replay`, `dsd_diff`) with a stable 1.x schema.
- `dsd history` — run history showing each persisted snapshot with a per-run
  drift marker (new WARN/CRIT findings vs. the previous run).
- `dsd health --persist` — append a health snapshot to the local JSONL store
  (`~/.dsd/store.jsonl`); auto-prunes to 365 entries per host.
- `dsd diff --last` — diff the two most recent persisted health runs without
  specifying explicit bundle paths.
- `dsd fleet --report-html` — self-contained single-file HTML estate-health
  report with executive summary, grouped issues by severity, and a per-host
  table; inherits `--brand`/`--logo` for white-labelling.
- `dsd migrate wave` — batch-certify N host pairs in one engagement, producing
  a single HTML wave report (`--report-html`); accepts `--pairs-file`.
- HashiCorp Vault health check: detects sealed, dev-mode (in-memory storage),
  no-TLS, unreachable, and uninitialised states.
- RHUI client-cert expiry check for RHEL PAYG cloud hosts: reads
  `/etc/pki/rhui/` certs, degrades gracefully when run non-root.

---

## [1.19.1] - 2026-07-15

### Fixed
- `dsd security --drift` no longer triggers an unnecessary SUID filesystem
  scan; drift comparison reads the saved baseline only, so the live scan is
  reserved for `--suid` and baseline-persist paths where it is actually needed.
- Package collector: apt stale-cache path now sets `Status` (not just
  `StatusReason`), so the "stale cache" verdict propagates to the tally
  correctly and never silently reads as OK.
- Package collector: `aptHasSecurityRepo` now skips non-`.list`/`.sources`
  files in `/etc/apt/sources.list.d/` (e.g. `.bak`, `.disabled`, `.save`),
  preventing a false-positive "has security repository" result from inactive
  or disabled source files.
- Package collector: `SUSEConnect --status` was invoked twice in the
  registration check; deduplicated to a single call.
- Package collector: `dnfWarmCache` now uses `context.Background()` for its
  internal timeout instead of the caller's cancellable context, so background
  DNF metadata warm-up is not cancelled when the parent collector's own
  timeout fires.
- TLS collector: self-signed certificate detection now compares raw DER-encoded
  subject and issuer bytes (`RawSubject` / `RawIssuer`) rather than string
  common names, correctly identifying certs where the CN happens to match but
  the full distinguished name differs.
- TLS collector: `SetDeadline` error is now checked and propagated instead of
  being silently dropped.
- Renderer: CRIT/WARN verdict-tally colouring now routes through the correct
  `styleForStatus(levelToStatusKey(...))` path; the previous wrong key produced
  unstyled (plain) output for critical and warning tallies.
- Renderer: LVM active-VG summary now shows `"N VG(s)  1 active"` when exactly
  one VG is active; the previous single-active fast-path omitted the
  active-count indicator entirely.
- TUI selectors: type assertions in `RunSingleSelect` / `RunMultiSelect` now
  return a typed error when bubbletea yields an unexpected model, instead of
  silently returning empty results.

## [1.19.0] - 2026-07-08

### Added
- `dsd health deep` — top-N CPU process list (utime+stime delta over 500ms,
  top/htop-style %CPU convention), mirroring the existing top-N memory list,
  with the same cgroup-scope attribution (`container:`, `system:`, `k8s-pod:`,
  etc.). The top-IO-consuming-process list also gains cgroup-scope
  attribution, which it previously lacked.
- `dsd k8s` — pods stuck in phase `Unknown` now report the node they were
  scheduled on and, for StatefulSet-owned pods, flag that the controller will
  not create a replacement until the stuck pod is deleted (unlike a
  Deployment/ReplicaSet, which reschedules elsewhere).
- `dsd k8s --deep` — `detectKubeServices`: checks whether the KUBE-SERVICES
  chain (ClusterIP → pod DNAT routing) is actually programmed, distinguishing
  a real fault (empty iptables/ipvs chain — kube-proxy hasn't synced) from
  the expected no-verdict cases: nftables-backend kube-proxy (which never
  populates the legacy chain by design) and no kube-proxy pod at all (an
  eBPF replacement such as Cilium, or kube-proxy explicitly disabled).
  Live-validated on a real kubeadm cluster (iptables mode, non-zero count,
  no false WARN).

## [1.18.0] - 2026-07-07

### Added
- `dsd oci` — guest-side deep checks for a Linux instance on Oracle Cloud
  Infrastructure: IMDS v2 security posture (legacy unauthenticated access
  should be blocked), `oracle-cloud-agent` health, time sync against OCI's
  metadata NTP server, and VNIC ring-buffer drop counters the generic NIC-
  error check doesn't catch. Folds into `dsd health` and `dsd guest`
  alongside the existing AWS/Azure/GCP guest collectors. Block-volume iSCSI
  session health is intentionally not duplicated here — the existing generic
  `ISCSICollector` already covers it for every host. Live-validated on a real
  OCI Ampere A1 (Oracle Linux 9) free-tier instance.
- `dsd disk` — busy-filesystem check: when a mount is at WARN/CRIT usage or
  unexpectedly read-only, names which PIDs hold it open (command, user,
  read/write) so an admin knows what's blocking an unmount. Falls back from
  `fuser` to a direct `/proc/*/fd` walk when the tool isn't installed.
  Live-validated on real hardware, including a `fuser` stdout/stderr-split
  quirk that required abandoning suffix-based write detection in favor of
  `/proc/<pid>/fdinfo` flags.
- `dsd security` — proactive SELinux port-label scan (cross-references
  already-collected listening ports against `semanage port -l` to flag any
  service with no SELinux port label, before a denial ever fires) and
  chcon-vs-semanage context detection (compares `matchpathcon` against
  `ls -Z` on denial-implicated paths to flag a temporary `chcon` context that
  will silently revert on the next relabel).
- `dsd health deep` — iowait culprit attribution: once iowait crosses 5%,
  names the highest-await block device and cross-references it with the top
  I/O-consuming process, e.g. `iowait 12% ← nvme0n1 (12ms await) ← postgres
  (PID 1204)`. Completes Spec 5 (cgroup tree + process hierarchy, per-cgroup
  summary, and throttle detection were already shipped).

### Fixed
- Cold `dnf` metadata cache could silently swallow a Critical CVE finding
  (BUG-098) — found on a first `dsd` pass on Oracle Linux 9 (OCI Ampere A1)
  where a pending Critical CVE reported as "could not verify" instead of
  CRIT. Root cause was three compounding dnf-path timeout bugs (an uncapped
  repo-gate check eating the scan's own budget, a flat collector timeout
  overriding the CVE scan's internal budget, and cancelled calls reported
  identically to real failures) plus two more found while verifying the fix
  (a false-OK from string-matching a timeout message instead of checking the
  scan-failed flag, and a package-status blacklist that let query-failed
  silently read as "up to date").

## [1.17.2] - 2026-07-06

Patch: closes out a false-OK/replay-leak bug sweep (analysis dispatch, GPU,
RAID/Docker, migrate-certify, capture/sanitize, drilldown, platform-service-
command) plus a systemic float-parsing hardening pass — `strconv.ParseFloat`
treats `"NaN"`/`"Inf"`/`"+Inf"`/`"-Inf"` as *successful* parses, not errors,
so every unguarded call site could silently turn a garbled field into a
corrupting NaN/Inf value (the same bug class as the earlier NVMe-temp/GPU-
clock fixes, #372/#373). Found and fixed 33 such call sites across
`internal/collectors`, all now routed through one shared, fuzzed helper.
Same release activates the SSDLC supply-chain work built out this cycle:
minisign release signing, SLSA build-provenance attestation, a per-release
SBOM, GitHub Actions pinned to commit SHA, native secret scanning + push
protection, a `dependency-review` PR gate, and a continuous fuzzing rig. No
`dsd health --json` schema-breaking change.

### Fixed
- **`applyOne`/`applyOneExtended` dispatch** — ~35 of ~185 typed-pointer
  cases (Docker, K8s, Postgres/MySQL, Process, Systemd, etc.) were unguarded
  against a typed-nil pointer, a live panic risk (#693).
- **GPU DPM-stuck-low / sustained-load checks** — `gpu_busy_percent` read via
  a bare `Atoi` with no bounds check could satisfy the load-evidence gate
  with a garbled out-of-[0,100] value (#695).
- **HardwareRAID + Docker false-OK** — a parse failure in either collector
  was silently indistinguishable from "verified healthy" (#696).
- **`dsd migrate certify`** — a confirmed source-side WARN/CRIT could
  silently PASS as "unverifiable" on the destination instead of surfacing
  the regression (#697).
- **`PlatformServiceCmd`/`PlatformServiceCmdSudo`** replay leak — built the
  remedy string from the live host's `runtime.GOOS`/init system instead of
  the replay-pinned one, so `dsd replay` could recommend commands for the
  wrong OS (#701).
- **Env-var reads bypassed `Source` entirely** — every `os.Getenv` in a
  collector was live-only; `dsd replay` read the replaying machine's
  environment, not the captured host's (a leaked SteamOS Game Mode state was
  the concrete case that surfaced it) (#702).
- **Capture/sanitize/fleet command-construction hardening** — four gaps
  closed, including a cached AWS IMDSv2 session token surviving
  sanitization (#715).
- **`internal/drilldown` false-OK-on-non-root** — five root-cause explainers
  (aa-status, proc-io, ss, du, journalctl) silently degraded to "nothing
  found" instead of "couldn't measure" when a root-gated read failed
  unprivileged (#716).
- **Float-parsing NaN/Inf/negative sweep** — starting from `parseFloat`
  (io.go, an iostat MB/s reader), found and fixed the identical anti-pattern
  at 33 call sites across 18 files (RAID rebuild %, DRBD sync %, NFS
  retrans/call counts, disk used %, GPU power, LVM size, load averages,
  uptime, CPU jiffies, systemd/service durations, PVE memory, networkd
  uptime), all migrated to one shared, fuzz-proven helper. Also closes a
  related duration-parsing float→int conversion risk (#380-class overflow)
  and adds fuzz coverage for the `iptables`/`nft` firewall rule parsers,
  previously covered only by hand-picked unit-test examples (#722, #723,
  #724).

### Security
- **Release signing activated** — minisign public key embedded; `dsd update`
  and `install.sh` now fail closed on an unsigned or tampered release
  (scaffolded-but-dormant since v1.3.0). See `docs/RELEASE_SIGNING.md`.
- **SLSA build-provenance attestation** on every release artifact, no key to
  generate or protect — `gh attestation verify <file> --owner keyorixhq`.
- **SBOM** (`dsd.spdx.json`, SPDX format) attached to every release.
- **GitHub Actions pinned to commit SHA** across every workflow (was tag-
  pinned) — closes the supply-chain risk a hijacked marketplace-Action tag
  represents.
- **Native GitHub secret scanning + push protection** enabled; a
  `dependency-review` PR gate blocks a newly-introduced vulnerable/license-
  flagged dependency at review time.
- **CODEOWNERS** added for the release-signing/replay-hermeticity/CI paths.

### Added
- **Continuous fuzzing rig** — a dedicated always-on host rotating through
  every `FuzzXxx` target, discovered dynamically per rotation instead of a
  hardcoded list. Building it surfaced a real gap: the existing `make
  test-fuzz`/`test-fuzz-linux` Makefile targets had silently drifted, never
  running 18 of the module's 44 fuzz functions.

## [1.17.1] - 2026-07-02

Patch: an adversarial code-review sweep (13 finder agents — 9 collector domains plus
cross-cutting false-OK / root-non-root-divergence / replay-hermeticity / cmd↔health
tally-drift passes) found 41 candidate bugs; 39 confirmed after independent
re-verification against the real code, all fixed with regression tests. No
`dsd health --json` schema-breaking change (a handful of new fields are additive and
`omitempty`).

### Fixed
- **Pacemaker HA clusters**: `crm_mon` XML parsing only read bare top-level
  `<resource>` elements — Pacemaker nests clones/groups/bundles, so a FAILED
  clustered resource (the common HA topology: cloned dlm/fencing, VIP+service
  groups, containerized bundles) never reached the verdict (#691).
- **`dsd services` never gated its exit code** — `ApplyThresholds` had no
  `ServicesInfo` case, so a CI job gating on `dsd services` got a silent pass
  while a configured service was down or returning 5xx (#691).
- **Crash-dump detection was dead on every host** — `collectCrashFiles`/
  `countPstorePanics` read the replay-source-fake `FileInfo`'s always-zero
  `ModTime`, so every real core dump or pstore panic record computed as ~2000
  years old and was silently filtered out; `CoreDumpCount` was permanently 0 (#691).
- **Container memory verdict** used host-wide `/proc/meminfo` for `UsedPct`/
  `FreeGB` while only `TotalGB` reflected the cgroup limit — a container pinned
  at its limit on an idle host read healthy, and vice versa. Now recomputed
  against the container's own `memory.current`/`memory.usage_in_bytes` when
  readable (#691).
- **`dsd k8s --deep` OS-layer faults were invisible in the rendered verdict** —
  a down kubelet/containerd, disabled ip_forward, missing CNI, or an expired
  API-server cert CRITed in `dsd health --deep` but rendered "✅ Cluster
  healthy" in `dsd k8s --deep` (the exit code was already correct) (#691).
- FC HBA link-error counters were parsed as decimal but the kernel prints them
  in hex — always read as 0, so a flapping SAN link never WARNed (#691).
- ZFS vdev error counts ≥1000 (`1.05K`, `15M`) collapsed to 0 on the health-verdict
  path (the `dsd disk` display path already handled this correctly) (#691).
- `dsd net dns` false-CRITed on macOS/non-Linux — a newer unconditional branch in
  `checkDNS` bypassed the non-Linux stub's `Manager:"none"` sentinel (#691).
- A healthy local caching resolver (dnsmasq/unbound/Pi-hole) on 127.0.0.1 false-WARNed
  even when DNS resolution was actually succeeding (#691).
- K8s certificate-expiry checks used the live clock instead of the captured/replay
  clock, flipping verdicts across `dsd replay`/`dsd migrate certify` (#691).
- Azure IMDS reads were capped at a single 4KB buffer, silently truncating the
  storage-profile document on multi-data-disk VMs — exactly the VMs the
  host-caching-hazard check targets (#691).
- dnf/zypper hosts with no enabled/security repo read as a clean "0 updates"
  instead of the honest WARN apt already gives; the WARN's remediation hints are
  now package-manager-aware instead of always Debian/Ubuntu-shaped (#691).
- CIS rule 4.1.1 (auditd installed and running) FAILed a fully compliant host
  when `dsd cis` ran non-root, because `auditctl -l`'s EACCES was indistinguishable
  from "not installed" (#691).
- Memcached's two-sample eviction check (before/after a 400ms pause) collapsed to
  one sample under `dsd replay` — both reads shared one cache key, so the
  before/after delta needed to detect active eviction was unrecoverable (#691).
- MySQL 8.4 removed `SHOW SLAVE STATUS` in favor of `SHOW REPLICA STATUS` — a
  stopped or badly-lagging 8.4+ replica silently read as "not a replica" (#691).
- Container CPU load-pressure ratio divided host-wide `/proc/loadavg` by the
  container's cgroup CPU limit instead of the real host core count, wildly
  amplifying a normal host load (e.g. 400-800%) into a false CPU-pressure
  verdict for an idle container (#691).
- `journalctl --verify` false-WARNed "archived journal corrupt" on any error
  (EACCES non-root, timeout, missing binary) instead of only a real FAIL marker (#691).
- IPMI had no root check — a non-root run got EACCES on the BMC device and
  WARNed "sensor read failed" even when the hardware was healthy (#691).
- `dsd net`/`dsd docker` standalone verdicts drifted from `dsd health` on the
  same data: TIME_WAIT and Docker log-driver signals were rendered but never
  counted toward the "healthy/concerns" summary (#691).
- **Replay hermeticity**: journal disk-usage sizing, journal mount-point lookup,
  TLS certificate-directory scanning, and SUID-binary scanning all did raw
  filesystem walks that bypassed the `Source` capture/replay abstraction —
  reading the replaying machine instead of the captured bundle. The semgrep
  hermeticity rule now also catches `filepath.Walk`/`WalkDir`/`Glob` and
  `syscall.Statfs` (#691).
- BIND's `:53` listen check credited any process holding the port (e.g.
  systemd-resolved, dnsmasq) as "named is listening", suppressing the
  misconfiguration WARN when `named` itself failed to bind (#691).
- Gateway packet-loss used only a 2-packet ping sample, so a single routine
  dropped reply read as 50% loss and jumped straight to CRIT, skipping the
  10-50% WARN band entirely (#691).
- Firewall rules scoped to UDP (`udp dport N accept` / `-p udp`) were credited
  toward TCP port reachability, masking a TCP service genuinely blocked by the
  firewall (#691).
- `dsd docker`'s network-health checks (ip_forward, firewalld) sat behind two
  MTU-only early returns, so a `/networks` API error or a Podman/custom-network
  host skipped them even though they're independent of MTU (#691).
- containerd's permission-denied socket (0660 root:root, non-root dsd) was
  indistinguishable from a genuinely absent one — `dsd containerd` said "not
  installed or not running" for a runtime that was right there (#691).
- GCP guest sysfs/DMI detection tightened with a documented false-positive
  note rather than behavior change (a bare "Google" DMI match is the same
  established convention used fleet-wide for AWS/DigitalOcean/Hetzner/Oracle) (#691).
- SUSE's pending-reboot kernel-version comparison used a naive Go string `>`,
  which breaks on service-pack version numbers (`23.30` sorted before `23.9`) (#691).
- Homebrew's outdated-formula count (no security metadata exists in brew) was
  reported as a security WARN like every other package manager; now an honest
  INFO (#691).
- Postgres connection-saturation counted background workers (checkpointer,
  walwriter, autovacuum, wal senders) that don't consume a `max_connections`
  slot, overstating the ratio (#691).
- Postgres replica-lag WARNed whenever the primary was simply idle (no new
  transactions to replay advances the lag clock) — now gated on the
  last-received-vs-last-replayed WAL position (#691).
- The PID-exhaustion check counted top-level processes only; `kernel.pid_max`
  governs the whole task space including threads, understating usage on a
  thread-heavy (JVM/Go) host (#691).
- NUMA imbalance detection was disabled entirely by a single memoryless
  (CPU-only) node instead of excluding it from the comparison (#691).
- The audit-log-size check had no non-root sentinel — a non-root run couldn't
  distinguish "log is small" from "couldn't read it" (#691).

## [1.17.0] - 2026-07-02

Minor (additive): a session closing the "decorative `--deep`" gap across five collectors —
a deep-only field that was collected but never judged into a verdict, or never reached by
`dsd health --deep` at all (only reachable via the standalone `dsd <cmd> --deep`). K8s
OS-layer (#686) and GPU/KVM/Docker/Network (#687) all now produce real WARN/CRIT insights in
`dsd health --deep`. Plus the `dsd migrate` landing-zone-certification command, a hardware
RAID controller check, white-label HTML reports, and a round of false-verdict fixes (LACP
bonding, livepatch, replay hermeticity, k8s cross-distro, NixOS). No `dsd health --json`
schema change.

### Added
- **`dsd migrate baseline` + `dsd migrate certify`** — landing-zone certification for a
  hypervisor/cloud migration. Capture a baseline on the source guest, migrate with any
  mover, then certify the landed guest: PASS / PASS-WITH-WARNINGS / FAIL plus the checks
  that regressed (drivers fallen back to emulated, guest tools stale, cloud-init that did
  not run, an unresized disk, drifted security posture). Read-only on both sides — dsd
  never moves data. A source-only check that gates off after the move (e.g. VMware guest
  tools) is not counted as a regression. Live-validated on a real VMware guest (#685).
- **Hardware RAID controller check** in `dsd health` — reads storcli/perccli (LSI/Broadcom
  MegaRAID + Dell PERC, JSON) and ssacli/hpssacli (HPE Smart Array). A degraded/offline
  virtual drive or a failed physical disk behind the controller → CRIT; rebuild, predictive
  failure, and a bad cache battery/BBU → WARN. Gated on a controller CLI being present;
  root-gated output degrades to an honest INFO, never a green verdict (#683).
- **White-label HTML reports** — `--brand "Company"` / `--logo <path>` (or the
  `DSD_BRAND_COMPANY` / `DSD_BRAND_LOGO` env vars) put a company name and embedded logo on
  the `--report-html` output, with a "Prepared by … · powered by DashDiag" footer. The logo
  is embedded so the report stays a single self-contained file (#688).
- **K8s OS-layer checks now judged, not just collected** — `dsd health --deep` now WARNs/CRITs
  on a down kubelet or container runtime and on firewalld active-without-masquerade, gated on
  on-disk node evidence so a kubectl-only remote-client host never false-fires. Live-validated
  across RKE2/kubeadm/k0s/MicroK8s, including a live stop-kubelet/confirm-CRIT/restart cycle (#686).
- **KVM per-VM XML deep-config check** (`dsd health --deep` / `dsd kvm --deep`): flags a VM
  whose backing disk image has gone missing (CRIT — the VM cannot start) and devices on an
  emulated (non-VirtIO) NIC/disk model (WARN — a common cause of slow guest I/O). Reads
  `virsh dumpxml`, so it works even on a shut-off VM. Live-validated against a real libvirt
  host (#687).
- **GPU DPM-stuck-low-under-load check** wired into `dsd health --deep`: an AMD GPU pinned in
  low-power mode while genuinely under load (util ≥50%) now WARNs; an idle GPU correctly
  parked at "low" by a power profile stays silent (#687).
- **Docker unbounded-log-driver check** wired into `dsd health --deep`: a container logging
  json-file with no `max-size` bound now WARNs — checked per-container, so a container with
  its own `--log-opt max-size` or a Compose `logging:` stanza is correctly excluded (#687).
- **Network deep TCP-health checks** (TIME_WAIT, SYN retransmissions, listen-queue overflow,
  retransmit failures, conntrack-table fill) are now included in `dsd health --deep`, not just
  the standalone `dsd net deep` (#687).

### Fixed
- **802.3ad (LACP) bond that is link-up but not aggregating** is now flagged — a bond whose
  slaves are all MII-"up" yet carry no traffic and provide no redundancy because LACP never
  negotiated (no partner, or slaves split across aggregators). Previously read as healthy (#678).
- **Kernel livepatch** whose `enabled` state cannot be read (non-root / lockdown) is now
  reported as UNVERIFIED, not "disabled" — the old behaviour false-WARNed a healthy patch
  as unprotected on a non-root run (#681).
- **Replay hermeticity**: the systemd presence gate is routed through the captured source,
  so replaying a systemd guest's bundle on a non-systemd host no longer drops the Systemd
  check (a false-PASS in `dsd replay` / `dsd diff` / `dsd migrate certify`) (#685).
- Host service collectors no longer report a containerized process as a host service (#677).
- Kubernetes checks corrected across distros beyond k3s: RKE2 `EtcdIsVoter` false-CRIT
  (#679), kubeadm admin.conf reachability (#680), k0s detection (#682), and OS-layer
  kubelet/containerd detection on RKE2/k0s/MicroK8s (#684).
- NixOS `/nix/store` read-only bind mount no longer false-WARNs as an I/O-error remount (#673).
- `dsd kvm`'s own verdict tally (`kvmConcerns`) was blind to the new deep XML findings above —
  `dsd kvm --deep` could say "healthy" while `dsd health --deep` correctly flagged the same VM.
  Found live-testing the KVM deep-check against a real libvirt host; fixed in the same pass (#687).

## [1.16.0] - 2026-07-01

Minor (additive): a **SUSE / Rancher enterprise** check suite for `dsd health`, each gated,
container-aware, and live-validated against the *real* software — RKE2 detection (real RKE2
v1.35.6 on SLES 16), Rancher management-plane (real Rancher atop RKE2), Pacemaker/Corosync HA
incl. the STONITH-disabled split-brain footgun (real pacemaker 3.0.0 cluster), kernel
live-patching (real loaded livepatch), transactional pending-reboot for MicroOS / SLE Micro
(real MicroOS 6.x), and kernel-retention / `/boot`-filling. Plus a set of honest-messaging /
false-OK fixes on SUSE and cross-distro (BUG-088/089/090/091). No `dsd health --json` schema change.

### Added

- **Transactional pending-reboot check** (`Transactional` in `dsd health`) for immutable hosts
  (openSUSE MicroOS, SUSE Linux Micro / SLE Micro, transactional-update server). `transactional-update`
  applies changes to a NEW btrfs snapshot that becomes the default at next boot; the running system
  stays on the OLD snapshot until reboot — so a staged security/kernel update is invisible to the
  usual signals (`zypper needs-rebooting` checks the unchanged running snapshot → a silent false-OK).
  This flags the honest signal: the **booted** subvol (`findmnt`) differs from the **default** subvol
  (`btrfs get-default`) → reboot pending (WARN). Gated on a transactional host, container-gated, silent
  when up to date. Signal formats verified against real MicroOS 6.x.

- **Kernel live-patching check** (`LivePatch` in `dsd health`). Reads the generic livepatch
  sysfs (`/sys/kernel/livepatch/` — used by SUSE `klp`, RHEL kpatch, and Ubuntu Livepatch
  alike): confirms the running kernel is being live-patched, and flags patches loaded but
  **not enabled** (the kernel is executing the un-patched code) or stuck mid-transition.
  Host-kernel concern → gated off in containers (a container shares the host kernel and
  can't be live-patched). Silent on hosts not using live patching. Validated live against a
  real loaded livepatch module.

- **Pacemaker/Corosync HA-cluster check** (`HACluster` in `dsd health`). On a host running
  the cluster stack it reports lost quorum (CRIT), offline nodes (CRIT), failed resources
  (CRIT), stopped resources (WARN), and — the classic "it failed over and corrupted the
  data" footgun — **STONITH/fencing disabled or unconfigured** (WARN). Reads `crm_mon
  --output-as=xml` + `corosync-quorumtool`; honest non-root degradation (running but
  status-unreadable → INFO, not a false healthy). Silent on non-cluster hosts. Validated
  live on a real pacemaker 3.0.0 cluster; parser unit-tested against real crm_mon XML.

- **Rancher management-plane check** (`Rancher` in `dsd health`). On a cluster where Rancher
  (SUSE's Kubernetes management platform) is installed — detected by the `cattle-system`
  namespace — it reports a degraded mgmt plane: the `rancher` server or `rancher-webhook`
  deployment with fewer ready replicas than desired (WARN). Silent on non-Rancher clusters
  and when fully ready; a failed/non-root query leaves it silent rather than inventing a
  verdict. Validated on a real Rancher install atop RKE2 on SLES 16.

- **RKE2 (Rancher Kubernetes Engine 2) detection** in `dsd k8s` / `dsd health`. RKE2's
  kubectl lives off-PATH at `/var/lib/rancher/rke2/bin/kubectl` with a root-only kubeconfig,
  so an RKE2 node previously reported "k8s not detected"; it's now recognized (carrying the
  `--kubeconfig` so cluster queries reach the API) and health-checked like any cluster. New
  `distribution` field reports `rke2`/`k3s`/`microk8s`/`kubeadm`. Validated live on real
  SLES 16 + RKE2 v1.35.6.

- **Kernel retention / `/boot`-filling check** (`KernelRetention` in `dsd health`). Flags the
  classic silent failure where old kernels accumulate on a small, separate `/boot` partition
  until it fills and the *next* kernel update fails mid-write — and the leading indicator, an
  unbounded retention policy (zypper `multiversion.kernels` including `all`, or dnf
  `installonly_limit=0`). Cross-distro (zypper / dnf / apt); host-kernel concern, gated off in
  containers and silent on a roomy `/boot`. Validated on real SLES 16.

### Fixed

- **CVE zypper scans under-reported when security patches were actually pending** (BUG-090).
  `zypper lp`/`list-patches` exit non-zero when patches are applicable (writing the table
  to stdout), but the CVE collectors used `runCmd`, which drops stdout on a non-zero exit —
  so `dsd cve <id>` read CVEUnknown and `dsd health --cve` read "scan failed" on a host that
  genuinely had pending security patches. Now keep the table (`runCmdOutput`/`runCmdCombined`)
  and retry the zypp lock, mirroring the package collector; only a genuinely empty result is
  reported as failed (with a distinct "locked" reason).

- **`dsd gpu` and `dsd docker` standalone verdicts diverged from `dsd health`** (BUG-089,
  the #275 sibling-divergence class). `dsd gpu` reported "GPU elevated" on a GPU at ≥95%
  utilization (a busy GPU is not a fault — `dsd health` correctly stayed clean), and
  `dsd docker` reported a concern when containers were all stopped (a state, not a fault).
  Both cmd tallies are now aligned to the health heuristic, and the cmd↔health consistency
  guard was extended to boundary-cover every concern-condition in gpu/docker/net/k8s so
  they can't silently re-diverge.
- **SUSE Kernel reboot-to-apply check silently dropped under root** (BUG-088, found
  validating dsd on real SLES 16 on VMware vCloud Director). The check keyed on the
  stdout text of `zypper needs-rebooting`, but `dsd health` runs the package
  collector's `zypper verify` concurrently, which holds the global zypp lock — so
  needs-rebooting failed fast with exit 7 (ZYPP_LOCKED) and empty stdout, and the whole
  Kernel row vanished (root only; non-root never contended). Now keys on the exit code
  (0 / 102 / 7) and retries the lock; if it stays locked it reports "reboot status
  could not be determined" (INFO) rather than dropping the row or implying "Kernel OK".
- **`/nix/store` read-only bind mount false-WARNed as an I/O-error remount** (BUG-091, found
  live on NixOS 25.05). A kernel I/O-error remount flips the whole block device to read-only
  at once, so a read-only mount whose backing device is *also* mounted read-write elsewhere can
  only be an intentional read-only bind (NixOS binds `/nix/store` ro off the rw root) — not an
  error. `dsd disk` no longer warns on it; a genuine error-remount of a data mount still does.

## [1.15.0] - 2026-06-30

Minor (additive): a RHEL/Oracle-family **maintenance & patch-effectiveness** check
family for `dsd health` (kdump-armed, tuned profile, kernel reboot-to-apply, Ksplice,
stale-library service restart), plus non-systemd remedy-hint hardening and a set of
honest-messaging fixes — all found validating dsd on real-VMware vCloud Director guests
(Oracle Linux 9.8 + 10.1, Artix/OpenRC, Devuan/sysvinit). No `dsd health --json` schema
change.

### Added

- **RHEL/Oracle-family maintenance & patch-effectiveness checks** in `dsd health`,
  each gated and silent off RHEL/Fedora/Oracle hosts (#653, #655). The host-kernel
  checks (Kdump/Kernel/Ksplice) gate off inside a container, where `uname -r` is the
  host's kernel:
  - **Kdump** — verifies crash-dump capture is actually *armed* (crash kernel loaded
    and `crashkernel=` memory reserved), not merely that `kdump.service` is enabled;
    an enabled-but-unarmed kdump produces no dump on a panic.
  - **Tuned** — flags an inactive tuned, or an active profile that disagrees with
    tuned's own recommendation (e.g. a VM left on `balanced` instead of
    `virtual-guest` — caught live on Oracle Linux 9).
  - **Kernel** — a newer kernel is installed than the running one → reboot to apply
    (still exposed to any kernel CVE the update fixed). Finds Oracle's `kernel-uek-core`
    and RHEL `kernel-core`/`kernel`; covers SUSE via `zypper needs-rebooting`.
  - **Ksplice** — Oracle zero-downtime live patches available but not applied.
  - **ServiceRestart** — processes still mapping shared libraries replaced on disk by
    an update (`(deleted)` in `/proc/<pid>/maps`) — the real reason a host stays
    vulnerable after a glibc/openssl update until restarted (caught live). Non-root
    degrades to an honest "partial scan", never a clean OK.

### Fixed

- **`dsd cis` auditd remediation adapts to the host package manager.** Rules 4.1.1/
  4.1.2 hardcoded Debian forms (`apt install auditd`, a `/usr/share/doc/auditd/…`
  sample-rules path absent on RHEL); now distro-correct (`dnf install audit`,
  `/usr/share/audit/sample-rules/30-stig.rules` on RHEL/SUSE). Verdicts unchanged
  (#649).
- **`dsd health`/`disk` Drives: no false "running unprivileged" when run as root.** A
  SMART-less virtual disk read as root wrongly told the operator they were
  unprivileged; now classifies the cause (`needs_root` vs a device that exposes no
  SMART — virtual disk / USB bridge / RAID-HBA member) and messages accurately. Found
  on a real VMware Oracle Linux 9 guest (#651).
- **SELinux "mode unreadable" no longer advises "re-run as root."** The enforce state
  comes from the world-readable `/sys/fs/selinux/enforce`, so privilege wouldn't help;
  reworded to an honest "enforce state could not be read." AppArmor — whose mode lives
  in a root-only node — correctly keeps the "re-run as root" advice (#652).
- **Remedy hints adapt to OpenRC / sysvinit / runit, not just systemd.** Init
  detection now recognizes sysvinit (Devuan/antiX/MX) and runit (Void) — previously
  both fell through to "unknown" and kept systemd-form hints — using PID1 identity
  (`/proc/1/comm`) so a sysvinit host carrying the runit *package* isn't mistaken
  for runit (#646). The hint adapter rewrites `systemctl <verb>`/`systemctl status`
  to the host's tool (`rc-service` / `service` / `sv`) and drops `timedatectl` /
  `journalctl` inspect lines (no portable equivalent); `systemctl status systemd-*`
  units drop too (#644, #646). Install hints cover Arch (`pacman -S`) and Alpine
  (`apk add`) (#644).

### Internal

- **CI guards the CIS distro-hint class.** A source-scan test fails the build if any
  `dsd cis` rule hardcodes a package-manager command or distro-specific path —
  package-install hints must go through the per-manager remediation helper. `dsd cis`
  renders remediations directly (it doesn't route through the hint adapter), so this
  was the one place that could silently leak an apt-ism onto a RHEL host (#650).
- **CI now guards the non-systemd hint gap.** The Alpine (musl/busybox) honesty
  smoke installs `openrc` so it is a genuine OpenRC surface (a bare container was
  detected as init "unknown", so the adapter never ran) and asserts no
  `systemctl`/`timedatectl`/`journalctl` leaks into remedy hints — catching the next
  missed hint form on the common Clock/SSH/Network/Logs paths (#647).

## [1.14.0] - 2026-06-29

Minor (additive): a new universal disk-capacity check plus a cloud-init
false-OK fix, both found and live-validated on a real VMware Photon guest, and a
new false-verdict CI guard. No `dsd health --json` schema break.

### Added

- **`dsd disk` / `dsd health` flag a device grown but filesystem not resized** —
  the universal VM/cloud mistake of expanding a VMDK/EBS volume (or `lvextend`-ing
  an LV) without `growpart`/`resize2fs`/`xfs_growfs` inside the guest, leaving the
  extra space unusable. WARNs with the filesystem-appropriate grow command;
  conservative thresholds (≥10% and ≥1 GB gap) so normal metadata overhead and
  small disks never false-alarm. Covers partitions and LVs (#641).

### Fixed

- **Failed cloud-init services now surface on a VM instead of being swallowed.**
  `cloud-config`/`cloud-final`/`cloud-init` were suppressed unconditionally (an
  ignore set meant for LXC/live-ISO, where they fail benignly), so a genuinely
  failed cloud-init on a real VM read green — a false-OK. They are now suppressed
  only inside a container; on a VM / bare metal the failure is reported (#640).

### Internal

- **Container-vs-host suppression invariant** — a CI guard (mirroring the non-root
  invariant) over the systemd failed-unit suppression surface: the unconditional
  ignore set is pinned, and container-conditional suppressors may only relax in a
  container, never swallow a real failure off-container. Catches the environment-
  blind false-OK class that produced #640 before it can recur (#642).

## [1.13.0] - 2026-06-29

Minor (additive): a SELinux / immutable-OS verdict-correctness pass (found on Leap
Micro, Tumbleweed, and ostree/CoreOS-family hosts) plus the AlmaLinux-VMware
validation fixes, one additive flag, and three new false-verdict CI guards. No
`dsd health --json` schema break.

### Added

- **`--report-html` on `dsd aws` / `dsd azure` / `dsd gcp` / `dsd vmware`** — the
  co-brandable two-block HTML leave-behind, symmetric with `dsd guest --report-html` (#628).

### Fixed

- **SELinux / immutable-OS verdict correctness:**
  - SELinux *booleans* (`getsebool`) are no longer misread as a "non-enforcing" policy
    state (#634); a `permissive=1` AVC is no longer counted as an enforced denial (#637);
    the duplicate SELinux-denial verdict across KernelSec + Hardening is collapsed (#638).
  - ostree/immutable hosts: read-only infra mounts (`/sysroot`, `/boot`, `/usr`) no
    longer false-WARN (#636), and package-install hints use `rpm-ostree install`, not
    `dnf` (#635).
- **`dsd replay` adapts fix-hints to the CAPTURED host, not the replaying box** — the
  manifest now records distro/init system, so replaying e.g. an AlmaLinux capture on a
  Debian box shows `dnf install`, not `apt` (#625).
- **`dsd disk`** no longer false-counts a 100%-full read-only image filesystem
  (iso9660/squashfs/erofs/cramfs) as a concern — it reached `checkDisk` but not
  `dsd disk` until now (#629).

### Internal (new regression guards)

- Off-CI storage-HA non-root invariant (Ceph/DRBD/iSCSI/multipath must surface "needs
  root", never false-CRIT or silence) (#631); a `--cgroupns=host` container-honesty CI
  smoke guarding the cgroup self-dir read (#632); the correlation engine must not fire
  on idle/empty input (#633); a BUG-074 SELinux enforce-resolution guard (#626).

## [1.12.0] - 2026-06-29

Minor (additive): completes the guest-side **cloud** command set and unifies it under
`dsd guest`. No `dsd health --json` schema break (new fields are additive).

### Added

- **`dsd aws` / `dsd azure` / `dsd gcp`** — guest-side cloud health as focused two-block
  commands (the cloud analog of `dsd vmware`): findings split into **what you can fix**
  (IMDSv2 posture, Accelerated Networking, the guest agent, time sync) vs. **evidence for
  your provider** (EBS/ENA silent throttles, an Azure Accelerated-Networking false-green,
  an in-progress GCE host-maintenance event). Verdicts share the `dsd health` heuristic so
  the standalone command and the full snapshot can't drift (#610, #613).
- **`dsd guest` now auto-detects cloud** — resolves container → AWS/Azure/GCE →
  VMware/KVM → bare metal, so one command covers any tenant layer (#617).
- **`dsd guest --report-html`** — a self-contained, printable two-block HTML report a
  tenant can hand whoever runs their platform (#619).
- **cgroup-v1 CPU-throttle / OOM-kill counters** in the container/guest view — read where
  present instead of always reporting "unmeasured" (#615).

### Fixed

- A cloud all-clear summary no longer implies a headline check came back clean when it
  could not be verified — e.g. `dsd aws` non-root, where the EBS performance stats need
  root, now caveats instead of claiming "no guest-side throttling" (#618).
- `dsd disk` surfaces active iSCSI sessions that need root rather than a silent false-OK
  (#612).
- Immutable-OS + non-root SELinux false-verdicts on openSUSE Leap Micro (#620).
- **Gentoo remediation hints** — `dsd health` "to fix: apt install … (RHEL/SUSE:
  dnf/zypper install …)" hints now rewrite to their Portage form
  (`to fix (Gentoo): emerge <pkg>`) on Gentoo hosts, instead of naming package
  managers Gentoo doesn't have; a trailing `&& <service-enable>` is preserved (#611).
- Package-install fix hints now lead with the host's own package manager and apply to the
  standalone `dsd guest` / `dsd vmware` renderers too, not just `dsd health` (#621).

## [1.11.0] - 2026-06-28

Minor (additive): new guest/tenant + platform commands and Photon-OS depth, plus the
two largest false-verdict audits yet — the **non-root false-verdict class** closed
across container, Photon/guest, and storage-HA collectors (a green/CRIT verdict that
flips or vanishes for an unprivileged operator). No `dsd health --json` schema break
(new fields are additive, out of the frozen 1.x contract).

### Added

- **`dsd health --layered`** — opt-in (`--layered`) view that regroups the flat health
  report into **Hardware & storage → Platform (hypervisor/cloud) → OS & services**, led
  by a severity tally; the Platform layer leads with a `→ dsd vmware` zoom-in. Default
  output and every machine format (`--json`/`--yaml`/`--report`) are unchanged (#556).
- **`dsd guest` — one auto-detecting tenant-health command.** Run it anywhere; it
  detects whether you're inside a **container** (Docker/Podman/LXC/Kubernetes), a
  **VM** (VMware / KVM / Proxmox), or on **bare metal**, and adapts — so a user who
  can't tell a VM from a container doesn't have to. Resolves the innermost layer
  first (a container on a VM reports as the container, noting the VM beneath when
  visible). Two-block framing throughout: what the tenant can fix vs. host-imposed
  pressure that's evidence for whoever runs the platform.
  - **Container view** surfaces the "why is my container slow/dying" signals: cgroup
    CPU throttling (`nr_throttled`/`nr_periods`) and OOM-kills (`memory.events`),
    plus no-limit / runs-as-root / writable-rootfs config checks.
  - **VMware view**: open-vm-tools, paravirtual NICs, SCSI timeout, `disk.EnableUUID`,
    host CPU/memory limits + ballooning (non-binding limits correctly INFO, not a
    false throttling claim).
  - **KVM/Proxmox view**: qemu-guest-agent, VirtIO-vs-emulated NIC/disk, CPU steal as
    host-overcommit evidence.
  - The verdict shares the same heuristic as `dsd health` (no drift). `dsd vmware`
    and `dsd kvm-guest` remain as hidden specializations (still functional, out of
    `--help`) (#555, #557, #559).
- **`dsd containerd`** — standalone containerd diagnostics (socket / service state /
  version / namespace + container counts); also detects k3s-managed containerd (#564, #569).
- **Photon OS / systemd depth:** tdnf CVE + security-update scanning (#558);
  systemd-networkd config-file-perm + failed/stuck-link health (#562, #582);
  emergency/rescue-boot + targeted fsck-failure remediation (#567); unexpected
  read-only-root detection (#581); fstab UUID/PARTUUID drift — cloned-VM/replaced-disk
  boot failure (#579); iptables & nftables default-DROP ↔ listener correlation (#573, #580).

### Fixed

- **Non-root false-verdict sweep** (root-gated sources — the run-as-both rule's target):
  - **Ceph** non-root `ceph health` (root-only keyring) no longer false-CRITs "cluster
    unreachable" — now INFO "needs root" (#598).
  - **DRBD 9** non-root (netlink needs CAP_NET_ADMIN) no longer silently omits DRBD —
    now INFO "needs root" (#600).
  - **Multipath** SAN-less host (package installed, no maps) no longer false-WARNs
    non-root; gated on the daemon running OR sysfs maps present (#602).
  - **`dsd disk`** no longer prints "Disk healthy" when ZFS/LVM reads fail non-root —
    surfaces "could not verify", matching `dsd health` (#603).
  - **CPU** offline-vCPU WARN suppressed in containers (a cpuset limit ≠ an un-onlined
    vCPU) (#584); **cgroup-v2** container throttle/OOM read from the self-cgroup dir,
    so a `--cgroupns=host` container's signals no longer read as 0 (#585).
  - **sshd@** a real (non-255) per-connection failure is surfaced, not blanket-suppressed (#596).
- **Storage / resource false-verdicts:** ZFS **SUSPENDED** pool now CRIT + ZFS no longer
  double-scored in health (#604); IO "failing drive" CRIT no longer fires on a high-await
  *idle* device (#583); HBA stale link-failure counter, NVMe unparseable-output hint, IO
  hotplug 100%-util edge (#606).
- **Honest "couldn't verify" instead of green/over-claim:** PostBoot skipped in
  containers (#592); cgroup-v1 throttle/OOM marked unmeasured (#594); networkd
  link-state runs when active even with config outside `/etc` (#593); `dsd vmware`/`dsd
  guest` drop the "no host pressure" claim when stats are unavailable (#589); `dsd net`
  no longer says "all links configured" with a stuck link (#587); fstab `nofail` device
  no longer false-WARNs "will fail at boot" (#588); containerd failed service renders
  CRIT not WARN (#591); cron no false-WARN when systemd timers handle scheduling (#563).
- **Photon false-OK closure:** `dsd cve --all` / tdnf scans no longer render green on a
  stale/absent index or no-enabled-repos (#565, #570, #572, #574); systemd-sysupdate-
  reboot benign false-CRIT (#577); `dsd services deep` "Failed units: none" when
  systemctl is unqueryable (#576); k8s/cron/logs standalone verdicts when the probe
  never ran (#575); docker "installed but not running" false-WARN (#568).
- **Replay hermeticity:** opt-in probes (NFS/tls/dns), container-context, cloud-env +
  platform profile, the NTP-sync verdict, and CPU topology now replay from the bundle
  instead of the replaying machine (#553, #586, #595, #599, #601).

## [1.10.0] - 2026-06-26

Minor (additive): four new guest-side checks plus the broadest false-verdict sweep
yet — 20 fixes spanning containers, databases, storage, cloud, and VMware, found
across a live VMware Cloud Director tenant and a cross-distro guest fleet (Ubuntu,
CentOS Stream 8, CentOS 7). No `dsd health --json` schema break (new fields are
additive `omitempty`).

### Added

- **`CPU Load` flags allocated-but-offline vCPUs.** A VMware/cloud CPU hot-add the
  guest never onlined — Debian/Ubuntu lack the auto-online udev rule RHEL ships — runs
  the VM on a fraction of its allocation with no other signal (found live: 14 vCPUs
  allocated, 2 online). Gated against intentional offlining (SMT-off, isolcpus). (#545)
- **`Memory` flags hot-added RAM the guest never onlined** — offline memory blocks with
  auto-onlining disabled; gated against balloon/virtio-mem. (#491)
- **VMware: `disk.EnableUUID=FALSE` detection** — paravirtual-SCSI disks with no stable
  hardware ID break the vSphere CSI driver and `/dev/disk/by-id`. (#489)
- **VMware: vmxnet3 ring/buffer exhaustion** via `ethtool -S` (RX buf-alloc fail, RX
  OOB, TX ring full), rate-gated so a flat count on a long-uptime host doesn't WARN. (#490)

### Fixed — false-verdict sweep

- **kvm** — stuck / unreadable VM states no longer read as healthy (#498)
- **docker** — daemon reachable but containers unlistable now WARNs, not silent OK (#499)
- **mysql** — stopped replication CRITs instead of false-OK on a NULL lag (#495)
- **mongodb** — no-primary CRIT suppressed when `rs.status()` couldn't be read (#496)
- **drbd** — connection-failure / diskless states flagged, not read healthy (#502)
- **redis / memcached** — connection-saturation no longer skipped on a 0-limit parse (#507)
- **tls** — unreadable / garbled certs surfaced instead of silent green (#497)
- **nfs** — a prompt statfs error WARNs instead of reading the mount healthy (#504)
- **cve** — a stale / absent package index no longer reports "no CVEs" (security false-OK) (#505)
- **thermal** — implausible CPU temps rejected instead of false-CRIT throttling (#501)
- **gpu** — APU shared-RAM "VRAM" no longer false-WARNs; a metric-less GPU isn't masked (#503)
- **cpufreq** — no false "possible throttle" on an idle CPU at min freq (#506); no powersave
  WARN on a dynamic intel_pstate / amd-pstate driver (#494)
- **cloud** — IMDS reads fail on a non-2xx HTTP status instead of ingesting the error body (#500)
- **services** — no false "journal corruption detected" on the active (live-written) journal (#492)
- **systemd** — timer-triggered jobs excluded from the "slow boot unit" WARN (#487)
- **cron** — no quality false-positives on run-parts scripts / empty files (#493)
- **sessions** — a blank TTY column in `w -h` (pty-less SSH) no longer reads as a false-OK (#488)
- **auth** — SSH brute-force verdict is config-aware (no false-WARN on key-only hosts) (#486)
- **k8s** — node role derived from labels, not taints (k3s control-plane mislabeled "worker") (#485)

### Internal

- Release smoke-test default host pointed at a live pve node (#534).

## [1.9.3] - 2026-06-26

Patch: a sweep of false-verdict fixes found running dsd live on a real VMware Cloud
Director tenant and a cross-distro guest fleet (Ubuntu 24.04, CentOS Stream 8,
CentOS 7). Three of them fire on every default RHEL-family or older-kernel host —
well beyond VMware — and were each producing a false CRITICAL/WARN on stock systems.
No CLI or `--json` schema change.

### Fixed

- **LVM false-CRIT on every default RHEL-family install.** `dsd health` CRIT'd a volume
  group that was 100% *allocated* — but a fully-allocated VG (root+swap taking the whole
  VG, 0 free extents) is the normal default layout on CentOS/RHEL/AlmaLinux/Rocky and
  LVM Ubuntu, with the filesystem itself only ~40% used. VG free extents aren't a health
  signal; filesystem fill (Disk check) and thin-pool data% are. Now INFO ("fully
  allocated — normal"), and `dsd disk` agrees. Found live on CentOS Stream 8. (#541)
- **journald "all logs lost" false-WARN when rsyslog persists.** `dsd health` WARNed
  "volatile journald — all logs lost on reboot" whenever `/var/log/journal` was absent,
  ignoring a running rsyslog/syslog-ng writing `/var/log/messages`. RHEL/CentOS 7 (and
  many distros) ship volatile journald + rsyslog by default, so logs survive — only the
  journalctl boot history is lost. Now INFO when a text fallback persists; WARN only with
  no fallback. Found live on CentOS 7. (#542)
- **`net.core.somaxconn` flipped older boxes to CRITICAL on the kernel default.**
  `dsd health` hard-CRIT'd somaxconn < 512, but 128 is the historical kernel default
  (<5.4; CentOS 7 / RHEL 7). somaxconn is the listen() backlog — a tuning parameter that
  degrades a high-connection server under load but never fails the system. Now a single
  WARN framed as a tuning recommendation, never CRIT. Found live on CentOS 7. (#543)
- **`dsd hardware` false-CRIT on implausible NVMe SMART temperature.** The health/Drives
  path already rejected a VMware virtual NVMe reporting 11759°C (§L), but the standalone
  `dsd hardware` thermal renderer lacked the same plausibility gate and showed
  "Temperature: CRIT 11759°C". Now rejected as "SMART sensor unreliable", matching
  `dsd health`. Invisible unprivileged; only root + smartctl exposed it. Found live on
  real VMware vNVMe. (#538)
- **VMware non-binding resource limit false-WARN.** A configured CPU or memory limit at
  or above the VM's capacity is inert — it can never throttle or balloon — yet dsd WARNed
  "throttled below capacity" / "RAM ballooned/swapped". Now INFO ("configured but
  non-binding") when proven ≥ capacity; WARN only when it can actually bite. Found live
  on a VCD tenant whose cpu_limit auto-scaled to == capacity. (#539)

### Added

- **`dsd health` attributes CPU steal to a configured vSphere CPU limit.** On a VMware
  guest with high CPU steal and a known host CPU limit, the steal insight now points at
  the configured cap ("remove the limit in vSphere — migrating won't help") instead of
  the generic "host over-provisioned, migrate" remediation, which is wrong for a
  configured limit. (#536)
- **`dsd health --report-html` saves a clean PDF via browser print.** Print-quality CSS
  (colour-correct status badges, A4 margins, section-aware page breaks) so the
  self-contained HTML report prints to a polished PDF. No native PDF dependency. (#537)

### Internal

- The cmd↔health consistency guard now covers `dsd steamos` — the last standalone command
  with a parallel concern tally, pinning its verdict to `dsd health`. (#535)

## [1.9.2] - 2026-06-26

Patch: a sweep of false-verdict fixes found running dsd live across an AWS EC2
matrix (Debian 13 + Fedora 43 on arm64/Graviton, Alpine 3.22 on x86_64), plus CI
guards against the two recurring verdict-bug classes. No CLI or `--json` schema
change. One user-visible behavior change — see Changed.

### Fixed

- **NVMe SMART remediation misled non-root operators.** A non-root `dsd health` said
  "SMART not read — run as root" even when `nvme-cli` wasn't installed (sudo wouldn't
  help). It now names the missing package when the tool is genuinely absent, and only
  blames privilege when the tool is present. (#523)
- **Cloud guests falsely flagged "host unprotected."** An empty host firewall ruleset
  on an AWS/Azure/GCP guest no longer raises a WARN — on a cloud instance the network
  firewall is the provider Security Group / NSG / VPC firewall, which dsd cannot see
  from inside the guest. Surfaced as INFO naming that layer. (#524)
- **`dsd capture` silently dropped insights.** A captured fixture replayed via
  `dsd mock` kept only one insight per check, losing the rest (e.g. the SSH weak-MAC
  WARN). The complete insight set is now preserved. (#525)
- **Healthy btrfs false-CRIT when run non-root.** `dsd health` reported a healthy
  single-device btrfs as "DEGRADED — missing device" unprivileged, because
  `btrfs filesystem show` prints present devices as MISSING when it can't open them
  without root. Now an honest "device state unverified — run as root" INFO; a genuinely
  absent device still CRITs. Default filesystem on Fedora/openSUSE/SteamOS. (#526)
- **OOM detection dead on Alpine/busybox.** OOM-kill detection reported "kernel log
  unreadable" even as root, because the dmesg fallback used a util-linux flag busybox
  rejects. Now falls back to bare `dmesg`. (#529)
- **`dsd security` under-reported SSH hardening.** Its verdict omitted StrictModes,
  PermitEmptyPasswords, weak SSH MACs, and password-never-expires that `dsd health`
  flags — so it could read "healthy" while `dsd health` WARNed on the same host. The
  verdict now derives from the same `checkSecurity` heuristic, so the two cannot
  diverge. (#532)

### Changed

- **`dsd security`'s concern count is now grouped like `dsd health`** — e.g. three
  unexpected listening ports count as one concern, not three. A consequence of the
  verdict now deriving from the shared heuristic. (#532)

### Internal

- New CI job asserts the **non-root verdict invariant** (a non-root run must never
  raise a WARN/CRIT that root doesn't), and a deterministic **cmd↔health consistency**
  guard pins every standalone command's verdict to its `dsd health` counterpart —
  closing the two recurring verdict-bug classes at the source. (#527, #528, #530, #531)

## [1.9.1] - 2026-06-25

Patch: two false-verdict fixes found running dsd live on Amazon Linux 2023 arm64
(AWS). No CLI or `--json` schema change.

### Fixed

- **SELinux permissive showed a green "OK".** `dsd health` rendered "KernelSec OK —
  SELinux permissive" on hosts in permissive mode (the Amazon Linux 2023 default).
  Permissive means the policy is loaded but enforcement is OFF — denials are logged,
  not blocked — so SELinux provides no active protection. That's a false sense of
  security, and inconsistent with AppArmor complain mode (the identical non-enforcing
  posture), which dsd already flags. Now an honest INFO ("policy loaded but NOT
  enforcing"); INFO, not WARN, so it doesn't flip the verdict on every AL2023 host. (#520)
- **`vm.swappiness` WARNed the kernel default on every server.** The general-server
  check flagged `swappiness > 30`, which catches the universal kernel default of 60 —
  so every stock server WARNed on its default. But swappiness only changes behaviour
  when the host actually swaps; on a box with RAM headroom (or no swap device) the
  value is academic. The check now fires only when the host is actually swapping
  (gated on swap usage / paging). The role-specific k8s/database/Elasticsearch
  swappiness WARNs are unchanged. (#521)

## [1.9.0] - 2026-06-25

Minor (additive): hermetic, replay-stable CVE checks + an air-gapped OVAL fallback,
plus a false-OK/false-CRIT sweep across the CVE, package, disk, and timeline paths —
found by running dsd live on real SLES 16 and Ubuntu 26.04, both **arm64** (AWS).
No `dsd health --json` schema change.

### Added

- **Hermetic, replay-stable CVE checks.** `dsd capture --raw --cve-scan` records the
  CVE/advisory verdict into the bundle, and `dsd replay --cve` / `dsd diff --cve`
  reproduce it from there — no live scan against the replaying machine. CVE data is
  time-varying (feeds/advisories change daily), so freezing the result is the
  correct snapshot semantic: replay/diff show "what the host was exposed to at
  capture time", and `dsd diff --cve` can show CVE-exposure deltas between two
  captures. A bundle captured without `--cve-scan` surfaces an honest "not captured"
  message. Validated capturing a real SLES 16 host and replaying it in a Debian
  container with no zypper. (#515)
- **`dsd health --cve` OVAL fallback for no-package-manager hosts.** When no
  supported package manager is installed but a staged OVAL feed is present
  (`/var/lib/dsd/oval/`), the CVE check falls back to scanning that feed instead of
  reporting no signal. Deliberately scoped to the stable no-PM case — it does not
  fall back on a package manager that merely failed this run (transient failures
  would flap the verdict). (#514)

### Fixed

- **`dsd health` raised a false CRIT (exit 2) on apt hosts.** The Packages check
  minted a hard "N critical security update(s) (apt)" CRIT whenever a pending update
  matched an internal critical-name list (kernel/openssl/glibc/…) — but apt embeds
  no per-package CVSS, so that "Critical" is a package-name guess, not a rating. A
  host CI-failed merely because openssl had a pending update. Now folds to a WARN
  with "severity inferred from package name; apt exposes no CVSS"; dnf/zypper keep
  the real-severity CRIT. (#517)
- **`dsd cve --all` displayed apt name-inferred severity as confirmed.** It showed
  "🔴 CRITICAL: openssl" with no qualification on apt; now carries the same
  "severity inferred — apt exposes no CVSS" caveat the health verdict uses (the
  guess over-states openssl and under-states rsync). (#516)
- **`dsd timeline` flagged a benign arm64 boot message as CRIT.** "PCI: OF: of_root
  node is NULL, cannot create PCI host bridge node" is logged at err level on every
  arm64 / ACPI cloud boot (no device-tree; PCI comes via ACPI) with zero impact.
  A narrow benign-by-platform allowlist downgrades it to INFO in both the dmesg and
  journald paths; catastrophe keywords and other errs still CRIT. (#518)
- **`dsd` NVMe SMART remediation + EBS virtual-volume.** Non-root runs reported
  "nvme-cli not installed" (and told the user to install it) when nvme-cli was in
  fact present and the real blocker was privilege — now says "run as root". And
  `dsd disk` showed "OK SMART: PASSED" for an AWS EBS volume that exposes no real
  telemetry; it now reports "no real telemetry — virtual/cloud volume", mirroring
  `dsd health`. (#513)

## [1.8.3] - 2026-06-25

Patch: a false-OK / false-WARN sweep across the CVE, security, and docker verdict
paths — found by running dsd live against real openSUSE Leap 16.0 (oscap- and
zypper-validated) and a SLES 16 / arm64 EC2 box. No CLI or `--json` schema changes.

### Fixed

- **`dsd cve --oval-scan` reported "no vulnerable packages" on the standard SUSE/openSUSE
  feed** (false-OK). The scanner only processed `class="patch"` OVAL definitions, but the
  default feed at `ftp.suse.com` (the one `dsd cve info` tells users to download) is 100%
  `class="vulnerability"` — so the scan matched nothing and showed a green all-clear on a
  host `zypper` confirmed needed 31 security patches. Added a version-aware vulnerability-class
  scan (an installed package below a `less than` fixed-version test), unioned with the patch
  path. Also hardened the parser dispatch to detect the vendor by file *content* so a SUSE
  feed saved under a neutral filename no longer silently routes to the RHEL parser and finds
  nothing. Validated against `oscap oval eval` as oracle (zero false negatives) and `zypper
  lp`; the long-deferred OVAL boolean-tree concern is confirmed safe (over-flags only). (#511)
- **`dsd security` reported "Firewall: none detected" on a host with an empty ruleset**
  (false-OK). A host with nftables/iptables installed but no active rules — the same state
  `dsd health` correctly WARNs on as "installed but no rules are active — host is
  unprotected" — was conflated with "no firewall tooling at all". `dsd security` now records
  firewall tooling as present-but-empty and surfaces the "unprotected" warning, mirroring the
  health verdict. (#509)
- **`dsd` false-WARNed on a container socket it couldn't read** (non-root). A non-root run
  that found a docker/podman/crio socket it lacked permission to read raised a WARN — a false
  alarm about a runtime it simply couldn't measure — and hardcoded a "systemctl status docker"
  hint even for a podman socket. The permission-denied case now degrades to INFO ("couldn't
  measure"), matching the firewall/firmware non-root pattern, with the correct runtime-specific
  fix. Genuine daemon-down states still WARN. Found on a SLES 16 / arm64 rootless-podman box. (#508)

## [1.8.2] - 2026-06-24

Patch: a real-hardware / cloud validation sweep — false-OK and false-WARN fixes found by
running dsd live on AWS EC2 RHEL 10.2 (x86), SLES 16.0 (arm64), and a bare-metal i7-6700
(pve01). No CLI or `--json` schema changes.

### Fixed

- **`dsd hardware` reported ECC "OK" on non-ECC hardware** (false-OK). It treated the
  presence of the `/sys/.../edac/mc` class dir as "ECC available" — but that dir exists on
  non-ECC systems too — so it showed `ECC (UE): OK 0 uncorrected`, implying memory
  protection that isn't there. ECC is now reported only when a real memory controller
  (`mc*`) is registered; otherwise "EDAC not available". Found live on a non-ECC i7-6700. (#483)
- **`dsd hardware` false-WARNed normal-temperature drives and virtual NICs** (display-only).
  A SATA/HDD at 52°C (its own SMART reporting 0 over-temp events) warned because the non-NVMe
  threshold was 50°C — raised to 55°C. And a PVE `tap`/`veth` interface whose link was up
  (`carrier=1`) warned because its `operstate` reads "unknown" — now falls back to carrier,
  fixing a false-WARN on every virtualization host. Found live on pve01. (#483)

- **Deep package-integrity check on openSUSE/SLES read clean when zypper was locked**
  (`dsd health deep`). `pkgIntegrityZypper` (`zypper verify`) hit the same global zypp-lock
  race as the security scan: a lock made the check find nothing and read as a clean integrity
  result (a deep-mode false-OK). It now retries on the lock and, if still locked, reports
  "could not verify package integrity — the package manager was locked" (INFO) instead of a
  silent pass. Sibling of #480. (#481)
- **`dsd hardware` false-WARNed a normal-temperature CPU at low load.** The per-core
  "CPU Thermals" display flagged any core ≥60°C while CPU load was <20% as "high at N%
  load" — but 60°C is a normal idle temp, so it false-WARNed on healthy physical CPUs
  (the rung never fired on cloud guests, which expose no CPU sensor). The "warm at low
  load" threshold is raised to 75°C (still below the 85°C "elevated" rung), so it only
  flags a genuinely hot near-idle core (a cooling fault). Found and validated live on a
  bare-metal i7-6700. (#482)

- **RHEL/RHUI security scan timed out on a cold cache, hiding pending criticals**
  (`dsd health` / `--packages`). The Packages collector ran the dnf security scan,
  `dnf check`, `rpm --verify`, and `ldconfig` under one flat 8s deadline. On a freshly
  booted RHEL/RHUI box a cold `dnf updateinfo` metadata download alone takes ~6s, so
  the budget blew — reporting a false "could not verify security updates" (which hid 8
  pending critical advisories, including a Critical kernel RHSA) or a false "rpm
  --verify timed out" WARN. The collector timeout is now sized for the cold-cloud case
  (Deep-aware: 20s fast / 40s deep) and the advisory scan is capped so a slow mirror
  can't starve the integrity checks. Found and validated live on AWS EC2 RHEL 10.2.
  Companion to the apt-side fix in v1.8.1 (#469). (#476)
- **`dsd disk` counted unreadable SMART as a disk concern.** When SMART can't be read
  (no smartctl/nvme-cli, or an EBS/virtual disk with no SMART log), the standalone
  `dsd disk` summary raised a false "N disk concern(s)" where `dsd health` correctly
  treats it as INFO ("couldn't measure"). It now skips drives whose SMART could not be
  read; a genuinely failed drive still counts. Found live on AWS EC2 RHEL/EBS. (#477)
- **RHEL 10 subscription state went undetected; cloud PAYG RHEL would false-alarm.**
  `dsd health` showed no Subscription section on RHEL 10 because detection only looked at
  `/usr/bin/subscription-manager` (RHEL 10 ships it in `/usr/sbin`) — so a genuinely
  *expired* subscription went unwarned. Detection now covers all locations, and the "not
  registered" verdict is RHUI-aware: PAYG cloud images (AWS/Azure/GCP), where updates work
  without registration, no longer false-alarm, while a real unregistered host still WARNs
  and an expired one still CRITs. Found live on AWS EC2 RHEL 10.2. (#479)
- **zypper security-update scan false-negatived under the global zypp lock** (`dsd health`
  / `--packages` on openSUSE/SLES). dsd runs collectors in parallel, so the Packages
  collector's `zypper` could lose a race for zypper's single global lock (`/run/zypp.pid`)
  and exit 7 — which dsd misreported as "could not verify (try running as root)", hiding
  pending security patches even when run as root. It now retries on a detected lock and
  reports the accurate reason otherwise. Found live on SLES 16.0, where it consistently
  hid 28 pending security patches (18 important). (#480)
- **zypper counted "important" patches as "critical"** (severity over-escalation on
  openSUSE/SLES). `collectZypper` lumped both severities into the critical count, so a box
  with only *important* security patches was reported as "N critical … CRIT" instead of "N
  important … WARN". Now counted separately, matching the dnf path. Found live on SLES 16
  (0 critical, 18 important) — dsd now correctly reports `WARN 18 important`. (#480)

## [1.8.1] - 2026-06-24

Patch: fixes a bug in v1.8.0's package-DB/lock health check.

### Fixed

- **Package-DB health was starved on slow-apt hosts** (`dsd health --packages`). The apt
  security-update scan could consume the entire Packages-collector deadline, leaving the
  DB-health probe context-cancelled — so `db_health_checked` came back false and the check
  added in v1.8.0 silently did not run. Found by live validation on a real Azure VM (the
  Packages check duration was exactly the 8s timeout). The fast probe now runs *before* the
  scan, so it always completes. (#469)

## [1.8.0] - 2026-06-23

Minor (additive): completes guest-side cloud-depth across **AWS / Azure / GCP**, adds
**prior-boot forensics** and **cross-distro package-DB health**, and hardens the new
parsers by fuzzing. All additive — the `dsd health --json` schema is unchanged (new
fields flow through `checks[].raw`). Everything here was live-validated on real VMs
(the pve01 matrix and real Azure/AWS), which caught several bugs unit tests missed.

### Added

- **GCP guest-side health (`GCPCollector`).** gVNIC vs virtio recognition, Google
  guest-agent installed-but-down → WARN (SSH-key/OS-Login break), host-maintenance
  `TERMINATE` on a non-preemptible VM → WARN, OS Login, metadata-server time sync.
  Gated on the GCE DMI product name; the GCP analog of the AWS/Azure collectors — closes
  the last detection-only cloud (#452).
- **Azure guest-side depth completed.** Dynamic Memory (`hv_balloon`) detection,
  temp/resource-disk detection + persistent-data-on-ephemeral WARN, managed-disk
  ReadWrite host-cache hazard via the IMDS storageProfile, and NVMe `io_timeout` tuning
  (#450, #454).
- **AWS guest-side tail.** Nitro Enclaves presence + ENA Express (SRD) recognition (#453).
- **Package-DB / lock health (`dsd health --packages`).** An interrupted dpkg or a
  corrupt/locked rpmdb silently blocks every update; surfaced as WARN with the
  security-update count marked untrustworthy. Cross-distro (apt / dnf / yum / zypper),
  live-validated on Debian / AlmaLinux / openSUSE (#457).
- **Prior-boot forensics (`PostBoot`).** Reads the previous boot (boot -1) for unclean
  shutdown / OOM kills / kernel panic, with a loud FOUND / ABSENT / UNMEASURABLE source
  verdict — "what stopped the box across the last reboot, and could we even tell?".
  Live-validated on Debian / AlmaLinux / openSUSE / Alpine (#459).
- `docs/CLOUD_VALIDATION.md` cloud-validation runbook + `scripts/az-find-region-with-quota.sh`
  and `scripts/az-deploy-validation-vm.sh` (region/quota finder + throwaway-VM provisioner).

### Fixed

- CloudMeta Azure scheduled-events: operator-precedence bug that ignored the IMDS error
  and missed Redeploy/Preempt/Terminate event types; now parses type + status + NotBefore
  (#450).
- `parseAzureStorageProfile` clamps a negative/hostile IMDS LUN to 0 (found by fuzzing, #461).

### Changed

- Temperature-plausibility bounds unified into `internal/analysis/temp.go`
  (`TempPlausible` / `TempCeilSilicon` / `TempCeilNVMe` / `TempNotReported`) — a
  behavior-preserving refactor across the GPU / NVMe / SATA / hwmon paths (#442).
- go-fuzz harness over the new cloud + prior-boot parsers, with plausibility invariants,
  as CI regression guards (#461).

## [1.7.0] - 2026-06-23

Minor (additive): guest-side Azure deep checks. A new `AzureCollector` is folded into
`dsd health`, gated on the Azure DMI chassis asset tag so it is silent and zero-cost off
Azure (and does not false-positive on on-prem Hyper-V). No Azure API credentials — sysfs,
config, and service state only. Flows through `checks[].raw`; the `dsd health --json`
schema is unchanged.

### Added

- **Azure guest-side health (`dsd health` on an Azure VM).** Surfaces the platform
  failures the generic collectors miss — chiefly the Accelerated-Networking false-green:
  - **Accelerated Networking SR-IOV datapath.** Detects the Mellanox/MANA VF
    transparently bonded under the synthetic `hv_netvsc` NIC. WARN when a VF is present
    but not bonded, or bonded but down — the case where AN reads "enabled" in the portal
    yet traffic silently rides the slow synthetic path. Healthy and AN-off VMs stay quiet.
  - **Azure Linux agent (waagent)** installed-but-not-running (WARN — extensions,
    provisioning, and portal password/SSH reset would silently fail).
  - **Hyper-V PTP time source** (`/dev/ptp_hyperv` PHC refclock) configured (INFO if not).
  - **Hyper-V synthetic drivers** (`hv_vmbus`/`hv_storvsc`/`hv_netvsc`) in the recognition line.
  - Validated live on real Azure Nitro-equivalent hardware — x86 (D2s_v3) and arm64
    Ampere (D2pls_v5), root + non-root, across the synthetic-only and AN-active (mlx4 /
    mlx5 VF bonded) states (#444).

### Breaking Changes

- None.

## [1.6.0] - 2026-06-23

Minor (additive): guest-side EC2 deep checks. A new `AWSCollector` is folded into
`dsd health`, gated on DMI (`Amazon EC2`) so it is silent and zero-cost off EC2. No
AWS API credentials — IMDS + kernel/driver telemetry only. Flows through
`checks[].raw`; the `dsd health --json` schema is unchanged.

### Added

- **AWS guest-side health (`dsd health` on EC2).** Surfaces the silent-throttle /
  false-green failures the generic collectors miss — the instance looks healthy while
  AWS quietly drops packets or caps IOPS:
  - **ENA network allowance throttling** (`ethtool -S`): bw_in/out, pps, conntrack,
    and link-local allowance-exceeded counters. A two-snapshot delta separates an
    *active* throttle (WARN) from a stale historical one (INFO), so long-uptime hosts
    don't false-alarm on a counter that hasn't moved in months.
  - **EBS volume performance throttling** from the Amazon NVMe vendor log page (0xD0):
    volume and instance-aggregate IOPS/throughput exceeded. Magic-guarded parse
    (rejects a non-EBS or short page rather than ingesting it as a healthy zero);
    a non-root read degrades to an explicit "needs root", never a silent OK.
  - **IMDS security posture** (IMDSv1 still enabled → WARN), **spot rebalance
    recommendation**, **Amazon Time Sync** configured, and **SSM agent** installed-
    but-not-running.
  - Validated live on real Nitro hardware — arm64 (t4g) and amd64 (t3.micro), root +
    non-root (#443).

### Breaking Changes

- None.

## [1.5.6] - 2026-06-23

Patch: a cosmetic-but-misleading thermal-display fix surfaced on a real AWS
Graviton2 instance. No `dsd health --json` schema change.

### Fixed

- **`dsd hardware` no longer shows a 0-Kelvin sentinel as "✅ -273°C".** Virtual/
  cloud hwmon — notably the AWS EBS NVMe "Composite" sensor — returns the 0-Kelvin
  "not reported" sentinel (-273°C). The CPU Thermals display defaulted any sub-60°C
  reading to a healthy "✅", so it rendered "Composite: ✅ -273°C (nvme)" — a green
  check on a physically-impossible reading, on every cloud NVMe. An out-of-plausible-
  range sensor (< -40 or > 150°C) now renders "ℹ️ not reported", matching the GPU
  (1.5.3) and NVMe-SMART (1.5.5) implausible-temp gates. Found + verified live on a
  Graviton2 EBS host (#441).

## [1.5.5] - 2026-06-23

Patch: a fleet-wide AWS-EBS false-WARN fix surfaced by validating on a real
Graviton2 (arm64) instance, plus a multipath message polish. No `dsd health --json`
schema change.

### Fixed

- **AWS EBS / virtual NVMe no longer raises a false "implausible SMART data" WARN.**
  EBS NVMe exposes no temperature sensor and reports `-273 °C` (0 Kelvin) with
  all-zero SMART. The plausibility gate (v1.5.3 §L) treated `-273` as implausible
  garbage and raised "implausible SMART data — health unverified, values rejected"
  on **every EBS volume on every EC2 instance** (arm64 and amd64) once `nvme-cli`
  is installed. The 0-Kelvin "not reported" sentinel is now recognized as a
  virtual/cloud volume and surfaced as an honest **INFO** ("no real SMART telemetry
  — e.g. AWS EBS"), distinct from a device actively reporting an impossible value
  (VMware's 11758°C, still WARN). Found + verified live on a Graviton2 t4g.small (#440).
- **Multipath: no duplicate `name (dm)` in the degraded/failed message.** With
  `user_friendly_names` the alias equals the dm name, so the insight rendered
  "mpathb (mpathb): …"; it now collapses to "mpathb: …" (and avoids a dangling
  "()" when the dm field is empty). Verified on the VM101 multipath rig (#439).

## [1.5.4] - 2026-06-22

Patch: a privilege-degradation false-OK fix surfaced by the standing root/non-root
validation pass on real hardware, plus a RAID message polish. No `dsd health --json`
schema change.

### Fixed

- **SATA SMART that smartctl couldn't read no longer renders "healthy" (non-root
  false-OK).** smartctl needs root; an unprivileged `dsd health` got
  `smart_read:false` + an error for every SATA drive, yet the Drives check reported
  status OK / "N drives healthy" — false reassurance for an unprivileged operator.
  An errored or unread SATA drive now degrades to the honest "SMART health not read
  — running unprivileged (smartctl needs root) / RAID/USB/virtual" INFO (never a
  CRIT), and the inline summary no longer counts unverified SATA drives as healthy.
  Matches the sibling collectors (KernelSec/Hardening/PVE). Found + verified on
  pve01 bare metal (#438).
- **RAID degraded message: no bare "failed: " for a dropped-out drive.** When a
  drive fully drops out of an array (vs failing in place) it's gone from
  `/proc/mdstat`, so it can't be named — the degraded CRIT now reads "redundancy
  lost (a drive dropped out of the array)" instead of a trailing-empty "failed: ".
  Verdict was always correct (CRIT); wording only (#437).

## [1.5.3] - 2026-06-22

Patch: extends the v1.5.2 correctness sweep to the raw-tool implausible-value
class — parsers that drive a health verdict from external-tool numbers without a
plausibility check, so garbage-but-parseable output (vendor-encoded raw fields,
virtual-device sentinels) fires a false CRIT. Mirrors the NVMe gate shipped in
v1.5.2 (TRIAGE §L). No `dsd health --json` schema change.

### Fixed

- **SATA/SAS SMART: no more false "data loss risk" CRIT on garbage SMART.** The
  SATA scoring path read its error counters straight from raw ATA SMART attribute
  fields (smartctl id 5/197/198), which are notoriously vendor-encoded — drives
  pack temperature/timestamps into the raw column, so a non-zero "uncorrectable"
  raw fired a false CRIT on healthy consumer drives, and virtual SATA controllers
  (VMware/QEMU) and USB-SATA bridges emit sentinel garbage. A new
  `sataSmartPlausible` gate (bounds temp/sector-counts/power-on-hours) routes an
  implausible read to a "health unverified, values rejected" WARN and skips
  scoring — the SATA sibling of the NVMe gate. Adds a fuzz harness over the
  `smartctl --json` parser (#435, TRIAGE §Q).
- **GPU thermals: no more false "thermal throttling" CRIT on a garbage sensor
  read.** hwmon `temp*_input` is read with no bounds check, so a virtual GPU, a
  faulted sensor, or a sentinel sysfs value surfaced as thousands of °C and fired
  a false CRIT in **both** verdict paths (`dsd health` and `dsd gpu`). A new
  `GPUTempPlausible` gate ([-40,150]°C) routes an out-of-range reading to an
  "unverified" WARN instead of a CRIT, shared by both paths so they cannot drift.
  A genuine in-range overheat still CRITs (#436, TRIAGE §R).

## [1.5.2] - 2026-06-21

Patch: a false-OK/false-CRIT correctness sweep — three "correct-reading, wrong-context"
false-CRITs on Proxmox hosts, a k8s certificate-expiry false-OK, and the remaining
map-iteration non-determinism in rendered/JSON output. No `dsd health --json` schema change.

### Fixed

- **Proxmox: three "correct-reading, wrong-context" false-CRITs.** On Proxmox
  hosts dsd read the data correctly but scored it in the wrong context: LVM
  thin-pool usage compared against VG allocation, a ZFS import-service CRIT raised
  with no host pools present, and active vs archived (`.journal~`) journal
  corruption scored at the same severity. Each is now context-aware; regression
  guards replay offline from the captured bundle (#428, TRIAGE §O).
- **k8s: a certificate expiring today no longer reads as healthy.** The k8s
  OS-layer cert check stored the soonest near-expiry in days and used `0` as the
  "none" sentinel — but a cert expiring within 24h is also `0` days, so a cert
  expiring *today* was silently read as OK, and could even erase a real "expires
  soon" WARN from a sibling cert. A `CertExpirySoon` companion flag now gates the
  warning; `0` days surfaces as "expire in less than a day". Surfaced in the
  k3s-on-VMware pilot topology (#431, TRIAGE §I.641).
- **Deterministic rendered/JSON output.** Closed the remaining map-iteration
  non-determinism that made two runs on the same host emit shuffled output (flaky
  golden-file tests, noisy `dsd diff`): the SSID-conflict pick (`dsd net`/steamos),
  the repeated-OOM "leaker" name (correlation engine), and the narrated story line
  order now all sort deterministically with tie-breaks. The top-level
  `checks[]`/`insights[]` and `apparmor_groups[]` ordering were already stable
  (#432, TRIAGE §I).

## [1.5.1] - 2026-06-19

Patch: two `dsd replay` fidelity/safety fixes found generating a diagnostic report
from a real k3s-on-VMware capture — replayed CPU usage no longer collapses to a
false "0% CPU" CRIT, and cross-platform replay (e.g. a Linux bundle on macOS) is
refused instead of silently reporting the local machine's findings. No `dsd health
--json` schema change.

### Fixed

- **`dsd replay`/`dsd diff` refuse a cross-platform bundle.** Replay runs the
  *local* machine's (build-tagged) collectors, so replaying a Linux capture on
  macOS reported THIS machine's findings (SIP, FileVault, en0) under the captured
  host's name — a misleading "false everything" report, worse when written to a
  file. Replay/diff now check the bundle's captured OS family against the running
  machine and refuse with a clear message on a mismatch; `--force` overrides. The
  manifest records `goos` at capture (older bundles infer it from the OS string).
- **CPU usage replays faithfully.** The CPU collector takes two `/proc/stat`
  samples 500ms apart, but a capture bundle stores a single snapshot per path —
  so on `dsd replay` both reads returned it, the delta collapsed to 0%, and the
  verdict dropped into the load-ratio path and raised a spurious "0% CPU — load
  avg N" CRIT the live run never showed. The derived sample is now cached
  (`cpu/usage-sample`) so replay reproduces the captured usage. Same class as the
  CPUDeep fix (#399); found generating a replay report from a real k3s-on-VMware
  capture (live 48%/WARN → replay 0%/CRIT).

## [1.5.0] - 2026-06-19

Minor (additive): a self-contained, exec-readable HTML report — the deliverable
to hand to management after a run, or to produce from a customer's capture bundle
without shell access — plus two false-alarm fixes found validating dsd on a real
k3s-on-VMware node. No `dsd health --json` schema change.

### Added

- **`--report-html` — self-contained, exec-readable HTML report.** `dsd health
  --report-html` (and `dsd replay --report-html`) writes a single dependency-free
  HTML file with a colour-coded verdict, the issues with remediation, the full
  check table, and any security advisories. Opens in any browser offline and
  prints cleanly to PDF — the artifact to hand to management after a run, or to
  produce from a customer's capture bundle without shell access. Host-derived
  data is HTML-escaped (no XSS). `dsd replay` also gained `--report` (markdown).

### Fixed

- **K8s — stale Warning events no longer false-WARN a healthy cluster.** k8s
  retains events in etcd for ~1h, so transient *startup* warnings (flannel
  `subnet.env` not yet written, boot readiness-probe failures, helm-install
  backoff) lingered long after they self-healed and flipped a now-healthy
  cluster to WARN. Now gated on the event's last-seen age: events still seen
  within 5 minutes drive the WARN; once they have all quiesced they are reported
  as INFO. Found validating dsd on a real k3s-on-VMware node. Also fixes a latent
  non-determinism in the event reason summary (now sorted). (#421)
- **Swap — occupancy alone no longer WARNs.** Idle-swapped pages are benign;
  the WARN is now gated on paging activity, keeping the near-exhaustion CRIT. (#420)

## [1.4.3] - 2026-06-19

More false-OK / false-alarm fixes, several found by validating dsd on real
hosts (VMware/VPS, openSUSE, EC2). No CLI or `dsd health --json` schema change.

### Fixed

- **SUSE registration parsed correctly.** `SUSEConnect --status` returns JSON; an
  unregistered host reports `status:"Not Registered"`. The old code matched the
  substring "registered" — inside "Not Registered" — so an unregistered SUSE host
  (no security patches) read as **registered**: a silent OK, and a false "EXPIRED"
  CRIT on the security path. Now parsed as JSON with an exact status match. Also: a
  failed `SUSEConnect --status` now reports "registration not verified" (INFO)
  instead of a confident "not registered" WARN. Validated on openSUSE Leap. (#417)
- **AWS spot-termination check distinguishes an IMDS error from "no notice."** The
  probe treated a transient IMDS error the same as a 404 (no termination), which
  could hide an imminent spot reclaim. It now reports "spot-termination check could
  not be confirmed" (INFO) on an error, while 404 stays silent. Validated on a real
  EC2 instance. (#418)
- **DNS-resolution WARN threshold raised 100ms → 250ms.** A first uncached recursive
  lookup over the internet is routinely 100-200ms on a healthy cloud/VPS host, so
  the old 100ms WARN false-alarmed on normal latency. (#415)

## [1.4.2] - 2026-06-19

Two false-alarm fixes found by auditing dsd on a real on-prem VMware/ESXi guest.
No CLI or `dsd health --json` schema change.

### Fixed

- **Run-queue saturation no longer false-CRITs from an instantaneous spike.** On a
  busy small-core host (e.g. a 1-vCPU VM running a nightly job), `procs_running` —
  a single `/proc/stat` sample inflated by dsd's own parallel collectors — could
  read e.g. 9 and fire `CRIT: run queue ~9× saturated`, flipping the whole verdict
  to CRIT while the box was otherwise idle (load avg ~1.0). The run-queue tiers are
  now corroborated by the (immune) 1-min load average at a matching level — CRIT
  needs load ≥ 2× cores, WARN needs load ≥ cores — so a transient spike no longer
  raises a verdict. (#412)
- **On-prem hypervisor guests get virtual-storage IO-latency thresholds.** A VMware/
  KVM/QEMU/Xen/Hyper-V guest matched no cloud provider and fell through to bare-metal
  thresholds, whose IO-await warn floor is an aggressive 1ms — so ~1.5ms of normal
  virtual-disk latency false-WARN'd. Such guests are now classified `virtualized` and
  use the same relaxed thresholds as cloud block storage (warn 5ms / crit 20ms). (#413)

## [1.4.1] - 2026-06-19

False-OK sweep — a systematic pass closing the recurring "silent clean" defect: a
collector that could not actually read its source (tool absent, command failed,
permission denied on a non-root run, garbled output) reported healthy instead of
"not verified". Every fix below now emits an explicit INFO/WARN saying the check
could not be completed, rather than passing as OK. No CLI or `dsd health --json`
schema change (new insights + out-of-contract `checks[].raw` fields only).

### Fixed

- **Proxmox VE** — storage / task / backup / HA-fencing / subscription health each
  read "not verified" when their `pvesh` sub-query fails independently of the main
  cluster probe, instead of a silent OK. Also fixed a latent dead-code bug: the HA
  status endpoint returns a JSON array, which the old object-shaped parse never read. (#401)
- **ZFS / btrfs** — `zpool list`/`zpool status` failures (often permission) and an
  unreadable `btrfs device stats` now report pools/volumes "not verified" instead of
  treating zero error counters as clean. (#402)
- **Multipath / LVM** — an unreadable multipath path table, and `vgs`/`pvs`/`lvs`
  query failures (a failed `pvs` can hide a missing PV), now surface "not verified". (#403)
- **Cron / journal logs** — an unreadable cron failure history or `journalctl -p err`
  failure no longer reads as "no failures" / "no errors". (#404)
- **SELinux / AppArmor / /etc/shadow** — when MAC denial logs or `/etc/shadow` can't
  be read (typically a non-root run), the host reports the audit as unverified rather
  than implying it was clean. (#405)
- **Firewall** — `nft`/`iptables` query failure (non-root) or no firewall tooling now
  reports "firewall state not verified" instead of silently emitting nothing. (#406)
- **OOM / DNS / timeline** — an unreadable kernel log (OOM), an empty `/etc/resolv.conf`
  with failing resolution (DNS), and both event sources failing (timeline) now report
  not-verified/misconfigured instead of a clean read. (#407)
- **Firmware / cloud-init** — a failed `fwupdmgr get-upgrades` (which can hide pending
  dbx / Secure Boot updates) and an unreadable `cloud-init status` now report
  "not verified". (#408)
- **VMware** — when open-vm-tools is running but `vmware-toolbox-cmd stat` fails, host
  resource-pressure (ballooning / host-swap / CPU+memory caps) reads "not verified"
  rather than the all-clean line. Validated on real ESXi. (#409)
- **Podman quadlets** — a quadlet whose unit state can't be read, or that is present
  but not running (stopped / unit-name mismatch), is now flagged instead of only the
  already-`failed` case. (#410)

## [1.4.0] - 2026-06-18

Deep capture/replay hardening — the `dsd replay` hermeticity work now extends to the
`--deep` path, plus a few real-hardware false-alarm fixes. The frozen `dsd health
--json` 1.x contract is unchanged.

### Added

- **`dsd capture --raw --deep` and `--pkg`.** Record the deep collectors (per-core
  CPU, smaps, cgroup v2 slices, package integrity) and/or the package collector in a
  bundle, so a customer capture can be diagnosed offline with `dsd replay --deep`. The
  default capture stays terse — the long-validated, byte-stable path; deep is opt-in. (#396)

### Fixed

- **`dsd replay --deep` is now hermetic and faithful.** Several deep-path values were
  read from the live (replaying) machine or computed against the replay-time clock, so
  two replays of the same bundle disagreed and the captured host's real state was lost:
  - Per-core CPU usage (`CPUDeep`) read `/proc/stat` twice into one bundle key, so on
    replay both snapshots collapsed and every core showed 0%. The derived per-core
    usage is now recorded at capture and replayed verbatim (real percentages). (#399)
  - The `FDLimits` per-process scan and the CPU/memory/IO/swap/process **drill-down
    tables** walked live `/proc` under replay (different PIDs each run). Their derived
    results are now recorded and replayed. (#398)
  - Log/crash-file **age** was computed from the replay-time clock; it's now relative
    to the capture time. AppArmor denial and SELinux AVC group ordering, and the
    AppArmor complain-mode list, were unsorted (Go-map order) and flickered between
    replays — now deterministically sorted. (#396, #397)
  - CI now guards the `--deep` replay path (capture→triple-replay→diff), alongside the
    existing terse guard. (#398)
- **`dsd health deep`: two false-alarms on real AMD / live-USB hardware** — a
  single-threaded-bottleneck warning that fired at low load, and an ldconfig
  "corrupted" warning on overlay filesystems. (#390)
- **NVMe: implausible SMART data no longer triggers a false "drive near end of life"
  CRIT.** Garbled/out-of-range SMART values (e.g. 11758 °C, spare 1%) are rejected at
  parse instead of driving a verdict. (#392)
- **D-Bus: an undetermined bus state is no longer reported as failed.** (#393)

## [1.3.4] - 2026-06-18

No functional changes since v1.3.3 — a republish so the latest binary carries a
fresh version. The AMD GPU path (amdgpu sysfs: edge/junction temp, VRAM, power,
clocks, APU detection) is now **validated on real AMD Cezanne silicon** — live
read, capture, and offline `replay --gpu` all confirmed (docs: TRIAGE §F closed,
PLATFORM_COVERAGE row 21). Binaries are byte-identical to v1.3.3.

## [1.3.3] - 2026-06-17

### Fixed

- **`dsd replay` / `dsd diff` now report the captured host's identity, not the
  replaying machine's.** The replayed `--json` `hostname`/`os` and the `dsd diff`
  header read live (`os.Hostname`, `/etc/os-release`) instead of from the bundle,
  so replaying a capture on a different box showed that box's name/OS. They now
  come from the bundle manifest (deterministic — replay stays byte-stable). The
  per-check results were already faithful; this fixes the top-level identity. (#386)

## [1.3.2] - 2026-06-17

False-alarm/false-OK fixes surfaced by real-hardware validation on an AMD / Ubuntu
live-USB host.

### Fixed

- **Disk no longer false-CRITs full read-only image filesystems.** iso9660 /
  squashfs / erofs / cramfs are packed to capacity at build time — 100% used is
  their normal healthy state — so every live-USB `/cdrom`, snap-backed squashfs,
  and AppImage mount previously fired a guaranteed CRIT. Usage/inode scoring now
  skips inherently read-only image fstypes; writable filesystems are unaffected (a
  full ext4 still CRITs, and the error-remount-to-ro WARN still fires). (#382)
- **`dsd health --gpu` no longer reads healthy when a GPU exposed no metrics.** A
  detected GPU with zero readable metrics (older Intel iGPU without hwmon) passed
  every threshold check and read healthy; it now reports INFO "no health metrics
  exposed — health NOT verified", matching `dsd gpu`. The two now share one
  predicate so they can't drift. (#383)

## [1.3.1] - 2026-06-17

### Fixed

- **Duration parsers no longer overflow to a negative time threshold.** A garbled
  or hostile huge duration (e.g. `SyncIntervalSec` / SSH `LoginGraceTime`) could
  overflow `int` on the unit multiply and wrap negative, reading as "well under the
  limit". `parseSystemdTime` / `parseSSHDuration` now saturate instead of wrapping.
  Found by the parser-fuzzing pass; covered by a CI fuzz-seed regression guard. (#380)

## [1.3.0] - 2026-06-17

Additive (no `dsd health --json` schema change): completes the capture-bundle
sanitization story for safe sharing.

### Added

- **`dsd sanitize <bundle>`** — best-effort credential redaction for an
  already-captured bundle (the "captured without `--sanitize`" or "scrub a bundle
  someone handed me" case), writing `<input>-sanitized.tar.gz`. Same engine as
  `dsd capture --raw --sanitize`. (#377)
- **`--identifiers`** (on both `dsd capture --raw --sanitize` and `dsd sanitize`) —
  additionally redacts IPv4 addresses, MAC addresses, and the hostname from file
  contents and command output, using deterministic stable placeholders so the
  bundle stays byte-stable and replay verdicts are unchanged. Identifiers used as
  replay lookup keys (a few probe-target IPs such as the gateway/DNS, and the cloud
  metadata IP) remain in the bundle index by necessity — disclosed in the output
  and `--help`; review a bundle before sharing. IPv6 and disk serials are not yet
  handled. (#378)

## [1.2.0] - 2026-06-17

Additive (no `dsd health --json` schema change): completes the capture→replay→diff
support workflow with safe bundle sharing.

### Added

- **`dsd capture --raw --sanitize`** — best-effort redaction of common credentials
  from a raw capture bundle before it is written, so a host's bundle can be shared
  for offline `dsd replay` / `dsd diff` diagnosis without leaking secrets. Redacts
  PEM private keys, `password`/`secret`/`token`/`api_key`/`access_key` assignments
  (key kept, value dropped), AWS access key IDs, HTTP bearer tokens, and
  `/etc/shadow` hashes — across both recorded files and command output. Redaction
  is deterministic, so the bundle stays byte-stable and replay reproduces the same
  verdicts; it is secrets-only (hostname/IPs/serials are kept for replay fidelity).
  The command reports what it redacted and is explicit that this is best-effort —
  review a bundle before sharing it. (#375)

## [1.1.2] - 2026-06-17

Robustness fixes from a parser-fuzzing pass over the raw-tool numeric parsers
(the technique that surfaced the smartctl/NVMe bugs). Garbled or hostile tool
output no longer yields a NaN/Inf/negative value that corrupts a verdict or
display. No CLI/`--json` schema change.

### Fixed

- **ZFS / RAID / DRBD parsers** (#372): a garbled `zpool status` no longer parses
  a negative vdev error count (which could cancel a real error to a clean
  `R+W+C == 0` — a false-OK) or corrupt the `R:%d W:%d C:%d` display; `mdstat`
  `[-1/-1]` no longer inverts the degraded-array check; RAID rebuild and DRBD sync
  percentages are clamped against `NaN`/`Inf`/negative.
- **GPU / NVMe / snapper parsers** (#373): an NVMe temperature of `nan`/`inf`
  (valid `ParseFloat` syntax that returns no error) no longer flips the thermal
  verdict; negative GPU clocks and `NaN`/negative snapshot sizes are rejected.

Each fuzzer now runs millions of iterations clean; the seed corpus (including
every crasher) is a permanent CI regression guard.

## [1.1.1] - 2026-06-17

False-OK correctness fixes from a code-review audit of the deep/opt-in and
standalone-command verdict paths. No CLI/`--json` schema change.

### Fixed

- **`dsd health deep` package integrity was silently skipped on common hosts.**
  Two compounding bugs: `apt-get check` (exit 100, stderr) and `zypper verify`
  (exit 1) had their output discarded on the non-zero exit — the same bug DNF was
  already fixed for; and the integrity check sat behind early returns, so a
  fully-patched (`SecurityUpdates==0`) or stale-metadata host never reached it.
  Broken packages / unmet deps now surface (CRIT) regardless of update status. (#366)
- **`dsd cis` SSH rules no longer pass/fail when sshd_config couldn't be read**
  (non-root, mode 0600) — they read OpenSSH defaults and certified (or condemned)
  SSH the benchmark never saw. Now reported Skipped (unverified). (#368)
- **`dsd net deep` BIND/NFS no longer false-alarm** — "named not answering" when
  `dig` is absent, rpcbind WARN on a v4-only host, and NFS retransmissions flagged
  off the cumulative since-boot counter; plus "not listening on port 53" when `ss`
  (iproute2) is unavailable. All now match `dsd health` via shared predicates. (#367, #369)
- **`dsd cve <CVE>` reports UNKNOWN, not NOT_AFFECTED, when debsecan can't run** —
  a failed scan no longer reads as "you're safe". (#370)

## [1.1.0] - 2026-06-17

## [1.1.0] - 2026-06-17

First minor since the 1.0 platform freeze — purely additive (the `dsd health
--json` contract is unchanged): a new capture-diff workflow plus correctness
fixes from a live demo-path audit.

### Added

- **`dsd diff <baseline> <current>` — diff two capture bundles.** The payoff of
  the 1.0.2–1.0.4 capture/replay hermeticity work, now that replay output is
  byte-stable: replay two `dsd capture --raw` bundles of the same host through
  the identical health pipeline and see only what changed (per-check status
  transitions; `--json` for a machine-readable `DiffEntry` array). The support
  workflow — "diff a customer's healthy capture against the one taken when it
  broke" — without touching their machine. (#361, #362)
- **`dsd replay <current> --diff <baseline>`** — the same engine as a flag on
  `replay`, for when you're already replaying a bundle. (#361)

### Fixed

- **`dsd security` no longer claims "healthy. Checks passed" on a non-root run.**
  As non-root the root-only probes (failed logins, listening-port process names,
  SELinux audit, effective `sshd -T`) silently degrade; the summary now reports
  "checks limited — run as root to fully verify" instead of a clean bill of
  health for an audit that barely ran. (#364)
- **Systemd row no longer reads OK when the failed-unit query didn't run.** A
  transient `systemctl list-units --failed` failure (e.g. the 3s timeout under
  load) used to produce a silent green row; it now reports the failed-unit state
  as unverified. (#363)
- **Fewer false-alarms on a first run.** CPU Thermal no longer warns at 60–74 °C
  at idle (normal for mini-PCs/laptops/high-TDP chips; floor raised to ≥75 °C),
  and the AppArmor complain-mode remediation no longer advises the risky blanket
  `aa-enforce /etc/apparmor.d/*`. (#360)

## [1.0.4] - 2026-06-16

### Fixed

- **Command-based collectors are now hermetic under `dsd replay`.** ~20 collectors
  ran external commands directly (`localeSafeCmd(...).Output()`), bypassing the
  capture/replay layer — so on replay they executed live on the *replaying* machine
  and a captured host's findings (e.g. SSH config, systemd units/boot time, dbus,
  SELinux denials, the incident timeline, DNS resolver, macOS firewall/FileVault)
  reflected the wrong host. Routed them all through the source (systemd, security,
  bind, kernel_security, dbus, dns_resolver, timeline, swap, fdlimits, disk/security
  on darwin). (#358)
- **Deterministic replay/JSON output.** Fixed non-determinism the new guard caught:
  the macOS process count, `/dev/kmsg` reads, the I/O device list (`/proc/diskstats`
  map order), physical-drive order, and the top-N error/failed-login lists (map
  tie-breaks). (#357)

### Added

- **CI replay-hermeticity guard.** A `replay-hermetic` job captures once, replays
  the same bundle twice, and fails on any non-volatile difference or recording gap —
  so future collectors can't silently reintroduce live reads under replay. (#357)

With 1.0.2–1.0.4, the default `dsd health` capture path has no live
command/file/syscall I/O outside the capture/replay abstraction: `dsd capture` →
`dsd replay` reproduces the captured host faithfully and byte-stably.

## [1.0.3] - 2026-06-16

### Fixed

- **Tool-presence checks are now hermetic under `dsd replay`.** `exec.LookPath`
  ("is tool X installed") gates read the *replaying* machine's `$PATH`, not the
  captured bundle — so a captured host's tool-dependent findings (e.g. open-vm-tools,
  package managers, container runtimes) wouldn't reproduce on replay. Routed all 34
  gates across 19 collectors through the capture/replay Source layer. Found by
  validating the VMware collector on a real guest. (#354)
- **Stable, diffable JSON output.** `dsd health --json`, `dsd capture`, and
  `dsd replay` now emit `checks[]` (by name) and `insights[]` (worst-first, then
  alphabetical) in a deterministic order — they were shuffled run-to-run by
  collector scheduling, making captured artifacts noisy to diff. Completes the
  output-ordering work begun in 1.0.2 (#348). (#355)

This completes the replay-hermeticity work: `dsd replay` is now faithful for the
entire default `dsd health` capture path, and capture artifacts are byte-stable.

## [1.0.2] - 2026-06-16

### Fixed

- **`dsd replay` is now faithful (hermetic).** Replaying a captured `--raw` bundle
  reproduces the *captured* host, not the machine running the replay. Previously
  several collectors re-measured the live system during replay — disk free-space,
  network counters, ping/DNS latency, local-service reachability + HTTP/socket
  responses, cloud metadata — so a hardware- or state-specific bug captured on the
  affected box could silently "vanish" when replayed elsewhere, undercutting the
  feature's whole premise ("diagnose on any machine"). Every system input in the
  default `dsd health` capture path now routes through the capture/replay Source
  layer: file/sysfs reads, `os.Stat`/`syscall.Statfs`, gopsutil, ping/DNS, service
  dials, the Docker/Podman socket API, and cloud IMDS. Verified with a
  double-replay-diff harness (two replays of the same bundle are now byte-stable on
  non-volatile fields). (#339–#349, #351)
- `dsd health --json` / `dsd replay` now emit disk mount lists and multipath device
  lists in a stable order (were map-iteration-shuffled run to run). (#348)

### Added

- Capture/replay Source layer gained `Stat`, `Statfs`, and a generic `Cached`
  (record-on-capture / serve-on-replay) primitive in `internal/source`, with guard
  tests asserting replay never re-runs a live probe. Internal; no CLI/JSON change.

## [1.0.1] - 2026-06-16

### Fixed

- **False-OK sweep.** Collectors no longer show a green/OK verdict when they could
  not actually verify health: GPU (faulted NVIDIA cards surfaced; no-metric reads no
  longer "Checks passed"; dead Xid check removed), ZFS (unread pool status), LVM
  (unread RAID-LV state), Redis/MySQL (unread connection limit), RabbitMQ/Kafka
  (failed secondary diagnostic), Alertmanager/Envoy, multipath (orphan paths no
  longer reported as a failed device), and the `dsd pve` storage tally aligned with
  the health verdict. (#329–#338)
- Removed dead, never-populated fields and their checks in docker/containerd. (#336)

### Changed

- Homebrew honesty: stopped advertising the unpublished tap; untracked stray
  cross-compiled binaries from the repo root. (#327, #328)

### Security

- Dependency bumps (`golang.org/x/crypto` 0.53.0, `pro-bing`) and CI action bumps
  (codeql-action v4, scorecard-action 2.4.3, upload-artifact v7, setup-qemu v4).

## [1.0.0] - 2026-06-15

### Added

- **Froze the `dsd health --json` contract** as the stable 1.x platform API
  (`schema/dsd-output.json` + `COMPATIBILITY.md`, guarded by a schema-sync test).
- Health insights for five service collectors: Prometheus (down scrape targets +
  failed config reload), Alertmanager (failed config reload), Grafana (backend
  database failure), Traefik (routers in error), Envoy (unhealthy upstream
  clusters).

## [0.14.0] - 2026-06-15

### Added

- **Kafka health.** A gated Kafka collector folded into `dsd health` (Kafka is a
  broker, like RabbitMQ — surfaced in health, not `dsd db`). The headline signal
  is **OFFLINE partitions** (a partition with no leader can be neither produced to
  nor consumed from — its data is unavailable) → CRIT; **under-replicated
  partitions** (replicas not in the ISR, so no redundancy) → WARN. Gated on the
  broker port (9092) + a kafka CLI (`kafka-topics.sh`/`kafka-topics`); reads via
  `--describe --unavailable-partitions` / `--under-replicated-partitions`. When
  the CLI can't reach the bootstrap server (SSL/SASL auth, or a broker mid-startup)
  it reports "needs access" (INFO), never a false green. Validated against a real
  3-node KRaft cluster.

### Fixed

- `dsd db` empty-state hint now lists **Memcached and MongoDB** alongside
  PostgreSQL, MySQL, and Redis — it had gone stale when those collectors were
  added in 0.13.0.

## [0.13.0] - 2026-06-15

Service coverage expands: dsd now watches four more of the engines you actually
run — message broker, search, document store, and a second cache — each with the
specific outage signal that matters, folded into `dsd health` (and `dsd db` for
the datastores). Gated and degrade-gracefully throughout: when metrics need
credentials dsd says so (INFO), never a false green.

### Added

- **RabbitMQ health.** Surfaces an active **resource alarm** (memory or disk
  watermark) — the state where the broker is up but BLOCKING all publishers, so
  messages silently stop being accepted. CRIT. Gated on the AMQP port + the
  rabbitmq CLI; diagnostics run via the rabbitmq user (Erlang cookie).
- **Memcached health.** Detects **active eviction** (the working set exceeds the
  cache) via a short two-sample eviction delta — not a bytes/limit ratio, which
  never shows pressure because memcached evicts to stay under the limit — plus
  connection saturation. Speaks the text protocol directly (no client needed).
- **Elasticsearch / OpenSearch health.** The **cluster status**: RED (primary
  shards unassigned — data unavailable) → CRIT; YELLOW (replicas unassigned — no
  redundancy) → WARN. Probes http/https on 9200; reports "needs credentials" when
  security is on.
- **MongoDB health.** Replica-set health: **no PRIMARY** (writes failing) → CRIT;
  a down member → WARN; plus connection saturation. Via one `mongosh --eval`
  round-trip.
- `dsd db` now also shows **Memcached** and **MongoDB** alongside Postgres, MySQL,
  and Redis.

## [0.12.0] - 2026-06-15

Service health: dsd now watches the **web servers and databases running on the
box**, not just the OS — the services that actually page you. Plus the timeline
groups events into incidents.

### Added

- **`dsd db` — database health.** Detects local **PostgreSQL, MySQL/MariaDB, and
  Redis/Valkey** servers (by their unix socket / PING) and reports liveness,
  connection saturation, memory pressure, replication lag, and more — in one
  focused command, and folded into `dsd health`. The checks target the outages
  that actually happen: `too many connections` before it fires, the Redis
  `noeviction` memory cliff (writes rejected), idle-in-transaction lock pileups,
  a replica that quietly fell behind. Metric depth degrades gracefully on access:
  when it can't read the metrics it says so (INFO), never a false green.
- **Web-server config-validity health** for **nginx, Apache, and HAProxy.** These
  servers keep serving their *last-loaded* config, so a broken on-disk config is a
  latent outage — invisible until the next reload takes the site down. dsd runs
  the server's own config test (`nginx -t` / `apachectl configtest` /
  `haproxy -c`) and raises a CRIT with the exact directive and line **before** the
  reload. Gated on a running server, folded into `dsd health`.

### Changed

- **`dsd timeline` v2 — incidents.** Instead of a flat wall of deduplicated
  events, the timeline now clusters time-adjacent events into **incidents** (a
  quiet gap starts a new one), each headlined by its worst event with the event
  count, distinct units, and span — the "what happened" story. Available in the
  table and in `--json` (`incidents[]`).

## [0.11.0] - 2026-06-15

Two diagnostic depth features — the correlation engine and `dsd fleet` both gain a
"v2" that turns raw signals into answers: *what's the root cause*, and *is it
fleet-wide or one box*.

### Added

- **Correlation engine v2** — six new cross-collector causal chains that name the
  root cause instead of listing symptoms: Disk-Full Service Failure (a full disk is
  the cause, the failed unit is downstream), NFS Stall Process Hang (D-state tasks on
  a stale mount), Clock Skew Breaking TLS/Auth (fix time, not the certs), Container
  Memory-Limit OOM (the container's limit is too low — host RAM is fine), Thermal
  Throttling Under Load (capped by heat, not core count), and DNS Resolver Failure
  (a resolver problem, not connectivity). Folded into `dsd health` alongside the v1
  rules.
- **`dsd fleet` v2 — cross-host aggregation.** Beyond the per-host verdict table,
  `dsd fleet` now groups every host's WARN/CRIT issues across the fleet and labels
  each **fleet-wide** (a majority share it — systemic, fix once), **outlier** (one
  host drifting from the rest), or common. Number-masked grouping collapses the same
  issue with host-specific values into one row. Shown as a "Fleet issues" section and
  in `--json` (`issues[]` with scope/hosts/count).
- **`NeedsDaemonReload` in `dsd health`** — surfaces systemd units whose on-disk file
  changed but were never `daemon-reload`ed (running stale config), folded from
  `dsd services deep` into the unified health verdict.

### Fixed

- systemd daemon-reload detection queried the non-existent `NeedsDaemonReload`
  property (the real one is `NeedDaemonReload`), so the signal was dead in
  `dsd services deep` too — now corrected.
- `dsd replay` now routes symlink reads through the capture layer, so a captured
  host's symlink-derived insights (NIC driver, resolv.conf, etc.) reproduce on
  replay instead of reading the replaying machine's filesystem.

## [0.10.1] - 2026-06-15

Hardening and correctness follow-up to the v0.10.0 capture/replay release: every
collector's I/O is now routed through the capture layer (so `dsd replay` reproduces
the *full* health run, not a subset), plus a batch of health-verdict correctness
fixes — several "stale signal reported as live" and "couldn't read → reads healthy"
cases.

### Fixed

- Docker: a container that crash-looped earlier but has since run stably no longer
  reports a perpetual "crash looping" CRIT. The verdict is now recency-gated — a
  container running continuously past a 10-minute window is treated as recovered (#278).
- Kubernetes: a recovered (fully-ready) pod with a high lifetime restart count no
  longer raises "instability detected"; active flapping still surfaces via
  CrashLoopBackOff / not-ready (#280).
- Disk: `dsd disk` now flags NVMe wear ≥90% or media errors even when the SMART
  overall assessment still reads PASSED — a degrading drive no longer summarises as
  "healthy" (#281).
- Disk: an overdue ZFS scrub (>30 days) renders as an informational note, and a
  never-run anacron job as INFO — matching the severities `dsd health` already uses
  (#281).
- Replay: `dsd replay` now reproduces permission-denied reads faithfully
  (`os.IsPermission`), so permission-gated insights like "config present but not
  readable" are no longer silently dropped when a bundle was captured as non-root
  (#284).

### Changed

- Capture/replay: all collectors now route their file, glob, directory, and command
  I/O through the capture layer, so `dsd capture --raw` records — and `dsd replay`
  reproduces — the complete health run rather than a subset (#281, #283).
- Capture: GPU presence is autodetected and the capture manifest is routed through
  the source layer (#282).

### Breaking Changes

- None

## [0.10.0] - 2026-06-14

Raw input capture & replay — turn a scarce real-hardware window into permanent,
re-runnable test capital. Collectors read sysfs and command output; until now
those raw bytes were discarded after the run, so a hardware-specific parser bug
(AMD k10temp, EDAC, amdgpu) couldn't be reproduced off the box. Now `dsd capture
--raw` records exactly what the collectors read into one portable bundle, and
`dsd replay` re-runs the real collector code against it offline. See
`docs/adr/0003-raw-input-capture-replay.md`.

### Added

- **`dsd capture --raw`** — one command, one self-contained `.tar.gz`. Runs the
  full health check with every file/sysfs read and command output recorded (keyed
  by real path and argv), plus the rendered health JSON for cross-checking. The
  native replacement for `hack/hw-snapshot.sh`, which remains the fallback for
  hosts where you can't get a binary on.
- **`dsd replay <bundle>`** — re-runs the migrated collectors (thermal, cpufreq,
  gpu) against a captured bundle with no hardware and no live reads. Also accepts
  the file layer of an `hw-snapshot.sh` tarball. Replay must run in a binary
  matching the captured host's OS (use an OrbStack Linux container for a Linux
  bundle).
- **`internal/source`** — a recordable/replayable I/O abstraction behind the
  collectors (Live / Recorder / Replay) with a `raw-v1` bundle format. An
  unrecorded access fails loud rather than falling through to the live system, so
  a recording gap can't masquerade as a healthy result.

### Changed

- Collector command execution (`runCmd` / `runCmdOutput` / `runCmdTimeout`) and
  the thermal / cpufreq / amdgpu sysfs reads now route through the active source,
  so they are captured and replayable. Live behaviour (LC_ALL=C, timeouts,
  exit-code contract) is unchanged.

## [0.9.7] - 2026-06-14

k8s node-diagnostics overhaul, validated end-to-end against a real k3s cluster: the
checks now understand k3s's layout, the OS-layer verdict actually surfaces in
`health deep`, and the KUBE-FORWARD check no longer false-OKs when it can't be read.

### Added

- **`dsd health deep` now surfaces the k8s OS-layer node diagnostics** — CNI plugins,
  flannel, KUBE-FORWARD/kube-proxy, IP forwarding and cert expiry. These were collected
  only by `dsd k8s --deep` and judged only in the (non-deep) health path, so they
  produced no insights anywhere; deep health now runs the deep K8s collector so the
  verdict actually fires. Validated on a live k3s node (no false positives).

### Fixed

- **K8s: the KUBE-FORWARD chain check no longer defaults to "present" when it can't be
  read** — when neither `nft` nor `iptables` is available on the host (e.g. k3s keeps
  its bundled iptables off the host PATH), the old logic evaluated `!contains("", "No
  chain")` and reported the chain as present (false-OK). It now records whether a tool
  actually ran and treats "couldn't check" as unknown, not present/missing.

### Fixed

- **K8s: the OS-layer node diagnostics now understand k3s** — `dsd k8s --deep` reported
  wrong values on a healthy k3s node (the dominant homelab/edge distribution) because
  the checks assumed kubeadm paths: CNI bins reported missing (k3s bundles them under
  `/var/lib/rancher/k3s/data/current/bin`, not `/opt/cni/bin`); flannel reported not-in-use
  (k3s keeps its CNI config under `/var/lib/rancher/k3s/agent/etc/cni/net.d`); containerd
  reported inactive (k3s embeds it — socket at `/run/k3s/containerd/containerd.sock`); and
  kubelet reported inactive (`systemctl is-active kubelet k3s` is a two-unit call that
  fails because k3s has no `kubelet.service` — the unit is `k3s`/`k3s-agent`). All four now
  detect the k3s layout. Validated live against a real k3s v1.36 node.

## [0.9.6] - 2026-06-14

Tail of the collector-audit sweep: the bonding/oom JSON cleanups and the cgroup deep
recency reframe (lifetime counters no longer presented as live alarms).

### Fixed

- **Cgroup (deep): cumulative counters are no longer framed as live alarms** — the
  root-scope `memory.events` oom_kill counter fired a CRIT "processes are being killed"
  whenever it was >0, but it's a lifetime total since boot, so a single boot-time OOM
  produced a permanent CRIT (a recency-gate). It's now an INFO that says "since boot
  (lifetime total)" and points to the windowed Logs/OOM check for recency. CPU
  throttle (`throttled_usec/usage_usec`) is likewise a lifetime ratio, not the current
  rate — its wording now says "of its run time (since boot)" so a slice hammered at
  boot but idle now isn't read as currently throttled. (Throttle severity unchanged —
  a high lifetime ratio is still a real chronic-constraint signal.)

### Fixed

- **Bonding: the standalone collector's JSON now reports degraded/all_down** — only the
  NetworkCollector path set those verdict booleans, so `dsd bonding`/`--json` raw
  payloads showed `degraded:false`/`all_down:false` even for a fully-down bond (the
  human verdict was already correct). The derivation moved into the shared parser, so
  every caller gets it.
- **OOM: when neither journalctl nor dmesg can be read, the section gates off** — both
  failing (non-systemd host with `kernel.dmesg_restrict=1` and no root) left
  Available=true with 0 events, which rendered a phantom "OOM ✅ OK" row. It's now
  marked unavailable so an un-checkable OOM state isn't shown as verified-clean.

## [0.9.5] - 2026-06-14

Final wave of collector-audit fixes: three more "couldn't read → reads healthy"
false-OKs (kvm enumeration failure, cgroup-v2 PSI paths, macOS swap read error).

### Fixed

- **KVM: libvirt up but unqueryable no longer reads as "no VMs"** — `kvmCollectVMs`
  returned silently on both an empty list AND a `virsh list` error, so when libvirt was
  detected but enumeration failed, the empty VM list read as healthy and a crashed VM
  went unreported. An enumeration error is now distinguished from "no domains" and
  surfaced as a WARN.
- **Pressure (PSI): the cgroup-v2 fallback read the wrong paths** — when `/proc/pressure`
  is absent, the collector fell back to `/sys/fs/cgroup` but still read `<base>/memory`
  (the controller dir) instead of `<base>/memory.pressure`, so every PSI read failed and
  Pressure reported empty/no-pressure. The fallback now uses the `.pressure` suffix.
- **Swap (macOS): a failed swap read no longer reads as healthy** — on `SwapMemory`
  error the collector returned a fabricated `MemPressureLevel:1` with zero usage, which
  `checkSwap` passed silently. It now returns the error so the row reads as errored.

## [0.9.4] - 2026-06-14

Second wave of collector-audit fixes: parser-realism bugs (real command output the
parsers mis-read) and two k8s false-alarms on non-flannel CNIs / non-root runs.

### Fixed

- **K8s: no more false CRIT on Calico/Cilium nodes, or when CNI dir is unreadable** —
  the OS-layer deep checks (a) CRIT'd "/run/flannel/subnet.env missing" on every node
  not using flannel (Calico/Cilium/Weave never create that file), and (b) read
  /opt/cni/bin with a discarded error, so a permission-denied (non-root) read reported
  "/opt/cni/bin empty — networking will fail". Flannel's subnet check now only fires
  when flannel is the configured CNI (detected from /etc/cni/net.d), and an unreadable
  CNI dir is treated as state-unknown (the existing IPForwardChecked pattern), not
  empty.

### Fixed

- **Parser realism: four collectors mis-parsed real command output** (found by the
  audit sweep, fixed as a batch):
  - **nspawn**: `machinectl list` has no state column (MACHINE CLASS SERVICE OS VERSION
    ADDRESSES), so the OS field was read as a "state" and `FailedCount` was always 0.
    Failed containers are now counted from failed `systemd-nspawn@*` units.
  - **sessions**: a local login's "-" in the `w` FROM column was treated as "no FROM
    column", shifting LOGIN@/IDLE/command by one field. "-" is now recognized as the
    (empty) FROM column.
  - **snapper**: only the Unicode "─" separator was skipped; the ASCII "---+---"
    separator that older/non-UTF-8 snapper prints was counted as a phantom config/
    snapshot. Both forms are now skipped.
  - **drbd**: the per-resource stats line ("ns:0 nr:0 …") was misclassified as a new
    resource header (matched on a colon at offset 2), duplicating the resource and
    stealing its sync-progress line. Resource headers now require a numeric minor.

## [0.9.3] - 2026-06-14

A batched collector audit (30 collectors, each finding adversarially verified) plus
live hardware validation closed a further set of false-OK / false-alarm bugs across
the storage, fabric, and server-hardware collectors.

### Fixed

- **OOM: an old OOM kill from the dmesg ring buffer is no longer reported as "last
  24h"** — when journalctl is unavailable (non-systemd hosts), the collector fell back
  to `dmesg`, which has no `--since`, and counted EVERY OOM line in the ring buffer as
  recent. On a long-running host an OOM from days ago then fired a CRIT "OOM kills in
  the last 24h" (recency-gate). The dmesg fallback now drops dated events older than
  24h (undated/boot-relative ones are kept conservatively).

- **iSCSI: a failed/reconnecting session is no longer reported as logged-in** — the
  collector parsed the bare `iscsiadm -m session` listing (which carries no state) and
  hardcoded every session `LOGGED_IN`, so `FailedCount` could never increment and a
  dropped storage path read as healthy. It now parses `iscsiadm -m session -P 1`, which
  includes the real per-session "iSCSI Session State". Verified live (2-portal LIO rig).

- **NVMe: an unparseable `smart-log` no longer reads as a healthy drive** — `SmartRead`
  was set true whenever `nvme smart-log` exited 0, even if nothing parseable came back
  (unexpected format, a tool that printed only a banner) — leaving the all-zero health
  fields looking real. It's now true only when a recognized SMART field was parsed.
- **`dsd thermal`: no longer prints "Thermal healthy" at 0.0°C** — when a CPU thermal
  sensor was detected but its temperature couldn't be read (CPUTempC stayed 0), the
  command rendered a green "Thermal healthy. Checks passed". It now reports the sensor
  as present-but-unreadable, matching the health heuristic which already gates 0°C.

- **HBA / InfiniBand: a port whose state could not be read no longer counts as
  healthy** — both verdicts whitelisted an empty state (`&& state != ""`), so a FC/IB
  port whose sysfs state file was unreadable was silently treated as fine — while the
  inline health row already counted it as not-online (a sibling-divergence false-OK).
  An unreadable port state now surfaces (WARN "state could not be read").

- **IPMI: PSU failures named "PS1 Status" are no longer missed** — the power-supply
  check only matched sensor names containing "psu" or "power supply", but real Dell/
  Supermicro servers name them "PS1 Status" / "PS2 Status". A critical/failed PSU on
  those servers went unreported. Matching now also recognizes the `ps<digit>` form
  (without matching "ups").
- **NFS: a promptly-failing stale mount is no longer a non-event** — a mount whose
  `statfs` returned ESTALE/EIO *immediately* (rather than hanging for the 2s timeout)
  set Healthy=false but left Stale=false, so the CRIT "mount is STALE" never fired. A
  prompt ESTALE/EIO now flags the mount stale.

- **Ceph: an unreadable cluster health no longer reads as OK** — when `ceph health
  detail --format json` exits 0 but its output isn't parseable health JSON (empty, a
  leading deprecation banner, or an unexpected shape), `Health` was left empty and the
  verdict fell through to silent OK. It's now marked unknown and surfaces a WARN.
- **TLS: an unreadable/garbled certificate no longer reads as healthy** — `checkTLS`
  ignored the `Uncheckable` list (and returned early when no checkable certs existed),
  so a cert file that couldn't be read produced a clean "0 expired". Uncheckable certs
  now WARN.

- **BIND: "named service is not active" no longer false-fires on RHEL/Fedora or
  non-systemd hosts** — the check ran `systemctl is-active named bind9` (two units at
  once), which exits non-zero unless BOTH units exist and are active. RHEL/Fedora have
  no `bind9.service`, so with named fully running the command failed, stdout was
  discarded, and `ServiceActive` went false → a CRIT "DNS server not running" that also
  short-circuited the port/config/zone/query checks. It now probes each unit name
  separately and falls back to the running process (`/proc` comm) on non-systemd hosts.
- **NFS: rpcbind no longer reported down on non-systemd hosts** — `nfsRpcbindActive`
  was `systemctl is-active`-only; it now falls back to the running process on
  Alpine/OpenRC/Devuan.

## [0.9.2] - 2026-06-14

Hardware-validation release: standing up real storage and a real non-systemd host on
the test fleet (live multipath/iSCSI, btrfs/LVM/ZFS, an Alpine/busybox LXC) surfaced
three bugs that unit tests missed — including two cases where the 0.9.1 non-systemd
fixes only *appeared* to work until run on actual busybox/Alpine.

### Fixed

- **Auth: SSH brute-force on busybox/Alpine is no longer missed** — `readAuthLog`
  only consulted `/var/log/auth.log` and `/var/log/secure`, but busybox/Alpine (and
  other minimal-syslog hosts) have no separate auth log — sshd's "Failed password" /
  "Invalid user" lines go to the general `/var/log/messages`. With no journald either,
  dsd saw nothing and reported "no failed logins" (a security false-OK). `messages` is
  now a third fallback candidate (consulted only when auth.log/secure are absent, so it
  never double-counts on Debian/RHEL). Verified live on an Alpine LXC: injected failed
  logins now surface with source IPs and the root-attempt warning.
- **Cron/Auditd: daemon detection on busybox/Alpine now actually works** — the
  non-systemd fallback added in 0.9.1 used `pgrep -x <name>`, but **busybox's `pgrep
  -x` matches `argv[0]` (the full `/usr/sbin/crond` path), not the comm basename** —
  so it missed a running busybox `crond`/`auditd` on the very Alpine/OpenRC hosts the
  fallback was meant to fix, and still false-alarmed "no cron daemon" / "auditd not
  running". Detection now matches `/proc/<pid>/comm` directly, which is portable
  across `pgrep` implementations. Verified live on an Alpine LXC (busybox crond →
  correctly detected as active).

## [0.9.1] - 2026-06-13

A correctness-hardening release: a sweep of every collector that emits a health
verdict, closing a batch of "false-OK" bugs (a green/OK verdict shown when nothing
was actually verified) and two systematic root causes — subsystem-qualified check
names not matching their collector, and collectors assuming systemd/journald is
present (wrong verdict on non-systemd hosts).

### Fixed

- **btrfs: device errors on an unmappable device path no longer leave the volume
  "healthy"** — `btrfs device stats` errors were recorded only after matching the
  reported device path against a device from `btrfs filesystem show`, and the volume
  status upgrade lived inside that match. If the paths didn't line up (multi-device,
  `/dev/mapper`/LUKS names, or a show-parse that left the device list empty) a non-zero
  read/write/corruption/generation/flush counter was dropped and the volume stayed
  "healthy" — a false-OK on a storage-corruption signal. The volume is now flagged on
  any non-zero counter; per-device attribution remains best-effort.

- **Auditd: a running auditd on a non-systemd host no longer false-alarms "not
  running"** — the daemon-running check was `systemctl is-active`-only, so on a
  non-systemd host (OpenRC/SysV) where auditd is running it reported `Running=false`,
  producing a wrong compliance WARN ("auditd is installed but not running — compliance
  logging inactive"). It now also confirms via a running-process check (`pgrep`), the
  same fallback as cron daemon detection.

- **Cron: a running cron daemon on a non-systemd host is no longer reported as "no
  cron daemon"** — daemon detection only ran `systemctl is-active`, which fails on a
  non-systemd host (Alpine/OpenRC, Devuan/SysV, Gentoo, busybox `crond`) even when cron
  is running, producing a false WARN "no cron daemon and no anacron — scheduled jobs
  will not run". Detection now falls back to a running-process check (`pgrep`), so a
  cron daemon managed outside systemd is recognized. (Verified: busybox `crond` runs
  with no `systemctl` present and is `pgrep`-able.)

- **Auth: an unreadable SSH auth log no longer reads as "no failed logins"** — the
  Auth check counts failed SSH logins from the journal, falling back to
  `/var/log/{auth.log,secure}`. As a non-root user both are typically inaccessible
  (the journal sshd entries are system-scoped; the text logs are mode 640), and the
  fallback treated an unreadable file the same as an empty one — so the host reported
  0 failed logins having opened no log at all (a false-OK on a security check). The
  collector now distinguishes permission-denied (via `os.Open`/`os.IsPermission`) from
  "absent" and "no failures", sets the model's existing `Checked=false` when it truly
  couldn't read, and the verdict surfaces that as an honest INFO ("run as root to
  verify") instead of a silent pass. Quiet healthy hosts (readable log, 0 failures)
  are unaffected.

- **Logs: a syslog-only host no longer reports "0 errors" without reading its logs** —
  the severity summary runs `journalctl`, and the `/var/log` fallback that covers the
  no-error case was gated on `JournalVolatile` (a journald-only flag). On a host with
  no journald (Devuan, Alpine, Gentoo/OpenRC, …) `journalctl` reads nothing, so the
  error count stayed 0 and Logs read clean having consulted no log at all (a false-OK).
  The fallback now also fires when the detected log source is a pure syslog file, so
  `/var/log/{syslog,messages}` is actually scanned. journald and journald+syslog hosts
  are unchanged (their journal result stays authoritative — no double-reading).

- **Network: an on-link default route is no longer "verified" by pinging localhost** —
  on a host whose default route has no gateway hop (`default dev eth0`, gateway
  `0.0.0.0` — point-to-point links, tunnels, some cloud/DHCP setups), the route parser
  decoded the all-zero gateway as the literal IP `0.0.0.0`. `dsd health` then pinged
  `0.0.0.0`, which Linux routes to the **local host** (127.0.0.1) — so the gateway came
  back healthy at ~0 ms while never touching the uplink (a false-OK). The parser now
  treats an all-zero gateway as "no gateway hop": it keeps the interface but leaves the
  gateway empty, so connectivity is judged by the internet/DNS probes instead (verified
  against real `/proc/net/route` from an on-link dummy interface).
- **`health --cve`: the dnf/zypper/pacman verdict no longer claims a CVSS score it
  never measured** — the message read "critical security advisory — CVSS >= 9.0
  (dnf)", but the `<pkgmgr> updateinfo` advisory-list scan reports a vendor *severity
  rating* (Critical/Important), not a number, and a vendor's Critical/Important rating
  is not a strict CVSS band. It now reads "N critical security advisory(ies) — dnf
  rates these Critical", matching the honesty already enforced for apt (which exposes
  no severity at all). Verdict levels are unchanged — only the wording is now truthful.
- **`--report`: a subsystem-only CRIT no longer renders as "OK" in the Check Results
  table** — the table re-derived each check's status from the raw insights keyed by the
  *qualified* Check name (`Network/DNS`) but looked it up by the *base* collector name
  (`Network`), so a DNS-only CRIT showed `Network ✅ OK` while the Issues section above
  listed that very CRIT (a false-OK). The table now reads status straight from the
  baseline snapshot, which already rolls qualified findings up to their collector and
  records each check's worst finding.
- **Baseline/drift: a check's recorded status now reflects its worst finding** — the
  baseline snapshot took the *first* insight matching a check and matched check names
  *exactly*, so (a) a subsystem-qualified finding (`Network/DNS` CRIT, `Memory/Slab`,
  `CPU Load/Steal`) never attached to its collector and (b) a CRIT could be hidden
  behind an earlier INFO/WARN for the same check. Either way the check was recorded
  healthier than it was, so `dsd health` drift / `dsd baseline --drift` missed the
  degradation (false-OK). It now matches by base check name and keeps the worst level.
- **`--watch`: two devices with the same issue are tracked separately** — the change
  detector collapses fluctuating numbers in a finding's message so a value change
  (CPU 75%→82%) reads as "changed", not a resolve+new churn — but it also collapsed
  device indexes (`sda1`/`sda2`, `nvme0`/`nvme1`, `eth0`/`eth1`) into one signature, so
  two same-issue findings on different devices collided and one was dropped from the
  diff (e.g. `sda1` recovering wouldn't show as resolved while `sda2` still failed).
  Number-normalization now keeps indexes embedded in identifiers intact; free-standing
  values still collapse.
- **`--prometheus`: a subsystem-qualified finding now shows in its per-check metric** —
  insights with a qualified `Check` like `Network/DNS`, `Memory/Slab`, or `CPU Load/Steal`
  were keyed under the qualified name, but `dsd_check_status{check="…"}` is keyed by the
  base collector name. So a DNS-only CRIT left `dsd_check_status{check="network"} 0` even
  though `dsd_health_status` was `2` — a monitoring alert on the per-check series would
  silently miss it. The severity now rolls up to the base collector's metric. (Output is
  still valid Prometheus exposition format — verified with `promtool check metrics`.)

## [v0.9.0] — 2026-06-13

### Fixed

- **SELinux denial count no longer includes `avc: granted` records** — the
  audit-log and `ausearch` paths counted every `type=AVC` line, which includes
  `avc: granted` entries logged by `auditallow` policy rules, while the verdict (and
  the journald fallback) mean *denials*. On a system with `auditallow` rules this
  over-counted denials and could push the per-hour SELinux-denials verdict to WARN/CRIT.
  All paths now require `denied`. No change on the common case (no `auditallow` rules).
- **ufw SSH-reachability detection no longer mis-reads the port** — deciding whether the
  firewall lets SSH in (which drives the "firewall blocks SSH — lockout risk" warning),
  the ufw path matched `"22"` as a substring anywhere in `ufw status` and counted any
  `"allow"` regardless of which port it was on. So `2222/tcp ALLOW` made it think port 22
  was open, and a `22/tcp DENY` next to an unrelated allow rule read as reachable. Now it
  matches the SSH port against the rule's target column with proper boundaries and honors
  ufw's default-deny-incoming — consistent with the nft/iptables paths. Verified against
  real `ufw status` output.
- **An empty nftables ruleset no longer reads as an "active" firewall** — the nftables
  parser set the firewall's `Active` flag unconditionally, so a host with `nft` installed
  but **no rules** (`nft list ruleset` empty — common on minimal servers) had its firewall
  marked active, while the iptables path correctly required actual rules. Every consumer
  happened to also guard on the rule count, so this was a latent false-OK rather than a
  live one — but the field is now correct and consistent across both backends (active
  requires rules). Verified against real `nft list ruleset` output.
- **SSH duration parsing now handles the `d` (day) and `w` (week) units** — OpenSSH's
  time format (e.g. `LoginGraceTime`) accepts `s/m/h/d/w`, but the parser only knew
  `s/m/h`. It silently dropped `d`/`w`, which also concatenated the surrounding digits:
  `1d12h` parsed as "112h" (403200s) instead of 129600s, and `1w` as 1s instead of
  604800s. Now matches `sshd -T` normalization exactly (verified against real
  openssh-server). Affects the file-parse fallback path (`sshd -T` already emits
  normalized seconds); low practical impact since LoginGraceTime/ClientAliveInterval
  are rarely set in days/weeks, but it was a real correctness gap.
- **`dsd capture` redacts the hostname by default** — capture output is routinely
  committed to a repo (`fixtures/`) or pasted into a ticket, but it embedded the real
  hostname verbatim into the fixture's `host:` field and the "captured from …" comment.
  It's now replaced with `redacted-host` unless `--include-identity` is passed. Also
  scrubbed real private IPs that earlier (un-redacting) captures had already committed
  into shipped fixtures. (Same privacy posture as the planned `--share --include-identity`.)
- **`dsd health --blob` now says it's encoded, not encrypted** — the report block uses
  PGP-style `-----BEGIN DSD REPORT-----` markers and is opaque base64, but it's only
  gzip + base64 (anyone can `dsd decode` it) and carries the full unredacted report —
  hostname, IP/MAC addresses, open ports and processes, package and SMART data. A user
  could mistake it for an encrypted artifact and paste it somewhere public. The emit
  guidance now states it's "NOT encrypted or redacted — send through a trusted channel,
  don't post it publicly," and PRIVACY.md documents the shipped `--blob` flow (the
  redaction/encryption guarantees there describe the still-unbuilt `--share`, not `--blob`).
- **`dsd tips` / `dsd examples` no longer suggest commands that don't work** — the tip
  rotation told users to run `dsd health --badge` (errors with "unknown flag"),
  `dsd full` (errors with "unknown command"), and `dsd health --share` (a hidden,
  unimplemented stub that produces no share URL); `dsd examples` led its "share with
  team" entry with the same `--share` stub. These referenced backlog features that were
  never built. Replaced with working shipped features (`dsd cis --level 1`, `dsd tls
  --endpoint`, `dsd health --deep`, and a Markdown-report example) so every suggested
  command actually runs.
- **`dsd cron` OpenRC remediation is now fully runnable** — the "start crond" hint on
  Alpine/OpenRC rendered `sudo rc-update add crond && rc-service crond start`, but the
  single leading `sudo` only elevated the first command, so a non-root user copy-pasting
  it added crond to boot while `rc-service crond start` (which needs root) silently failed
  — crond not actually started. `sudo` now applies to each command:
  `sudo rc-update add crond && sudo rc-service crond start` (via `PlatformServiceCmdSudo`).
  Validated live on Alpine/OpenRC. (Completes the TRIAGE §A unrunnable-remediation class.)
- **Proxmox: an unreachable `pvesh` API no longer reads as a healthy node (false-OK)** —
  the PVE collector gated on the `pvedaemon` binary existing, then ran every check via
  `pvesh`. When the API was down (pmxcfs/pve-cluster stopped, not quorate) all queries
  failed silently, returning empty — and `collectPVECluster` treated a *failed* cluster
  query as "single-node, quorum implicitly OK". So a cluster node that had lost its API
  showed `dsd pve` → "✅ Proxmox VE healthy. Checks passed" and `dsd health` → green,
  with quorum reported OK. Confirmed on PVE 9.1 that a real standalone node returns the
  query successfully (exit 0), so the error path is purely failure. Now an `APIReachable`
  probe surfaces WARN "Proxmox VE API (pvesh) not responding — cluster/storage/backup
  health could NOT be verified" instead. Validated live (healthy + simulated-failure) on
  a real PVE host. (TRIAGE §E; false-OK class, mirrors the k8s-API-unreachable fix #210.)
- **`dsd net` now agrees with `dsd health` on packet loss, DNS latency, and TIME_WAIT** —
  three network verdicts used different thresholds in the detail command than in the
  health rollup. Gateway packet loss: `dsd net` escalated any drop to CRIT (1%/5%)
  while health used 10%/50% — since loss is sampled from only 2-3 pings (effectively
  0/33/50%), 10/50 is the meaningful granularity, so `dsd net` now matches it (a single
  dropped packet is WARN, not CRIT). DNS resolution: health was looser (WARN 200ms /
  CRIT 1000ms) than `dsd net` (100/500) — health now uses 100/500. TIME_WAIT: health
  had no CRIT tier, so 60k sockets read the same WARN as 1001 — it now escalates to
  CRIT at 5000, matching `dsd net`. All three route through shared
  `analysis.GatewayPacketLossLevel`/`DNSResolveLevel`/`TimeWaitLevel`. (TRIAGE §E; BUG-050 class.)
- **`dsd disk` / `dsd pve` now agree with `dsd health` on LVM and Proxmox storage** —
  four capacity verdicts were classified with different inline thresholds in the
  detail command than in the health rollup, so the same volume could read WARN in one
  and OK (or CRIT vs WARN) in the other: LVM thin pools (`dsd disk` warned at 70% vs
  health 80%), snapshots (70% vs 80%, and `dsd disk` showed CRIT at 90% vs health's
  95%), volume-group free space (`dsd disk` warned under 15% / CRIT under 5% free vs
  health 10% / 2%), and PVE storage (`dsd pve` 85/95% vs health 80/90%). All four now
  route through shared `analysis.LVM*Level`/`PVEStorageLevel` classifiers — one source
  of truth, same as the disk/ZFS thresholds fixed earlier. (TRIAGE §E; BUG-050 class.)
- **SteamOS: an unreadable `rauc status` no longer reads as a healthy A/B slot** —
  both RAUC slot-health checks were gated on `RAUCAvailable`, so when `rauc status`
  failed (D-Bus down, service dead, permission, parse error) the A/B update health
  — SteamOS's most important update-blocking signal — emitted nothing (silent OK).
  Now surfaces INFO "RAUC A/B slot health could not be verified".
- **Remediation hints now match the host platform** — fix/inspect commands were
  generated in their Linux/systemd form and shown verbatim everywhere, so on macOS
  `dsd` suggested `ss -tlnp` (which doesn't exist there) and on Alpine/OpenRC it
  suggested `systemctl` (no systemd). The diagnosis was always correct; only the
  remedy line was unrunnable. A platform-aware adapter now rewrites them: on macOS
  `ss -tlnp [| grep :PORT]` → `lsof -nP -iTCP[:PORT] -sTCP:LISTEN`; on OpenRC
  `systemctl restart/enable/disable X` → `rc-service`/`rc-update`. The same audit
  routed the remedy lines that `dsd docker`, `dsd cron`, `dsd kvm`, `dsd proc`, and
  the entropy/TLS correlation print directly (outside the insight pipeline) through
  one shared `analysis.PlatformServiceCmd` helper, so those were OpenRC-wrong too
  and now aren't. (TRIAGE §A; BUG-053, BUG-054.)
- **"SSH idle timeout not set" no longer fires on hosts with no sshd** — the check
  triggers on the *absence* of `ClientAliveInterval` (value 0), but 0 is also the
  zero-value when no sshd was audited at all, so a host without sshd was told to set
  a directive in a config it doesn't have. Now gated on `SSHAuditSource` (an sshd
  config was actually read). (TRIAGE §A minor.)
- **Packages: a failed security-update query no longer reads as "0 updates"** —
  when `dnf advisory`/`zypper list-patches`/`apt-get -s upgrade` errored (broken
  plugin, apt lock, permission), the collector returned 0 security updates with no
  status, and on a host with fresh package metadata the verdict stayed a silent
  clean OK. zypper was worst — its failure path literally set `Status: "OK"`. All
  three now report `query-failed` → INFO "could not verify security updates", not a
  clean bill of health.
- **Package integrity: a modified/tampered system file is no longer missed** —
  `rpm --verify` exits non-zero (and `dnf check` likewise for broken deps) while
  printing the findings to stdout, but the shared `runCmd` helper discarded stdout
  on any non-zero exit. So the integrity check only read output when the tool
  exited 0 — i.e. when there was nothing to report — and a tampered file on a
  RHEL/Fedora host produced no insight (silent OK). The integrity collector now
  captures stdout regardless of exit code (new `runCmdOutput` helper).
- **Security: an unreadable SSH config no longer reads as hardened** — when
  `sshd_config` exists but can't be read (non-root on RHEL/Rocky, where the file
  is mode 600 and `sshd -T` also needs root), the SSH directives stayed at their
  secure defaults and `dsd security`/`dsd health` reported SSH hardened having
  audited nothing. It now distinguishes "config unreadable" from "no SSH server"
  and surfaces INFO "sshd settings were NOT audited — re-run as root" instead of a
  silent OK.
- **`dsd tls`: an unreachable endpoint no longer reports "all healthy"** — a cert
  that couldn't be checked (unreachable remote endpoint, unreadable file) was
  counted in neither the CRIT/WARN/OK tally nor the exit code, so `dsd tls
  --endpoint down-host:443` printed "All 0 certificate(s) healthy" and **exited 0**
  — a cert-expiry monitor reporting success on a host it never reached (whose cert
  may be expired). `--json` was worse: the failed endpoint was dropped entirely
  (`0 expired, 0 expiring`). Now uncheckable certs are counted (`N ERR`, exit 1)
  and surfaced in `--json` as `uncheckable[]` with a `warning` status.
- **k8s: an unreachable cluster API no longer reads as a healthy cluster** — when
  `kubectl`/`k3s` is present but no cluster query succeeds (API server down, bad
  kubeconfig, or insufficient RBAC), every count stayed at zero and `dsd health`
  reported the cluster fine — a false-OK on the exact host where k8s is broken.
  It now tracks whether a query actually reached the API and surfaces
  "cluster health NOT verified" as INFO instead of a silent OK (matching how
  Docker/Ceph surface their unreachable states).
- **CVE scan: a failed apt scan no longer reads as "no CVEs"** — when both
  `apt-get --simulate upgrade`/`dist-upgrade` failed (apt lock held by
  unattended-upgrades, broken sources, or insufficient privilege), `dsd health
  --cve` parsed zero advisories and reported the system **clean** — a false sense
  of security on the most common Linux servers. apt now reports the failure (like
  the zypper/dnf paths already did), so a scan that couldn't run surfaces as INFO
  "CVE scan unavailable" instead of a green OK.

### Added

- **Release signing scaffold (minisign)** — `dsd update` can now verify that a
  release's `checksums.txt` was signed by the project key before trusting any hash
  in it, closing the self-updater single-origin gap (a compromised origin can
  serve a matching checksum but can't forge an Ed25519 signature). Verification is
  **in-binary** (stdlib + `x/crypto/blake2b`, no external tool) and **fails
  closed** once a key is embedded; `install.sh` adds a best-effort `minisign`
  check. The whole path ships **dormant** (like the Homebrew-tap job) until a
  maintainer generates a key and sets `MINISIGN_SECRET_KEY` — see
  `docs/RELEASE_SIGNING.md`. No behaviour change until then.

### Fixed

- **macOS: failing drives now surface, healthy drives stay quiet** — the `diskutil`
  SMART path had two faults: a `"Failing"` status was stuffed into an error field
  where the analysis layer *skips* it, so a dying Mac drive was silently hidden;
  and (after the SATA `SmartRead` guard) a healthy `"Verified"` drive was
  mis-labelled "SMART not read". Both darwin paths (`dsd health` + `dsd disk`) now
  share one verdict mapping: `Verified/Passed` → healthy, `Failing` → **CRIT**,
  `Not Supported`/unknown → "SMART not read" INFO.
- **SATA/SAS + `dsd hardware`: a drive whose SMART can't be read is no longer
  reported as failing** — `smartctl --json -a` emits JSON with **no `smart_status`**
  for drives behind RAID/HBA controllers, USB bridges, and virtual disks (common
  on cloud/VMware guests). The verdict then defaulted to "not passed" with no
  error, firing a false **CRIT** — `dsd health`: "drive may be failing"; `dsd
  hardware`: "may fail imminently, back up immediately" — on perfectly healthy
  drives. Both paths now track whether a verdict was actually read (`SmartRead`)
  and surface unread drives as **INFO** ("SMART health not read — behind a
  controller/bridge or virtual disk") instead of a confident CRIT. Brings SATA/SAS
  and `dsd hardware` in line with the NVMe path (BUG-048).
- **NVMe: a set `critical_warning` flag is no longer missed** — `nvme smart-log`
  prints `critical_warning` as hex (`%#x`, e.g. `0x4`), but the parser used
  `strconv.Atoi`, which can't read `0x…` and returned `0` — so a drive signalling
  spare-exhausted / reliability-degraded / read-only / backup-failed was reported
  **healthy** (`critical_warning` is *the* primary NVMe health flag). Now parsed
  base-0 (hex or decimal). Verified against the nvme-cli 2.13 format string.
- **NVMe/SMART: negative attribute values no longer read as a healthy drive** —
  the `nvme smart-log` and `smartctl -A` parsers assigned counts directly, so a
  garbled or hostile log printing e.g. `media_errors: -5` set a *negative* count
  — which slips under the `> 0` failure threshold in the analysis layer and reads
  as healthy (a false-OK). Both parsers now reject negative/garbled numbers.
  Found by the new `nvme`/`smartctl`/`rauc` fuzz harnesses (SSDLC Layer 2).
  NVMe key:value path of the `smartctl -A` parser assigned counts directly, so a
  garbled or hostile SMART log printing e.g. `Media and Data Integrity Errors: -5`
  set a *negative* `MediaErrors` count — which slips under the `> 0` failure
  threshold in the analysis layer and reads as healthy (a false-OK). The parser
  now rejects negative/garbled numbers (mirroring the SATA path's existing guard).
  Found by the new `smartctl`/`rauc` fuzz harnesses (SSDLC Layer 2).

### Security

- **Installer fails closed on unverifiable downloads** — `install.sh` previously
  *skipped* sha256 verification (silent warning, install continued) whenever
  `checksums.txt` couldn't be fetched, lacked an entry for the platform, or no
  hashing tool was present. An origin that simply withheld `checksums.txt` thus
  downgraded every install to unverified (threat model CLI **F-3**). The installer
  now **aborts** in those cases; the new `--no-verify` flag is the explicit, loud
  escape hatch for genuinely tool-less environments. A checksum *mismatch* still
  always aborts regardless of the flag. CI now guards the fail-closed path.

---

## [v0.8.7] — 2026-06-12

### Added

- **Checks reference (`docs/CHECKS.md`) + `dsd explain --markdown`** — a generated,
  browsable reference of all 36 checks (what each looks at, why it matters, how the
  verdict is decided, how to fix), so coverage is visible on GitHub without
  installing. A sync test keeps the doc from drifting from the topic registry;
  regenerate with `dsd explain --markdown > docs/CHECKS.md` (#197).

## [v0.8.6] — 2026-06-12

### Added

- **`dsd explain --search <keyword>`** — finds topics by content, not just name:
  `dsd explain --search memory` surfaces memory, swap, oom, docker, k8s, gpu, and
  sysctl. For "I'm seeing X, which check covers it?" when you don't know the topic
  name. Honors `--json` (#195).

## [v0.8.5] — 2026-06-12

### Added

- **`dsd explain` now covers 36 subsystems** — added oom, firewall, pve, bind,
  ceph, ipmi, bonding, and containerd, so the remaining commonly-flagged checks
  all have a "what it means / how it's judged / how to fix it" entry (#193).

## [v0.8.4] — 2026-06-12

### Added

- **`dsd explain --all`** — prints full detail for every topic in one pass; pipe
  it to a file for a complete checks reference (`dsd explain --all > checks.md`).
  Honors `--json`/`--plain`.
- **Tab-completion for `dsd explain`** — `dsd explain <TAB>` completes topic
  names (#191).

## [v0.8.3] — 2026-06-12

### Added

- **`dsd health --fix`** — after the verdict, prints a "Suggested fixes" block:
  the remediation commands for every flagged subsystem, grouped and deduped, as a
  copy-pasteable list. Completes the triage → understand → fix arc alongside
  `--explain`. Opt-in, so default output stays terse (#189).

## [v0.8.2] — 2026-06-12

The release that actually ships the SELinux path-guard security fix and the
prometheus output fix described in the v0.8.1 notes — both landed just after the
v0.8.1 tag, so v0.8.2 is the first built binary to contain them. Plus a CI
lint cleanup.

### Security

- **SELinux policy-type path hardening** — now shipped in a released binary. (Full
  detail under v0.8.1; in short: the filesystem path built from `SELINUXTYPE=` in
  `/etc/selinux/config` is charset-guarded before use. Root-owned config, so
  practical exploitability was low.)

### Changed

- **CI: golangci-lint gate is clean** — cleared 18 pre-existing issues so the
  stricter gate passes: removed dead, unreferenced helper funcs (and the
  single-func `fcntl_linux.go`); preallocated slices with known capacity; dropped
  ineffectual assignments; applied two staticcheck simplifications; and `nolint`'d
  two inherently-branchy parsers plus a gosec G703 on a host-local trusted crontab
  path (stat-only). Behaviour-preserving (#187).

### Docs

- `dsd examples` adds scenarios for understanding a finding (`dsd explain` /
  `--explain`), monitoring integration (`--nagios` / `--prometheus`), and watching
  an incident (`--watch`) (#184).

## [v0.8.1] — 2026-06-12

### Added

- **`dsd explain` now covers 28 subsystems** — added sysctl, entropy, fdlimits,
  thermal, kvm, lvm, raid, and nfs to the offline reference, so the common checks
  an operator gets flagged on all have a "what it means / how it's judged / how to
  fix it" entry (#182).

### Security

- **SELinux policy-type path hardening** — `dsd health`/security collection built
  a filesystem path from the `SELINUXTYPE=` value in `/etc/selinux/config` under a
  suppression that claimed allowlist validation the code did not actually enforce.
  The value is now charset-guarded before use. The config file is root-owned, so
  practical exploitability was low, but the guard is now enforced in code. As a
  side effect, distro-custom policy names (e.g. Debian's `default`) are handled
  correctly.

### Fixed

- Prometheus exposition output now uses `fmt.Fprintf` directly instead of
  `WriteString(fmt.Sprintf(...))` (no behavioural change; resolves two
  staticcheck warnings).

### Docs

- README documents the v0.7–v0.8 features: `dsd explain`, and the `dsd health`
  `--watch` / `--explain` / `--nagios` / `--prometheus` flags, with a
  monitoring-integration section (#181).

## [v0.8.0] — 2026-06-12

Monitoring integration and in-context explanations.

### Added

- **`dsd health --nagios`** — a single-line monitoring-plugin status on stdout
  (`DASHDIAG OK/WARNING/CRITICAL - …`) with the exit code already matching the
  Nagios spec (0/1/2). Drops dsd straight into Nagios/Icinga/check_mk/Sensu as a
  check command, no wrapper script. Each affected subsystem is named once at its
  worst level (#178).
- **`dsd health --prometheus`** — the verdict as Prometheus exposition metrics
  (`dsd_up`, `dsd_check_status{check="…"}`, `dsd_health_status`; severity 0/1/2)
  for node_exporter's textfile collector or scraping — chart and alert on host
  health in Grafana/Alertmanager. Output validated by `promtool check metrics`
  (#179).
- **`dsd health --explain`** — after the verdict, appends a "Why these matter"
  block explaining each flagged subsystem and how to fix it (from the `dsd explain`
  content). Opt-in, so default output stays terse (#177).

## [v0.7.0] — 2026-06-12

Two new capabilities — a live incident view and an in-tool reference.

### Added

- **`dsd explain <topic>`** — a plain-language reference for the health checks.
  `dsd explain swap` (or zfs, cve, drives, docker, k8s, …) prints what the check
  diagnoses, why it matters, how dsd decides severity (the real thresholds), and
  the commands to investigate and fix it; no argument lists the 20 topics, and
  aliases resolve (`ram`→memory, `zpool`→zfs, `kev`→cve). It is pure static
  documentation — it never touches the host — and `--json` is supported. Turns dsd
  from an alerter into a teacher: when health flags a subsystem, get the full
  picture in-tool (#174, #175).
- **`dsd health --watch` change detection** — each refresh now prints a "Changes
  since last refresh" block: 🆕 newly-broken, ✅ newly-resolved, and ↕ severity
  changes (WARN→CRIT), with "· no change" as a steady-state signal. Insights are
  matched across ticks by a value-normalized signature, so a fluctuating number
  (CPU 75%→82%) doesn't churn as resolved+new. The point of watch during an
  incident is the delta — now you see it (#173).

## [v0.6.15] — 2026-06-11

### Fixed

- **cve: apt no longer claims a CVSS verdict it can't measure.** apt publishes no
  per-package CVSS, so `dsd health --cve` inferred severity from the package name
  yet reported it as "critical advisory — CVSS >= 9.0" / "high-severity — CVSS >=
  7.0" — and a name guess (e.g. a routine `python3-*` or `libssl` update) could
  raise a hard CRIT. For apt, name-matched advisories now fold into a single
  honest WARN ("severity inferred from package name; apt exposes no CVSS", with a
  pointer to the distro security tracker) — no name-only CRIT, no fabricated CVSS
  claim. Package managers that expose real severity (dnf/zypper/…) are unchanged,
  and CISA KEV matches still escalate to CRIT (#171).

## [v0.6.14] — 2026-06-11

A batch of false-positive fixes — verdicts that fired on healthy hosts.

### Fixed

- **swap: no more false WARN on zram churn.** Swap-activity WARNed on *any*
  paging (`> 0` pages/s) and ignored zram. On zram-by-default distros
  (Fedora/Ubuntu/Pop!_OS/SteamOS) swapping is compressed-RAM churn, not disk
  thrash. The WARN floor is raised to 50 pages/s, and zram-backed paging below the
  heavy-thrash threshold is now INFO ("compressed RAM, not disk thrash"). Heavy
  paging (>100 pages/s) still CRITs; disk-backed swap keeps WARN/CRIT (#167).
- **drives: power-on-hours is age, not wear.** The NVMe (>35,000 h) and HDD
  (>43,800 h) power-on-hours checks WARNed about "consumer/HDD lifespan" — but
  hours run is not a failure signal, and the real endurance metrics
  (NVMe percentage-used/spare, SATA reallocated sectors, SMART self-assessment)
  are checked separately. A healthy long-lived enterprise drive no longer gets a
  false lifespan WARN; power-on-hours is now INFO context (#168).
- **zfs: no more perpetual CRIT on repaired vdev errors.** `zpool`'s cumulative
  read/write/checksum vdev counters include errors ZFS already repaired and
  persist until `zpool clear`, so one transient blip CRITed forever. Severity is
  now gated on actual pool health: an ONLINE pool with a clean last scrub is WARN
  ("repaired; investigate if recurring"), CRIT only when the pool is not ONLINE or
  the last scrub left unrepairable errors — real corruption is still caught (#169).

## [v0.6.13] — 2026-06-11

A follow-up to v0.6.12 closing the matching display drift.

### Fixed

- **network: `dsd net --deep` now agrees with `dsd health`.** v0.6.12 rate-normalized
  the since-boot TCP counters in the health verdict, but the standalone
  `dsd net --deep` table and its issue tally still classified those same counters
  by raw absolute value — so it could show ⚠️/❌ and count an "issue" for a lone
  historical SYN-retransmission/listen-overflow that `dsd health` correctly reports
  as INFO. Both now read a single shared classifier (`analysis.DeepTCPCounterLevel`),
  so the two views can't diverge (same single-source approach as the v0.6.11 disk
  fix). The counter table is relabeled "cumulative since boot." Verified live on an
  8-day-uptime host (149 SYN retransmissions → INFO, Network OK).

## [v0.6.12] — 2026-06-11

A bug-fix and hygiene release continuing the false-verdict cleanup.

### Fixed

- **network (false CRIT on long uptime)** — the since-boot TCP counters
  (SYN retransmissions, listen-queue overflows, retransmit failures) were read
  as raw totals, so a single old spike on a long-uptime host produced a current
  WARN/CRIT. They are now rate-normalized against uptime: a sustained rate
  escalates, while a small historical total — or one that can't be rated because
  uptime is unknown — is reported as INFO with the "not necessarily ongoing"
  boundary surfaced.

### Changed

- **internal: zero golangci-lint issues.** Fixed the `.golangci.yml` v2 schema
  (test-file exemptions had been silently inactive since the v2 upgrade),
  refactored `rpmvercmp` and `checkPackages` for clarity, and replaced a
  deprecated `parser.ParseDir` call. No behavioural change; CVE version-compare
  behaviour is pinned by tests and verified identical.

## [v0.6.11] — 2026-06-10

A correctness-and-coverage batch: a few targeted features plus continued
false-OK / phantom-verdict fixes across collectors.

### Added

- **arm64 awareness** — CPU core identification on arm64 and an arch-aware GRUB
  check (no x86-only assumptions) (#158).
- **Fleet Team-mode nudge** — multi-host `dsd fleet` runs surface a tasteful
  waitlist nudge for the forthcoming Team mode (#154).
- **Package update freshness** — `dsd packages` marks an "up to date" verdict as
  *unverified* when the package manager's update metadata is stale, instead of
  asserting health it can't confirm (#163).

### Fixed

- **health (non-systemd)** — DBus and journald checks are gated on systemd, so
  Alpine/OpenRC hosts no longer raise a phantom CRIT (#162).
- **disk capacity** — `dsd disk` capacity verdicts are aligned to `dsd health`
  from a single source, eliminating divergent thresholds (#161).
- **timeline** — dmesg events are classified by kernel log level rather than
  keyword matching, reducing mis-severity (#160).
- **drives (false-OK)** — NVMe drives are no longer reported "healthy" when SMART
  was never read (#159).
- **logs** — pstore panic records are recency-gated so a single old panic no
  longer produces a perpetual CRIT (#157).
- **health (memory/crash)** — sub-GB total memory no longer renders "0 GB"; a
  stale crash-loop is no longer presented as live (#156).
- **install** — the documented `--prefix` flag is honored, with wget and
  `--prefix` now covered in CI (#155).

## [v0.6.10] — 2026-06-09

### Fixed

- **Gated-collector false-OK sweep** — three more error states that were silently
  hidden now surface:
  - **Ceph**: a node configured for a cluster (`/etc/ceph/ceph.conf` present) whose
    mons are unreachable now reports CRIT instead of staying silent (#145).
  - **cloud-init**: an errored/degraded instance is now flagged — `cloud-init
    status` exits non-zero to report state and still prints the status JSON, which
    was previously discarded (#146).
  - **IPMI**: a failed BMC/sensor read on a server with IPMI hardware now WARNs
    instead of being swallowed by the not-available early return (#146).

## [v0.6.9] — 2026-06-09

A fleet-wide review closing a recurring **false-OK** bug class — a green/OK verdict
(or silence) shown when a check had not actually verified health.

### Fixed

- **Unified verdict visibility** across live `dsd health`, `--report`, and
  `--json`/`--yaml`: not-applicable collectors no longer appear as phantom "✅ OK"
  rows. Backed by a shared `runner.IsAvailable` contract + AST meta-test (#131, #132).
- **Disk/SMART**: a FAILING drive (smartctl exits non-zero on "DISK FAILING") is no
  longer silently skipped — the "back up immediately" CRIT now fires (#138).
- **Docker**: container OOM kills are no longer missed on hosts with >10 die/kill
  events in the window (#140).
- **PVE**: a never-backed-up VM is no longer hidden by a healthy node-wide backup
  age (#143).
- **Security drift**: added/removed SSH config drop-ins are now detected, not just
  content changes (#137).
- **TLS**: a cert that expired <24h ago is classified expired, not "expires in 0
  days" (#136).
- **CVE**: "scan unavailable" surfaces as INFO instead of a green CVE OK (#135).
- **Timeline**: journal parsing hardened — no false CRITs from a missing PRIORITY,
  no dropped non-UTF-8 MESSAGE events, rune-safe truncation (#134).
- **k8s**: most-recent warning events are shown (was oldest), and a malformed line
  no longer aborts event collection (#141).
- **BIND**: no phantom "named not answering" when `dig` isn't installed (#142).
- **LVM**: classic-snapshot origin no longer misread as the volume size (#139).
- **Collectors**: message truncation is rune-safe — no split UTF-8 in verdict lines
  (#144).

### Changed

- **`dsd fleet --json`** now returns a fleet-level rollup object
  (`{verdict, exit_code, total, counts, hosts}`) mirroring `dsd health --json`,
  instead of a bare array. Consumers using `jq '.[]'` should switch to `.hosts[]`
  (#133).

## [v0.2.0] — 2026-05-10

### Added

- **`--debug` flag** — enables structured debug logging to stderr for
  troubleshooting silent failures and slow checks. Output is independent
  of the configured output mode (`--json`, `--yaml`, `--plain`) so machine-
  readable stdout stays clean. Format: `[debug] HH:MM:SS.mmm  Component
  message  key=value`. Debug logging covers:
  - Per-collector start, finish, duration, and error from `internal/runner`
  - Network probe trace from `internal/collectors/network_quick.go`:
    gateway detection, each ICMP attempt (host, mode, error), TCP fallback
    attempts, final probe results
  See `internal/debug/` package for the API. Disabled by default — zero
  overhead when off.

- **F0 — inline drill-down on WARN/CRIT.** When a check fires WARN or CRIT,
  DashDiag now automatically gathers and displays the relevant attribution
  data inline:
  - **Memory**: top processes by RSS
  - **CPU**: top processes by CPU%
  - **Swap**: top processes by VmSwap (Linux)
  - **Disk**: largest directories on the affected mount
  - **IO**: top processes by I/O bytes/sec (Linux)
  - **Network**: TCP states by process, gateway ping latency/jitter
  - **Processes**: zombies with their parent process info
  - **Systemd**: last 20 lines of journalctl for failed units
  - **FDLimits**: top processes by FD usage as % of their limit
  - **Clock**: chronyc tracking output (Linux) or sntp output (macOS)
  - **Sysctl**: current value vs recommended for failing keys
  - **KernelSecurity**: AppArmor profiles in complain mode, SELinux denials
  
  Healthy systems are unaffected — drill-down code only runs on WARN/CRIT.
  Wall time on a healthy system stays at ~1.3s. Wall time when something is
  wrong adds ~0.5-1s for attribution work.
  
  Drill-down output appears in both terminal and `--json` formats.
  Use `--terse` to skip drill-down and see only the verdict.

- **`models.NetworkInfo.ICMPBlocked`** field (JSON: `icmp_blocked`,
  omitempty). Set to `true` when DashDiag had to fall back from ICMP
  probes to TCP probes for L3 reachability — typically when running
  as a non-root user on a system with restrictive
  `net.ipv4.ping_group_range`. Surfaces this fact for future privilege-
  aware UX messaging.

### Breaking changes

- **`--json` output**: check name `"MACPolicy"` renamed to `"KernelSecurity"`.
  Scripts that filter on `checks[].name == "MACPolicy"` must be updated.
  The underlying JSON fields inside the `raw` object are unchanged
  (`se_linux_present`, `se_linux_mode`, `se_linux_denials`, `app_armor_present`, `app_armor_mode`).

### Changed

- Renamed `MACPolicy` collector, model, and all internal references to `KernelSecurity`.
  The `MAC` prefix collided with macOS naming conventions and confused users on Mac
  (macOS does not implement Mandatory Access Control via SELinux/AppArmor).
- **Systemd and KernelSecurity now report INFO instead of OK when not applicable.**
  On systems without systemd (Alpine, OpenWrt, most Docker containers, macOS) the
  Systemd check now shows `INFO  systemd not present on this system` rather than
  `OK`. Same change for KernelSecurity when no kernel security module is enforcing.
  Previous behaviour would silently report OK and mislead users into thinking these
  subsystems were healthy when they weren't even running.
- **Errored collectors now surface as INFO insights** instead of being silently
  dropped. Previously, if a collector returned a non-nil error from `Collect()`,
  the analysis layer would silently skip it (`continue`) and the user would see
  *nothing* — indistinguishable from a passing check. Now any collector error
  produces an INFO insight: `<Check> check could not run — <error>`. Covers
  permission denials (`opening diskstats: permission denied`), context timeouts,
  missing system files, and any future collector failure mode.

### Fixed

- **Network check false-positive "gateway unreachable" for non-root Linux users.**
  The `go-ping` library required either `CAP_NET_RAW` or a permissive
  `net.ipv4.ping_group_range` (Ubuntu's default `1 0` blocks unprivileged
  ICMP). Both ICMP modes failed silently for typical non-root users,
  returning 100% packet loss — which heuristics interpreted as gateway
  CRIT. Discovered on real-hardware testing (2011 MacBook running Ubuntu
  24.04). Would have triggered for ~every `curl install.sh | sh` user
  on launch.
  
  Fix: added a TCP-connect fallback in `pingRTT`. When both privileged
  and unprivileged ICMP fail, DashDiag now tries TCP dial to ports 53
  and 80 — *both successful connection AND `connection refused` count
  as L3 reachability proof*, since the host responded to the packet.
  No `CAP_NET_RAW` required; works under every Linux distribution's
  default settings.

- **Gateway probe ambiguity for routers that ignore probes (e.g. Zyxel
  Keenetic).** Previously, any condition that produced `GatewayPingMs <
  0` triggered a CRIT "gateway unreachable" alert — even when the
  internet itself was clearly reachable. Some consumer routers drop
  ICMP/TCP probes on the LAN interface while still forwarding traffic
  normally. The analysis now distinguishes:
  - Both gateway *and* internet unreachable → CRIT "host appears offline"
  - Gateway silent but internet reachable → INFO "gateway not responding
    to probes — internet traffic is flowing"
  - Both reachable → normal latency thresholds apply

- **F0 drill-down didn't render in non-TTY contexts** — `internal/render/health.go`
  gated drill-down rendering on `mode == ModeHuman`, but `output.DetectMode`
  returns `ModePlain` whenever stdout is not a TTY (Docker without `-t`, CI/CD
  pipelines, shell pipes, redirected output). Extended the condition to
  `ModeHuman || ModePlain`. Lipgloss strips ANSI codes automatically in non-TTY
  contexts, so output stayed clean.

- **`SwapInfo.ZramUsedPct` field was always zero.** The field existed in
  the model since v0.1 but was never populated — a silent zero. Now reads
  `/sys/block/zramN/disksize` and `mm_stat` field 0 (`orig_data_size`)
  across all zram devices and calculates utilisation percentage.
  Graceful: if `mm_stat` is unavailable, the field stays zero.

- **SELinux insight orphaned by check-name mismatch.** SELinux insights
  used `Check: "SELinux"` but the renderer attached drill-down via prefix
  match against `"KernelSecurity"`. The drill-down was generated correctly
  but never displayed. Renamed the insight to `"KernelSecurity"` so prefix
  matching attaches the drill-down output.

---

## [v0.1.1] — 2026-05-08

### Fixed

- **macOS false positives**: devfs virtual mounts no longer show as full disks;
  clock sync now detected via `pgrep timed` (no sudo required on Ventura+);
  `somaxconn` threshold skipped on macOS (Linux-only concept);
  zombie detection column order fixed (`ps axo pid,ppid,stat,comm`);
  Memory/Swap insights show macOS-specific commands (`vm_stat`, `sysctl vm.swapusage`).
- **Colima/Lima VMs**: `/mnt/lima-*` disk mounts excluded; cloud-init systemd units
  (`cloud-final`, `cloud-config`, `cloud-init`, `cloud-init-local`) filtered from
  failed-unit list.
- **Clock in containers**: NTP check skipped when running inside a container
  (clock is inherited from the host).
- **FDLimits**: hot-process threshold lowered from 80% to 70% to reduce false negatives.
- **JSON output**: raw collector data included under `raw` key in each check object.
- **Network**: `probeConnectivity` extracted to fix `funlen` lint; DNS lookup has a
  dedicated 5 s sub-context timeout.
- **Heuristics**: `FDLimits` check name corrected (was `FileDescriptors`).

### Added

- Stress test suite (`scripts/stress/`) with self-calibrating CPU, swap, and IO tests;
  supports physical and SSH-safe test modes.

---

## [v0.1.0] — 2026-04-28

### Added

- Initial release.
- Collectors: CPU, Memory, Swap, Disk, IO, Network, Clock, FDLimits, Processes,
  Systemd, Sysctl, KernelSecurity (SELinux / AppArmor).
- Renderers: terminal health table (`dsd health`), JSON (`--json`), TUI (`--tui`).
- Analysis: threshold-based insights with per-check remediation hints.
- Platform detection: bare-metal, VM, container context awareness.
- CI: golangci-lint, gosec, govulncheck, dependabot, branch protection.
