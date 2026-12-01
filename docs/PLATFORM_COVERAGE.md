# Platform Coverage Matrix

Every platform DashDiag supports, and the depth at which each has been validated — so
you can see exactly how it maps to your own environment.

The depth tier on each row tells you precisely what was exercised: a full real-hardware
run (T1) covers everything including SMART, thermal and IPMI; a VM or container run (T2)
covers the complete software stack; a code-path validation (T3) confirms the
platform-specific logic. Everything claimed about DashDiag traces back to a row here.

## Depth tiers

| Tier | Meaning | What was exercised | What was NOT |
|------|---------|--------------------|--------------|
| **T1 — Real hardware** | Ran on physical hardware | Full collector set incl. SMART, thermal, GPU, firmware, battery | — |
| **T2 — VM / container** | Ran in a VM or LXC/OCI container | Full software stack: OS, kernel, network, security, package, CVE, container/virt detection | Hardware-layer collectors return virtual/absent data (SMART, IPMI, EDAC, real thermal) |
| **T3 — Code-path / spoofed** | Platform-specific code path fired via spoofed identity (e.g. `ID=steamos`, DMI override) | The platform-specific *logic* (detection + heuristics) | Representative hardware AND a genuine instance of that platform |

`dsd` version recorded per row so refreshes are tracked. Most current captures are
`v0.6.11` (`v0.6.11-1-g54769ef`); older captures predate that and are flagged.

## Table 1 — Distro coverage

Linux distributions (plus macOS) the tool has been run on, by package/init family.

| # | OS / distro | Family | dsd version | Environment | Tier | Evidence | Notes |
|---|-------------|--------|-------------|-------------|------|----------|-------|
| 1 | Ubuntu 24.04 | Debian/apt | v0.6.11 | PVE LXC (CT202) | T2 | `captures/ubuntu24-lxc-data/` | also ubuntu26, 2604 captures |
| 2 | Debian 12/13 | Debian/apt | mixed | PVE VM (101) + LXC | T2 | `captures/debian13-*` | CI smoke-tests debian:13 |
| 3 | Linux Mint 22 | Debian/apt | v0.5.x | bare/VM | T2 | `captures/mint22-data/` | full capture set + screenshots |
| 4 | Kali Rolling | Debian/apt | v0.6.11 | OrbStack (kali-dsd) | T2 | `captures/kali-data/` | captured 2026-06-10 |
| 5 | RHEL 10 / 10.1 | RHEL/rpm | mixed | bare metal + VM | T1/T2 | `captures/rhel*` | RHEL 10.1 validated on real hardware (T1); current captures are VM-based (T2) |
| 6 | AlmaLinux 9 / 10 | RHEL/rpm | v0.6.11 (9) | PVE LXC (CT213) | T2 | `captures/almalinux9-lxc-data/`, `almalinux10-data/` | |
| 7 | Rocky 10 | RHEL/rpm | v0.6.11 | PVE LXC (CT203) | T2 | `captures/rocky10-session13-data/` | CI smoke-tests rockylinux:9 |
| 8 | CentOS Stream 10 | RHEL/rpm | v0.5.x | VM | T2 | `captures/centos-stream10-data/` | |
| 9 | Fedora 44 | RHEL/rpm | v0.5.x | VM | T2 | `captures/fedora44-session13-data/` | refresh to v0.6.11 pending |
| 10 | openSUSE Leap 16 | SUSE/zypper | v0.6.11 | PVE LXC (CT204) | T2 | `captures/opensuse-leap16-session12-data/` | |
| 11 | openSUSE Tumbleweed | SUSE/zypper | v0.5.x; real-VMware re-run dev (`ebdd7dc`) | VM + **real VMware/vCD guest** (`.166`) | T2 | `captures/tumbleweed-data/` + local `tumbleweed-vmware-selinux-nonroot-20260629.tar.gz` | **Independently confirmed BUG-074 cross-distro (2026-06-28):** SELinux-enforcing Tumbleweed, non-root user `andrei` whose PATH lacks `/usr/sbin` (no `getenforce`) → OLD binary "kernel security module not enforced", #620 binary "SELinux enforcing". Non-root replay fixture kept local |
| 12 | SLES 16 | SUSE/zypper | v0.5.x | VM | T2 | `captures/sles16-final-data/` | incl. podman variant |
| 13 | Arch Linux | Arch/pacman | v0.6.11 | OrbStack (arch-dsd) | T2 | `captures/arch-data/` | captured 2026-06-10; covers Manjaro at family level |
| 14 | Gentoo | source/portage | dev (`604eb99`) | **real VMware/vCD guest** (UEFI) + pve01 VM 110 | T2 | `captures/gentoo-data/` (06-10) + local `gentoo-vmware-20260628.tar.gz` | **First Gentoo on real VMware (2026-06-28):** a systemd/UEFI `di-amd64-console` qcow2 → VMDK → hand-built OVA → vCD import, boots under OVMF (generic dracut initramfs carries every VMware controller). `dsd health` two-pass (root vs non-root) **clean** — no false-OK. Surfaced + fixed the Portage/`emerge` remediation-hint gap (BUG-073, #611). OrbStack `gentoo-dsd` (06-10 capture) retired; rig now **pve01 VM 110** (stopped) |
| 15 | NixOS 25.05 | independent | v0.5.x | PVE VM (212) | T2 | `captures/nixos-25-05-data/` | |
| 16 | Alpine | independent/musl/OpenRC | v0.6.11 | PVE LXC (CT210) | T2 | `captures/alpine-data/` | captured 2026-06-10; non-systemd |
| 17 | Amazon Linux 2023 | RHEL-family/dnf | v0.6.11 | real EC2 (t3.micro) | T2 | `captures/amazonlinux2023-data/` | captured 2026-06-10; AWS-native distro, cloud-aware NVMe handling verified; runs clean on both kernel-6.1 (LTS) and kernel-6.18 |
| 18 | macOS (arm64) | Darwin | v0.6.11 | real hardware (M-series) | **T1** | live run 2026-06-10 | reduced coverage (27 collectors vs 70+); no SMART/IPMI/ZFS |
| 19 | Ubuntu 24.04 | Debian/apt | dev (`c784f68`) | **real hardware (MacBookAir4,2, Intel i5-2557M Sandy Bridge)** | **T1** | live runs 2026-06-16, host `192.168.10.7` (root `ctr`) | first node with the **hardware-collector data paths explicitly captured and verified** (vs pve01, whose T1 covers PVE platform logic, not a verified hardware-collector run). Confirmed real: **SATA SMART attribute parsing** (APPLE SSD SM128C, health PASSED, 794 reallocated sectors + wear-leveling 077/017 — aged drive, real wear signal; exercised the 173 garbage-guard), coretemp thermal under load (60→94°C), battery *present* path (BAT0, 92%, Full — first non-absent battery run), ADP1 AC adapter, cpufreq governors, i915 iGPU all-zero-sensor case (closed TRIAGE §F / #c784f68). NOT covered: NVMe (SATA only), ECC/EDAC (consumer), IPMI/BMC. Note: SD-card reader (`sdb`) needs `smartctl -d scsi` (USB-bridge). Complementary to row 20 (battery here; rotational HDD there) |
| 20 | Debian (PVE host) | Debian/apt | dev (current `main`) | **real hardware (HP ProDesk 600 G2 SFF, Intel i7-6700 Skylake)** — pve01 `192.168.10.20` | **T1** | fresh build deployed + hardware-smoke 2026-06-16 (6 pass / 1 skip) | hardware-collector T1, **complementary to row 19**. Uniquely covers a **real rotational HDD** (WD 1.8TB, `ROTA=1` — only spinning disk in the matrix): confirmed on current code reading real HDD SMART (temp 51°C, 36563h power-on, attrs 9/194 present) and typing it correctly as HDD (SSD/HDD discrimination verified in `dsd disk`). Alongside a SATA SSD (LiteOn) — **first multi-drive real-hardware node**. Richer thermal: coretemp (5) + `pch_skylake` chipset + `hp` vendor sensor. 8-thread Skylake. Verdicts sound (`SMART: PASSED` driven by health bit). NOT covered: NVMe, ECC/EDAC (consumer SFF), IPMI/BMC, battery (desktop). Also the Proxmox **platform** T1 (see Table 2). Note: LiteOn SSD exposes no temp/power-on SMART attrs → those render 0 (accurate "not reported"; see TRIAGE §E.4 zero-vs-unreported, cosmetic) |
| 21 | Ubuntu 26.04 | Debian/apt | `v1.3.1-1-g1af37b7` | **real hardware (AMD Cezanne APU, 12-thread) — live USB**, host `192.168.10.36` | **T1** | live runs + dual capture 2026-06-17 (`captures/amd-ubuntu2604-20260617/`); **GPU re-run 2026-06-18** (`captures/amd-cezanne-gpu-20260618/`) | **First real AMD-silicon node.** Confirmed real: **k10temp thermal** (Tctl 45°C — first AMD thermal source in matrix), AMD **P-state** cpufreq governor (powersave, 412–4280 MHz), 12-thread load path, battery present path. **Surfaced + fixed the read-only image-fs disk false-CRIT** (iso9660 `/cdrom` at 100% → was CRIT, now OK; PR #382). **AMD GPU path COVERED (2026-06-18):** rebooted the live USB *without* `nomodeset` → amdgpu fully bound the Radeon Vega (Cezanne, `card1`, driver in use `amdgpu`). `dsd gpu` parsed real sysfs correctly — edge temp 30°C, VRAM 0.2/0.5 GB (47%, `[shared APU memory]`), power 2W, clock 400/1800 MHz, util 0%, **IsAPU=true** (GTT present → VRAM-pressure correctly suppressed); validated live + capture + offline `replay --gpu`. **Closes TRIAGE §F.** (The 2026-06-17 `nomodeset` boot had zero GPU telemetry — lesson: a `nomodeset` boot cannot test the GPU path.) NVMe SMART degrades clean w/o nvme-cli. NOT covered: NVMe SMART (no nvme-cli), persistent-disk state (live USB) |

| 22 | openSUSE Leap Micro 6.2 | SUSE/transactional-update (immutable) | dev (`ebdd7dc`) | **real VMware/vCD guest** | T2 | local `leapmicro-vmware-{20260628,postfix-20260629}.tar.gz` | **First immutable/transactional OS validated (2026-06-28).** Read-only btrfs snapshot root (`transactional-update`, `subvol=@/.snapshots/N/snapshot`). `dsd health` two-pass (root vs nobody) surfaced 3 findings, all fixed in **#620**: BUG-074 non-root SELinux false-OK (now reads `/sys/fs/selinux/enforce`), BUG-075 immutable read-only-root false-WARN, BUG-076 transactional package-install hints. Validated live; before/after capture pair kept local |
| 23 | Photon OS 5.0 | VMware/tdnf | `feat/photon-tdnf` (#558) | **real Photon 5.0** (VMware tenant `192.168.30.229`) | T2 | local | **VMware's own guest distro.** Added **tdnf CVE/security-update support (#558)** — closed a false-OK where the security/CVE scan silently no-op'd on `tdnf` (now folds to WARN; tdnf exposes no CVSS); + fixed two benign false-CRITs: per-connection `sshd@` instances and `systemd-sysupdate`. Open (backlog): Photon Tier-1 gaps (`.network` perms / `networkctl` state, iptables default-DROP correlation, boot-emergency/fsck, tdnf repo/rpmdb health) + a genuinely-failed cloud-config hidden by the ignore map |
| 24 | Oracle Linux 9.7 / 9.8 and 10.1 | RHEL/rpm | dev | **real VMware/vCD guest** (9.8, 10.1), KVM with UEK kernel (9.7), real **Oracle Cloud Ampere A1 arm64** (9.7) | T2 | local `oraclelinux9-vmware-vcd-full-20260629`, `oraclelinux10-vmware-vcd-full-20260629`, `oraclelinux9-uek-kvm-20260629`, `oci-a1-oraclelinux9-{20260706,20260716}` | Capture bundles recorded 2026-06-29 to 2026-07-16; per-run review notes not recorded in this matrix |
| 25 | Devuan 6 (excalibur) | Debian/apt, **sysvinit** | dev | real VMware/vCD guest | T2 | local `devuan6-sysvinit-vmware-20260629` | Only sysvinit host in the matrix. Capture 2026-06-29; review notes not recorded here |
| 26 | Artix Linux | Arch/pacman, **OpenRC** | dev | real VMware/vCD guest | T2 | local `artix-openrc-vmware-20260629` | OpenRC on a glibc/pacman base (complements musl Alpine). Capture 2026-06-29; review notes not recorded here |
| 27 | Void Linux | independent/xbps, **runit** | dev | KVM VM on pve01 | T2 | local `void-runit-20260630` | Only runit host in the matrix. Capture 2026-06-30; review notes not recorded here |
| 28 | Fedora CoreOS 44 | RHEL/rpm-ostree (immutable) | dev | real VMware/vCD guest | T2 | local `fcos44-vmware-20260629{,-sanitized}` | Second immutable OS after Leap Micro (row 22). Capture 2026-06-29; review notes not recorded here |
| 29 | CentOS Stream 8 | RHEL/rpm | dev | real VMware/vCD guest | T2 | local `vmware-20260626-centos8` | Capture 2026-06-26; review notes not recorded here |

Also captured but **not counted as supported**: CentOS Linux 7 (`vmware-20260626-centos7`, kernel 3.10, below the 4.18 minimum). Additional versions of rows above: Fedora 43 on AWS Graviton (`dsd-raw-fedora43-graviton`), Alpine 3.23 (`alpine323-openrc-20260701`).

**Family coverage:** apt/dpkg, rpm/dnf, rpm-ostree, tdnf, zypper, pacman, portage, xbps, transactional-update — all major Linux
package managers. Four init systems: systemd, OpenRC (Alpine, Artix), sysvinit (Devuan), runit (Void). Plus Darwin.

## Table 2 — Platform / environment awareness

Not distros — environments and runtimes whose *specifics* dsd detects and diagnoses.
This is the specialized intelligence, separate from the distro count.

| Platform | What dsd detects / diagnoses | Validation method | Tier | Evidence |
|----------|------------------------------|-------------------|------|----------|
| **Proxmox VE** | PVE host detection, PVE task errors, cluster/storage state | Real Proxmox host (`pve01`, PVE 9.1.1) | **T1**\* | `captures/pve-data/`, `proxmox-data/` |
| **VMware guest** | VMware guest detection (DMI), SCSI cmd-timeout <180s (vMotion read-only risk), e1000-vs-vmxnet3 NIC | DMI-spoofed VM, **not** real ESXi/vSphere | **T3** | `screenshots/vmware-guest-scsi-timeout.txt` |
| **SteamOS / Steam Deck** | `ID=steamos` gate, RAUC A/B update-slot health, Deck APU/GPU profile, shader-cache disk | Spoofed `ID=steamos` on PVE VM (`steamos-validate`), **not** real Deck HW | **T3** | `screenshots/steamdeck.txt` |
| **AWS EC2** | Cloud-env detection (real AWS DMI/IMDS), cloud-init, Graviton arm64 on real silicon | Real EC2: t3.micro (x86_64) + t4g.small (arm64/Graviton), Ubuntu 26.04, 2026-06-10 | T2 | `captures/aws-x86-data/`, `aws-graviton-data/` |
| **Azure** | Cloud-env detection (Azure DMI/metadata), azure-kernel flavor, Azure-default user posture (NOPASSWD sudo, non-expiring pw) flagged | Real Azure VM: Standard_B-series x86_64, Ubuntu 24.04, 2026-06-10 | T2 | `captures/azure-x86-data/` |
| **Scaleway Instances** | Cloud-guest detection (DMI vendor `Scaleway`), virtio NIC, KVM guest on AMD EPYC (Zen 1, Zen 3, Zen 5) and Arm Neoverse-N1 (arm64); CPU/hardware/GPU/health collectors run clean on VMs without GPU | Real Scaleway Instances, Ubuntu 24.04: DEV1-S (EPYC 7281, WAW 2), POP2-2C-8G (EPYC 7543, AMS 1), BASIC3-X2C-4G (EPYC 9555P, AMS 1), BASIC2-A2C-4G (Neoverse-N1 arm64, AMS 1), 2026-11-30 | T2 | local `captures/scw-{dev1s-epyc7281,pop2-epyc7543,basic3x-epyc9555p,basic2a-neoverse-n1}-ubuntu2404-sanitized.tar.gz` |
| **Scaleway Elastic Metal** | Bare-metal path on a rented dedicated server: DMI vendor/model (Dell PowerEdge R220), per-DIMM DDR3 enumeration, ECC/EDAC counters, coretemp thermals, mdadm RAID1 rebuild detected as `recovering` (10.8%), IPMI present but unreadable reported as not-checked rather than OK, SMART reported as unverified when `smartctl` is missing | Real Scaleway Elastic Metal EM-A116X-SSD (Xeon E3-1230 v3, 32 GB, 2x SSD md RAID1), Ubuntu 24.04, WAW 3, 2026-11-30 | T1 | local `captures/scw-em-a116x-dell-r220-e3-1230v3-ubuntu2404-sanitized.tar.gz` |
| **Scaleway Elastic Metal (dual-socket Intel)** | Two-socket bare metal: DMI vendor/model (Dell PowerEdge R730), 12 per-DIMM DDR4 entries across channels A/B, ECC/EDAC, 2 NUMA nodes (`NUMA OK`), per-package coretemp for both sockets, md RAID1 `recovering` state; exposes a core-count bug on 2 sockets (see BACKLOG) | Real Scaleway Elastic Metal EM-B112X-SSD (2x Xeon E5-2620 v3, 192 GB, 2x SSD md RAID1), Ubuntu 24.04, AMS 1, 2026-11-30 | T1 | local `captures/scw-em-b112x-dell-r730-2xe5-2620v3-ubuntu2404-sanitized.tar.gz` |
| **Scaleway Elastic Metal (AMD EPYC Zen 4, DDR5, NVMe)** | Modern server bare metal: DMI vendor/model (Dell PowerEdge C6615), AMD EPYC 8124P (16C/32T), 4x DDR5 @ 5600 MT/s per-DIMM, k10temp (Tctl/Tccd) plus NVMe sensor temperatures, 25 Gbps `bnxt_en` NIC, NVMe drives enumerated (SMART unverified without `smartctl`) | Real Scaleway Elastic Metal EM-I220E-NVMe (EPYC 8124P, 128 GB, 2x 960 GB NVMe), Ubuntu 24.04, WAW 2, 2026-11-30 | T1 | local `captures/scw-em-i220e-dell-c6615-epyc8124p-ubuntu2404-sanitized.tar.gz` |
| **Scaleway Elastic Metal (HP ProLiant, Sandy Bridge-EP)** | Older-generation bare metal: DMI vendor/model (HP ProLiant DL160 Gen8) and HP-style `PROC 1 DIMM n` slot names, 8x DDR3 @ 1600 MT/s, ECC/EDAC, coretemp, md RAID1 `recovering` state | Real Scaleway Elastic Metal EM-A410X-SSD (Xeon E5-1650, 64 GB, 2x SSD md RAID1), Ubuntu 24.04, WAW 2, 2026-11-30 | T1 | local `captures/scw-em-a410x-hp-dl160g8-e5-1650-ubuntu2404-sanitized.tar.gz` |
| **Scaleway Elastic Metal (NVMe, `smartctl` installed)** | Repeat of the EPYC 8124P server with `smartmontools` present: NVMe SMART read (overall-health PASSED) instead of unverified; md RAID1 `recovering` and failing `mdmonitor.service` reproduce | Real Scaleway Elastic Metal EM-I220E-NVMe (EPYC 8124P, 128 GB, 2x 960 GB NVMe), Ubuntu 24.04, WAW 2, 2026-12-01 | T1 | local `captures/scw-em-i220e-dell-c6615-epyc8124p-ubuntu2404-smart-sanitized.tar.gz` |
| **Scaleway Elastic Metal (SATA HDD, AMD Ryzen)** | Spinning-disk bare metal: rotational drives detected as HDD, SATA SMART (power-on hours, reallocated/pending sectors) read via `smartctl`, k10temp, md RAID1 `recovering`; one drive with 247 media errors shown as a WARN | Real Scaleway Elastic Metal EM-A215R-HDD (Ryzen PRO 3600, 16 GB, 2x 1 TB HDD md RAID1), Ubuntu 24.04, PAR 2, 2026-12-01 | T1 | local `captures/scw-em-a215r-hdd-ryzen-pro-3600-ubuntu2404-sanitized.tar.gz` |
| **Scaleway Elastic Metal (Debian 13)** | Debian 13 (trixie) bare-metal path: iptables (not nftables) firewall detection, iptables/AppArmor hardening checks, root SSH session flagged CRIT, cloud-init recoverable errors | Real Scaleway Elastic Metal EM-A116X-SSD (Xeon E3-1220, 32 GB, 2x SSD md RAID1), Debian 13, WAW 3, 2026-12-01 | T1 | local `captures/scw-em-a116x-dell-r220-e3-1230v3-debian13-sanitized.tar.gz` |
| **Scaleway Elastic Metal (Rocky Linux 9)** | RHEL-family bare-metal path: dnf/rpm, auditd without rules, rpcbind on 111/tcp, `kdump.service` failure surfaced under Systemd and Kdump, CPU frequency WARN at 1.2 GHz idle, md RAID1 `recovering`, `smartctl` read via smartmontools | Real Scaleway Elastic Metal EM-L101X-SATA (Xeon E5-1410 v2, 96 GB, 2x 6 TB HDD md RAID1), Rocky Linux 9.1, PAR 2, 2026-12-01 | T1 | local `captures/scw-em-l101x-xeon-e5-1410v2-rocky91-sanitized.tar.gz` |
| **Scaleway Elastic Metal (Proxmox VE 9)** | Proxmox VE 9.2 hypervisor host (Debian 13 base) on bare metal: `PVE` check runs and reports the missing subscription as WARN, HACluster WARN for installed-but-stopped Pacemaker/Corosync, AppArmor denial counts, nftables firewall detected with no rules | Real Scaleway Elastic Metal EM-I220E-NVMe (EPYC 8124P, 128 GB, 2x 960 GB NVMe md RAID1), Proxmox VE 9.2 (Debian 13), WAW 2, 2026-12-01 | T1 | local `captures/scw-em-i220e-dell-c6615-epyc8124p-proxmox9-sanitized.tar.gz` |
| **Scaleway Elastic Metal (Proxmox VE 9, with `smartmontools`, guests running)** | Same PVE 9.2 host re-run with `smartmontools` installed and one LXC container plus one KVM VM running; `dsd disk` reads NVMe SMART on the host | Real Scaleway Elastic Metal EM-I220E-NVMe (EPYC 8124P), Proxmox VE 9.2 (Debian 13), WAW 2, 2026-12-01 | T1 | local `captures/scw-em-i220e-dell-c6615-epyc8124p-proxmox9-smart-host-sanitized.tar.gz` |
| **Scaleway Elastic Metal (dsd inside a Proxmox LXC container)** | `systemd-detect-virt` = `lxc`; dsd runs unprivileged inside a Debian 13 container (2 cores, 1 GB). Hardware, CPU, thermal, GPU (none), network and health all complete with exit 0; dsd is read-only so the container sandbox does not block it | Debian 13 LXC (unprivileged) on the EM-I220E Proxmox VE 9.2 host above, 2026-12-01 | T1 | local `captures/scw-em-i220e-dell-c6615-epyc8124p-proxmox9-lxc-ct-sanitized.tar.gz` |
| **Scaleway Elastic Metal (dsd inside a Proxmox KVM VM)** | `systemd-detect-virt` = `kvm`, QEMU/i440FX identity, virtio NIC, 2 vCPUs without cpufreq (reported as normal on VMs), no GPU, EDAC not available (INFO), CloudInit and KVMGuest checks run | Debian 13 cloud image, 2 vCPU / 2 GB / 8 GB, QEMU guest on the EM-I220E Proxmox VE 9.2 host above, 2026-12-01 | T1 | local `captures/scw-em-i220e-dell-c6615-epyc8124p-proxmox9-kvm-vm-sanitized.tar.gz` |
| **Proxmox KVM VM under injected faults** | Verified detections: CPU steal 63% with the VM sharing 16 vCPUs among three busy 16-vCPU VMs plus a host stress run (`CRIT Steal`, 'hypervisor over-provisioned'); memory exhaustion with 512 MB swap (`CRIT` on Memory, OOM, Swap and Pressure); root filesystem filled to ~99% (`CRIT Disk`); system clock +12 min with timesyncd stopped (`CRIT Clock`); `KVMGuest` reports virtio-scsi, virtio-blk and emulated SATA disk buses, balloon driver, guest agent state | Real Scaleway Elastic Metal EM-I220E-NVMe (EPYC 8124P), Proxmox VE 9.2, WAW 2, 2026-12-01, guests on a NAT bridge | T1 | local `captures/scw-em-i220e-dell-c6615-epyc8124p-proxmox9-vm-steal-sanitized.tar.gz`, `...vm-mem-pressure-...`, `...vm-disk-full-...`, `...vm-clock-skew-...`, `...vm-disk-variants-...`, `...vm-io-load-...`, `...vm-balloon-...` |
| **Proxmox LXC containers under injected faults** | cgroup memory limit 512 MB with a 700 MB allocator (85 cgroup OOM kills; dsd flags `CRIT Pressure` but not the OOM kills), `cpulimit=1` with four busy processes (throttling not detected), rootfs filled (`CRIT Disk`), Docker in a nesting container (`WARN Docker`), a privileged container; `dsd` runs read-only inside unprivileged and privileged containers. Gaps recorded in BACKLOG | Real Scaleway Elastic Metal EM-I220E-NVMe (EPYC 8124P), Proxmox VE 9.2, WAW 2, 2026-12-01, guests on a NAT bridge | T1 | local `captures/scw-em-i220e-dell-c6615-epyc8124p-proxmox9-ct-mem-pressure-sanitized.tar.gz`, `...ct-cpu-throttle-...`, `...ct-disk-full-...`, `...ct-docker-...`, `...ct-privileged-...` |
| **Proxmox guests: other distros and machine types** | Alpine Linux 3.24 container (no systemd, musl; all `dsd` areas exit 0 and the OS is identified), Ubuntu 24.04 container, Rocky Linux 9 VM, Fedora 45 VM (btrfs, SELinux enforcing), openSUSE Leap 16.0 VM (xfs, SUSE family), Debian 13 VM on q35 with OVMF (UEFI); all `dsd` areas run and the distribution is identified in each | Real Scaleway Elastic Metal EM-I220E-NVMe (EPYC 8124P), Proxmox VE 9.2, WAW 2, 2026-12-01, guests on a NAT bridge | T1 | local `captures/scw-em-i220e-dell-c6615-epyc8124p-proxmox9-ct-alpine-sanitized.tar.gz`, `...ct-ubuntu-...`, `...vm-rocky-...`, `...vm-fedora-...`, `...vm-opensuse-...`, `...vm-q35-uefi-...` |
| **Proxmox host: oversubscribed, task errors, single-node cluster** | Host `dsd` while three 16-vCPU guests and a host stress run saturate 32 threads; failed VM start (`CRIT PVE` from task errors); after `pvecm create` the `HACluster` and `PVE` checks run on a real one-node cluster | Real Scaleway Elastic Metal EM-I220E-NVMe (EPYC 8124P), Proxmox VE 9.2, WAW 2, 2026-12-01, guests on a NAT bridge | T1 | local `captures/scw-em-i220e-dell-c6615-epyc8124p-proxmox9-host-oversubscribed-sanitized.tar.gz`, `...host-task-errors-...`, `...host-cluster-...` |
| **Guest network latency and loss (`tc netem` 150 ms, 8% loss)** | With `DSD_ALLOW_NETWORK=1`: gateway and internet latency `WARN` (150 ms), DNS 155 ms; in a VM and in a container. 8% packet loss and jitter are not reported | Real Scaleway Elastic Metal EM-I220E-NVMe (EPYC 8124P), Proxmox VE 9.2, WAW 2, 2026-12-01, guests on a NAT bridge | T1 | local `captures/scw-em-i220e-dell-c6615-epyc8124p-proxmox9-vm-netem-live-sanitized.tar.gz`, `...ct-netem-live-...` |
| **Proxmox VM with a throttled virtual disk (150 IOPS)** | `fio` 4k random writes at queue depth 32 against a disk limited by Proxmox `iops_wr`/`iops_rd`: `CRIT IO` at 213 ms await and 98% util, `WARN Pressure` | Real Scaleway Elastic Metal EM-I220E-NVMe (EPYC 8124P), Proxmox VE 9.2, WAW 2, 2026-12-01 | T1 | local `captures/scw-em-i220e-dell-c6615-epyc8124p-proxmox9-vm-io-throttled-sanitized.tar.gz` |
| **Host CPU frequency cap (`powersave`, max 1.5 GHz)** | `WARN CPUFreq` `powersave 1497/3003 MHz`, throttled 50%, on a real 32-thread host; this is a true reduction, unlike the idle-governor readings in earlier captures | Real Scaleway Elastic Metal EM-I220E-NVMe (EPYC 8124P), Proxmox VE 9.2, WAW 2, 2026-12-01 | T1 | local `captures/scw-em-i220e-dell-c6615-epyc8124p-proxmox9-host-freq-capped-sanitized.tar.gz` |
| **Guest file-descriptor and huge-page pressure** | A process at 252 of 256 open descriptors (`WARN FDLimits` names the process, 98%); 300 reserved huge pages in a 1 GB VM (`WARN Memory`) | Real Scaleway Elastic Metal EM-I220E-NVMe (EPYC 8124P), Proxmox VE 9.2, WAW 2, 2026-12-01 | T1 | local `captures/scw-em-i220e-dell-c6615-epyc8124p-proxmox9-vm-fd-hugepages-sanitized.tar.gz` |
| **Nested KVM (libvirt 11.3 and QEMU 10.0 inside a Proxmox VM)** | `/dev/kvm` available in the guest; the `KVM` check lists the nested domain (running, 64 MB) and the inactive default network (`WARN`) | Real Scaleway Elastic Metal EM-I220E-NVMe (EPYC 8124P), Proxmox VE 9.2, WAW 2, 2026-12-01 | T1 | local `captures/scw-em-i220e-dell-c6615-epyc8124p-proxmox9-vm-nested-kvm-sanitized.tar.gz` |
| **Degraded md RAID1 on a real NVMe pair** | One member failed and removed from the root array: `CRIT RAID` reports `md1` degraded with 1 of 2 members active (earlier captures only covered a resync) | Real Scaleway Elastic Metal EM-I220E-NVMe (EPYC 8124P), Proxmox VE 9.2, WAW 2, 2026-12-01 | T1 | local `captures/scw-em-i220e-dell-c6615-epyc8124p-proxmox9-host-raid-degraded-sanitized.tar.gz` |
| **Degraded ZFS mirror (file-backed)** | One vdev offlined: `CRIT ZFS` reports pool `tank` `DEGRADED` with the status message | Real Scaleway Elastic Metal EM-I220E-NVMe (EPYC 8124P), Proxmox VE 9.2, WAW 2, 2026-12-01 | T1 | local `captures/scw-em-i220e-dell-c6615-epyc8124p-proxmox9-host-zfs-degraded-sanitized.tar.gz` |
| **LVM thin pool at 100%** | 300 MB thin pool filled through a mounted 2 GB thin volume: `CRIT LVM` reports `data_pct` 100; `Disk` stays OK because the mounted filesystem is not full | Real Scaleway Elastic Metal EM-I220E-NVMe (EPYC 8124P), Proxmox VE 9.2, WAW 2, 2026-12-01 | T1 | local `captures/scw-em-i220e-dell-c6615-epyc8124p-proxmox9-host-lvm-thin-full-sanitized.tar.gz` |
| **Host root filesystem at 99%** | `CRIT Disk` at 99% on the PVE host; a `vzdump` of a small container still succeeded with 350 MB free, so no failed-backup task was produced | Real Scaleway Elastic Metal EM-I220E-NVMe (EPYC 8124P), Proxmox VE 9.2, WAW 2, 2026-12-01 | T1 | local `captures/scw-em-i220e-dell-c6615-epyc8124p-proxmox9-host-storage-full-sanitized.tar.gz` |
| **Cloud guests** | cloud-init status, cloud metadata (AWS/Azure/GCP DMI fingerprints) | VM captures w/ cloud markers | T2/T3 | `screenshots/cloud-vm-cloudinit-failed.txt` |
| **Containers** | Docker (events, quadlet), containerd, container-aware resource limits | Real containers on multiple hosts | T2 | mint/pve/sles docker captures |
| **KVM** | KVM host/guest detection | Real KVM on PVE | T2 | per-distro `kvm.json` |

\* Proxmox T1 is for the **PVE-specific logic** on a genuine PVE host. Caveat: single
host, not a multi-node cluster — cluster-quorum / corosync paths are not yet HW-validated.

## Roadmap — validated as demand pulls it

DashDiag already *detects* and reasons about the environments below; what's listed here
is the next depth of **real-hardware or real-platform** validation. We deliberately
validate these in the order customers actually ask for them — if your environment is on
this list, tell us and it moves to the front.

- **Real vSphere / ESXi** — the VMware-guest checks (SCSI timeout, NIC type, tools) run
  today via DMI detection; next step is validation on a live vSphere guest. *A VMware
  pilot is the natural trigger.*
- **Multi-node Proxmox cluster** — validated on a single PVE host today; cluster-quorum /
  corosync paths are the next layer, validated against a real multi-node cluster.
- **Server-grade hardware (ECC/EDAC, IPMI/BMC, NUMA)** — these collectors are built and
  fire on server-class hardware. The consumer-hardware subset (SATA SMART, coretemp
  thermal, battery/AC) is now T1-validated on x86 bare metal (Table 1 row 19); ECC/EDAC,
  IPMI/BMC, and many-core NUMA still need a real server-class box to validate.
- **ARM bare-metal** — arm64 is validated in software and on AWS Graviton (virtualized);
  bare-metal aarch64 (SMART/thermal/IPMI on real silicon) is the next step.
- **SteamOS on a physical Deck** — the SteamOS code path (RAUC slots, Deck profile) is
  validated; a run on real Deck hardware is the follow-up.

The principle throughout: we don't claim a depth we haven't reached, and we prioritize
reaching it by what real users need first. Everything claimed elsewhere in this file is
backed by an evidence row above.

## Coverage at a glance

- **24 Linux distributions** (Table 1: rows 1–17, 22–28; rows 19–21 and 29 are
  further runs of distributions already counted) spanning every major family —
  apt/dpkg, rpm/dnf, rpm-ostree, tdnf, zypper, pacman, portage, xbps — plus four init
  systems (systemd, OpenRC, sysvinit, runit) and macOS. Three **T1 real-hardware** rows: macOS arm64 (row 18), and two
  complementary x86 hardware-collector nodes — Ubuntu on a MacBookAir4,2 (row 19:
  battery-present path, aged SATA SSD) and Debian/PVE on an HP ProDesk (row 20: the
  matrix's only **rotational HDD** + multi-drive SMART, richer thermal sensors).
  Together they exercise SMART, thermal, and battery paths that container rows can't.
  (Both are also bare metal like pve01's PVE T1, but these rows are the hardware-collector runs.)
- **Platform awareness** (Table 2) — Proxmox VE, VMware-guest, SteamOS, AWS EC2
  (including Graviton/arm64), and Azure each have environment-specific detection and
  diagnostics, validated at the depth shown in the Tier column.
