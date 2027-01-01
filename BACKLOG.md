# Backlog

Demand-gated feature/collector work. **Hard rule: no new collectors before first paying
customer.** Items here are specced so they're ready to build *when a customer or contact
pulls for them* — not a build queue. When demand appears, build the specific check that
demand asked for, not the whole list.

Effort estimates use observed velocity: a well-scoped single collector/check, following
existing patterns, with a real test target, is roughly **0.5–1 day** including tests and a
real-hardware/real-platform capture. "High-value core" items are the ones that map to real
production incidents people would actually diagnose.

---

## Infrastructure / Ops

- [ ] **Contact addresses: tidy up (added 2026-11-26).** The dashdiag.sh site (`dashdiag-landing`) now uses `abeshkov@keyorix.com` as the only contact (the `hello@dashdiag.sh` mailbox does not exist). Later: set up a proper project mailbox, update the site footers/legal/privacy pages and the Formspree notification address, fix `maintainer`/`vendor` in `packaging/nfpm/nfpm.yaml` (still `hello@dashdiag.sh`), and move the security-report address in `SECURITY.md` (here and in `dashdiag-landing`, both now `abeshkov@keyorix.com` instead of the non-existent `security@dashdiag.sh`) to a proper mailbox.

- [ ] **NVIDIA-REAL-HW-1: verify the NVIDIA checks on real cards (added 2026-12-31).** The checks for a missing card, unreadable `nvidia-smi` output, a lowered power cap and full VRAM judged by its holder are proven only with fake cards (`scripts/fake-gpu-matrix.py`, a stub `nvidia-smi`). The one real run so far was a single Tesla P100 (v2.8.0, 2026-12-04), before these checks existed. Needs a machine with current data-centre cards, best with two or more, from any provider; run when one is available.
  - **Healthy host first:** no false finding on `dsd gpu` and `dsd health --gpu`, idle and under full load; numbers against `nvidia-smi`; `pci.bus_id` format against sysfs.
  - **Missing card:** one GPU of several made invisible to `nvidia-smi` while the driver stays bound, and one unbound from the driver; the finding names the right address. Note what `nvidia-smi` really prints and returns, and correct the stub where it differs.
  - **MIG** on and off, and **vGPU/SR-IOV** if the host offers it: no false "missing card".
  - **Power cap** lowered with `nvidia-smi -pl` and restored; **ECC** change pending; `throttling` in JSON agrees with the text.
  - **Full VRAM:** a real inference server (vLLM or similar), an unknown process, and a process inside a container: is the holder found, by which name, and are pids visible?
  - **Keep** a raw capture of each state (private), so that later changes can be replayed without the machine.

- [ ] **AMD-CONTAINER-HOLDER-PROOF-1: prove on a real AMD node that a container holder is listed by its host pid (added 2026-12-31).** The VRAM-holder check reads `/sys/class/kfd/kfd/proc/<pid>/vram_<gpu_id>` on the host. A real capture shows a process in a docker cgroup listed there by its host pid, and a full-VRAM run with an inference server reported its pid, but the capture does not record the cgroup of that server, so "holder in a container, dsd on the host" rests on a label, not on a recorded line. Not a bug: the code path does not depend on where the holder runs (dsd in a container always reports "holder unknown", by design).
  - **Steps (about two minutes, on any AMD data-centre node with docker):** start an inference server in a container; take its host pid (`docker top <container> -o pid,comm`); `cat /proc/<pid>/cgroup` must name a docker scope; run `dsd gpu` on the host, outside any container, and expect `held by <server> (pid <same pid>, ...)`.
  - **Keep** the cgroup line and the `dsd gpu` output as a private capture; add the cgroup line to the replayable bundle. Nothing from the capture goes into the public repository.
  - **Optional product question, not a bug:** dsd inside a container that shares the host pid namespace (`--pid=host`, `/sys` mounted) still says "holder unknown" although it could read the list. Decide whether that is worth a detection of the shared namespace.

- [ ] **Findings from v2.8.0 on a Scaleway RENDER-S / Tesla P100 (2026-12-04).** Fixed in PRs: `dsd gpu` did not print a pending ECC change it counted (#1285); no-driver verdict when the nvidia module is loaded plus per-family install hint (#1286); `dsd net` counted carrier flaps / TX drops without printing them (#1287). Still open, same "counted but not printed" class: (1) `dsd docker` says "2 warning finding(s)" but prints only the Compose v1+v2 one; the second (host resolv.conf is loopback, containers fall back to 8.8.8.8) shows only in `dsd health`. (2) `dsd disk` ends "no finding, but some state could not be verified — run as root" while running as root; the cause is `smartctl` not installed, so the hint should say install smartmontools. (3) `dsd disk` calls the virtual block volume `HDD`. (4) `dsd health` still has the `apt-get install nvidia-driver` text for Ubuntu (heuristics_hardware.go). Consider a test that fails when a subcommand's finding count exceeds the findings it prints. Test still to do on real hardware: SAS disks and IPMI (Scaleway Elastic Metal Beryllium has NVMe, SAS availability unverified), ECC and GPU on L4/L40S once PAR-2 has stock.
  - Status 2026-12-30 (reconcile): points (1) docker counted-vs-printed (#1293), (2) smartmontools hint, (3) virtual-volume HDD label and (4) Ubuntu driver hint (#1294) are fixed and MERGED. Still open: the generic counted-vs-printed guard test and the real-hardware runs (SAS, IPMI, L4/L40S).


---

## DESIGN NOTE: Cloud-PAYG-update-infra health — the four-question model

**This is a concept formalization, NOT a build authorization.** It writes down the shared
abstraction that the SUSE and RHEL specs below are both instances of, plus the per-distro
mapping table, so that whoever builds any one backend does it in a shape the others can
later share. It explicitly does NOT define an interface or authorize a framework — see
"What to formalize when" at the end. No code follows from this note alone.

### Why this exists

Research across Azure (and AWS/GCP) shows the update-infra brittleness is a CLASS, not a
per-distro quirk. Every commercial distro on a cloud uses the same PATTERN: it does not
update from public repos; it updates from a cloud-operated, IP-locked, entitlement-gated
private infrastructure, and drift in entitlement / config / network silently stops updates
— the box looks healthy while quietly missing security patches. The distros differ only in
WHICH file or command answers each question, not in the questions.

### The four questions (distro-independent)

Every cloud-PAYG host answers the same four. A health surface asks all four; the backend
fills in the distro-specific probe:

  Q1. ENTITLED?     Am I registered / entitled to an update source at all?
  Q2. REACHABLE?    Can I actually reach that source right now? (the IP-lock + proxy/UDR class)
  Q3. EXPIRING?     Is my entitlement going to lapse? (the predictive, silent-time-bomb class)
  Q4. CONSISTENT?   Am I misconfigured in a way that silently breaks updates or double-bills?

Q3 is the one with unique product value: it is host-visible, network-free, and PREDICTIVE
— a dated artifact on disk that will break updates on a known future day. The RHUI cert
(RHEL R2) is the cleanest instance and the strongest single build candidate in this surface.

### Per-distro mapping table (the formalization; also the capture-session grading grid)

Each captured box fills/confirms one column. "?" = unverified, resolve from a real capture.

| | SUSE (SLES PAYG) | RHEL (PAYG) | Oracle Linux (PAYG) | CentOS (OpenLogic) | Ubuntu (PAYG/Pro) |
|---|---|---|---|---|---|
| **Q1 Entitled** | `SUSEConnect --status-text` / cloudregister state | `subscription-manager status` + RHUI cert present | preconfigured Oracle public yum (no registration) | OpenLogic repos (no registration) | `pro status` attach state |
| **Q2 Reachable** | `zypper ref` (script-died / 422) | `yum/dnf check-update` (curl#56 / no-mirrors) | `yum check-update` | `yum check-update` | `apt update` |
| **Q3 Expiring** | subscription `expires_at` | **RHUI client cert enddate** (`/etc/pki/rhui/*.pem`, ~2yr) | (none — public yum, no client cert) | (none) | Pro contract expiry |
| **Q4 Consistent** | PAYG+SCC double-register conflict; stale `cloud-regionsrv-client` | PAYG+RHSM double-billing; `rh-cloud.repo` enabled; EUS/non-EUS releasever lock | `/etc/yum/vars/ociregion` must be EMPTY | `/etc/yum/vars/releasever` must NOT exist | (mild) |
| **Couldn't-measure** | no SUSEConnect/chost image → unknown | non-root cert unreadable → unknown | n/a if not OL PAYG | n/a if not CentOS | no `pro` → unknown |
| **Brittleness** | high (attestation-gated) | high (cert-expiry adds a time bomb) | low-med | low-med (EOL is the real issue) | low (public mirrors) |

Cross-cloud note: Q1/Q2 failure modes are documented IDENTICALLY on AWS and GCP (different
endpoints, same IP-lock + entitlement pattern). The abstraction is cloud-independent; only
the egress-range list in Q2 is cloud-specific.

### How this maps onto existing code (proven pattern, do NOT reinvent)

Two existing structures already implement "detect platform, dispatch per-backend, return a
common model" — the shape this surface wants, arrived at by accretion from real cases:

- `SUSEConnectCollector` (`Subscription` check) already dispatches Q1 across SUSE/RHEL/
  Ubuntu by binary presence, returning one `SUSEConnectInfo`. That IS the Q1 backend
  dispatch, already built and (for SUSE) tested.
- `AWSCollector` / `AzureCollector` (shipped v1.6.0/v1.7.0) already do cloud DMI-detection +
  gated wiring into health. That IS the "which cloud am I on" detection the Q2 egress-range
  check needs — reuse it, don't rebuild cloud detection.

So the eventual surface is NOT greenfield architecture: it's Q1 (exists) + three more
questions routed through the same dispatch idiom, reusing the same cloud-detection the
cloud-depth collectors already ship.

### What to formalize WHEN (the discipline line)

- **NOW (this note):** the four-question model + the mapping table. Pure concept + evidence.
  Zero code, zero risk. Makes every future backend build coherent and shareable.
- **NOT now:** a `CloudUpdateInfra` interface, backend registry, or dispatch framework.
  Building the abstraction before two real backends are validated would encode GUESSES
  about how RHEL/Oracle/CentOS fail into an interface shape, which every real capture would
  then fight. One backend is too few to factor from (you abstract its quirks); the right
  shape is DISCOVERED from ≥2 concrete validated cases — exactly as `SUSEConnectCollector`
  discovered its shape from SUSE-then-RHEL-then-Ubuntu, not by up-front design.
- **LATER (interface, only after the Azure capture session validates ≥2 backends):** factor
  the common Q1–Q4 shape out of the real SUSE + RHEL backends once both are proven. The
  capture session is what produces those concrete cases; the interface follows the evidence.

This mirrors the project's core lesson — real hardware surfaces bugs synthetic tests miss —
applied to design: real backends surface the right abstraction; designing it from research
surfaces a plausible-looking wrong one.

### Cross-refs
- SUSE backend detail: "SUSE / cloud-registration depth" (below).
- RHEL backend detail: "RHEL / RHUI depth" (below).
- Capture/validation: `dashdiag-private/planning/AZURE_SLES_CAPTURE_RUNBOOK.md` (the session
  that produces the ≥2 validated backends this note defers the interface to).

---

## SUSE / cloud-registration depth (`Subscription` collector hardening + new checks)

**Status: demand-gated — build when a real SUSE/PAYG box or a SUSE-running prospect
surfaces.** Checks 1 and 6 are partly buildable/validatable today; checks 2–5 are
SUSE-cloud-specific and have NO local test surface — they can only be built honestly
against a real Azure (or AWS/GCP) PAYG SLES instance that can actually enter a broken-
registration state. That makes the metered cloud VM the *only* validation path, not
speculative tooling — but it is still gated on a real pull (a capture that breaks, or a
prospect on SUSE).

**Demand signal (external, verified):** Azure's VM-support taxonomy carries a dedicated
"Kernel Upgrades, Package Management (Yum, Zypper, RPM, DPKG, APT)" escalation lane.
Digging into *why* SUSE specifically loads that lane: most Azure SLES images are **PAYG**,
which do NOT update from public repos — they register on first boot against an Azure-IP-
locked, attestation-gated, DNS-invisible private update infrastructure. Any drift in the
billing-attestation metadata, the `cloud-regionsrv-client` packages, or the network egress
path silently breaks `zypper`, and the box quietly stops receiving security updates. The
same failure class is documented identically for AWS and GCP PAYG SLES — so these checks
have cross-cloud value, not Azure-only. (Refs: MS Learn suse-public-cloud-connectivity-
registration-issues; SUSE "Public Cloud Update Infrastructure 101"; GCP/AWS SLES PAYG docs.)

### What already exists (do NOT rebuild)

`SUSEConnectCollector` (suseconnect_collector.go, check name `Subscription`) already does
check #1 across SUSE (`SUSEConnect`), RHEL/Oracle/Rocky/Alma (`subscription-manager`), and
Ubuntu Pro (`pro`). The SUSE false-OK bug — unregistered "Not Registered" misread as
registered — was already found live on openSUSE Leap 15.6 and is guarded by
`suseconnect_parse_test.go`. So #1 is a HARDENING target, not a greenfield build.

### The six checks (priority order = strength of demand evidence × host-visibility)

**1. Registration status — EXISTS, harden.** `SUSEConnect --status-text`/cloud-register
state → Registered / Not-registered / Invalid-credentials (422). Highest-value signal: a
not-registered or 422 box silently cannot receive security updates. Couldn't-measure rule
(already partly honored): SUSEConnect absent, or a chost image that omits it, must read as
*unknown*, NEVER as registered. Hardening work: surface the 422/attestation-failure state
as a distinct verdict (today it likely collapses to generic not-registered), and add the
expiry-window WARN.

**2. Repository reachability + staleness — NEW.** Can `zypper` actually refresh, and do
configured repos resolve? Real symptom is `zypper ref` throwing "Error retrieving metadata
… script died unexpectedly" / "Resource temporarily unavailable" — a network/attestation
failure masquerading as a transient error. dsd verdict "repos defined but unreachable"
turns a cryptic zypper stack trace into a diagnosis. Couldn't-measure: no zypper / not
SUSE → not-applicable (omit, per the normal rule — this is genuinely n/a, unlike #1's
unknown).

**3. Cloud-registration package currency — NEW, predictive.** Is `cloud-regionsrv-client`
+ the Azure plugin (`cloud-regionsrv-client-plugin-azure`, `regionServiceClientConfigAzure`)
present and not ancient? Stale versions are the root cause of the "instance became
incompatible with the update-infrastructure API" trap — registration looks fine today but
will break. Genuinely predictive: catches the failure before it bites.

**4. PAYG-vs-BYOS consistency — NEW.** Detect licensing mode and flag dangerous mixed
states. Registering a PAYG instance against SUSE Customer Center (instead of the cloud
update infra) creates conflicts that aren't easily solved; a box showing both PAYG billing
and SCC registration is a catchable misconfiguration.

**5. Update-path egress sanity — NEW, guest-visible slice of a network problem.** Is the
instance's egress IP in an Azure range, or is traffic forced through a proxy / on-prem
route / NAT that will black-hole the (DNS-invisible) update servers? dsd can't fix routing
but can say "your update path looks redirected" — the diagnosis that currently needs a
support ticket. Scope carefully: this is host-visible egress inference, NOT network-
control-plane territory (stay inside the network-free principle).

**6. Package-DB / lock health — ✅ SHIPPED (#457), cross-distro.** In the Packages
collector: an interrupted dpkg (apt, via `dpkg --audit`) or an unreadable/corrupt rpmdb
(dnf/yum/zypper — all rpm-based, via `rpm -q rpm` with a transient-lock retry) silently
blocks EVERY update; WARN + the update count is marked untrustworthy. Runs even when the
package query itself fails (a blocked DB is the cause), folding that into `query-failed`.
**Live-validated on Debian + AlmaLinux 9 + openSUSE Leap 16** (pve01 matrix) — which
caught 3 issues units missed: an rpm fresh-boot false-positive (fixed via retry), db-health
being dropped when the query errored (fixed), and that a stale `/run/zypp.pid` does NOT
block modern libzypp (so the zypper-lock check was dropped as a false alarm; zypper routes
through the rpmdb probe instead). The positive/corruption path is unit-tested, not induced
live (destructive).

### Validation environment per check

| Check | Validatable today? | Needs |
|---|---|---|
| 1 Registration status | partly (openSUSE Leap, unregistered path tested) | real PAYG SLES for the 422/registered-active states |
| 2 Repo reachability | no | PAYG SLES, ideally one with broken repos |
| 3 Cloud-pkg currency | no | PAYG SLES (old image to see the stale case) |
| 4 PAYG/BYOS consistency | no | PAYG SLES + a BYOS SLES for contrast |
| 5 Egress sanity | no | PAYG SLES behind a proxy/UDR to see the broken case |
| 6 Package-DB/lock health | YES | CentOS 7 EOL, Debian 12, AlmaLinux CT213 |

Dual-privilege run applies (registration/repo reads may need root). The metered Azure SLES
VM is a time-boxed capture session, not a standing box: deploy PAYG SLES + (for contrast)
openSUSE Leap and a BYOS SLES, capture both privilege levels, tear down. The capture is the
durable artifact (replayable per ADR-0003); the VM is disposable. SLES carries a per-hour
software charge on top of compute — capture, don't camp.

### Effort

Check 6 alone: ~0.5–1 day, buildable now. Checks 1-hardening + 2–5: ~2–3 days once a real
PAYG SLES capture exists, most of it being the capture session and per-state validation,
not code. Do NOT build 2–5 from this spec — build the one a real broken SUSE box or a
SUSE-running prospect actually pulls for.

---

## Post-unexpected-reboot forensics (`PostBoot` collector)

**Status: ✅ SHIPPED (#459).** `PostBootCollector` (`internal/collectors/postboot_linux.go`)
on the source-availability scaffold: reads boot -1 for unclean shutdown / OOM / kernel
panic, with the FOUND/ABSENT/UNMEASURABLE trichotomy surfaced loud (a missing prior boot is
the headline, never a silent OK). Gated on a readable cross-boot source (journal or wtmp),
wired into health, quiet when the prior boot was clean. **Live-validated** on Debian /
AlmaLinux / openSUSE / Alpine (pve01) — caught + fixed 3 issues (journalctl --grep
exit-on-no-match → tail-scan; wtmp falsely claiming OOM/panic-clean → disclosed unavailable;
unclean verdict confirmed both ways on real hosts). Deferred follow-ups (not gaps): IPMI/BMC
hardware-reset corroboration row, fs-journal-replay-at-this-boot row.

**Demand signal (external):** Azure's own VM-support taxonomy carries dedicated
escalation paths for *"VM restarted or stopped unexpectedly"* and *"My VM is not
booting"* — i.e. the cloud's own triage tree confirms operators hit this often
enough to warrant a named flow. That's evidence of real demand for a host-level
verdict, not a reason to build now. Build on a concrete pull.

### Problem it solves

After a host reboots unexpectedly and comes back up, the operator's question is
"what killed it, and was it the box or the platform?" Azure's flow can't see
inside the guest; `dsd` can. The win is a seconds-to-verdict post-mortem from the
host's own durable records — the cleanest fit for the "OBD for your server" pitch.

### What makes this distinct from existing collectors (NOT a duplicate)

- `OOMCollector` (oom_linux.go) reads OOM events from the **current** boot's last
  24h. PostBoot reads **boot -1** (`journalctl --boot=-1`). Reuse `parseOOMEvents`
  against the prior boot; do not re-implement it.
- `TimelineCollector` (timeline_linux.go) builds a current-boot incident timeline.
  PostBoot reuses the journal/dmesg event readers but scopes them to the prior
  boot and asks a different question: cause-of-stop, not chronology.
- Net new: the **cross-boot source-availability trichotomy** — the hard,
  load-bearing part, already drafted.

### The core design property (this is the whole point)

Post-reboot forensics INVERTS the standing "not-applicable collector → omit, never
phantom OK" rule (json.go, COMPATIBILITY.md §checks[]). Across a reboot boundary,
the most common outcome is that the evidence **physically no longer exists**
(volatile journald — the default on many cloud/minimal images). That absence is
the headline finding and must be LOUD. Three states stay distinguishable:

- **FOUND** — read boot -1; forensics returns findings or a clean "nothing
  notable" (a real healthy result).
- **ABSENT** — no prior boot on record (first boot). Real, not a failure; verdict
  must say "no prior boot on record", never imply a clean shutdown we didn't see.
- **UNMEASURABLE** — could not look (volatile journald / EACCES / non-systemd with
  no wtmp). Surfaces as INFO/WARN, **never OK, never omitted.**

This is the same honesty already shipped in `OOMCollector.StatusReason` ("kernel
log unreadable") and `TimelineInfo.SourcesUnavailable` — extended across the
reboot boundary, where it matters most.

### What it checks (boot -1)

| Check | Source | Couldn't-measure case |
|---|---|---|
| Last shutdown clean vs unclean | journal `shutdown.target` reached; wtmp gap | volatile journald → wtmp-only (coarse) |
| OOM kill in prior boot | `journalctl --boot=-1 -k` via `parseOOMEvents` | journal unreadable → UNMEASURABLE |
| Kernel panic / oops in prior boot | journal `--boot=-1` priority≤3, panic/oops regex | no persistent journal → can't see boot -1 |
| Thermal critical / throttle in prior boot | journal thermal events | same |
| Filesystem journal-replay at THIS boot | current dmesg "EXT4-fs … recovery"/xfs replay | (current-boot signal — always readable) |
| Hardware reset signature | IPMI SEL via existing ipmi_linux.go, if BMC present | no /dev/ipmi → "no BMC; can't confirm/deny" |

The fs-journal-replay row is deliberately a **current-boot** signal (the replay
happens at THIS mount), so it's available even when boot -1 isn't — a useful
corroborating "the last stop was hard" tell when the journal is volatile.

### Output

New subcommand surface `dsd health --since-boot` (or a `PostBoot` check folded
into `dsd health`, TBD by how it reads in practice). Verdict text states
provenance and stops at findings, never inferences: "host stopped because it ran
out of memory; the OOM killer reaped <proc> at <ts>" — NOT "your app has a memory
leak." The `--json` projection uses the frozen top-level shape (verdict/counts/
checks[]/insights[]); the UNMEASURABLE case emits a real INFO/WARN insight, so it
is never the omitted-collector path.

### Test targets (real hardware/platforms, per methodology)

- **CentOS 7 EOL box** (tenant `vcd-msk-3`) — default journald storage differs
  from modern systemd; good for exercising the volatile/persistent split.
- **khhv01** (AMD EPYC Proxmox) — real BMC/IPMI present, exercises the hardware-
  reset row and the "no BMC" couldn't-measure path by contrast with VMs.
- **Alpine CT210** (OpenRC) — the non-systemd / wtmp-only / fully-blind branches.
- A host with `Storage=volatile` journald — the headline UNMEASURABLE path; must
  render LOUD, not as empty-OK.

Dual-privilege run is mandatory here: root sees boot -1; non-root may legitimately
report `journal_unreadable`. Both together are the honest picture.

### Effort

~1–1.5 days once pulled: the source trichotomy is drafted and unit-testable
against fixtures; the readers are reuse; the new work is the boot -1 scoping, the
panel/insight wiring, and four real-target captures.

---

## Cloud-depth collectors (AWS / Azure / GCP)

Analog to the existing VMware guest depth (ballooning, vmxnet3/e1000, SCSI timeout).
Basic cloud *detection* already works and is validated (AWS + Azure captures, NVMe-timeout
insight). This is the *deep* per-cloud surface. **Status: AWS, Azure, and GCP guest-side
collectors all SHIPPED (cores + the guest-visible tail). What remains is genuinely NOT
guest-buildable — it lives in the cloud control plane and would need the provider API,
which dsd's architecture forbids (guest-side, network-free, no cloud creds).**

### AWS (Nitro/EC2) — ✅ high-value core SHIPPED (v1.6.0, #443)
`AWSCollector` (`internal/collectors/aws_linux.go`), gated on EC2 DMI, wired into health.
Validated live on Graviton arm64 (t4g) + x86 (t3) — see memory `aws-deep-checks-collector`.
1. ✅ ENA driver presence + version health
2. ✅ ENA bandwidth/PPS allowance exhaustion (`ethtool -S` allowance-drop counters)
3. ✅ EBS/NVMe silent-throttle (0xD0 vendor log-page)
4. ✅ IMDS reachability + v1-vs-v2 enforcement posture
5. ✅ Time-sync via Amazon Time Sync / chrony source
6. ✅ instance-store vs EBS distinguished in device detection
Bonus beyond the original spec: SSM agent install/run state, spot-rebalance recommendation.

### AWS — full coverage tail
- ✅ **Nitro Enclaves** presence + allocator service (#453, recognition)
- ✅ **ENA Express / SRD** active detection via `ethtool -S ena_srd_*` (#453, recognition)
- ❌ NOT guest-buildable (control-plane only — need the EC2 API, out of scope): placement-group
  signals, EBS volume-type / IOPS-vs-workload mismatch, provisioned-IOPS. cloud-init/cloud-config
  validation is already covered by `CloudInitCollector`. These are not gaps — building them
  guest-side would mean shipping a guess, not a check.

### Azure (Hyper-V) — ✅ core SHIPPED (v1.7.0 #444 + #450)
`AzureCollector` (`internal/collectors/azure_linux.go`), gated on Azure DMI, wired into
health. Validated live on x86 D2s_v3 + arm64 Ampere D2pls_v5 — see memory
`azure-deep-checks-collector`.
1. ✅ Accelerated Networking active vs silent fallback to synthetic netvsc
2. ✅ Mellanox VF (SR-IOV) driver health
3. ✅ Dynamic Memory (hv_balloon) detection + kernel-logged ceiling (#450). NOTE:
   ballooning *pressure* is deliberately not claimed — no reliable guest-side counter.
4. ✅ Managed-disk host-cache hazard — data disk with ReadWrite caching, via IMDS
   storageProfile (#450)
5. ✅ Temp/resource-disk detection + persistent-data-on-ephemeral WARN (#450)
6. ✅ Scheduled-events (maintenance/eviction) — fixed the CloudMeta precedence bug +
   all event types (#450)
7. ✅ WAAgent health (cloud-init covered by the shared `CloudInitCollector`)
   ✅ Time-sync via Hyper-V PTP

> ⚠️ The #450 IMDS-derived checks (4 host-cache, 6 scheduled-events) and the
> ballooning detection are unit-tested but **not yet live-validated** — they parse
> Azure IMDS JSON whose exact shape needs confirming on a real Azure VM (root +
> non-root, x86 + arm64) before they are fully trusted. See `azure-deep-checks-collector`.

### Azure — full coverage tail
- ✅ **NVMe `io_timeout` tuning** — INFO when the low 30s default is set on an NVMe VM (#454)
- (already covered, not duplicated) netvsc synthetic/VF transition = the v1.7.0 AN check;
  managed-disk host-cache = the #450 caching check.

### GCP (Google Compute Engine) — ✅ SHIPPED (#452)
`GCPCollector` (`internal/collectors/gcp_linux.go`), gated on the GCE DMI product name,
wired into health — the GCP analog of AWS/Azure, closing the last detection-only cloud.
1. ✅ NIC driver gVNIC (gve) vs virtio_net — recognition context
2. ✅ Google guest agent installed-but-not-running → WARN (SSH-key / OS-Login break)
3. ✅ Host-maintenance policy — WARN on TERMINATE for a non-preemptible VM; in-progress
   maintenance-event → WARN
4. ✅ OS Login enabled — recognition context
5. ✅ Time-sync on the metadata server — INFO if not
- ❌ NOT guest-buildable (control-plane only): per-disk performance tier / provisioned IOPS,
  placement policy. Same EC2-API-equivalent limitation.

### What's left
- **Shipped:** AWS (core 6/6 + bonuses + tail), Azure (core 6/6 + WAAgent + PTP + tail),
  GCP (full collector). All three clouds' guest-side surface is complete.
- **Genuinely remaining = nothing guest-buildable.** The leftover per-cloud items
  (placement groups, EBS/PD volume-type & provisioned IOPS, etc.) are control-plane state
  that needs the provider API — out of scope by design, not a gap.
- **Open follow-up (not new build) — LIVE VALIDATION debt.** Unit-tested but not yet
  confirmed on real VMs: the #450 Azure IMDS/ballooning checks, the GCP metadata-derived
  checks (#452), the AWS ENA-Express SRD counters (#453), and the Azure NVMe io_timeout
  units/threshold (#454). Validate on real VMs (root + non-root) before the verdicts are
  fully trusted — classic parser-vs-reality risk.

---

## SSDLC — build & CI hygiene (NOT collector work; not subject to the demand-gate)

Process/toolchain items that harden the build and release, not shippable checks. The
collector demand-gate above does NOT apply here — this is baseline hygiene, adopted because
it is cheap and always-on, not because a customer pulled for it. (Distinct from Principle 3,
which gates *feature/collector* builds on real demand.)

### govulncheck — dependency vuln scanning ✅ DONE (2026-07-04, #700/#701)

**Status:** fully wired — local pre-push hook step, CI `pull_request` gate, and the weekly
schedule all live and green. Both remaining sequencing steps below shipped in #700.

**2026-07-04 finding while wiring the PR gate:** `security.yml` was **manually disabled at the
GitHub Actions level since 2026-05-14** (`state: disabled_manually` via the API) — despite the
file itself being correct, it had not run once in ~2 months, on push-to-main or the weekly
schedule, silently voiding this whole section's "CI already runs govulncheck" claim. Re-enabled
via `gh api --method PUT .../workflows/security.yml/enable` (#701). Its first live run then
found two real reachable stdlib CVEs (GO-2026-5039 `net/textproto`, GO-2026-5037 `crypto/x509`),
both fixed in Go 1.26.4 but present in the 1.26.3 `go.mod`/`go.work` pinned — CI had been
building every PR against a vulnerable toolchain. Bumped both files to 1.26.4. Lesson: a
correctly-written CI workflow file proves nothing about whether the workflow is actually
running — check `gh api repos/.../actions/workflows/<file>` for `state` too.

**2026-07-04, follow-up — closed the *class* of bug, not just the instance:** bumping go.mod to
1.26.4 fixed the immediate CVEs but left the same trap armed — the next stdlib CVE fix in 1.26.5
would go unnoticed again until someone manually re-bumps go.mod. All three workflows'
`actions/setup-go` steps (`ci.yml` ×7, `release.yml`, `security.yml`) switched from
`go-version-file: 'go.mod'` (installs go.mod's literal patch) to a floating `go-version: '1.26'`
(always installs the latest 1.26.x patch). go.mod's `go` directive is a minimum-language-version
floor, not an exact pin, so a newer installed patch is always compatible — CI now auto-tracks
security fixes without a go.mod bump in the loop at all.

**Baseline run (local):**
- govulncheck v1.5.0, Go 1.26.4, DB @ vuln.go.dev updated 2026-06-26
- `govulncheck ./...` → *No vulnerabilities found*, exit 0
- Expected: small dep tree + source-mode call-graph reachability = low/zero noise. When it
  does fire it means a vuln on a path dsd actually reaches — not a bare CVE match.

**Sequencing — baseline-then-gate (deliberate, do NOT reorder):**
govulncheck exits non-zero on any *reachable* vuln. Gating before a clean baseline exists
risks blocking every merge over untriaged findings. Order:
  1. local manual run → confirm clean  ✅ (done)
  2. CI on push-to-main + weekly schedule  ✅ (shipped in `security.yml`, and confirmed actually
     enabled/running as of 2026-07-04 — see the finding above)
  3. add to pre-push hook (beside gosec/semgrep; `set -e` supplies the gating)  ✅ (#700)
  4. add a `pull_request` trigger to `security.yml` so PRs are gated pre-merge  ✅ (#700)
  5. mark the PR govulncheck check required in branch protection AFTER a few green PRs  ✅ (2026-07-04)

**2026-07-04 — went further than step 5 alone:** `main` had **no branch protection at all** —
zero required checks, no restriction on force-push or branch deletion. Set up full protection:
all 15 current CI checks required (the full suite, not just `security`), `strict: true`
(branch must be up to date before merge), force-push and deletion blocked, `enforce_admins:
true` (no bypass, including for the repo owner), no required PR-review count (solo-maintainer
self-merge preserved — matches the existing branch→PR→merge workflow, doesn't add a new gate
beyond "CI is green").

**Why local AND CI, not one:** reachability verdicts have a time dimension. A future run can
flag a vuln with zero change to `go.mod` — the dep didn't move, the DB gained an entry. The
pre-push hook gives fast local feedback; CI catches the DB-moved-between-push-and-merge case
the local run structurally cannot see. Already implemented as `security.yml`'s weekly cron —
the header comment there records exactly this rationale.

**Ops notes:**
- Binary installs under `$(go env GOPATH)/bin`; that dir is NOT on the interactive PATH here —
  the pre-push hook must resolve it via `$(go env GOPATH)/bin/govulncheck` (a bare
  `command -v govulncheck` guard would silently skip it, defeating the check).
- Build-time egress only (fetches the DB from vuln.go.dev at scan time). Does NOT touch the
  network-free *runtime* guarantee — it is the build box reaching out, not dsd. An air-gapped
  local-DB mode exists; defer until something demands it.

**Handoff:** the pre-push hook step + the `security.yml` `pull_request` trigger are tree
mutations → Claude Code, per the planning/code split. Hook step mirrors the existing
golangci-lint/semgrep skip idiom but resolves the binary by full GOPATH path. CI needs no new
action — reuse the existing `go install …@latest` + `go-version-file: go.mod` shape.

### Related SSDLC candidates

**Status as of v1.17.2 (2026-07-06): the whole list below is done or explicitly
deferred by choice.** No open, un-actioned SSDLC gap remains.

- **CodeQL + OpenSSF Scorecard** — ✅ shipped (`codeql.yml`, `scorecard.yml`), both
  confirmed actually running (not just present as files — `state: active` via
  the API) and re-verified clean post-SHA-pinning (below). Live Scorecard pull
  (2026-07-05): 5.5/10 — the low sub-scores are either structural for a
  solo-maintainer repo (`Code-Review`/`Contributors`/`Maintained` — nothing to
  fix without a second reviewer or more repo age) or already-addressed
  (`Signed-Releases` was stale at pull time, predating minisign activation;
  resolves itself on the next scored release).
- **GitHub Actions pinned to commit SHA** — ✅ DONE (PR #721, 2026-07-05). The
  note that used to live here said this was "a deliberate house style, don't
  fix it" — that was wrong the moment Scorecard's `Pinned-Dependencies` check
  was actually read (it scored 0). Every third-party Action across all 5
  workflow files now pins to a full SHA with the version kept as a trailing
  comment (`@<sha> # v7`); Dependabot's existing `github-actions` ecosystem
  config already understands and auto-bumps this format. Verified working on
  both PR-triggered *and* push-to-main-only workflows (`codeql.yml`/
  `scorecard.yml` never run on a PR, so their pinning could only be proven
  post-merge — confirmed clean).
- **Fuzz the SMART / os-release / /proc parsers** — ✅ DONE (2026-07-04,
  `FuzzParseOSRelease`), confirmed-clean regression coverage, not a live bug
  fix at the time. Superseded in scope by the continuous fuzzing rig below,
  which since found a real bug in a sibling parser.
- **Verifiable release artifacts for enterprise pre-pilot security review** —
  ✅ DONE, all three legs, all built on the existing `release.yml` (never
  adopted GoReleaser or cosign):
  - **Signing** (minisign, PR #717): `internal/selfupdate.MinisignPublicKey`
    embedded; `dsd update`/`install.sh` fail closed on an unsigned release.
  - **Provenance** (PR #706): `actions/attest-build-provenance`, SLSA-style,
    no key to protect.
  - **SBOM** (PR #721): one source-level `dist/dsd.spdx.json` via `syft
    dir:.` (CGO_ENABLED=0 means identical deps across all 4 platform
    binaries, so one SBOM covers the release, not four copies).
  - All three verified end-to-end on the **first real release to carry them**
    (v1.17.2, 2026-07-06) — not just "the workflow didn't error": downloaded
    the actual release artifacts and ran `sha256sum -c`, `minisign -Vm`, and
    `gh attestation verify` against them for real.
  - **One real bug shipping this**: `apt-get install minisign` doesn't exist
    on `ubuntu-22.04` even with `universe` enabled — the first `v1.17.2` tag
    attempt failed cleanly on the signing step (before anything published).
    Fixed by fetching minisign's own pinned+checksummed upstream binary
    instead of relying on OS package availability (PR #726).
- **Secret scanning (gitleaks) in pre-commit + CI** — ✅ DONE (2026-07-04,
  #703/#704). Pre-commit hook (`gitleaks protect --staged`) plus a CI
  `gitleaks` job (full commit history, `fetch-depth: 0`) on push/PR/weekly,
  now a required branch-protection check. `go install
  github.com/zricethezav/gitleaks/v8@latest` — note the module path trap:
  the GitHub org renamed to `gitleaks` but the Go module still lives under
  the original author's `zricethezav` namespace.
- **Native GitHub secret scanning + push protection** — ✅ DONE (2026-07-05,
  enabled via the repo settings API, no code change). Complements the
  gitleaks CI job: push protection blocks a recognized secret pattern
  *before* it lands, rather than catching it after.
- **Private vulnerability reporting** — ✅ DONE (2026-07-05) — gives
  researchers a structured private disclosure channel, complementing
  `SECURITY.md`'s existing contact-based process.
- **Dependency Graph + `dependency-review-action`** — ✅ DONE (PR #721,
  Dependency Graph enabled 2026-07-05). Blocks a PR that *introduces* a new
  vulnerable/license-flagged dependency at review time — distinct from
  govulncheck (already-merged code only) and Dependabot (schedule-based,
  doesn't gate a PR). `fail-on-severity: high`, matching this project's own
  CVSS-threshold philosophy elsewhere (`health --cve` WARNs at ≥7.0).
- **Dependabot security updates + malware alerts** — ✅ DONE (2026-07-05/06,
  enabled via repo settings, no code change). Fast-tracks a PR the moment a
  *known* CVE or malicious-package advisory is found, instead of waiting for
  the weekly scheduled version-bump PR.
- **CODEOWNERS** — ✅ DONE (PR #718, 2026-07-05). Routes review attention to
  the release-signing/replay-hermeticity/CI paths. Doesn't gate merges today
  (branch protection has no require-code-owner-review rule — deliberate, for
  solo-maintainer self-merge); documentation/signal now, ready to enforce
  the day a second reviewer exists.
- **Continuous fuzzing rig** — ✅ DONE (PRs #719/#720/#728/#729), live on
  pve01 CT 220. Rotates through every `FuzzXxx` target, **discovered
  dynamically per rotation** (`go test -list`) rather than a hardcoded list —
  built specifically because the existing `make test-fuzz`/`test-fuzz-linux`
  Makefile targets had silently drifted, never running 18 of the module's 44
  fuzz functions (fixed alongside, same PR). CPU-capped (`CPUQuota=100%`)
  after an uncapped rig measurably heated/loaded the shared homelab host.
  **Found a real bug within its first rotation**: `parseZFSCount` overflowed
  parsing a huge `K`-suffixed value, silently producing a negative ZFS vdev
  error count (int64 wraparound) that would slip past a `== 0` health check
  as a false "pool healthy" OK (BUG-097, PR #727) — a site the project's own
  manual false-OK audits had missed, because it already checked
  `strconv.ParseFloat`'s error explicitly and so wasn't caught by the
  discard-error-pattern sweep below. Two rig bugs found+fixed in the process
  of shipping this: the auto-crash-PR mechanism failed to push when based on
  a stale checkout (#728), and a `grep -q`-in-a-pipe SIGPIPE-under-`pipefail`
  bug made the per-target freshness check misreport every target as
  "doesn't exist" (#729, undetectable via manual reproduction — see that
  PR's description for the full root-cause story).
- **Float-parsing NaN/Inf/negative hardening sweep** — ✅ DONE (PRs #722/
  #723/#724/#727), triggered directly by building out the fuzzing rig above.
  `strconv.ParseFloat` treats `"NaN"`/`"Inf"`/`"+Inf"`/`"-Inf"` as
  *successful* parses, not errors — the same bug class as the earlier NVMe-
  temp/GPU-clock fixes (#372/#373). Found and fixed 33 call sites across 18
  files in `internal/collectors`, all now routed through one shared, fuzzed
  helper (`parseFloat`/`parseFiniteFloat`, `io.go`) instead of 29 independent
  copies of the same anti-pattern. Includes a corrected duration-parsing
  float→int overflow claim: PR #724 initially claimed this class of bug
  "saturates safely, not an active issue" based on a Docker verification
  that silently defaulted to arm64 instead of the deployed amd64 — on
  genuine amd64 (`docker --platform linux/amd64`), it does NOT saturate
  safely. The code fix was already correct either way (clamps before
  conversion); only the stated severity was wrong, corrected in PR #727.
- **SECURITY.md + network-free-as-a-stated-security-property** — still just
  an implicit design choice, not a written guarantee. Only remaining item in
  this list with zero action taken; low priority.

**Deliberately evaluated and declined, not oversights:**
- **DAST** — structurally not applicable; confirmed no `http.ListenAndServe`
  anywhere, dsd never runs as a network service.
- **Org-wide 2FA requirement** — the maintainer's own account already has
  2FA; the org-wide requirement itself is deferred until co-founders join
  (a conscious call, not a gap — nothing to enforce it against yet).
- **License allow/deny list on `dependency-review-action`** — offered as a
  quick follow-up (repo is MIT; a GPL-family deny-list would stop a future
  dependency from silently introducing copyleft), never explicitly
  requested. Cheap, still open if wanted.
- **GitHub Code Quality** (the CodeQL-powered maintainability/reliability
  scan product) — evaluated 2026-07-06. In public preview (free), goes GA
  and starts billing 2026-07-20. Declined: it's the same CodeQL engine
  already running here with additional query packs, and the marginal value
  over the existing `security-and-quality` CodeQL queries + the already-
  aggressive `golangci-lint` config (cyclomatic complexity, `staticcheck`,
  `dupl`, etc.) is unclear enough not to justify taking on a new billed
  feature for it.
- **CII Best Practices badge, signed commits, reproducible-build
  verification, `secret_scanning_non_provider_patterns`** — all evaluated,
  all judged genuinely low-value at the solo-maintainer/pre-revenue stage
  (paperwork, marginal value for a self-merging sole committer, overkill,
  or a materially higher false-positive rate, respectively) — not
  oversights, don't re-litigate without a new reason.

### install.sh — `refuse_symlinked_prefix()` TOCTOU (2026-09, adversarial shell/CI review)

PLAUSIBLE not CONFIRMED (not reproduced), narrowed 2026-09 — not eliminated, and not claimed
to be. `refuse_symlinked_prefix()`'s `-L` symlink check and the `mkdir`/`mv` that act on
`$PREFIX`/`$INSTALL_DIR` afterward were never atomic, and can't be made so in portable POSIX sh —
there's no atomic "open/create this path only if it isn't a symlink" primitive available here.
What changed: `install_binary()` now re-checks immediately before each privileged step instead of
once at the top, and — once `$INSTALL_DIR` is confirmed real — `cd`s into it ONCE and addresses
the binary by relative name from then on, so a symlink swap of the path after that point can't
redirect the `mv` the way re-deriving `"$INSTALL_DIR/$BINARY"` as a fresh string each time could.
The sudo fallback's `mkdir` and `mv` — previously three separate sudo calls including a `chmod` —
are now one `sudo sh -c 'cd ... && mv ...'` invocation, closing the same gap under root's
privilege; the `chmod` was dropped separately (2026-09) as a redundant privileged operation once
resolve-once `cd` already closed the window it used to help with (see below). The window that
remains: between the check and the `cd`. Still needs a local attacker, a non-default `--prefix`
whose parent directory is already attacker-writable, and precise timing; the default `/usr/local`
path stays unreachable to it.

**Severity is not uniform across the two branches this race can land in.** If the window is won
during the non-sudo attempt, the attacker redirects a write the *invoking user* could have made
anyway — no privilege gained. If it's won during the sudo fallback (the `sudo mkdir`/
`sudo sh -c 'cd ... && mv ...'` pair), the attacker gets a **root-privileged** `cd`+`mv` pointed at
a location of their choosing — a materially worse outcome (arbitrary-location write as root) than
the user-level case, even though the precondition (a non-default `--prefix` whose parent is
already attacker-writable) and the exploitation difficulty are otherwise identical. Not fixed
further here — same PLAUSIBLE/unconfirmed/low-priority status — just recorded so the two branches
aren't treated as equally severe if this is revisited.

Verified: a symlinked `--prefix` and a symlinked `$PREFIX/bin` are both still refused (exit 1,
nothing written through the symlink), and a normal install to a real, non-default prefix is
unaffected — all via a script-level test harness exercising `install_binary()` directly. Dropping
the sudo-path `chmod` was separately verified not to leave a non-executable binary: TMPFILE is
already `chmod +x`'d before `install_binary` runs, and a real cross-device `mv` (tested via a
tmpfs→overlayfs move under GNU coreutils, not just same-filesystem) preserves the exec bit through
its copy-fallback path. Low priority; revisit if install.sh's threat model changes (e.g. `--prefix`
becomes more commonly user-supplied).

---

## Candidate features (gated on a real request)

### `--export` / CMDB inventory feed (candidate — gated on a real request)

DashDiag already collects hardware inventory (disk model/serial/capacity, CPU,
DIMM layout, installed software) as a byproduct of diagnosis — on every run, on
every box — then discards it. An export flag could emit this already-collected
inventory in a format an external CMDB can ingest.

- **Additive integration, not a CMDB product.** Feeds the *technical-facts*
  columns only (model / serial / specs / installed software). Does NOT supply the
  administrative layer (owner, asset tag, warranty date, physical location,
  licence entitlements) — none of that is visible from the box.
- **Cheap.** Data is already collected — a serialisation/format question, not
  a new collector pass.
- **Gate:** no build until a real customer requests it and names the target CMDB
  (ServiceNow, Snipe-IT, NetBox, Lansweeper, …). Format varies per system; wrong
  guess = throwaway work. Origin: Yuri (ex-MS IT manager, built a homemade Access
  CMDB) — see ADR-0002 §"Adjacent candidate — CMDB inventory feed".

---

## Deferred to 3.0 (next major)

- [ ] **Remove `--suid` (hidden alias for `--deep`).** `cmd/security.go` registers
  `--suid` as a deprecated alias for `--deep` and marks it hidden via
  `MarkHidden` — it does not appear in `--help`. Per COMPATIBILITY.md, hidden
  flags carry no stability guarantee and are excluded from the 2.x promise, so
  removing it is not a breaking change under semver. Left in place for 2.x
  rather than removed now, since it's zero-cost to keep and 3.0 is the natural
  point to drop deprecated hidden surface in bulk rather than one flag at a time.

---

## Notes / cross-refs
- Hardware-validation gaps (server-grade ECC/IPMI/NUMA, ARM, x86 metal, SteamOS, vSphere)
  are tracked in `docs/PLATFORM_COVERAGE.md` under "Known validation gaps" — also demand-gated.
- Cross-platform fix-hint bug (systemd hints on non-systemd hosts) is BUG-053/054 in `BUGS.md`.
- Cyclomatic-complexity refactor candidates (lizard, CCN>15, 124 functions) are tracked in
  `docs/COMPLEXITY_CANDIDATES.md` — worst outlier is `buildHealthCollectors`
  (`cmd/health.go:667`, CCN 78). Worklist for opportunistic refactor, not a dedicated sweep.
- [ ] **To fix in dsd, prioritised, from the Scaleway hardware matrix (2026-11-30 to 2026-12-01; details in the findings items, now in the Closed section at the end of this file).** **Bugs:** (a) core count per socket instead of per machine on 2-socket hosts (R730: `6 cores / 24 threads`); (b) a non-zero `smartctl` exit (status bitmask) treated as a failed read when stdout parses (Ryzen HDD, 247 media errors); (c) inside an LXC container `dsd hardware` prints `16 cores / 2 threads`, `dsd cpu` reports host-wide usage, and host NVMe drives are shown as `not mounted (Windows/other OS)`. **Noisy verdicts (false CRIT/WARN on fresh hosts):** `IO CRIT` and `Systemd CRIT` (`mdmonitor`) during md resync; `Sessions` CRIT for the provider's root SSH login; `kdump` reported twice; idle-governor `Throttled` and `CPUFreq` alarms; `PVE` subscription WARN and standalone-node `HACluster` WARN. **Misleading output:** NVMe sensors listed under `CPU Thermals`; `Logs` collector 10 s timeout on every bare-metal host; a QEMU virtual disk typed `HDD`. **Status 2026-12-01, fixed in #1246-#1250:** `Logs` 10 s timeout (netpoller on `/dev/kmsg`); `dsd net` on IPv6-only hosts (IPv6 default route, IPv6 probe target, global IPv6 shown); multi-socket core count; `smartctl` non-zero exit in `Drives`; `IO` and `mdmonitor` CRIT during an md rebuild (now WARN); `Sessions` root SSH (now WARN); `kdump` reported twice; `PVE` subscription and stopped `HACluster` (now INFO); NVMe sensors in their own `Drive Thermals` group; QEMU disk no longer typed `HDD`; md/dm member shown as `in use by md0`; LXC core count and host NVMe label. **Still open:** `dsd cpu` reports host-wide usage inside LXC (needs a cgroup usage source); firewall/auditd WARN on stock cloud images (kept on purpose, hint wording only); `CPUFreq`/`Throttled` idle alarm (already load-gated; legacy `powersave` WARN is a real cap); `dsd net` summary count vs CRIT lines (not reproduced after the IPv6 fix, unverified on a real IPv6-only host). **Status 2026-12-02, also fixed in #1253-#1267:** k8s waiting/terminated reasons (`CrashLoopBackOff`, `OOMKilled`, `ImagePullBackOff`); cgroup OOM kills counted when `/dev/kmsg` is unreadable; benign `AF_VSOCK`, `irqbalance` EPERM and `scaleway-vmagent` journal noise; steal hint only at WARN and unknown DIMM speed; firewall read timeout (10 s, honest "timed out" reason) and empty ufw chains no longer "nftables active"; `dsd db` shows stopped PostgreSQL/Redis/MariaDB; `dsd cron` with the daemon stopped; `dsd cve` on Debian 13; MTU 576, unexpected SUID and world-writable file checks; `dsd diff` age label from the two snapshots; `Restart=always` crash loops (`activating (auto-restart)`); `dsd pve` summary counts critical concerns, shows snapshots and HA state; cgroup quota, throttling and OOM kills in `dsd cpu` inside a container; TCP retransmit rate, carrier flaps, TX drops, narrow ephemeral port range and low conntrack max in `dsd net`; `dsd migrate certify` lists RAM/vCPU/root-disk changes and `migrate baseline` explains how to fetch the owner-only file; NVIDIA driver/library mismatch no longer "no GPU detected"; a full thin pool explained next to a green `Disk`; failed logins counted from `sshd-session` (OpenSSH >= 9.8). **Also fixed 2026-12-02 (#1270-#1272):** pending ECC mode change flagged in `dsd gpu` (read-only `nvidia-smi` ECC query added to the allowlist and its parity contract); empty host firewall and stock auditd are INFO on cloud guests (Scaleway, Hetzner, DigitalOcean, Vultr, OVH detected from DMI next to AWS/Azure/GCP); "no backup" in `dsd pve` is WARN when no vzdump job is configured and CRIT only when a job exists. **Also fixed 2026-12-02 (#1275-#1280), found on pve01 (no cloud quota needed):** `dsd cve info` shows the OVAL hint for the host's OS family instead of always the SUSE one; `dsd cpu` in a container no longer rates the host-wide load average against the container's cores and shows the container's own CPU pressure; `dsd net` and `dsd health` flag an up interface with no address (it printed `Interfaces (0)` and healthy); SATA SMART temperature, power-on hours and power cycles are parsed, and a drive with a real ATA table is no longer called a virtual volume; two flaky tests de-flaked (timeline `--since` fixture, closed-port probe). Checked on a Rocky 9.9 VM on pve01: firewalld detected running and stopped, `dsd cve --all` and per-CVE results from dnf advisories; the `dsd net` summary counts findings while the CRIT lines are single probes (by design). **Still open, needs hardware, quota or a customer:** real GPU/IPMI/ECC/thermal runs and SMART on NVMe and SAS (SATA verified on pve01); live validation of the Azure/GCP/AWS checks; the same RHEL-family checks on Alma, Fedora and Rocky 10 and a final run on genuine RHEL (low priority, same code path); `dsd cpu` Usage inside LXC relies on lxcfs virtualising /proc/stat; `--export` stays gated on a customer request.
- [ ] **Verify `firewalld` detection and `dsd cve` / `--packages` on the RHEL family (Rocky, Alma, Fedora) with a working package path.** The 2026-12-01 Scaleway Instances round could not do it: the Instances were IPv6-only because the flexible-IP quota is exhausted, and the Rocky and Scaleway COPR mirrors do not resolve over IPv6, so `dnf install firewalld` failed and no advisory data was fetched. Needs a public IPv4 (raise the flexible-IP quota with Scaleway support) or a NAT/DNS64 path. Checks: (a) with firewalld running and a port opened, `dsd security` reports firewalld and the open port, not "Firewall: none detected"; (b) `dsd health --cve --network` and `--packages --network` return real results on Rocky 9/10, Alma and Fedora, and say clearly when the dnf metadata is stale. Depends on the flexible-IP quota ticket. **Update 2026-12-02:** done on a Rocky 9.9 VM on pve01 (a Proxmox guest has IPv4, so no quota ticket is needed): (a) firewalld running is reported with its zone and allowed services, stopped is reported as no active rules; (b) `dsd cve --all` and `dsd cve CVE-...` return real advisories from dnf (`--packages` is not a flag of `dsd security`). Left: the same on Alma, Fedora and Rocky 10 (low priority).

---

## Closed (moved here 2026-12-30)

- 2026-12-30 STALE: fuzz-VM redeploy after keyorix PR #1220. #1220 merged 2026-07-29 and both vCD fuzz VMs now run the current fuzz runner (verified by ssh unit and script inspection, 2026-12-30). Original item kept below.
- 2026-12-04 DONE: Scaleway hardware captures (2026-11-30) findings; fixed in PRs #1253-#1280 (all MERGED, checked 2026-12-30).
- 2026-12-04 DONE: the eleven Scaleway Elastic Metal / Proxmox / Instance capture finding items (R220, R730/C6615/DL160, 2026-12-01 four captures, PVE 9 bare metal, LXC+KVM, fault injection, per-area subcommands, full verification plan, final captures, eight Instances, heavy batch); fixed in PRs #1253-#1280 (all MERGED, checked 2026-12-30). Full text kept verbatim below.

- [ ] **Deploy fuzzing VM fix — update vCD VMs after keyorix PR #1220 merges (2026-07-29).** Script fix (`notify-on-crash.sh`) auto-arrives via `git reset --hard origin/main` on the next rotation cycle; three manual steps per VM: (1) add `GH_TOKEN=<pat>` to `/etc/keyorix-fuzz/config.env` (PAT scopes: Contents Read + Pull requests Read+Write); (2) `rm /opt/keyorix-fuzz/state/notified-*` (clears stale dedup markers written during the silent-failure period — crashes attempted but never reported); (3) `systemctl restart keyorix-fuzz.service` to load the new env var. Without this, crash PRs continue to fail silently.
- [x] **Findings from the Scaleway hardware captures (2026-11-30).** (1) `dsd hardware` prints `DIMM 0 — N GB RAM @ 0 MT/s` on cloud VMs (seen on all three captures: DEV1-S, BASIC3-X, BASIC2-A); show `unknown` (or omit the speed) when the speed is 0. (2) `dsd cpu` prints the hint `<- hypervisor over-provisioned?` on an OK steal line (1.0%); print the hint only at WARN or above. Check the steal WARN threshold too: 8.8% right after boot on a shared-vCPU DEV1-S (probably boot noise). (3) From the earlier NVIDIA L4 session: under a driver/library mismatch `dsd gpu` says "no GPU detected (virtual machine or no sysfs data)" with exit code 0, and with an ECC change pending it reports "GPU healthy", identical to a healthy node; both are gaps the cross-layer check should close. Captures are local: `captures/scw-*-sanitized.tar.gz`. **Closed 2026-12-04:** every actionable finding here is fixed (PRs #1253-#1280); what remains needs hardware, quota or a customer and is listed under "To fix in dsd, prioritised".
- [x] **Findings from the Scaleway Elastic Metal capture (EM-A116X, Dell R220, 2026-11-30).** (1) `Logs` collector timed out at 10 s on a fresh bare-metal host (journal scan too slow right after install) and surfaced as ERROR/not_checked; consider a larger budget or incremental read. (2) `mdmonitor.service` failed on the stock Scaleway image and escalated Systemd to CRIT while md1 was mid-rebuild; correlate with RAID `recovering` so the real story (rebuild in progress) leads. (3) `dsd disk` with `smartctl` missing stays INFO on a host with 2 physical SSDs; a one-line install hint is there, but the verdict could say SMART unverified more prominently. (4) IPMI: `ipmitool` present but `sdr` read failed is correctly not_checked; BMC not exposed on this chassis. **Closed 2026-12-04:** every actionable finding here is fixed (PRs #1253-#1280); what remains needs hardware, quota or a customer and is listed under "To fix in dsd, prioritised".
- [x] **Findings from the three further Elastic Metal captures (Dell R730 2-socket, Dell C6615 EPYC 8124P, HP DL160 Gen8; 2026-11-30).** (1) **Bug:** on the 2-socket R730 `dsd cpu` and `dsd hardware` print `6 cores / 24 threads` although lscpu shows 2 sockets x 6 cores x 2 threads (12 physical cores); the core count appears to be per socket, so multiply by sockets or use the unique (package, core) pairs. (2) The `Logs` collector times out at 10 s on all four Elastic Metal hosts (A116X, R730, C6615, DL160), so this is systematic on fresh bare metal, not a one-off; raise or scale the budget and make the timeout say what was skipped. (3) During an md resync, `IO` goes CRIT (14-17 ms await on the resyncing disk) and `mdmonitor.service` failed escalates `Systemd` to CRIT; the IO CRIT is self-inflicted by the rebuild, so downgrade IO and lead with the RAID `recovering` finding when a resync is running. (4) On the C6615 NVMe sensors (`Composite`, `Sensor 1/2`) are listed under the `CPU Thermals` heading with no device name; group them as NVMe (nvme0n1/nvme1n1) so they are not read as CPU temperatures. (5) `Throttled: 60.9%` shown as OK on an idle host with the schedutil governor (current 1252 MHz vs 3200 MHz max) reads as an alarm; clarify or drop the metric when load is low. (6) A second, unmounted NVMe is labelled `not mounted (Windows/other OS)`; on these servers it is a RAID member or spare, so the hint is misleading. (7) `smartctl` is missing on stock Scaleway Ubuntu, so SMART stays unverified on every disk; the INFO line is correct but easy to miss. **Closed 2026-12-04:** every actionable finding here is fixed (PRs #1253-#1280); what remains needs hardware, quota or a customer and is listed under "To fix in dsd, prioritised".
- [x] **Findings from the four 2026-12-01 Elastic Metal captures (EPYC NVMe with `smartctl`, Ryzen HDD, Debian 13, Rocky 9.1).** (1) **Bug (probable):** on the Ryzen HDD host `Drives` reports `smartctl failed` / SMART not read for `/dev/sdb` while `Disk` shows the same drive with 247 media errors; `smartctl` exits non-zero via its status bitmask when the drive has errors, and a non-zero exit must not be treated as a failed read when stdout parses. (2) `IO CRIT` (await 145 ms) during an md RAID1 resync on the HDD host, with `Pressure` WARN, is expected load but escalates to a top catch; consider suppressing latency CRIT while `/proc/mdstat` shows recovery. (3) `mdmonitor.service` failing on fresh Ubuntu md hosts again escalates `Systemd` to CRIT (see earlier item); same on both HDD and NVMe hosts. (4) On Debian 13 the `Sessions` check raises CRIT for the root SSH session that the provider's default access uses; consider WARN, since this is the only login on a fresh host. (5) On Rocky 9.1 `kdump.service` failure is reported twice (Systemd CRIT and Kdump WARN); one signal would be enough. (6) `CPUFreq` WARN at 1.2 GHz on an idle Rocky host is the same idle-governor false alarm as the earlier Throttled item. (7) `Network` checks were skipped (`DSD_OFFLINE` set by the capture script); fine for a replay bundle, but the INFO line should not read as a defect. **Closed 2026-12-04:** every actionable finding here is fixed (PRs #1253-#1280); what remains needs hardware, quota or a customer and is listed under "To fix in dsd, prioritised".
- [x] **Findings from the Proxmox VE 9 bare-metal capture (EM-I220E, 2026-12-01).** (1) `PVE` WARN for a missing subscription is accurate but fires on every fresh install; consider INFO, since the no-subscription repository is a supported setup. (2) `HACluster` WARN "Pacemaker/Corosync installed but not running" is noise on a standalone Proxmox node (the packages ship with it); skip when not clustered. (3) 16 AppArmor denials in the last hour on a freshly installed node are mostly Proxmox's own LXC/QEMU profiles; worth a look to see whether they should be grouped. (4) The same md RAID1 `mdmonitor.service` CRIT as on the Ubuntu hosts. **Closed 2026-12-04:** every actionable finding here is fixed (PRs #1253-#1280); what remains needs hardware, quota or a customer and is listed under "To fix in dsd, prioritised".
- [x] **Findings from dsd inside a Proxmox LXC container and KVM VM (EM-I220E, 2026-12-01).** Container: `dsd disk` lists the host's two NVMe drives as `not mounted (Windows/other OS)` (the container sees host block devices but no mounts, so the label is wrong); `dsd hardware` says `16 cores / 2 threads` while `dsd cpu` says `16 cores` (cgroup CPU limit is 2); `dsd cpu` usage (52%) is host-wide, not the container's; host NVMe and k10temp sensors are visible from the container. Consider detecting `lxc` via `systemd-detect-virt` and scoping or labelling these. VM: the QEMU virtual disk is typed `HDD` (virtio/SCSI reports `ROTA=1`), which is a guess for a virtual disk. **Closed 2026-12-04:** every actionable finding here is fixed (PRs #1253-#1280); what remains needs hardware, quota or a customer and is listed under "To fix in dsd, prioritised".
- [x] **Findings from the Proxmox fault-injection session (EM-I220E guests, 2026-12-01).** Detected correctly: VM CPU steal, VM memory/swap/OOM, filesystem full, clock skew, PVE task errors. **Gaps:** (1) container CPU throttling is invisible: with `cpu.max` at 1 core and four busy processes `dsd cpu` shows `16 cores`, host-wide load, and `Throttled 0.3%` is the thermal metric; read `cpu.max` and `cpu.stat` `nr_throttled` when inside a cgroup. (2) cgroup OOM kills in a container (`memory.events` `oom_kill 85` with `memory.max` 512M) are not reported by the `OOM` check, only by `Pressure`; read `memory.events` since `dmesg` is not readable in an unprivileged container. (3) `dsd net` without `--network` prints `OK Gateway ping 0.0 ms` and `Internet ping 0.0 ms`, which reads as measured; print `not measured (offline)` instead. (4) With network allowed, 8% packet loss under `netem` is not reported (latency WARN and jitter 0.0 only). (5) Under inode exhaustion (1 GB container, 65536 of 65536 inodes used) the capture produced no raw bundle (the output files could not be created); check that `dsd` degrades cleanly and reports the inode CRIT. (6) A privileged container reads the host kernel ring buffer, so `OOM CRIT` there reports another container's cgroup OOM kills. (7) `Systemd CRIT` on a fresh privileged Debian 13 container and `WARN Docker` in a nesting container were not investigated. (8) The `fio` run did not create I/O pressure on NVMe (about 340 MB/s, PSI io near 0), so I/O saturation in a guest is still untested. (9) The Ubuntu 24.04 cloud image never configured its network on this setup, so there is no Ubuntu VM capture (the container is covered; Fedora 45 and openSUSE Leap 16.0 VMs were captured instead). (10) On the Fedora 45 VM `dsd cpu` exits 1 although every printed line is OK; not investigated. (11) Second Proxmox round, all detected: throttled virtual disk (`IO CRIT`, 213 ms), `powersave` with a 1.5 GHz cap (`CPUFreq WARN`), per-process FD exhaustion (`FDLimits WARN`), huge pages (`Memory WARN`), nested libvirt (`KVM WARN`). Third round on the host, all detected: degraded md RAID1 (`CRIT RAID`), degraded ZFS mirror (`CRIT ZFS`), thin pool at 100% (`CRIT LVM`), root filesystem at 99% (`CRIT Disk`). Gap: with the thin pool at 100% the `Disk` check stays OK for the mounted thin volume (14% used from the filesystem's view), so only `LVM` raises the alarm; consider cross-referencing. Fourth round in a VM, detected: deleted-but-open file (`Disk` CRIT plus `FDLimits` `1 deleted`), failed unit (`Systemd` CRIT), zombies and hung processes (`Processes` CRIT). **Gaps:** (a) a service with `Restart=always` that exits immediately (20 restarts in 25 s, state `activating (auto-restart)`) is invisible; `ServiceRestart` only means processes running stale libraries after an update, so read `NRestarts` or flag units restarting repeatedly. (b) `Auth` reports `0 failed logins` although the sshd journal has 60 `invalid user` lines; on Debian 13 there is no `auth.log`, so read the journal. (c) After a kernel panic plus hard reset `PostBoot` stays INFO; flag a previous boot with no clean shutdown record. (d) Link flaps (8 carrier changes) and 49 TCP retransmitted segments under 10% loss are not reported in `Network` (OK, gateway 40 ms); `tx_drops 6` is also silent. Still untested: a failing `vzdump` (the small container fit in the remaining 350 MB) and entropy exhaustion (current kernels keep `entropy_avail` constant). **Closed 2026-12-04:** every actionable finding here is fixed (PRs #1253-#1280); what remains needs hardware, quota or a customer and is listed under "To fix in dsd, prioritised".
- [x] **Findings from running the per-area subcommands on Proxmox hosts and guests (EM-I220E, 2026-12-01).** Earlier rounds used `dsd health` and `dsd capture`; this round ran `pve`, `guest`, `kvm`, `logs`, `timeline`, `processes`, `security`, `docker`, `containerd`, `k8s`, `cron`, `tls`, `cis`, `cve`, `inventory` on the host, containers and VMs. Detected correctly: Docker crash loops, OOM kills and an unhealthy container (`dsd docker` CRIT, exit 137 labelled `OOM kill`), k3s crash-looping pod (`K8s CRIT` in `health`), a stale `/etc/fstab` UUID (`Fstab WARN`), 16 concurrent sessions (`Sessions WARN`), `dsd guest` on a container, a QEMU guest and bare metal. **Gaps:** (1) `dsd logs` fails with `collector Logs timed out after 10s` on the host and on two VMs even with a 20-43 MB journal and `--since 10m`; it worked on a Debian container and on a Docker VM with a 56 MB journal, so the timeout looks tied to something other than size. (2) `dsd logs` prints `OOM Kills: none` and `Crash loops: none` while its own Errors section lists 84 cgroup OOM kills from a crash-looping container; fill those sections from the same data. (3) `dsd k8s` lists a crash-looping pod and an OOMKilled pod as `Running` and shows the `ImagePullBackOff` pod without flagging it under `need attention`; print the real waiting or terminated reason (`CrashLoopBackOff`, `OOMKilled`). (4) `dsd security` reports `Failed Logins (last hour): 0` after 10 failed password logins on Rocky 9 (same `Auth` gap as on Debian 13: read the journal or `/var/log/secure`). (5) `dsd pve` marks every guest without a backup as `CRIT` (14 of 15 on a test node); consider WARN, or CRIT only when a backup job exists. (6) `dsd timeline` ranks one harmless `systemd-ssh-generator ... AF_VSOCK` line as six CRIT incidents on a Debian VM without vsock; treat as noise. (7) `dsd cis` exits 141 only when piped to `head` (SIGPIPE); not a defect. (8) In a container, `dsd timeline` and `dsd logs` cannot read the kernel log and say so, which is correct. Failed PVE tasks, reproduced with a VM start that needs more RAM than the host has (task status `start failed: QEMU exited with code 1`) and a `vzdump` of a container on a full filesystem (`job errors`, tar `No space left`): `dsd pve` prints `OK No task errors` for both, and `dsd health` reports only the backup (`PVE WARN 1 backup task(s) failed`), not the failed VM start. The task-error check seems to match only a status starting with `ERROR`; also match `start failed`, `job errors` and any status other than `OK`. Capture: `scw-em-i220e-dell-c6615-epyc8124p-proxmox9-subcommands-sanitized.tar.gz`. **Closed 2026-12-04:** every actionable finding here is fixed (PRs #1253-#1280); what remains needs hardware, quota or a customer and is listed under "To fix in dsd, prioritised".
- [x] **Findings from the full verification plan on Proxmox guests (EM-I220E, 2026-12-01; plan in `matrix/PLAN-full.md`).** Detected correctly: DB limits (`dsd db`: PostgreSQL 10/10 connections, Redis at 101% of `maxmemory` with `noeviction`), TLS (expired and 2-days-left certificates CRIT), NTP off (`Clock CRIT`), broken DNS and unreachable gateway (`dsd net --network`), failed unit (`Systemd CRIT`), `PermitRootLogin yes` and an unexpected listener, `Fstab`, `Sessions`, read-only filesystem (`Disk WARN ... READ-ONLY`), libvirt paused VM and inactive network (`dsd kvm`), unavailable NFS storage and lost quorum (`dsd pve` CRIT), `dsd fleet`, `compare`, `baseline`, `share`/`decode` round trip, JSON/YAML/Prometheus/Nagios output and exit codes (0/1/2), `replay` of all 40 sanitized bundles (exit 0, no panics), non-root runs (each limited check says `run as root`), `dsd mcp` initialize and `tools/list`. Overhead: `dsd health` takes 11 s, 8 s user CPU, 177 MB RSS on the 16-core host, unchanged under full CPU load. **Gaps:** (1) `dsd db` omits a stopped PostgreSQL, Redis or MariaDB (`No local database server detected` when all three are stopped); an installed but stopped server should be a finding. (2) `dsd cron` with the `cron` daemon stopped and jobs in `/etc/cron.d` prints `INFO no cron daemon - 9 systemd timer(s)`; jobs that never run are not flagged. `Failures (24h)` stays `none` for a job that exits 1 every minute (Debian cron does not log exit status). (3) `dsd cve` on Debian 13 reports `debsecan could not run` even with `--network`, while `debsecan` itself works from the shell. (4) `KernelRetention OK` with four kernel images installed. (5) `dsd logs`: `Segfaults: none` after three real python3 segfaults in the kernel log, `OOM Kills: none` beside 84 cgroup OOM errors, and the `collector Logs timed out after 10s` failure recurs on three of five Debian/Rocky machines. (6) `dsd health` Firewall check ends in `could not read iptables/nftables rules ... WaitDelay expired` on a VM with ufw disabled and on Rocky with firewalld; the read timeout is too short. (7) Not detected: MTU 576 (`dsd net`), 60 sockets pinned in a 23-port ephemeral range, conntrack limit 256 (fill not verified), an extra SUID binary and a world-writable file in `/etc` (`dsd security` and `dsd cis` do not look). (8) `dsd diff` accepts a non-capture tarball and prints `No changes detected` instead of an error; on real bundles it labels a 44-minute gap `Changes since last run (1 min ago)`. (9) `dsd baseline diff` lists `uptime_seconds` as kernel parameter drift. (10) `dsd pve`: a failed `vzdump` and a failed VM start are not counted (see above); snapshots and HA state are not shown; the summary reads `WARN 16 concern(s)` while lines are CRIT (unavailable storage, no quorum). (11) `dsd migrate certify` caught `Kdump OK -> WARN` but says nothing about RAM 2048 -> 1536 MB or a disk grown by 2 GB; `dsd migrate baseline` writes a root-only file under `/tmp`, which breaks a plain `scp` pull. (12) Debian 13 `/tmp` is tmpfs, so a copied `dsd` is gone after a guest restart. **Not tested:** SELinux denial (no AVC produced), the openSUSE guest in the firewalld/security round (the script produced no output), a NIC-model change (the guest lost its network, so no destination baseline), and everything listed as needing other hardware (GPU, IPMI, real SMART/ECC/thermal, aws/azure/gcp/oci, SteamOS, entropy). Capture: `scw-em-i220e-dell-c6615-epyc8124p-proxmox9-subcommands2-sanitized.tar.gz`. **Closed 2026-12-04:** every actionable finding here is fixed (PRs #1253-#1280); what remains needs hardware, quota or a customer and is listed under "To fix in dsd, prioritised".
- [x] **Final full captures of the Proxmox VE 9 stand (EM-I220E, 2026-12-01), taken at the end of the session with every fault left as it was.** Eleven sanitized raw bundles (host, five containers, five VMs; the q35/UEFI Ubuntu VM 202 never got a network, so it is missing) are in `captures/` as `scw-em-i220e-dell-c6615-epyc8124p-proxmox9-final-*-sanitized.tar.gz`, plus a host system dump (dmidecode, lspci, SMART, IPMI, PVE configs) kept in the unsanitized private archive `matrix/pve2-final/`. Use them as replay fixtures: host (ZFS DEGRADED, thin pool full, md RAID resynced), a Docker VM with crash-looping and OOM containers, a k3s VM, Rocky 9 / Fedora 45 / openSUSE 16 guests, Debian, Alpine, Ubuntu and privileged containers. **Closed 2026-12-04:** every actionable finding here is fixed (PRs #1253-#1280); what remains needs hardware, quota or a customer and is listed under "To fix in dsd, prioritised".
- [x] **Findings from eight Scaleway Instances (2026-12-01; IPv6-only, `dsd health` + per-area subcommands).** Types and images: STARDUST1-S Ubuntu 26.04 (EPYC 7282), DEV1-S Debian 12, Ubuntu 24.04, Fedora 44, AlmaLinux 9.9, Rocky 10.3 (EPYC 7281), POP2-2C-8G Ubuntu 22.04 on SBS 15K (EPYC 7543), BASIC3-X2C-4G Debian 13 in MIL 1 (EPYC 9555P, Zen 5). All eight ran clean and sanitized bundles with 0 leaks are in `captures/` (`scw-instance-*`). (1) **Bug (reproducible):** `dsd logs` hit its 10 s timeout on all eight fresh Instances and `dsd timeline` on five, same as on fresh bare metal, so the journal scan is too slow right after first boot on every platform. (2) On the three SELinux hosts (Fedora, Alma, Rocky) enforcing mode is reported with "No denials in the last hour", but no denial was ever produced, so the denial path is still untested. (3) Debian 12 and Ubuntu 26.04 report "no active firewall rules" as WARN; on a cloud image with no firewall this fires on every fresh Instance, consider INFO when a provider security group sits in front. (4) Rocky and Alma report "auditd: running, no rules configured" as WARN; same candidate for INFO on a stock image. (5) `irqbalance ... Operation not permitted` and the Scaleway `scaleway-vmagent.service` unit warning show up as journal WARN lines on every Instance; they are noise from the image, not a host fault. ARM64 was captured in the earlier round (BASIC2-A, Neoverse-N1, `scw-basic2a-neoverse-n1-*`); COPARM1 is Paris only and was out of stock, so no second arm64 type was tested. The Zen 5 type exists only in PAR/MIL/AMS. **Closed 2026-12-04:** every actionable finding here is fixed (PRs #1253-#1280); what remains needs hardware, quota or a customer and is listed under "To fix in dsd, prioritised".
- [x] **Heavy batch on three Scaleway Instances (DEV1-S Rocky 10, Debian 12, Ubuntu 24.04; 2026-12-01).** (1) **Bug, root cause found:** `dsd logs` (and the `Logs` collector inside `dsd health`) blocks reading `/dev/kmsg`. Observed on Debian 12 with a 8 MB journal: `journalctl -k` takes 0.02 s, yet `dsd logs` sat idle (0.6 % CPU, `futex_wait`, `/dev/kmsg` open, no child process) until the 10 s deadline. Effects: every `dsd health` run takes about 10.7 s instead of the advertised ~5 s, `Logs` is always reported as "not checked", and OOM kills and segfaults are never detected. I injected a real python3 segfault and `dsd logs` still timed out. Cause (confirmed with a failing regression test): `os.OpenFile(..., O_NONBLOCK)` registers the pollable device with Go's netpoller, so `f.Read` parks until a new kernel message arrives instead of returning EAGAIN; fixed in the follow-up PR by reading with raw `syscall.Open`/`syscall.Read`. Closes the earlier "OOM Kills: none despite evidence" item. (2) **Bug:** on an IPv6-only Instance `dsd net` prints `Interfaces (0)`, and `dsd net --network` reports gateway and internet ping `unreachable` and 100 % packet loss as CRIT while the host is reachable over IPv6; the summary line says "WARN 2 network concern(s)" next to four CRIT lines and exit code 2. The probes appear to be IPv4-only. (3) SELinux denial now verified: a unit whose script was relabelled `user_home_t` failed with 203/EXEC and `dsd security` showed `init_t -> user_home_t [file] execute`, and showed `permissive` after `setenforce 0`. Closes the untested SELinux gap. (4) `dsd security` correctly flagged `PermitRootLogin yes` as INSECURE and an extra listener on 8080 as unexpected, and detected ufw and nftables rules. **Not detected:** a world-writable file and a planted SUID binary (already listed). After `ufw disable` it still printed `Firewall: nftables active` (the empty ufw chains are probably still loaded). (5) Run as non-root (user `dsdtest`), `dsd` degrades with clear INFO lines per collector ("run as root for OOM/segfault detection via /dev/kmsg", firewall state not verified, SELinux audit log) and exits normally; good behaviour. (6) `dsd aws`, `azure`, `gcp`, `oci`, `steamos`, `pve`, `kvm`, `gpu`, `thermal` all exit 0 with a clean "not applicable" on a Scaleway Instance. (7) Overhead: one `dsd health` run costs about 0.9 to 4.5 s user CPU and 104 MB peak RSS on a 2-vCPU DEV1-S, most of it wall time spent in the `/dev/kmsg` wait. (8) `dsd health` on Debian 12 reports `CloudInit WARN ... netplan apply stderr`, probably image noise but worth a look. **Not tested:** firewalld (Rocky could not install it: IPv6-only Instances cannot resolve the Rocky and Scaleway COPR mirrors), so the `dsd cve`/`--packages` path on the RHEL family has no result either, and on Debian `health --cve --network` correctly says "CVE scan unavailable: update metadata is 15 days old (stale) — CVE exposure NOT verified" instead of reporting a clean result. Plan for the next round: give one Rocky Instance an IPv4 once the flexible-IP quota is raised. **Closed 2026-12-04:** every actionable finding here is fixed (PRs #1253-#1280); what remains needs hardware, quota or a customer and is listed under "To fix in dsd, prioritised".
