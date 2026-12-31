#!/usr/bin/env python3
"""Run dsd against fake GPUs and compare its verdicts with the expected ones.

Usage (Linux, as root):  scripts/fake-gpu-matrix.py [--root DIR] /path/to/dsd [scenario ...]
                         scripts/fake-gpu-matrix.py --list

Every scenario runs in its own mount namespace (unshare -m): /sys/class/drm,
/sys/class/kfd, /sys/bus/pci/devices and /usr/local/bin are replaced by a fake
tree there and only there. The host is not changed. A host without
/sys/class/drm or /sys/class/kfd (cloud kernels) gets them inside the
namespace: /sys/class is rebuilt on a tmpfs from bind mounts of its real
entries.

nvidia-smi is a shell stub in the fake /usr/local/bin. VRAM holders are real
processes (copies of /bin/bash named vllm, trainer, ... that sleep), started
for the scenario and killed after it; the fake kfd tree and the stub's
compute-apps answer carry their pids. All data is synthetic;
the same cases run in CI as unit tests on the replay source
(internal/collectors/gpu_*_linux_test.go). Exit status: the number of
scenarios whose verdict differs from the expected one.
"""
import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
import time

W = 1_000_000  # hwmon power is in microwatts
RANK = {"OK": 0, "INFO": 1, "WARN": 2, "CRIT": 3}
H100 = "NVIDIA H100 80GB HBM3"


def put(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


class Tree:
    """A fake /sys/class/drm, /sys/bus/pci/devices and /usr/local/bin."""

    def __init__(self, root, name):
        self.d = os.path.join(root, name)
        shutil.rmtree(self.d, ignore_errors=True)
        for sub in ("drm", "pci", "bin", "drivers", "kfd", "procs"):
            os.makedirs(os.path.join(self.d, sub))
        self.n = 0
        self.nv_addrs = []
        self.procs = []
        self.kfd_on = False
        self.kfd_n = 0

    def kfd(self):
        """Give the AMD cards added after this a fake /sys/class/kfd entry
        (without it, kfd is empty and the holders are unreadable)."""
        self.kfd_on = True
        put(f"{self.d}/kfd/kfd/topology/nodes/0/gpu_id", "0\n")  # the CPU node
        put(f"{self.d}/kfd/kfd/topology/nodes/0/properties", "cpu_cores_count 96\n")
        os.makedirs(f"{self.d}/kfd/kfd/proc", exist_ok=True)

    def spawn(self, name, *args):
        """A real process named name (comm and argv[0]) that sleeps; its pid."""
        exe = f"{self.d}/procs/{name}"
        if not os.path.exists(exe):
            shutil.copy("/bin/bash", exe)
        # Own session and no inherited stdio: stop() kills the group, sleep
        # included, and nothing holds the caller's pipe open.
        p = subprocess.Popen([name, "-c", "sleep 600; :", *args], executable=exe, start_new_session=True,
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs.append(p)
        return p.pid

    def stop(self):
        for p in self.procs:
            os.killpg(p.pid, 9)
            p.wait()

    def pci(self, vendor, dev, cls, driver, fn=0):
        """One PCI function; addresses count up from 0000:01:00.0."""
        if fn == 0:
            self.n += 1
        addr = f"0000:{self.n:02x}:00.{fn}"
        p = f"{self.d}/pci/{addr}"
        put(p + "/vendor", vendor + "\n")
        put(p + "/class", cls + "\n")
        put(p + "/device", "0x" + dev.lower() + "\n")
        put(p + "/uevent", (f"DRIVER={driver}\n" if driver else "")
            + f"PCI_CLASS={cls[2:]}\nPCI_ID={vendor[2:].upper()}:{dev}\nPCI_SLOT_NAME={addr}\n")
        return addr

    def card(self, n, vendor, dev, cls, driver):
        """A PCI function with a DRM card for it."""
        addr = self.pci(vendor, dev, cls, driver)
        c = f"{self.d}/drm/card{n}/device"
        shutil.copytree(f"{self.d}/pci/{addr}", c)
        os.symlink(f"../../../drivers/{driver}", c + "/driver")
        return c

    def amd(self, n, dev="74A1", edge=None, j=45, m=40, util=5, used=2, total=192,
            p=140, cap=750, capmax=750, ras=True, ue=0, ce=0, bad=0, rasraw=None, holders=()):
        """holders: (name, GiB, *args) processes holding VRAM on this card (needs kfd())."""
        c = self.card(n, "0x1002", dev, "0x120000", "amdgpu")
        if self.kfd_on:
            self.kfd_n += 1
            gid = 1000 + self.kfd_n
            node = f"{self.d}/kfd/kfd/topology/nodes/{self.kfd_n}"
            put(node + "/gpu_id", f"{gid}\n")
            put(node + "/properties", f"simd_count 1216\nlocation_id {self.n << 8}\ndomain 0\n")
            for name, gib, *args in holders:
                pid = self.spawn(name, *args)
                put(f"{self.d}/kfd/kfd/proc/{pid}/vram_{gid}", f"{int(gib * 2**30)}\n")
        h = c + "/hwmon/hwmon3"
        put(h + "/name", "amdgpu\n")
        if edge is not None:
            put(h + "/temp1_input", f"{int(edge * 1000)}\n")
        put(h + "/temp2_input", f"{int(j * 1000)}\n")
        put(h + "/temp3_input", f"{int(m * 1000)}\n")
        put(h + "/power1_input", f"{int(p * W)}\n")
        put(h + "/power1_cap", f"{int(cap * W)}\n")
        put(h + "/power1_cap_max", f"{int(capmax * W)}\n")
        put(c + "/gpu_busy_percent", f"{util}\n")
        put(c + "/mem_busy_percent", "3\n")
        put(c + "/mem_info_vram_total", f"{int(total * 2**30)}\n")
        put(c + "/mem_info_vram_used", f"{int(used * 2**30)}\n")
        put(c + "/pp_dpm_sclk", "0: 132Mhz *\n1: 2100Mhz\n")
        put(c + "/power_dpm_force_performance_level", "auto\n")
        if ras:
            for b in ("umc", "sdma", "gfx", "mmhub", "xgmi_wafl"):
                body = f"ue: {ue if b == 'umc' else 0}\nce: {ce if b == 'umc' else 0}\n"
                if rasraw is not None and b == "umc":
                    body = rasraw
                put(c + f"/ras/{b}_err_count", body)
            put(c + "/ras/gpu_vram_bad_pages", "".join(f"0x{i + 16:08x} : 0x00001000 : R\n" for i in range(bad)))
        for k in range(1, 8):  # partition nodes without device/vendor, as amdgpu makes them
            os.makedirs(f"{self.d}/drm/card{n + k}", exist_ok=True)
        return c

    def nv(self, n, dev="2330", driver="nvidia"):
        c = self.card(n, "0x10de", dev, "0x030200", driver)
        self.nv_addrs.append(f"0000:{self.n:02x}:00.0")
        return c

    def smi(self, rows=None, ecc=None, raw=None, code=0, sleep=0, err="", busids=None,
            apps=(), apps_code=0, maxlim=None, display="Disabled"):
        """nvidia-smi stub. rows: "index, name, temp, util, used, total, power,
        driver, limit". busids: the sysfs addresses of the listed GPUs in index
        order (default: the first len(rows) NVIDIA cards). apps: (index, name,
        MiB or "[N/A]", *args) compute processes, started for real. maxlim:
        power.max_limit in W for every GPU (default: not answered)."""
        if busids is None:
            busids = self.nv_addrs[:len(rows or [])]
        bus = "\n".join(f"{i}, 0000{a.upper()}" for i, a in enumerate(busids))
        main = raw if raw is not None else "\n".join(rows or [])
        procs = []
        for idx, name, mib, *args in apps:
            pid = self.spawn(name, *args)
            procs.append(f"0000{busids[idx].upper()}, {pid}, {mib}, /usr/bin/{name}")
        n = len(busids)
        disp = "\n".join(f"{i}, {display}" for i in range(n))
        pmax = "\n".join(f"{i}, {maxlim:.2f}" for i in range(n)) if maxlim else ""
        put(f"{self.d}/bin/nvidia-smi", f"""#!/bin/bash
sleep {sleep}
[ -n {shlex.quote(err)} ] && echo {shlex.quote(err)} >&2
case "$*" in
*ecc.mode*) printf '%s\\n' {shlex.quote(chr(10).join(ecc or []))} ;;
*pci.bus_id*) printf '%s\\n' {shlex.quote(bus)} ;;
*gpu_bus_id*) printf '%s\\n' {shlex.quote(chr(10).join(procs))}; exit {apps_code} ;;
*compute-apps*) ;;
*display_active*) printf '%s\\n' {shlex.quote(disp)} ;;
*power.max_limit*) printf '%s\\n' {shlex.quote(pmax)} ;;
*) printf '%s\\n' {shlex.quote(main)} ;;
esac
exit {code}
""")
        os.chmod(f"{self.d}/bin/nvidia-smi", 0o755)


def h100(i, t=41, u=0, used=600, total=81559, p="71.20", lim="700.00"):
    return f"{i}, {H100}, {t}, {u}, {used}, {total}, {p}, 580.95.05, {lim}"


SCENARIOS = {}


def scenario(level, text, note, check=None):
    """level: the worst GPU finding `dsd health` must give; text: a piece (or a
    tuple of pieces) the GPU findings' messages or hints must contain
    (case-insensitive; "" = any). check(gpu_json) returns "" or what is wrong with `dsd gpu --json`."""
    def add(f):
        SCENARIOS[f.__name__] = (f, level, text, note, check)
        return f
    return add


@scenario("OK", "", "8 healthy MI300X, card numbers up to 57")
def amd8_ok(t):
    for i in range(8):
        t.amd(1 + 8 * i)


@scenario("WARN", "GPU 0000:05:00.0", "uncorrectable ECC errors on GPU 5 of 8, named by PCI address")
def amd8_ue(t):
    for i in range(8):
        t.amd(1 + 8 * i, ue=3 if i == 4 else 0, ce=12 if i == 4 else 0)


@scenario("WARN", "RAS", "retired VRAM pages")
def amd_badpages(t):
    t.amd(1, bad=2)


@scenario("INFO", "RAS", "only corrected errors")
def amd_ce(t):
    t.amd(1, ce=7)


@scenario("INFO", "RAS counters not in the expected format", "RAS file not ready")
def amd_ras_garbage(t):
    t.amd(1, rasraw="Query currently inaccessible\n")


@scenario("CRIT", "GPU 0000:08:00.0", "HBM at 107 C on the last of 8")
def amd8_hbm_hot(t):
    for i in range(8):
        t.amd(1 + 8 * i, m=107 if i == 7 else 45)


@scenario("CRIT", "", "junction at 112 C")
def amd_junction_hot(t):
    t.amd(1, j=112, m=60)


@scenario("WARN", "implausible", "garbage temperature 3491 C")
def amd_temp_garbage(t):
    t.amd(1, edge=3491)


@scenario("INFO", "hardware maximum", "full load at the hardware power limit")
def amd_full_load(t):
    t.amd(1, util=100, p=749, j=84, m=60, used=120)


@scenario("WARN", ("(498.0W / 500.0W cap, hardware maximum 750.0W)",),
          "capped at 500 W of 750 W: both numbers")
def amd_capped(t):
    t.amd(1, util=100, p=498, cap=500, j=70)


@scenario("INFO", "holder unknown", "VRAM 99 % full, no /sys/class/kfd: who holds it is unknown")
def amd_vram_full(t):
    t.amd(1, used=190.5, util=80)


@scenario("INFO", ("held by vLLM", "reserves memory by design"), "VRAM 99 % full, held by vLLM")
def amd_vram_vllm(t):
    t.kfd()
    t.amd(1, used=190.5, util=80, holders=[("vllm", 185, "serve")])


@scenario("WARN", "held by trainer", "VRAM 99 % full, held by an unrecognised process (never CRIT)")
def amd_vram_trainer(t):
    t.kfd()
    t.amd(1, used=190.5, util=80, holders=[("trainer", 185)])


@scenario("WARN", "held by vim", "VRAM 94 % full, held by `vim vllm.log`: naming a server in an argument is not one")
def amd_vram_vim(t):
    t.kfd()
    t.amd(1, used=180, util=80, holders=[("vim", 175, "vllm.log")])


@scenario("WARN", "with no owner", "VRAM 99 % full, the only process holds 10 GB")
def amd_vram_no_owner(t):
    t.kfd()
    t.amd(1, used=190.5, util=80, holders=[("trainer", 10)])


def two_holders(gpu_json, a="vLLM", b=""):
    """Both cards carry their own holder list."""
    servers = [[h.get("server", "") for h in d.get("holders") or []] for d in gpu_json.get("devices") or []]
    return "" if servers == [[a], [b]] else f"holders per card {servers}, want [[{a!r}], [{b!r}]]"


@scenario("WARN", ("held by vLLM", "held by trainer"), "two MI300X: vLLM on one (INFO), a trainer on the other",
          check=two_holders)
def amd2_vram_two_holders(t):
    t.kfd()
    t.amd(1, used=190.5, util=80, holders=[("vllm", 185, "serve")])
    t.amd(9, used=190.5, util=80, holders=[("trainer", 185)])


@scenario("WARN", "no amdgpu driver", "7 of 8 have a driver, one is unbound")
def amd8_one_unbound(t):
    for i in range(7):
        t.amd(1 + 8 * i)
    t.pci("0x1002", "74A1", "0x120000", "")


@scenario("CRIT", "without a DRM device (0000:08:00.0)", "8 bound to amdgpu, the last has no DRM card")
def amd8_bound_no_drm(t):
    for i in range(7):
        t.amd(1 + 8 * i)
    t.pci("0x1002", "74A1", "0x120000", "amdgpu")


@scenario("OK", "", "8 healthy H100")
def nv8_ok(t):
    for i in range(8):
        t.nv(i)
    t.smi([h100(i) for i in range(8)], [f"{i}, Enabled, Enabled" for i in range(8)])


@scenario("OK", "", "vGPU host: 2 H100 with SR-IOV VFs (physfn), HDMI audio, one card on vfio-pci")
def nv_vf_vfio_ok(t):
    for i in range(2):
        t.nv(i)
        vf = t.pci("0x10de", "2330", "0x030200", "nvidia", fn=4)
        os.symlink(f"../{t.nv_addrs[-1]}", f"{t.d}/pci/{vf}/physfn")
        t.pci("0x10de", "22a3", "0x040300", "snd_hda_intel", fn=1)
    t.pci("0x10de", "2330", "0x030200", "vfio-pci")
    t.smi([h100(i) for i in range(2)])


@scenario("CRIT", "GPU3 0000:04:00.0", "GPU 3 fell off the bus, named by index and address")
def nv8_lost(t):
    for i in range(8):
        t.nv(i)
    t.smi([h100(i) if i != 3 else f"3, {H100}, [N/A], [N/A], [N/A], [N/A], [N/A], 580.95.05, [N/A]" for i in range(8)])


@scenario("WARN", "ECC mode change pending", "ECC change queued")
def nv_ecc_pending(t):
    t.nv(0)
    t.smi([h100(0)], ["0, Enabled, Disabled"])


@scenario("WARN", "mismatch", "driver and library versions differ")
def nv_mismatch(t):
    t.nv(0)
    t.smi(raw="Failed to initialize NVML: Driver/library version mismatch", code=18)


@scenario("WARN", "", "nvidia-smi hangs")
def nv_hang(t):
    t.nv(0)
    t.smi([h100(0)], sleep=60)


@scenario("CRIT", "not listed by nvidia-smi (0000:04:00.0)", "8 bound to nvidia, nvidia-smi lists 7 (skips the 4th)")
def nv8_one_missing(t):
    for i in range(8):
        t.nv(i)
    listed = [0, 1, 2, 4, 5, 6, 7]
    t.smi([h100(i) for i in range(7)], busids=[t.nv_addrs[k] for k in listed])


@scenario("WARN", "Unable to determine the device handle", "exit 0, text dsd cannot parse")
def nv_garbage(t):
    t.nv(0)
    t.smi(raw="Unable to determine the device handle for GPU0000:01:00.0: Unknown Error")


@scenario("WARN", "No devices were found", "exit 0, says no devices")
def nv_none(t):
    t.nv(0)
    t.smi(raw="No devices were found")


@scenario("WARN", "line(s) dsd cannot read", "2 GPUs, one line unparsable")
def nv_partial(t):
    t.nv(0)
    t.nv(1)
    t.smi(raw=h100(0) + "\nUnable to determine the device handle for GPU0000:02:00.0: Unknown Error",
          busids=[t.nv_addrs[0]])


@scenario("INFO", ("held by vLLM",), "H100 98 % full, held by vLLM")
def nv_vram_vllm(t):
    t.nv(0)
    t.smi([h100(0, used=80000)], apps=[(0, "vllm", 79000, "serve")])


@scenario("WARN", "held by trainer", "H100 98 % full, held by an unrecognised process")
def nv_vram_trainer(t):
    t.nv(0)
    t.smi([h100(0, used=80000)], apps=[(0, "trainer", 79000)])


@scenario("WARN", "with no owner", "H100 98 % full, the only compute process holds 10 GB")
def nv_vram_no_owner(t):
    t.nv(0)
    t.smi([h100(0, used=80000)], apps=[(0, "trainer", 10240)])


@scenario("INFO", "holder unknown", "H100 98 % full, --query-compute-apps fails")
def nv_vram_unreadable(t):
    t.nv(0)
    t.smi([h100(0, used=80000)], apps_code=9)


@scenario("WARN", "held by trainer", "H100 98 % full on a card driving a display: never \"no owner\"")
def nv_vram_display(t):
    t.nv(0)
    t.smi([h100(0, used=80000)], apps=[(0, "trainer", 10240)], display="Enabled")


@scenario("WARN", ("held by vLLM", "held by trainer"), "two H100: vLLM on one (INFO), a trainer on the other",
          check=two_holders)
def nv2_vram_two_holders(t):
    t.nv(0)
    t.nv(1)
    t.smi([h100(0, used=80000), h100(1, used=80000)],
          apps=[(0, "vllm", 79000, "serve"), (1, "trainer", 79000)])


def at_limit_not_throttling(gpu_json):
    d = (gpu_json.get("devices") or [{}])[0]
    if d.get("at_power_limit") is not True or d.get("throttling"):
        return f"at_power_limit={d.get('at_power_limit')} throttling={d.get('throttling')}, want true and absent"
    return ""


@scenario("INFO", "hardware maximum", "H100 at its 700 W cap, which is power.max_limit: at the limit, not throttling",
          check=at_limit_not_throttling)
def nv_full_load(t):
    t.nv(0)
    t.smi([h100(0, t=60, u=100, p="699.00")], maxlim=700)


@scenario("WARN", ("(498.0W / 500.0W cap, hardware maximum 700.0W)", "nvidia-smi -i 0 -pl 700"),
          "H100 capped at 500 W of 700 W: both numbers and how to raise it")
def nv_capped(t):
    t.nv(0)
    t.smi([h100(0, t=60, u=100, p="498.00", lim="500.00")], maxlim=700)


@scenario("CRIT", "", "mixed: hot H100 (93 C), healthy MI300X, Intel without sensors")
def mixed(t):
    t.amd(1)
    t.nv(20)
    t.card(30, "0x8086", "4692", "0x030000", "i915")
    t.smi([h100(0, t=93, u=99, p="690.00")])


def namespace_script(d, dsd, args):
    """Shell run inside unshare -m: put the fake trees in place, exec dsd."""
    q = shlex.quote
    lines = ["set -e", "mount --make-rprivate /"]
    missing = [c for c in ("drm", "kfd") if not os.path.isdir("/sys/class/" + c)]
    if missing:
        # sysfs has no mkdir: keep the real /sys/class entries reachable through
        # bind mounts on a tmpfs, then add the missing ones.
        keep = f"{d}/.sysclass"
        lines += [
            f"mkdir -p {q(keep)}",
            f"mount --bind /sys/class {q(keep)}",
            "mount -t tmpfs fakeclass /sys/class",
            f"for e in {q(keep)}/*; do n=$(basename \"$e\"); mkdir /sys/class/\"$n\"; mount --bind \"$e\" /sys/class/\"$n\"; done",
        ] + [f"mkdir /sys/class/{c}" for c in missing]
    lines += [
        f"mount --bind {q(d + '/drm')} /sys/class/drm",
        f"mount --bind {q(d + '/kfd')} /sys/class/kfd",
        f"mount --bind {q(d + '/pci')} /sys/bus/pci/devices",
        f"mount --bind {q(d + '/bin')} /usr/local/bin",
        f"exec {q(dsd)} {args}",
    ]
    return "\n".join(lines)


def run(dsd, args, d):
    start = time.time()
    p = subprocess.run(["unshare", "-m", "bash", "-c", namespace_script(d, dsd, args)],
                       capture_output=True, text=True, timeout=120,
                       env=dict(os.environ, DSD_OFFLINE="1", NO_COLOR="1"))
    return p, time.time() - start


def gpu_findings(health):
    return [i for i in health.get("insights", []) if "GPU" in json.dumps(i)]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", default=os.path.join(os.environ.get("TMPDIR", "/tmp"), "dsd-fake-gpu"),
                    help="directory for the fake trees and results.json (default: $TMPDIR/dsd-fake-gpu)")
    ap.add_argument("--list", action="store_true", help="list the scenarios and exit")
    ap.add_argument("dsd", nargs="?")
    ap.add_argument("scenario", nargs="*")
    a = ap.parse_args()
    if a.list:
        for name, (_, level, text, note, _) in SCENARIOS.items():
            print(f"{name:22s} {level:4s} {text!r:45s} {note}")
        return 0
    if not a.dsd:
        ap.error("the dsd binary is required")
    if os.geteuid() != 0 or sys.platform != "linux":
        ap.error("needs root on Linux (mount namespaces)")
    unknown = [n for n in a.scenario if n not in SCENARIOS]
    if unknown:
        ap.error(f"unknown scenario(s): {', '.join(unknown)} (see --list)")
    dsd = os.path.abspath(a.dsd)
    os.makedirs(a.root, exist_ok=True)
    bad, results = 0, {}
    for name in a.scenario or list(SCENARIOS):
        build, level, text, note, check = SCENARIOS[name]
        t = Tree(a.root, name)
        try:
            build(t)
            h, sec = run(dsd, "health --gpu --json", t.d)
            g, _ = run(dsd, "gpu --plain", t.d)
            gj, _ = run(dsd, "gpu --json", t.d)
        finally:
            t.stop()
        try:
            health = json.loads(h.stdout)
        except ValueError as e:
            print(f"FAIL {name}: health JSON: {e} {h.stderr[:200]}")
            bad += 1
            continue
        ins = gpu_findings(health)
        got = max([i.get("level", "OK") for i in ins] + ["OK"], key=lambda x: RANK.get(x, 0))
        msgs = " | ".join(i.get("message", "") for i in ins)
        said = json.dumps([[i.get("message", ""), i.get("hints") or []] for i in ins], ensure_ascii=False)
        gpu_json = {}
        try:
            gpu_json = json.loads(gj.stdout)
            devs = len(gpu_json.get("devices") or []) if isinstance(gpu_json, dict) else 0
        except ValueError:
            devs = "?"
        texts = text if isinstance(text, tuple) else (text,)
        why = check(gpu_json if isinstance(gpu_json, dict) else {}) if check else ""
        ok = got == level and all(x.lower() in said.lower() for x in texts) and not why
        bad += not ok
        print(f"{'ok  ' if ok else 'DIFF'} {name:18s} want {level:4s} got {got:4s} devices={devs}"
              f" exit health={h.returncode} gpu={g.returncode} {sec:.1f}s — {note}")
        print(f"       {msgs[:330]}")
        if why:
            print(f"       gpu --json: {why}")
        results[name] = dict(ok=ok, want=level, got=got, health=health, gpu_plain=g.stdout,
                             gpu_json=gj.stdout, exit_health=h.returncode, exit_gpu=g.returncode)
    with open(os.path.join(a.root, "results.json"), "w") as f:
        json.dump(results, f, indent=1)
    print("differences:", bad)
    return bad


if __name__ == "__main__":
    sys.exit(main())
