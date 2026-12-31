#!/usr/bin/env python3
"""Run dsd against fake GPUs and compare its verdicts with the expected ones.

Usage (Linux, as root):  scripts/fake-gpu-matrix.py [--root DIR] /path/to/dsd [scenario ...]
                         scripts/fake-gpu-matrix.py --list

Every scenario runs in its own mount namespace (unshare -m): /sys/class/drm,
/sys/bus/pci/devices and /usr/local/bin are replaced by a fake tree there and
only there. The host is not changed. A host without /sys/class/drm (cloud
kernels) gets one inside the namespace: /sys/class is rebuilt on a tmpfs from
bind mounts of its real entries.

nvidia-smi is a shell stub in the fake /usr/local/bin. All data is synthetic;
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
        for sub in ("drm", "pci", "bin", "drivers"):
            os.makedirs(os.path.join(self.d, sub))
        self.n = 0
        self.nv_addrs = []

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
            p=140, cap=750, capmax=750, ras=True, ue=0, ce=0, bad=0, rasraw=None):
        c = self.card(n, "0x1002", dev, "0x120000", "amdgpu")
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

    def smi(self, rows=None, ecc=None, raw=None, code=0, sleep=0, err="", busids=None):
        """nvidia-smi stub. rows: "index, name, temp, util, used, total, power,
        driver, limit". busids: the sysfs addresses of the listed GPUs in index
        order (default: the first len(rows) NVIDIA cards)."""
        if busids is None:
            busids = self.nv_addrs[:len(rows or [])]
        bus = "\n".join(f"{i}, 0000{a.upper()}" for i, a in enumerate(busids))
        main = raw if raw is not None else "\n".join(rows or [])
        put(f"{self.d}/bin/nvidia-smi", f"""#!/bin/bash
sleep {sleep}
[ -n {shlex.quote(err)} ] && echo {shlex.quote(err)} >&2
case "$*" in
*ecc.mode*) printf '%s\\n' {shlex.quote(chr(10).join(ecc or []))} ;;
*pci.bus_id*) printf '%s\\n' {shlex.quote(bus)} ;;
*compute-apps*) ;;
*) printf '%s\\n' {shlex.quote(main)} ;;
esac
exit {code}
""")
        os.chmod(f"{self.d}/bin/nvidia-smi", 0o755)


def h100(i, t=41, u=0, used=600, total=81559, p="71.20", lim="700.00"):
    return f"{i}, {H100}, {t}, {u}, {used}, {total}, {p}, 580.95.05, {lim}"


SCENARIOS = {}


def scenario(level, text, note):
    """level: the worst GPU finding `dsd health` must give; text: a piece the
    GPU findings must contain (case-insensitive; "" = any)."""
    def add(f):
        SCENARIOS[f.__name__] = (f, level, text, note)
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


@scenario("WARN", "power limit", "capped at 500 W of 750 W")
def amd_capped(t):
    t.amd(1, util=100, p=498, cap=500, j=70)


@scenario("CRIT", "VRAM", "VRAM 99 % full")
def amd_vram_full(t):
    t.amd(1, used=190.5, util=80)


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
    if not os.path.isdir("/sys/class/drm"):
        # sysfs has no mkdir: keep the real /sys/class entries reachable through
        # bind mounts on a tmpfs, then add drm.
        keep = f"{d}/.sysclass"
        lines += [
            f"mkdir -p {q(keep)}",
            f"mount --bind /sys/class {q(keep)}",
            "mount -t tmpfs fakeclass /sys/class",
            f"for e in {q(keep)}/*; do n=$(basename \"$e\"); mkdir /sys/class/\"$n\"; mount --bind \"$e\" /sys/class/\"$n\"; done",
            "mkdir /sys/class/drm",
        ]
    lines += [
        f"mount --bind {q(d + '/drm')} /sys/class/drm",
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
        for name, (_, level, text, note) in SCENARIOS.items():
            print(f"{name:20s} {level:4s} {text!r:45s} {note}")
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
        build, level, text, note = SCENARIOS[name]
        t = Tree(a.root, name)
        build(t)
        h, sec = run(dsd, "health --gpu --json", t.d)
        g, _ = run(dsd, "gpu --plain", t.d)
        gj, _ = run(dsd, "gpu --json", t.d)
        try:
            health = json.loads(h.stdout)
        except ValueError as e:
            print(f"FAIL {name}: health JSON: {e} {h.stderr[:200]}")
            bad += 1
            continue
        ins = gpu_findings(health)
        got = max([i.get("level", "OK") for i in ins] + ["OK"], key=lambda x: RANK.get(x, 0))
        msgs = " | ".join(i.get("message", "") for i in ins)
        try:
            gpu_json = json.loads(gj.stdout)
            devs = len(gpu_json.get("devices") or []) if isinstance(gpu_json, dict) else 0
        except ValueError:
            devs = "?"
        ok = got == level and text.lower() in msgs.lower()
        bad += not ok
        print(f"{'ok  ' if ok else 'DIFF'} {name:18s} want {level:4s} got {got:4s} devices={devs}"
              f" exit health={h.returncode} gpu={g.returncode} {sec:.1f}s — {note}")
        print(f"       {msgs[:330]}")
        results[name] = dict(ok=ok, want=level, got=got, health=health, gpu_plain=g.stdout,
                             gpu_json=gj.stdout, exit_health=h.returncode, exit_gpu=g.returncode)
    with open(os.path.join(a.root, "results.json"), "w") as f:
        json.dump(results, f, indent=1)
    print("differences:", bad)
    return bad


if __name__ == "__main__":
    sys.exit(main())
