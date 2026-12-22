#!/usr/bin/env bash
# readonly-observe.sh — observe a real dsd run with strace and judge it.
#
# DDRO-1: the read-only promise is checked from the kernel's side. The built
# binary runs under `strace -f -y` with a throwaway HOME, TMPDIR and working
# directory; readonly-observe-oracle.awk then fails the run on
#   - any program executed that is not in the exec allowlist,
#   - any write-type syscall (open with write flags, unlink, rename, mkdir,
#     truncate, chmod, symlink, link ...) on a path outside the throwaway dir,
#   - any AF_INET/AF_INET6 connect unless --net (or --loopback for 127/::1),
#   - any ptrace.
#
# Usage:
#   scripts/readonly-observe.sh [--bin PATH] [--bundle TGZ] [--no-live] [--net]
#                               [--loopback] [--keep]
#   scripts/readonly-observe.sh --selftest      # parser tests, no dsd needed
#
# Replay mode runs `dsd replay <bundle>` (default: the committed
# fixtures/replay-fidelity bundle); live mode runs `dsd health --json` on this
# host. Refuses to run as root, installs nothing, writes only inside its
# throwaway directory.
#
# NOT covered: paths that need root, tools absent on this host (never
# executed, so never observed), content of writes inside the throwaway dir,
# reads of any file, one host and one moment only. See
# docs/fuzzing/readonly-observed.md.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
ORACLE="$HERE/readonly-observe-oracle.awk"
SYSCALLS='execve,open,openat,openat2,creat,unlink,unlinkat,rmdir,rename,renameat,renameat2,mkdir,mkdirat,truncate,chmod,fchmodat,chown,fchownat,lchown,symlink,symlinkat,link,linkat,connect,ptrace'

BIN=""; BUNDLE="$REPO/fixtures/replay-fidelity/debian13-vmware-nonroot.tar.gz"
LIVE=1; NET=0; LOOPBACK=0; KEEP=0; SELFTEST=0
while [ $# -gt 0 ]; do
  case "$1" in
    --bin) BIN="$2"; shift ;;
    --bundle) BUNDLE="$2"; shift ;;
    --no-live) LIVE=0 ;;
    --net) NET=1 ;;
    --loopback) LOOPBACK=1 ;;
    --keep) KEEP=1 ;;
    --selftest) SELFTEST=1 ;;
    -h|--help) sed -n 2,26p "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

if [ "$(id -u)" = "0" ]; then
  echo "refusing to run as root: the observed run must use an unprivileged account" >&2
  exit 2
fi

# exec allowlist: the keys of execAllowlistContract plus the binary itself.
make_allowexec() { # $1 = output file, $2 = self basename
  grep -oE '^[[:space:]]+"[A-Za-z0-9_.-]+":' "$REPO/cmd/execallowlist_contract_test.go" \
    | tr -d ' \t":' | sort -u > "$1"
  echo "$2" >> "$1"
}

# judge LOG ALLOWDIRS CWD ALLOWEXECFILE
judge() {
  awk -v ALLOW="$2" -v CWD="$3" -v ALLOWEXEC="$4" -v NET="$NET" -v LOOPBACK="$LOOPBACK" \
    -f "$ORACLE" "$1"
}

if [ "$SELFTEST" = 1 ]; then
  FIX="$REPO/testdata/readonly-observe"
  W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
  printf 'dsd\nsystemctl\nip\n' > "$W/allow.txt"
  fail=0
  expect() { # name expected-exit grep-pattern(optional) log [net] [loopback]
    local name="$1" want="$2" pat="$3" log="$4"; shift 4
    local out rc=0
    out="$(NET="${1:-0}" LOOPBACK="${2:-0}" judge "$log" /run/tmp/dsdobs "/run/tmp/dsdobs" "$W/allow.txt")" || rc=$?
    if [ "$rc" != "$want" ] || { [ -n "$pat" ] && ! grep -q -- "$pat" <<<"$out"; }; then
      echo "SELFTEST FAIL: $name (rc=$rc want=$want pattern='$pat')"; printf '    %s\n' "${out//$'\n'/$'\n'    }"; fail=1
    else echo "SELFTEST ok: $name"; fi
  }
  expect clean-run 0 "violations=0" "$FIX/clean.log"
  expect write-outside-flagged 1 "VIOLATION write-open-outside-tmp /etc/dsd-planted" "$FIX/write-outside.log"
  expect relative-write-resolved 1 "write-open-outside-tmp /var/lib/planted/state" "$FIX/write-relative.log"
  expect failed-write-still-flagged 1 "write-open-outside-tmp /etc/cron.d/x" "$FIX/write-denied.log"
  expect mutation-calls-flagged 1 "unlink-outside-tmp /etc/passwd" "$FIX/mutations.log"
  expect rename-flagged 1 "rename-dst-outside-tmp /etc/hosts" "$FIX/mutations.log"
  expect exec-not-allowlisted 1 "exec-not-allowlisted /usr/bin/rm" "$FIX/exec-bad.log"
  expect connect-inet-flagged 1 "network-connect" "$FIX/connect-inet.log"
  expect connect-inet-enabled 0 "connect-inet-enabled" "$FIX/connect-inet.log" 1 0
  expect connect-loopback-only 1 "network-connect" "$FIX/connect-loopback.log" 0 0
  expect connect-loopback-allowed 0 "violations=0" "$FIX/connect-loopback.log" 0 1
  expect connect-unix-info 0 "INFO connect-unix" "$FIX/connect-unix.log"
  expect ptrace-flagged 1 "VIOLATION ptrace" "$FIX/ptrace.log"
  expect inside-tmp-writes-clean 0 "violations=0" "$FIX/write-inside.log"
  expect unfinished-resumed-handled 1 "write-open-outside-tmp /etc/dsd-planted" "$FIX/interleaved.log"
  expect dotdot-escape-flagged 1 "write-open-outside-tmp /etc/escape" "$FIX/dotdot.log"
  expect child-attributed-to-program 1 "run/lock/ip.lock (pid 3001 prog ip)" "$FIX/child-attribution.log" 0 0
  expect any-address-flagged-without-loopback 1 "violations=2" "$FIX/child-attribution.log" 0 0
  expect any-address-local-with-loopback 1 "violations=1" "$FIX/child-attribution.log" 0 1
  # Live red proof (only when strace works here): a planted writer outside the allowed dir.
  if command -v strace >/dev/null 2>&1 && strace -qq -o /dev/null true 2>/dev/null; then
    mkdir -p "$W/allowed" "$W/outside"
    if strace -f -qq -y -e trace="$SYSCALLS" -o "$W/live.log" sh -c "echo x > '$W/outside/escape'; echo y > '$W/allowed/ok'" ; then
      rc=0; out="$(judge "$W/live.log" "$W/allowed" "$W" "$W/allow.txt")" || rc=$?
      if [ "$rc" = 1 ] && grep -q "write-open-outside-tmp $W/outside/escape" <<<"$out" && ! grep -q "allowed/ok" <<<"$out"; then
        echo "SELFTEST ok: live planted writer flagged"
      else echo "SELFTEST FAIL: live planted writer (rc=$rc)"; printf '    %s\n' "${out//$'\n'/$'\n'    }"; fail=1; fi
    fi
  else
    echo "SELFTEST skip: strace unavailable, live planted-writer proof not run"
  fi
  if [ "$fail" = 0 ]; then echo "SELFTEST PASS"; else echo "SELFTEST FAILED"; exit 1; fi
  exit 0
fi

if ! command -v strace >/dev/null 2>&1; then
  echo "strace not found: cannot observe a run. Parser self-test: $0 --selftest" >&2
  exit 3
fi
if ! strace -qq -o /dev/null true 2>/dev/null; then
  echo "strace cannot trace here (ptrace denied): cannot observe a run." >&2
  exit 3
fi

if [ -z "$BIN" ]; then
  BIN="$(mktemp -d)/dsd"
  (cd "$REPO" && CGO_ENABLED=0 go build -o "$BIN" ./cmd/dsd)
fi
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
BUNDLE="$(cd "$(dirname "$BUNDLE")" && pwd)/$(basename "$BUNDLE")"

W="$(mktemp -d)"
mkdir -p "$W/home" "$W/tmp"
[ "$KEEP" = 1 ] || trap 'rm -rf "$W"' EXIT
make_allowexec "$W/allow.txt" "$(basename "$BIN")"

rc_all=0
observe() { # name, args...
  local name="$1"; shift
  local rc=0 jrc=0
  ( cd "$W" && env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME="$W/home" TMPDIR="$W/tmp" LANG=C \
      strace -f -qq -y -s 256 -e trace="$SYSCALLS" -o "$W/$name.log" "$BIN" "$@" >"$W/$name.out" 2>&1 ) || rc=$?
  echo "== $name: dsd exit=$rc, $(wc -l < "$W/$name.log") trace lines"
  judge "$W/$name.log" "$W" "$W" "$W/allow.txt" || jrc=$?
  [ "$jrc" = 0 ] || rc_all=1
}

observe replay replay "$BUNDLE"
if [ "$LIVE" = 1 ]; then
  observe live health --json
fi
[ "$KEEP" = 1 ] && echo "kept: $W"
[ "$rc_all" = 0 ] && echo "READONLY-OBSERVE PASS" || echo "READONLY-OBSERVE FAIL"
exit "$rc_all"
