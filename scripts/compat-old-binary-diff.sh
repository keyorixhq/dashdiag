#!/usr/bin/env bash
# compat-old-binary-diff.sh — replay one bundle with old release binaries and
# the current tree, and diff the JSON output after masking volatile fields.
# Manual helper, NOT run in CI.
#
#   scripts/compat-old-binary-diff.sh BUNDLE [REV ...]
#   scripts/compat-old-binary-diff.sh --old-bin PATH [--new-bin PATH] BUNDLE
#
# Each REV (tag or commit) is built in a temporary git worktree. Building is
# attempted offline (GOPROXY=off, GOFLAGS=-mod=mod is not used): when the module
# cache lacks a dependency the revision is SKIPPED with a message, never fetched.
# With no REV the last 3 `v*` tags are used; a repository without tags skips.
# Set N=<count> to change that. Exit status: 0 no difference (or all skipped),
# 1 at least one difference, 2 usage error.
#
# Masked: .timestamp, .version, .demo and any "duration"-like timing key.
# NOT verified: wording differences are shown as differences (no allow-list; see
# testdata/compat/DOCUMENTED-CHANGES.tsv for the in-tree policy), a skipped
# revision proves nothing, and replay exit codes are compared only as printed.
set -uo pipefail

OLD_BIN="" NEW_BIN="" N="${N:-3}"
while [ $# -gt 0 ]; do
  case "$1" in
    --old-bin) OLD_BIN="$2"; shift 2 ;;
    --new-bin) NEW_BIN="$2"; shift 2 ;;
    -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
    *) break ;;
  esac
done
[ $# -ge 1 ] || { echo "usage: $0 [--old-bin P] [--new-bin P] BUNDLE [REV ...]" >&2; exit 2; }
BUNDLE="$1"; shift
[ -f "$BUNDLE" ] || { echo "no such bundle: $BUNDLE" >&2; exit 2; }
command -v jq >/dev/null || { echo "jq is required" >&2; exit 2; }

REPO="$(git rev-parse --show-toplevel)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/compat-diff.XXXXXX")"
# shellcheck disable=SC2317,SC2329  # run through the EXIT trap below
cleanup() {
  for w in "$WORK"/wt-*; do [ -d "$w" ] && git -C "$REPO" worktree remove --force "$w" >/dev/null 2>&1; done
  rm -rf "$WORK"
}
trap cleanup EXIT

MASK='del(.timestamp, .version, .demo) | walk(if type=="object" then with_entries(select(.key|test("duration|elapsed|_ms$")|not)) else . end)'

build() { # rev outbin
  local rev="$1" out="$2" wt="$WORK/wt-${1//\//_}"
  git -C "$REPO" worktree add --detach "$wt" "$rev" >/dev/null 2>&1 || { echo "SKIP $rev: cannot create worktree"; return 1; }
  ( cd "$wt" && GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOFLAGS='' go build -o "$out" ./cmd/dsd ) >"$WORK/build.log" 2>&1 \
    || { echo "SKIP $rev: offline build failed ($(grep -m1 -E 'module lookup disabled|no required module|cannot find|missing' "$WORK/build.log" || head -1 "$WORK/build.log"))"; return 1; }
}

run_json() { "$1" replay --json "$BUNDLE" 2>/dev/null; }

if [ -z "$NEW_BIN" ]; then
  NEW_BIN="$WORK/dsd-new"
  ( cd "$REPO" && GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOFLAGS='' go build -o "$NEW_BIN" ./cmd/dsd ) >"$WORK/build.log" 2>&1 \
    || { echo "SKIP all: cannot build the current tree offline"; exit 0; }
fi

declare -A OLD
if [ -n "$OLD_BIN" ]; then
  OLD["given"]="$OLD_BIN"
else
  if [ $# -eq 0 ]; then
    mapfile -t revs < <(git -C "$REPO" tag --list 'v*' --sort=-v:refname | head -n "$N")
    [ ${#revs[@]} -gt 0 ] || { echo "SKIP all: no v* tags in this repository; pass REVs explicitly"; exit 0; }
  else
    revs=("$@")
  fi
  for r in "${revs[@]}"; do
    if build "$r" "$WORK/dsd-${r//\//_}"; then OLD["$r"]="$WORK/dsd-${r//\//_}"; fi
  done
fi

new_json="$WORK/new.json"; run_json "$NEW_BIN" | jq -S "$MASK" >"$new_json" 2>/dev/null
[ -s "$new_json" ] || { echo "current binary produced no JSON for $BUNDLE" >&2; exit 2; }

rc=0
for r in "${!OLD[@]}"; do
  oj="$WORK/old.json"; run_json "${OLD[$r]}" | jq -S "$MASK" >"$oj" 2>/dev/null
  if [ ! -s "$oj" ]; then echo "DIFF $r: old binary produced no JSON (older release may not know this bundle)"; rc=1; continue; fi
  if diff -u "$oj" "$new_json" >"$WORK/d.txt"; then echo "SAME $r"; else echo "DIFF $r"; head -n 60 "$WORK/d.txt"; rc=1; fi
done
exit $rc
