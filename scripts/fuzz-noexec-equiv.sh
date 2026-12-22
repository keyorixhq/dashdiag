#!/usr/bin/env bash
# fuzz-noexec-equiv.sh: do the replay fuzz oracles see the same thing when host
# commands are refused as when they run?
#
# For each of the four replay fuzz targets (cmd package) every committed seed is
# replayed twice, in its own process:
#   record  DD_FUZZ_EXEC_RECORD=<file>                    host commands run as usual
#   deny    DD_FUZZ_NOEXEC=1 DD_FUZZ_EXEC_RECORD=<file>   host commands are refused
# and compared on the oracle outcome (PASS/FAIL) and the number of platform.ExecHook
# calls. A baseline verdict-map digest (check name -> status, nothing else) of three
# bundles is compared as well. The switch lives in
# cmd/replay_noexec_switch_linux_test.go (test-only, names only, never arguments).
#
# Nothing is written into the checkout: everything runs in a scratch copy of the tree
# under a private work dir that is removed on exit (unless --keep). Seeds are named in
# the output by sha256 only (the sha256 of the corpus file, or of "<target>/<seed#N>"
# for seeds added in code); seed bytes and per-seed test output are never printed.
#
# Usage: scripts/fuzz-noexec-equiv.sh [--cells SECONDS] [--red-proof] [--keep] [--work DIR]
#   (default)      seed replay equivalence, record versus deny
#   --cells S      additionally one timed fuzz cell per mode per target: order
#                  record, deny, record, deny; -parallel 1; prints executions and the
#                  load average at the start and end of each cell (a rate comparison
#                  for the owner, not part of the acceptance)
#   --red-proof    instead of the equivalence run: plant verdict flips in a scratch
#                  copy and show that the committed seeds fail in BOTH modes
# Linux only. Exit 0 = everything equal (or red proof failed in both modes), 1 = not.
set -euo pipefail

TARGETS=(
  FuzzWholeBundleReplay
  FuzzWholeBundleReplayVerdictFlip
  FuzzReplayDropOneSweep
  FuzzCaptureReplayMutationRobustness
)
# Targets whose oracle looks at verdicts; the red proof must trip all of them.
# FuzzWholeBundleReplay only asserts no-panic and bounded work.
VERDICT_TARGETS=(
  FuzzWholeBundleReplayVerdictFlip
  FuzzReplayDropOneSweep
  FuzzCaptureReplayMutationRobustness
)

ORIG_ARGS=("$@")
CELLS=0
RED_PROOF=0
KEEP=0
WORK=""

log() { printf '[fuzz-noexec-equiv] %s\n' "$*" >&2; }
die() { printf '[fuzz-noexec-equiv] ERROR: %s\n' "$*" >&2; exit 2; }

usage() {
  sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//' >&2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cells)
      [[ $# -ge 2 ]] || die "--cells needs SECONDS"
      CELLS=$2
      [[ $CELLS =~ ^[0-9]+$ && $CELLS -gt 0 ]] || die "--cells SECONDS must be a positive integer"
      shift 2 ;;
    --red-proof) RED_PROOF=1; shift ;;
    --keep) KEEP=1; shift ;;
    --work)
      [[ $# -ge 2 ]] || die "--work needs DIR"
      WORK=$2
      shift 2 ;;
    -h | --help) usage; exit 0 ;;
    *) usage; die "unknown argument: $1" ;;
  esac
done

if [[ "$(uname -s)" != "Linux" ]]; then
  die "this script runs on Linux only (the replay fuzz targets are linux-tagged); this is $(uname -s). Run it on the Linux rig."
fi

# Lowest CPU priority: this may run on a shared lab host.
if [[ -z "${DD_NOEXEC_NICED:-}" ]] && command -v nice > /dev/null 2>&1; then
  exec nice -n 19 env DD_NOEXEC_NICED=1 bash "$0" "${ORIG_ARGS[@]}"
fi

# The script sets the switch itself; a value inherited from the caller must not leak in.
unset DD_FUZZ_NOEXEC DD_FUZZ_EXEC_RECORD DD_FUZZ_VERDICT_DIGEST

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
[[ -f "$REPO/go.mod" && -d "$REPO/cmd" ]] || die "cannot find the repo root from $0"
command -v go > /dev/null 2>&1 || die "go is not on PATH"

OWN_WORK=0
if [[ -z "$WORK" ]]; then
  WORK=$(mktemp -d "${TMPDIR:-/tmp}/dd-noexec-equiv.XXXXXX")
  OWN_WORK=1
else
  mkdir -p "$WORK"
fi
cleanup() {
  if [[ $OWN_WORK -eq 1 && $KEEP -eq 0 ]]; then
    rm -rf "$WORK"
    log "removed work dir $WORK"
  else
    log "work dir kept: $WORK (per-seed outputs there may contain seed bytes in failure messages)"
  fi
}
trap cleanup EXIT
log "work dir: $WORK"

copy_tree() { # dest
  local dest=$1
  mkdir -p "$dest"
  log "copying the tree to $dest (no .git, no scratch dirs)"
  (cd "$REPO" && tar --exclude=./.git --exclude=./.scratch --exclude=./tmp -cf - .) | tar -xf - -C "$dest"
}

build_bin() { # tree out
  log "building the cmd test binary from $1"
  (cd "$1" && go test -c -o "$2" ./cmd) || die "go test -c ./cmd failed"
}

hash_str() { printf '%s' "$1" | sha256sum | cut -d' ' -f1; }

seed_sha() { # tree target name
  local f="$1/cmd/testdata/fuzz/$2/$3"
  if [[ -f "$f" ]]; then
    sha256sum "$f" | cut -d' ' -f1
  else
    hash_str "$2/$3"
  fi
}

regex_escape() { printf '%s' "$1" | sed 's/[][\.*^$+?(){}|]/\\&/g'; }

outcome_of() { # outfile target name
  if grep -qF -- "--- PASS: $2/$3 " "$1"; then echo PASS
  elif grep -qF -- "--- FAIL: $2/$3 " "$1"; then echo FAIL
  elif grep -qF -- "--- SKIP: $2/$3 " "$1"; then echo SKIP
  else echo NONE; fi
}

# list_seeds tree bin target: one seed (subtest) name per line, found by running the
# target once in deny mode.
list_seeds() {
  local tree=$1 bin=$2 t=$3 out="$WORK/list-$3.txt"
  (cd "$tree/cmd" && DD_FUZZ_NOEXEC=1 "$bin" -test.run "^${t}\$" -test.v -test.count=1 > "$out" 2>&1) || true
  grep -E "^=== RUN +${t}/" "$out" | sed -E "s|^=== RUN +${t}/||" | awk '!seen[$0]++' || true
}

# run_seed tree bin target name mode rec out: sets outcome in $out, calls in $rec
run_seed() {
  local tree=$1 bin=$2 t=$3 n=$4 mode=$5 rec=$6 out=$7 esc
  esc=$(regex_escape "$n")
  : > "$rec"
  if [[ "$mode" == deny ]]; then
    (cd "$tree/cmd" && DD_FUZZ_NOEXEC=1 DD_FUZZ_EXEC_RECORD="$rec" "$bin" \
      -test.run "^${t}\$/^${esc}\$" -test.v -test.count=1 > "$out" 2>&1) || true
  else
    (cd "$tree/cmd" && DD_FUZZ_EXEC_RECORD="$rec" "$bin" \
      -test.run "^${t}\$/^${esc}\$" -test.v -test.count=1 > "$out" 2>&1) || true
  fi
}

# sweep tree bin resultsfile targets...: one TSV row per target and seed:
# target sha name rec_outcome rec_calls deny_outcome deny_calls
sweep() {
  local tree=$1 bin=$2 results=$3
  shift 3
  local t n sha ro rc dc do_ names="$WORK/names-record.txt"
  : > "$results"
  for t in "$@"; do
    log "target $t: listing seeds"
    local -a seeds=()
    mapfile -t seeds < <(list_seeds "$tree" "$bin" "$t")
    if [[ ${#seeds[@]} -eq 0 ]]; then
      log "target $t: NO seeds listed (setup failed?)"
      printf '%s\t-\t-\tNONE\t0\tNONE\t0\n' "$t" >> "$results"
      continue
    fi
    log "target $t: ${#seeds[@]} seeds, replaying each in record and deny mode"
    for n in "${seeds[@]}"; do
      sha=$(seed_sha "$tree" "$t" "$n")
      run_seed "$tree" "$bin" "$t" "$n" record "$WORK/rec.txt" "$WORK/out-r.txt"
      ro=$(outcome_of "$WORK/out-r.txt" "$t" "$n")
      rc=$(wc -l < "$WORK/rec.txt")
      cat "$WORK/rec.txt" >> "$names"
      run_seed "$tree" "$bin" "$t" "$n" deny "$WORK/rec.txt" "$WORK/out-d.txt"
      do_=$(outcome_of "$WORK/out-d.txt" "$t" "$n")
      dc=$(wc -l < "$WORK/rec.txt")
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$t" "$sha" "$n" "$ro" "$rc" "$do_" "$dc" >> "$results"
    done
  done
}

load1() { cut -d' ' -f1 /proc/loadavg; }

# ── equivalence ───────────────────────────────────────────────────────────────────

# liveness bin tree: the control for "the seeds started no host command": the hook
# installed by the switch must really see (and, in deny mode, refuse) a hardened exec.
liveness() {
  local bin=$1 tree=$2 mode out rc=0
  echo
  echo "Hook liveness control (a call to the hardened exec path must reach the hook):"
  for mode in record deny; do
    out="$WORK/live-$mode.txt"
    : > "$WORK/live-calls.txt"
    if [[ "$mode" == deny ]]; then
      (cd "$tree/cmd" && DD_FUZZ_NOEXEC=1 DD_FUZZ_EXEC_RECORD="$WORK/live-calls.txt" "$bin" \
        -test.run '^TestFuzzExecSwitchLiveness$' -test.v -test.count=1 > "$out" 2>&1) || true
    else
      (cd "$tree/cmd" && DD_FUZZ_EXEC_RECORD="$WORK/live-calls.txt" "$bin" \
        -test.run '^TestFuzzExecSwitchLiveness$' -test.v -test.count=1 > "$out" 2>&1) || true
    fi
    if grep -q -- '--- PASS: TestFuzzExecSwitchLiveness ' "$out"; then
      echo "  $mode: PASS"
    else
      echo "  $mode: FAIL (the hook is not live: the zero-call results above prove nothing)"
      rc=1
    fi
  done
  return $rc
}

digest_compare() { # bin tree
  local bin=$1 tree=$2
  (cd "$tree/cmd" && DD_FUZZ_VERDICT_DIGEST=1 DD_FUZZ_EXEC_RECORD="$WORK/dig-rec-calls.txt" "$bin" \
    -test.run '^TestFuzzExecSwitchVerdictDigest$' -test.v -test.count=1 > "$WORK/dig-r.txt" 2>&1) || true
  (cd "$tree/cmd" && DD_FUZZ_VERDICT_DIGEST=1 DD_FUZZ_NOEXEC=1 DD_FUZZ_EXEC_RECORD="$WORK/dig-deny-calls.txt" "$bin" \
    -test.run '^TestFuzzExecSwitchVerdictDigest$' -test.v -test.count=1 > "$WORK/dig-d.txt" 2>&1) || true
  grep '^DIGEST ' "$WORK/dig-r.txt" > "$WORK/dig-r.lines" || true
  grep '^DIGEST ' "$WORK/dig-d.txt" > "$WORK/dig-d.lines" || true
  local nr nd
  nr=$(wc -l < "$WORK/dig-r.lines")
  nd=$(wc -l < "$WORK/dig-d.lines")
  echo
  echo "Baseline verdict-map digests (check name -> status; record vs deny):"
  if [[ $nr -eq 0 || $nd -eq 0 ]]; then
    echo "  digest test produced no output (record lines: $nr, deny lines: $nd): NOT COMPARED"
    return 1
  fi
  if cmp -s "$WORK/dig-r.lines" "$WORK/dig-d.lines"; then
    sed 's/^DIGEST /  equal  /' "$WORK/dig-r.lines"
    return 0
  fi
  echo "  DIFFERENT:"
  sed 's/^/  record: /' "$WORK/dig-r.lines"
  sed 's/^/  deny:   /' "$WORK/dig-d.lines"
  return 1
}

report_equivalence() { # results
  local results=$1 t total equal different bad=0
  local -a diffs
  echo
  printf '%-40s %6s %6s %9s\n' target seeds equal different
  for t in "${TARGETS[@]}"; do
    total=0; equal=0; different=0; diffs=()
    local tt sha n ro rc do_ dc
    while IFS=$'\t' read -r tt sha n ro rc do_ dc; do
      [[ "$tt" == "$t" ]] || continue
      total=$((total + 1))
      if [[ "$sha" != "-" && "$ro" == "$do_" && "$rc" == "$dc" && "$ro" != NONE ]]; then
        equal=$((equal + 1))
      else
        different=$((different + 1))
        diffs+=("$sha  outcome record=$ro deny=$do_  hook calls record=$rc deny=$dc")
      fi
    done < "$results"
    printf '%-40s %6d %6d %9d\n' "$t" "$total" "$equal" "$different"
    if [[ $total -eq 0 || $different -gt 0 ]]; then bad=1; fi
    if [[ ${#diffs[@]} -gt 0 ]]; then
      printf '    different seeds (sha256 only):\n'
      printf '      %s\n' "${diffs[@]}"
    fi
  done
  echo
  echo "Host commands the seeds started in record mode (binary names, all four targets; count of calls):"
  if [[ -s "$WORK/names-record.txt" ]]; then
    sort "$WORK/names-record.txt" | uniq -c | sort -rn | sed 's/^ */  /'
  else
    echo "  none"
  fi
  return $bad
}

run_equivalence() {
  local tree="$WORK/tree" bin="$WORK/cmd.test" rc=0
  copy_tree "$tree"
  build_bin "$tree" "$bin"
  sweep "$tree" "$bin" "$WORK/results.tsv" "${TARGETS[@]}"
  report_equivalence "$WORK/results.tsv" || rc=1
  digest_compare "$bin" "$tree" || rc=1
  liveness "$bin" "$tree" || rc=1
  echo
  if [[ $rc -eq 0 ]]; then
    echo "RESULT: verdict-equivalent on the committed seeds (0 different, digests equal)"
  else
    echo "RESULT: NOT equivalent, or not fully compared (see above)"
  fi
  if [[ $CELLS -gt 0 ]]; then
    run_cells "$tree" "$bin" || rc=1
  fi
  return $rc
}

# ── timed cells ───────────────────────────────────────────────────────────────────

run_cells() { # tree bin
  local tree=$1 bin=$2 t rep mode out ex l0 l1 cache
  echo
  echo "Timed cells: ${CELLS}s each, -parallel 1, order record deny record deny (rate comparison, not part of the acceptance)"
  printf '%-40s %-7s %4s %12s %8s %8s\n' target mode rep execs load_start load_end
  for t in "${TARGETS[@]}"; do
    for rep in 1 2; do
      for mode in record deny; do
        cache="$WORK/fuzzcache-$t-$mode-$rep"
        out="$WORK/cell-$t-$mode-$rep.txt"
        rm -rf "$cache"
        mkdir -p "$cache"
        : > "$WORK/cell-calls.txt"
        l0=$(load1)
        if [[ "$mode" == deny ]]; then
          (cd "$tree/cmd" && DD_FUZZ_NOEXEC=1 DD_FUZZ_EXEC_RECORD="$WORK/cell-calls.txt" "$bin" \
            -test.run '^$' -test.fuzz "^${t}\$" -test.fuzztime "${CELLS}s" -test.parallel 1 \
            -test.fuzzcachedir "$cache" > "$out" 2>&1) || true
        else
          (cd "$tree/cmd" && DD_FUZZ_EXEC_RECORD="$WORK/cell-calls.txt" "$bin" \
            -test.run '^$' -test.fuzz "^${t}\$" -test.fuzztime "${CELLS}s" -test.parallel 1 \
            -test.fuzzcachedir "$cache" > "$out" 2>&1) || true
        fi
        l1=$(load1)
        ex=$(grep -oE 'execs: [0-9]+' "$out" | tail -n 1 | grep -oE '[0-9]+' || true)
        if grep -q -- '--- FAIL' "$out"; then ex="${ex:-?} (FAILED)"; fi
        printf '%-40s %-7s %4s %12s %8s %8s\n' "$t" "$mode" "$rep" "${ex:-none}" "$l0" "$l1"
      done
    done
  done
}

# ── red proof ─────────────────────────────────────────────────────────────────────

PLANT_GO='package cmd

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/runner"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// RED PROOF PLANT (scratch copy only): two planted verdict defects.
//   1. fail-open: once a bundle has MORE recording gaps than the first bundle
//      replayed in the process (every fuzz target replays its baseline first),
//      every non-OK insight is dropped, so a WARN/CRIT check reads OK;
//   2. verdict flip: for roughly half of all bundle contents a CRIT insight is
//      added, so a verdict-neutral change of the recorded bytes flips the verdict.
var (
	redproofOnce     sync.Once
	redproofBaseGaps int
)

func redproofPlant(b *source.Bundle, results []runner.Result, insights []models.Insight) ([]runner.Result, []models.Insight) {
	gaps := 0
	for _, r := range results {
		if r.NotRecorded {
			gaps++
		}
	}
	redproofOnce.Do(func() { redproofBaseGaps = gaps })
	if gaps > redproofBaseGaps {
		kept := insights[:0:0]
		for _, in := range insights {
			if in.Level == "INFO" || in.Level == "OK" {
				kept = append(kept, in)
			}
		}
		insights = kept
	}
	if redproofParity(b) {
		insights = append(insights, models.Insight{Level: "CRIT", Check: "redproof-planted", Message: "planted verdict flip"})
	}
	return results, insights
}

func redproofParity(b *source.Bundle) bool {
	dir, err := os.MkdirTemp("", "redproof-parity")
	if err != nil {
		return false
	}
	defer os.RemoveAll(dir)
	if err := b.Save(dir); err != nil {
		return false
	}
	var paths []string
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			paths = append(paths, p)
		}
		return nil
	})
	sort.Strings(paths)
	h := sha256.New()
	for _, p := range paths {
		rel, _ := filepath.Rel(dir, p)
		h.Write([]byte(rel))
		if data, rerr := os.ReadFile(p); rerr == nil { //nolint:gosec // scratch copy only
			h.Write(data)
		}
	}
	return h.Sum(nil)[0]&1 == 1
}
'

plant() { # tree
  local tree=$1 f="$1/cmd/replay.go" head tail marker='func replayBundle('
  local ret=$'\treturn results, insights, snap'
  local content
  content=$(cat "$f")
  [[ "$content" == *"$marker"* ]] || die "red proof: replayBundle not found in cmd/replay.go"
  head=${content%%"$marker"*}
  tail=${content#"$head"}
  [[ "$tail" == *"$ret"* ]] || die "red proof: 'return results, insights, snap' not found in replayBundle"
  local before=${tail%%"$ret"*} after=${tail#*"$ret"}
  printf '%s%s%s\n%s%s\n' "$head" "$before" $'\tresults, insights = redproofPlant(b, results, insights)' "$ret" "$after" > "$f"
  printf '%s' "$PLANT_GO" > "$tree/cmd/zz_redproof_plant.go"
  log "red proof: planted redproofPlant in the scratch copy ($tree/cmd/replay.go, cmd/zz_redproof_plant.go)"
}

count_fail() { # results target column(4=record 6=deny)
  awk -F'\t' -v t="$2" -v c="$3" '$1==t && $c=="FAIL" {n++} END {print n+0}' "$1"
}
count_seeds() { awk -F'\t' -v t="$2" '$1==t {n++} END {print n+0}' "$1"; }

run_red_proof() {
  local tree="$WORK/tree-plant" ctree="$WORK/tree-control" t rc=0 fr fd n
  # Control: the unplanted scratch copy must pass the same seeds, else the proof means nothing.
  copy_tree "$ctree"
  build_bin "$ctree" "$WORK/control.test"
  sweep "$ctree" "$WORK/control.test" "$WORK/control.tsv" "${VERDICT_TARGETS[@]}"
  copy_tree "$tree"
  plant "$tree"
  build_bin "$tree" "$WORK/plant.test"
  sweep "$tree" "$WORK/plant.test" "$WORK/plant.tsv" "${TARGETS[@]}"
  echo
  echo "Red proof (scratch copy, the checkout is untouched): seeds failing per mode"
  printf '%-40s %6s | %-22s | %-22s\n' target seeds "control fail rec/deny" "planted fail rec/deny"
  for t in "${TARGETS[@]}"; do
    n=$(count_seeds "$WORK/plant.tsv" "$t")
    fr=$(count_fail "$WORK/plant.tsv" "$t" 4)
    fd=$(count_fail "$WORK/plant.tsv" "$t" 6)
    local cr="n/a" cd_="n/a"
    if [[ " ${VERDICT_TARGETS[*]} " == *" $t "* ]]; then
      cr=$(count_fail "$WORK/control.tsv" "$t" 4)
      cd_=$(count_fail "$WORK/control.tsv" "$t" 6)
      [[ "$cr" == 0 && "$cd_" == 0 ]] || { rc=1; echo "  control run FAILED for $t: the unplanted copy is not green"; }
      [[ $(count_seeds "$WORK/control.tsv" "$t") -gt 0 ]] || { rc=1; echo "  control run for $t has no seeds"; }
      if [[ "$fr" -eq 0 || "$fd" -eq 0 ]]; then rc=1; fi
    fi
    printf '%-40s %6d | %-22s | %-22s\n' "$t" "$n" "$cr/$cd_" "$fr/$fd"
  done
  echo
  echo "Note: FuzzWholeBundleReplay asserts no panic and bounded work only, so a verdict defect is invisible to it by design (informational row)."
  if [[ $rc -eq 0 ]]; then
    echo "RESULT: red proof OK: every verdict target fails on the committed seeds in BOTH modes with the planted defect and passes without it"
  else
    echo "RESULT: red proof NOT satisfied (see rows with 0 failures in a mode, or a red control)"
  fi
  return $rc
}

if [[ $RED_PROOF -eq 1 ]]; then
  run_red_proof
else
  run_equivalence
fi
