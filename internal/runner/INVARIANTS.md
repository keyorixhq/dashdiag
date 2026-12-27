# internal/runner — invariants

The runner fans a slice of `Collector`s out across goroutines, bounds each with
its own timeout, recovers panics, and keeps the whole run bounded even when a
collector ignores its context. These are the lifecycle and resource-hygiene
invariants the package must preserve; RN1 fuzz targets
(`rn1_lifecycle_fuzz_test.go`, `rn1_exechygiene_fuzz_linux_test.go`) are the
standing guards, each with a red/green proof.

## Runner lifecycle (`RunAll` / `runOne`)

1. **Every collector yields exactly one `Result`.** `len(results) == len(collectors)`
   on both the live (concurrent) and replay (serial `GapCount`) paths.

2. **A timed-out collector is never a silent OK.** A collector that misses its
   deadline (a ctx-ignoring hang, or a ctx-respecting but slow collector) returns
   `Result.Err` set to `context.DeadlineExceeded`/`Canceled` with `Result.Data ==
   nil`. A panicking collector returns a non-nil `Result.Err` ("collector X
   panicked"). This is the runner half of the product's "unverified, never a
   silent OK when a signal could not be read" guarantee — downstream,
   `analysis` turns that `Result.Err` into an INFO *unverified* insight.

3. **Wall time is bounded by the single longest timeout, not by collector count.**
   The result channel closes within `max(timeout_i) + collectGrace + scheduling`
   — concurrency, never serialization. A ctx-ignoring collector cannot extend the
   run beyond its own `Timeout() + collectGrace`.

4. **An abandoned collector goroutine is bounded and drainable, never a permanent
   leak.** When a ctx-ignoring collector misses its deadline, `runOne` synthesizes
   a timeout `Result` and leaves the `Collect` goroutine parked. Because `done` is
   **buffered (cap 1)**, that goroutine's eventual late send never blocks, so the
   goroutine exits the moment its blocking call returns. Across a run, the number
   of abandoned goroutines equals exactly the number of collectors still inside an
   uncancellable call — no other goroutine leaks. *If `done` is ever unbuffered,
   invariant 4 breaks: the late send blocks forever and the goroutine leaks
   permanently (RN1 O1 red proof).* 

5. **Determinism.** For a fixed set of collectors with outcome-deterministic
   behaviour, the aggregated report (results keyed by name) is identical
   regardless of the nondeterministic completion order.

6. **Output is passed through, except for unsafe text.** `RunAll` neither drops nor
   duplicates a collector's `Data`; aggregate output equals the sum of what the
   collectors produced, with one exception (invariant 11).

## Collector-execution path (`source.Live.Run` → `platform.RunHardened`)

7. **No fd leak.** Every exec closes its stdout/stderr pipes on all paths
   (success, non-zero exit, timeout-kill, signal-ignoring kill): `cmd.Run` always
   `Wait`s.

8. **No leftover process.** `cmd.Run` reaps the child on every path (BUG-021); no
   zombie and no orphan parented by dsd survives the call. A signal-ignoring child
   is still reaped because `exec.CommandContext` cancels with `SIGKILL`, and
   `cmd.WaitDelay = platform.ExecWaitDelay` force-kills a child that outlives its
   context.

9. **Captured output is bounded.** stdout/stderr are read through
   `source.NewCapWriter(source.MaxCapturedOutput)` (64 MiB/stream), so a flooding
   child cannot exhaust memory.

10. **No temp file of dsd.** The exec path leaves no file behind (a pinned TMPDIR
    tree is byte-for-byte unchanged across a run).

## Ingestion boundary (`sanitizeResult`)

11. **Collector text is sanitized at ingestion.** Every string in `Result.Data` (fields,
    list elements, map keys and values) and the text of `Result.Err` is passed through
    `source.SanitizeText` in `runOne`, on the success, error and panic paths: control
    characters, ESC and C1 introducers, CR and bidirectional formatting runes are removed,
    `\n` and `\t` are kept, and an error keeps its `errors.Is` chain. If the value cannot be
    walked (nested deeper than the limit) `Data` is dropped and `Err` is set, so it reaches
    analysis as an unverified check, never as raw data. Guards: `sanitize_test.go`
    here and `source/textsafety_tree_test.go`, plus `ingest_guard_test.go`, which fills
    every string of every type in `internal/models` with hostile text and runs it through
    `sanitizeResult`, and fails if a model type gains an unexported field or a byte-slice
    field (text the walk cannot reach) or is missing from `modelRegistry`. The raw bytes
    under `source` (bundle evidence) are out of scope by design.

12. **A collector result never holds a NaN or Inf past ingestion.** `sanitizeResult` also
    walks every float of `Result.Data` (`source.FirstNonFinite`, same fields as
    `encoding/json` sees). One non-finite value drops `Data` and sets `Err` (an error the
    collector returned with it stays in the chain), so analysis reports the check as
    unverified instead of a measured 0, and the report stays encodable. Guards:
    `finite_guard_test.go` (every model type with every float set to NaN, +Inf and -Inf;
    `FuzzIngestionFinite`) and `source/finite_test.go`. Parsers still reject such values
    themselves (`parsefloat_governance_test.go`); this is the backstop.
