# INVARIANTS — DDRO-1: read-only promise, static versus observed

Targets: `cmd` · `TestReadonlyStaticExtractor` (+ `_RedProof`), `scripts/readonly-observe.sh`
(+ `--selftest`, `TestReadonlyObserveSelftest`).

1. Every literal binary the code requests is in `execAllowlistContract` with a matching
   read-only prefix, and every literal file path is under the read roots (reviewed exceptions
   are listed with a reason). Fixture bundles may carry commands from older builds only if
   pinned in `staleFixtureCommands`.
2. An observed run of the binary (strace) shows no non-allowlisted program, no write-type
   syscall outside the throwaway directory, no network connect unless enabled, no ptrace.
   Hits caused by allowlisted helper tools are reported with the program name and classified
   by hand; they are not silently accepted.

Does NOT verify: reads, write content, paths needing root, tools absent on the tracing host,
run-time-built commands and paths. Red proof: the planted-writer and hand-written logs in
`testdata/readonly-observe/` must be flagged; disabling the write check fails 12 self-test cases.
