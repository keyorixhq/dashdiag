# INVARIANTS — DDPARSE-1: parsers fail visibly

Targets: `cmd` · `TestPFVNoSilentZero`, `TestPFVPrefixMonotonicity`,
`TestPFVFormatVariants`, `FuzzParserFailVisible`
(`cmd/replay_parser_failvisible_*_linux_test.go`). Doc: `docs/fuzzing/parser-fail-visible.md`.

1. For a non-empty recorded output a collector either extracts data or surfaces an
   unknown result for that check; zero records is never reported as healthy.
2. The verdict for any prefix of a golden output is never better than for the full
   output, unless the run is visibly unparsed.
3. Verdict-neutral format rewrites (CRLF, tabs, blank lines, KiB, decimal comma,
   thousands separators, localized header words) keep the verdict or make the run
   visibly unparsed.

The tests assert the known-open set exactly (`pfvKnownOpen`): a new hit fails, and
so does a fixed one (drop its entry). Positive control: `TestPFVGoldenProducesRecords`.
Red proofs: planted parsers (`TestPFVRedProof*`).

Does NOT verify: seams outside `pfvSeams()`; list-length shrinkage within one
severity class; that noise is rejected (only that zero records is not healthy).
