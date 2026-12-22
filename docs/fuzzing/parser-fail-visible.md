# Parsers must fail visibly (DDPARSE-1)

A monitoring tool has a fail-open class: a tool prints something the parser does
not understand (another format, another locale, another version, a truncated
output), the parser extracts nothing, and the collector reports "healthy".

## The shared rule

> For a non-empty recorded output, a collector must either **extract data** or
> **surface an "unparsed/unknown" result for that check**. It must never turn
> "I understood nothing" into an all-clear.

"Surface an unknown result" means one of: the collector returns an error, the
result is marked not-recorded, or an insight for that check is `Unverified`.

## Where the oracles run

On the replay path: a `source.Bundle` (`PutCmd`, `PutFile`, `PutGlob`, ...) served
by `source.Replay` through `replayBundle`, i.e. the real collectors, the real
analysis and the real insight levels. No second parser implementation. The seams
reuse the whole-bundle harness (`cmd/replay_wholebundle_verdictflip_fuzz_test.go`).
Code: `cmd/replay_parser_failvisible_linux_test.go` (seams, oracles) and
`cmd/replay_parser_failvisible_oracles_linux_test.go` (tests, red proofs, fuzz).

A *seam* is one recorded output: the text it controls, how to read "records
extracted" from the collector data, and the insight checks that report on it.
Its *verdict* is the highest severity (ok/warn/crit) among the seam's insights,
plus an *unknown count* (collector error, not-recorded, `Unverified` insights).
A run is "visibly unparsed" when its unknown count exceeds the reference run's.

## Oracle 2 — NO-SILENT-ZERO

Replace the recorded output with non-empty text of another shape (random words,
another tool's header, an HTML error page, one line of binary noise, localized
prose, a JSON error object). If the parser extracted **zero** records, the check
must not be healthy: it must be worse than ok or visibly unparsed.

Does NOT verify: that the parser rejects noise (extracting a record from noise is
a separate over-acceptance question, only reported); anything about empty output
(empty is a legitimate "nothing to report" for many tools); seams with no
separate record to count (`records = -1`, listed as undecidable).

## Oracle 3 — PREFIX MONOTONICITY

For a golden output, take every cut (every byte, capped at 300 evenly spaced
cuts, plus every line boundary). The verdict for a prefix is never better than
for the full output, unless the prefix is visibly unparsed.

Does NOT verify: that the *count* of a list shrinks sensibly (only the severity
class is compared); that a prefix is detected as truncated (only that it does not
look better); inputs the tool can emit atomically (single-number sysfs files) are
judged by the same rule and classified afterwards. The empty prefix is excluded.

## Oracle 4 — FORMAT VARIANTS

Metamorphic rewrites that must not change the verdict: CRLF line ends, tabs for
spaces, trailing and leading blank lines, `kB` to `KiB`, decimal comma, thousands
separators, localized header words. Either the verdict (severity class and
"extracted something") is the same, or the run is visibly unparsed.

Does NOT verify: that each rewrite is something the real tool can emit (live
execution forces `LC_ALL=C`; a foreign bundle can carry any locale); tools whose
output the seams do not cover.

## Fuzz target and red proofs

`FuzzParserFailVisible` picks seam, oracle and input (noise / cut / transform)
from the bytes. Seams with a known open hit for the chosen oracle are skipped
there; the unit tests assert the known-open set exactly (a new hit fails, and so
does a fixed one).

Red proofs use planted parsers: one that returns zero records and a healthy
verdict (caught by oracle 2), one that counts a truncated trailing line as zero
errors (caught by oracle 3; its fixed twin, which reports unknown without the
footer, passes), and one that only understands LF (caught by oracle 4).

## Not covered

The oracles cover the seams listed in `pfvSeams()`. Collectors outside the
whole-bundle seam set (anything needing `/proc` trees, many-file reads, cloud
metadata, network probes) are not covered; adding a seam is one table entry.
