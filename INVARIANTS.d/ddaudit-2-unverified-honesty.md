# INVARIANTS — DDAUDIT-2: a check that could not run never reads as clean

Targets: `cmd` · `TestDDAuditUnverifiedHonesty`, `TestDDAuditControlDishonestCollector`,
`TestDDAuditControlDishonestRenderer`, `TestDDAuditExclusionTableChecksBothWays`
(`cmd/ddaudit_*_linux_test.go`). Doc: `docs/fuzzing/unverified-honesty.md`.

1. When an input a collector depends on is denied, unreadable, cut short by an error,
   timed out or garbled, the check is reported not-checked with a reason that fits the
   failure, and no surface carries an all-clear sentence.
2. The verdict and exit code floor at WARN for such a check, except that a
   permission failure for a non-root run is needs-root and does not floor.
3. Text, JSON, YAML, Markdown, HTML, share, Prometheus, Nagios and the exit code agree
   for every injected failure; a baseline diff never reads a move into or out of
   Unverified as an improvement.

The tests assert the exclusion table exactly: a new failing cell fails, and so does a
listed cell that no longer fails (drop its entry). Positive controls:
`TestDDAuditControl*`. Non-vacuity floors are in `cmd/ddaudit_linux_test.go`.

Does NOT verify: inputs the golden bundle does not record; that not-found, empty or
shortened reads of optional inputs are reported (they can be normal); platforms other
than linux.
