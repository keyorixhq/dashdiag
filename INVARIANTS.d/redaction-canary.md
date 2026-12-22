# Redaction canary oracle

- Every (output, data class) pair that docs/fuzzing/redaction-canary.md marks as promised must
  contain no planted marker of that class (`cmd/redaction_canary_test.go`).
- The red proof (`TestRedactionCanaryRedProof`) must keep failing the oracle on a planted raw-hostname
  footer and on an unsanitized bundle claimed as sanitized; an oracle change that makes it pass silently is a regression.
- Classes with no promise are surveyed, never failed. Changing a promise means changing the doc and `promisedShare` / `promisedBundle` together.
