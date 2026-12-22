### Testing
- Added a redaction canary oracle: unique marker values of the right shape are planted in a golden capture bundle and in share inputs, and every output that promises to hide a data class is checked, in raw, escaped and encoded forms, for the markers of that class. A planted raw-hostname footer is caught by it. Per-output promises are recorded in `docs/fuzzing/redaction-canary.md`.
