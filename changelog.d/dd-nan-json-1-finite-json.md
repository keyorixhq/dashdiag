### Fixed
- One NaN or infinite number from a collector no longer makes `dsd health --json` print nothing. A result that holds such a number is reported as an unverified check instead of a measured 0, and if a JSON or YAML report still cannot be written, dsd prints the reason to stderr and exits 3 instead of leaving an empty output behind a normal exit code. The same exit 3 applies to the other `--json` commands.
- `ipmitool` sensors reading `nan` or `inf` are skipped as not read; `nan` and `inf` in the load average, the thermal files, cpu MHz, pressure (PSI), postgres replay lag, ping RTT and dmesg offsets are rejected instead of stored.
- The unique remote IPs of `dsd sessions` are listed in sorted order instead of a different order on every run.

### Changed
- The CI test timeout is 1200 s (it was 600 s; the cmd package takes 400 to 500 s with the race detector).
