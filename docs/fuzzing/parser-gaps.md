# Parser gap fuzz targets (DD-FUZZ-GAPS-1)

Seven fuzz targets cover collector code that no earlier target reached, and each one
checks a property a parser must keep for any input. Fourteen verdict errors found with
them (S1..S14) are fixed with tests that fail on the code before the fix.

All targets are in `internal/collectors/fuzz_gap_linux_test.go` and run on the replay
seam (`source.NewBundle` / `source.NewReplay`), so they need no root, no network and
no tools on the host. `scripts/fuzz-discover.sh` finds them without a registry entry.

## Targets and properties

| Target | Reaches | Property |
| --- | --- | --- |
| `FuzzGapCVE` | `checkCVEDNF`, `checkCVETDNF`, `checkCVEZypper`, `checkCVEPacman` | The whole-id match holds in both directions: a record that names the CVE (`CVE-2024-1234`, not `CVE-2024-12345`, not `XCVE-2024-1234`) reads VULNERABLE, and a text with no such record never does. A failed tool with no output reads UNKNOWN. dnf output that is only the "Last metadata expiration check" banner is NOT_AFFECTED. A status is never empty. |
| `FuzzGapFirewall` | `parseNFTRuleset`, `parseIPTList` | Prepending one independent table (or chain) with one rule adds exactly one rule and one chain, changes nothing else and makes the firewall Active. Active is true exactly when there is at least one rule. Long lines are not special. |
| `FuzzGapSudoers` | `parseSudoersFile` | An extra `NOPASSWD` line is always listed first and nothing else changes; comment and blank lines never matter. The timeout is never negative. A `NOPASSWD:` tag in front of a command is never lost, whatever option words (`TYPE=`, `CWD=`, an unknown `KEY=value`), host-spec layout (`h1=/bin/a:h2=...`) or runas group surround it. |
| `FuzzGapLineTables` | `parseVLANConfig`, `parseAuditctlRules`, `parseAuditEventCount`, `parseFstabDrifts`, and small helpers | Two inputs joined by a newline give the sum of both. |
| `FuzzGapStorage` | iSCSI, multipath, DRBD, bonding, IPMI, ZFS status merge, GPU process and `iw` parsers | The result is JSON-encodable, repeatable, and never has more entries than input lines. |
| `FuzzGapNumbers` | `collectPVEPerf`, `parseSysPingOutput` | Measured numbers are finite and in range (loss in 0..100, RTT not negative). |
| `FuzzGapFiles` | `parseCrontabFileChecked`, `bindParseZoneFile` | A file parser that can follow includes returns in a bounded time, even for a cycle. |

## What was removed from the first draft

The first version of the targets skipped every input with a line over 60000 bytes and
excluded a set of phrases ("no patch", "nothing to do") from the zypper check, because
the parsers got those inputs wrong. Both exclusions are gone: the parsers are fixed,
and the targets now run on those inputs.

## Errors found (S1..S14)

| Id | Where | Was | Now |
| --- | --- | --- | --- |
| S1, S13 | `checkCVETDNF`, `checkCVEPacman` | `CVE-2024-1234` matched inside `CVE-2024-12345` | whole-id match (`cvedata.MentionsCVE`) |
| S2.0 | `checkCVEDNF` | an advisory whose description says "no match" read NOT_AFFECTED | an advisory record always wins over a message |
| S2.1 | `checkCVEDNF` | the "Last metadata expiration check" banner alone read VULNERABLE | NOT_AFFECTED: dnf prints the banner before every command, so it is a status line, not a result. With an empty cache dnf exits non-zero with no output, which stays UNKNOWN |
| S3 | `checkCVEZypper` | a needed row with "no patch" in its summary read NOT_AFFECTED | only the table columns decide; free text outside the table is the message |
| S4 | `parseSudoersFile` | `Defaults !use_pty` set `SudoDefaultsPTY` | negation is honoured; the last unscoped setting wins; a scoped setting only adds |
| S5 | `parseSudoersFile`, darwin | a trailing comment mentioning NOPASSWD listed the user | `#` starts a comment unless escaped, quoted or followed by a digit (`#1000` is a user id) |
| S6, S7 | `parseSudoersFile`, darwin | `NOPASSWD: /bin/ls, ALL` and `NOPASSWD:SETENV: ALL` for the user `ALL` were skipped | tags stack and stay in force until `PASSWD:` |
| S8 | `parseSudoersFile`, darwin | a backslash-continued rule listed the user as `NOPASSWD:` | continuation lines are joined first |
| S6/S7 follow-up | `parseSudoersRule` | the first fix lost `NOPASSWD` after option words (`TYPE=... ROLE=... NOPASSWD: ALL`) and after a host-spec colon without spaces; the base listed both | option words are skipped, host specs split without spaces (not at tag, digest or escaped colons), and a tag the walk cannot place still lists the user (user `ALL` is taken as all commands) |
| S9 | `parseNFTRuleset` | a table with only a named counter, quota, limit, ct helper, secmark or synproxy was an active firewall | named objects are not rules |
| S10 | `parseNFTRuleset`, `parseIPTList`, `parseVLANConfig`, sudoers | a line over 64 KiB ended the scan silently (no firewall) | whole text is read; the sudoers reader reports a line it cannot read as unverified |
| S11 | `parseIPTList` | rules jumping to chains named `num...` or `target...` were dropped | only the real header is skipped |
| S12 | `parseVLANConfig` | an interface named `Name5` was dropped | only the real header lines are skipped |
| S14 | `parseSysPingOutput` | `packet loss -1%` was accepted | a loss outside 0..100, NaN or Inf is not parsed |

## Running a target

```
go test ./internal/collectors -run '^$' -fuzz '^FuzzGapCVE$' -fuzztime 2m
```

A failing input is written to `internal/collectors/testdata/fuzz/<Target>/`. Commit it
with the fix so it replays as a plain test.

## Reading a line-based input

`bufio.Scanner` over a string stops at 64 KiB per line and, unless `Err()` is read,
looks like the end of the input. For text already in memory use `newLineReader`
(`internal/collectors/line_reader.go`): it has the `Scan/Text/Err` shape and no limit.
For a file or a command stream, read `Err()` and treat an error as "unverified", never
as "nothing found" (`readSudoersLines` does this).
