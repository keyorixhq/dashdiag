# Redaction canary oracle

The tool's share and capture outputs are meant to leave the host. This note
records, per output, which data classes the code and docs promise to hide and
which they keep. The canary oracle (`cmd/redaction_canary_test.go`, matching
engine in `internal/canaryoracle`) plants unique marker values where a real
host would have such data and checks that outputs which promise to hide a class
do not contain the marker in any common encoding.

Sources of the promises: `internal/share/redact.go`,
`internal/source/sanitize.go`, `docs/THREAT_MODEL.md` sections 2 and 6,
`PRIVACY.md`, `cmd/mcp.go`. Redaction everywhere is documented as best-effort.

## Promise table

H = hostname, IP = IPv4/IPv6, MAC, SER = serial number, USR = username,
EML = email, TOK = secrets/tokens in command lines, env and files,
CLD = cloud instance id, KSN = kube secret names.
`yes` = promised, `no` = documented as kept or not handled, `v4` = IPv4 only,
`path` = only the `/home/<user>` or `/Users/<user>` path form,
`aws` = AWS EC2-family prefixes only (`i-`, `vol-`, `eni-`, `snap-`).

| Output | H | IP | MAC | SER | USR | EML | TOK | CLD | KSN |
|---|---|---|---|---|---|---|---|---|---|
| share text / md / html (default) | yes | yes | yes | labeled value | path | yes | yes | aws | no |
| share blob (decoded JSON payload) | yes | yes | yes | labeled value | path | yes | yes | aws | no |
| share with `--keep-hostnames` / `--keep-ips` | kept on request | kept on request | yes | as above | as above | yes | yes | aws | no |
| share with `--no-redact` | no (explicit opt-out) | no | no | no | no | no | no | no | no |
| capture bundle, `--sanitize` (default) | no | no | no | no | no | no | yes | no | no |
| capture bundle, `--sanitize --identifiers` | yes (manifest too) | v4 | yes | no | no | no | yes | no | no |
| capture bundle, `--no-sanitize` | no | no | no | no | no | no | no | no | no |
| MCP `dsd_share` | as share default, no opt-out | | | | | | | | |
| MCP `dsd_health` / `dsd_replay` / `dsd_diff` | no | no | no | no | no | no | yes (JSON string leaves) | no | no |
| MCP `dsd_capture` | as capture, per `sanitize` / `identifiers` inputs | | | | | | | | |
| `dsd health --json`, `--report`, baselines under `~/.dsd` | no (local files, not meant to leave) | | | | | | | | |
| fixture export | not present in this tree | | | | | | | | |

Known kept-by-design items for the bundle: probe-target IPs inside command
index keys (replay looks results up by the literal command key); loopback and
unspecified addresses everywhere. Documented gaps: IPv6 and disk serials in
bundles.

## Data classes with no promise anywhere

Kube secret names, usernames outside `/home/<user>` paths (for example in
`who` output), cloud ids other than AWS, free-text log lines quoted in a
finding, secrets given as separated flags (`-p value`).

## One variant per input

A bundle is checked in three variants: no redaction, `sanitize`, and `sanitize+identifiers`.
`FuzzRedactionCanary` checks one of them per input, picked by `enc>>3` (mod 3) of the
encoding byte, instead of all three. The golden tarball is read once per process and
staged to one directory; each input loads its own bundle from that directory, so no mutable
bundle is shared between inputs. All three variants stay covered by the fuzz seeds and by
the ordinary canary tests (`TestRedactionCanary`, `TestRedactionCanaryRedProof`,
`TestCanaryGoldenStagingMatchesTarball`). Measured under other load, same
parallelism: 100 executions in 40 s before, 414 after.

## What the oracle does and does not verify

- Verifies: for each (output, class) with a promise, none of the planted
  markers of that class appears in the output bytes, in the decoded blob, in
  archive member bytes or member names, in raw, JSON-escaped, URL-encoded,
  HTML, hex or base64 forms, or as a 12-character fragment.
- Control: the same data rendered with redaction off must contain the marker,
  otherwise the pair is reported as "not reached" and is not counted as a pass.
- Does not verify: classes with no promise (they are listed in the survey, not
  failed), semantic sensitivity of free text, markers shaped differently from
  the planted shapes, encodings beyond those the scanner knows, or that a
  redaction placeholder is stable or useful.
