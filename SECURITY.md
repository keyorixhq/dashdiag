# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| Latest release | ✅ Security fixes |
| Previous minor | ✅ Critical fixes only |
| Older | ❌ Not supported |

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Email: **abeshkov@keyorix.com**

We acknowledge within 48 hours and provide an initial assessment within 7 days.

Include: description, reproduction steps, affected version (`dsd --version`).

## Threat Model

DashDiag is a **read-only local CLI tool**.

### What DashDiag does
- Reads `/proc`, `/sys`, and system files on the local machine
- Executes read-only system commands (`timedatectl`, `systemctl show`, etc.)
- Saves state to `~/.dsd/` (local usage counters, and one full snapshot per
  `dsd health` run that includes the hostname; the newest 48 per host are kept,
  see PRIVACY.md "What dsd stores locally")
- Optionally uploads snapshots to `dashdiag.sh` (if `--share` is used — not yet implemented, see PRIVACY.md)
- Captures, replays, and diffs portable bundles (`dsd capture`/`replay`/`diff`/
  `migrate certify`), and best-effort redacts them before sharing
  (`dsd capture --sanitize`, `dsd sanitize`); self-updates via a signed,
  fail-closed release channel (`dsd update`)

See **[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)** for the detailed model of
the three surfaces above where dsd processes data it didn't just read live
off the local host — bundle ingestion, sanitization guarantees/limits, and the
self-update trust chain.

### What DashDiag never does
- Writes to system directories (`/etc`, `/var`, `/sys`, `/proc`) — one opt-in
  exception: `dsd hook install`'s "systemd timer" option writes
  `/etc/systemd/system/dsd-health.{timer,service}`, and only if the operator
  selects it and has (or is granted via `sudo`) the privilege to do so. Every
  other install/update path stays under `~/.dsd/`.
- Starts a daemon or background service on its own (only on request:
  `dsd health --watch` in the foreground, `dsd mcp` started by your AI client,
  or the systemd-timer option of `dsd hook install`)
- Opens listening network ports
- Modifies system configuration
- Requires root privileges (graceful fallback if not available)

### Network egress — stated guarantee, not just an omission

Core diagnostics (`dsd health`, `dsd security`, `dsd disk`, etc.) make **zero
outbound network calls by default** — every collector reads local
files/`/proc`/`/sys` or execs a local tool. Every code path that can dial out
on its own initiative is gated behind one policy,
`platform.NetworkAllowed()`, which defaults to false; a separate, smaller set
of commands (`dsd fleet`, `dsd tls --endpoint`, `dsd update`) dial out
ungated because the network action IS the command the operator just typed,
naming the target themselves.

**[PRIVACY.md's "Network calls" section](PRIVACY.md#network-calls)** is the
authoritative full list of every call site in both categories — this file
doesn't attempt to enumerate them, so it can't fall out of sync as new
gated collectors are added. No telemetry, no phone-home, no background
connections: with the default left alone (no `--network`,
`DSD_ALLOW_NETWORK` unset), dsd makes zero outbound calls of any kind —
verifiable with `strace -f -e trace=network` on a plain `dsd health` run
that doesn't pass `--network`.

## Verifying a Release

Release binaries are signed with [minisign](https://jedisct1.github.io/minisign/):
the signature covers `checksums.txt`, which in turn lists the hashes of the
binaries (see `docs/RELEASE_SIGNING.md`). The container image
(`ghcr.io/keyorixhq/dashdiag`) is signed separately with cosign (keyless).

- `dsd update` verifies the minisign signature in-binary and fails closed on a
  bad or missing signature.
- `install.sh` verifies it only when the `minisign` tool is installed. It
  aborts on a bad signature, but only warns when the tool or the signature is
  missing; pass `--require-signature` to make that a hard failure.

To verify a downloaded release by hand (the public key is the one embedded in
`install.sh` and `internal/selfupdate/signingkey.go`):

```bash
minisign -Vm checksums.txt -P "RWQizEodTN8n2wK3eKHLT4lSwCbtKxXvMbzGXV4A7xhvhrVS4vucCljR"
sha256sum --check --ignore-missing checksums.txt
```

To verify the container image:

```bash
cosign verify ghcr.io/keyorixhq/dashdiag:<version, no leading v> \
  --certificate-identity-regexp '^https://github\.com/keyorixhq/dashdiag/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Every release artifact also carries a GitHub build-provenance attestation,
independent of minisign:

```bash
gh attestation verify dsd-linux-amd64 --owner keyorixhq
```

## Security-Relevant Configuration

`~/.dsd.yaml` — not encrypted, do not put secrets here.
`~/.dsd/state.json` — local usage counters only, no passwords or tokens, never sent anywhere.
`~/.dsd/baselines/` — run snapshots with the hostname and system data; treat like a report file.

All dependencies must have permissive licenses (MIT, Apache 2.0, BSD).
GPL/AGPL dependencies are not permitted. Verify: `go-licenses check ./...`
