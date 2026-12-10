# Release signing (minisign)

DashDiag releases can be cryptographically signed so that `dsd update` and the
install one-liner verify a release was published by the project — not just that it
downloaded intact. This closes the **single-origin gap**: a compromised or
MITM'd release origin can serve a tampered binary *and* a matching
`checksums.txt`, but it cannot forge an Ed25519 signature without the secret key.

We use [minisign](https://jedisct1.github.io/minisign/): tiny single-file
signatures, no transparency log, no online service — it fits DashDiag's no-cloud,
air-gapped-friendly ethos. The self-updater verifies the signature **in-binary**
(`internal/selfupdate/minisign.go`, stdlib + `x/crypto/blake2b` only), so no
external tool is required on the host.

## Status: active

The maintainer key has been generated and embedded. `dsd update` now **requires**
a valid `checksums.txt.minisig` on every release (fail closed); the release
workflow signs it automatically since `MINISIGN_SECRET_KEY` is set.

The private key itself was generated on the maintainer's laptop outside any git
repo, backed up into a password manager, and the local copy deleted once the two
GitHub Actions secrets below were set — it never touched this codebase or a
commit.

Verified end-to-end on the first release to actually carry it, v1.17.2
(2026-07-06) — not just "the workflow step didn't error": downloaded the real
`checksums.txt`/`checksums.txt.minisig` from that release and ran
`minisign -Vm` against them for real, confirmed "Signature and comment
signature verified." (One real bug surfaced getting there: `apt-get install
minisign` doesn't exist on the release runner's `ubuntu-22.04` even with
`universe` enabled — fixed by fetching minisign's own pinned+checksummed
upstream binary instead of relying on OS package availability.)

## Activating (for reference / key rotation)

1. **Generate the keypair** (keep `minisign.key` offline and backed up; never
   commit it):

   ```sh
   minisign -G -p minisign.pub -s minisign.key
   ```

   `minisign.pub` is two lines: a comment and the base64 **public key line**.

2. **Embed the public key** (the base64 line, *not* the comment) in two places —
   they must match:

   - `internal/selfupdate/signingkey.go` → `const MinisignPublicKey = "<line>"`
   - `install.sh` → `MINISIGN_PUBKEY="<line>"`

3. **Add the secret key to GitHub Actions** as repository secrets:

   - `MINISIGN_SECRET_KEY` — the full contents of `minisign.key`
   - `MINISIGN_PASSWORD` — the key's password (omit/empty if you generated it
     with `-W`, passwordless)

4. Cut a release. The workflow signs `checksums.txt` → `checksums.txt.minisig`
   and attaches it. From then on every release is signed, and `dsd update`
   **requires** a valid signature (fail closed).

> Rotation: replace the public key in both files and the `MINISIGN_SECRET_KEY`
> secret, then cut a release. Binaries built with the old key won't auto-update
> across the rotation boundary — document a manual re-install for that hop.

## How verification works

| Path | Verifier | On failure |
|---|---|---|
| `dsd update` | in-binary (`verifyMinisign`), always on once a key is embedded | **aborts the update** (fail closed); a release with no `.minisig` is also refused |
| `install.sh` | the `minisign` tool if present (best-effort) | aborts on a *bad* signature; only warns if the tool or signature is absent (the checksum already guaranteed integrity) |

The signature covers `checksums.txt`; the per-artifact sha256 in that file then
covers each binary. Authenticity (signature) + integrity (hash).

## Verifying a release by hand

```sh
# fetch the artifacts for a release
ver=v0.8.7
base="https://github.com/keyorixhq/dashdiag/releases/download/$ver"
curl -fsSLO "$base/checksums.txt"
curl -fsSLO "$base/checksums.txt.minisig"

# verify the signature with the project's public key (the same line is
# embedded in install.sh and internal/selfupdate/signingkey.go)
minisign -Vm checksums.txt -P "RWQizEodTN8n2wK3eKHLT4lSwCbtKxXvMbzGXV4A7xhvhrVS4vucCljR"

# then verify your downloaded binary against the now-trusted checksums
sha256sum -c checksums.txt --ignore-missing
```

A `Signature and comment signature verified` line means `checksums.txt` is
authentic; the `sha256sum -c` step then confirms your binary matches it.

## Build provenance (GitHub attestations) — always on, no key required

Every release artifact (binaries, `.deb`/`.rpm`, AppImages, the SBOM, `checksums.txt`) also
carries a GitHub-native build-provenance attestation (`actions/attest-build-provenance`
in `release.yml`), independent of minisign and active on every release, not just
after a maintainer generates a key. It proves a different fact than the
signature: minisign proves "signed by whoever holds the maintainer's private
key" (only as strong as how well that key is protected); the attestation proves
"built by this exact GitHub Actions run, from this exact tagged commit," via a
short-lived Sigstore-issued certificate — no key for anyone to generate,
protect, or leak. The two are complementary, not redundant: a compromised or
careless maintainer machine hand-building and minisign-signing a tampered
binary would pass the signature check but fail attestation.

Verify with the GitHub CLI (no separate tool to install):

```sh
gh attestation verify dsd-linux-amd64 --owner keyorixhq
```

A `success` line naming the `dashdiag` repo and the `release.yml` workflow means
this exact file was produced by that exact CI run.

## Container image (cosign)

minisign signs `checksums.txt`, which has no equivalent for an OCI image, so the
`image` job in `release.yml` signs the pushed image digest with cosign keyless
(GitHub OIDC, no key to manage) and attests its build provenance. Verify with:

```sh
cosign verify ghcr.io/keyorixhq/dashdiag:1.2.3 \
  --certificate-identity-regexp '^https://github\.com/keyorixhq/dashdiag/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```
