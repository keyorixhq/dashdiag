# Release compatibility replay

Bundles written by an earlier release must replay on HEAD with the same
verdict, or with a documented difference. This page describes what is
checked, how, and what is not.

## Bundle format

`dsd capture --raw` writes a gzipped tar of a directory tree
(`internal/source/persist.go`, `tarball.go`). `Manifest.Format` is
`raw-v1` (`source.FormatVersion`); `Load` refuses any other value.

| Entry | Content |
|-------|---------|
| `manifest.json` | header: `format`, `host`, `os`, `goos`, `distro_id`, `init_system`, `kernel`, `dsd_version`, `created`, `note` |
| `files/index.json` + `files/blobs/*` | recorded file reads (bytes, or absent / permission error) |
| `commands/index.json` + `commands/blobs/*` | recorded commands (argv, stdout, stderr, exit, absent) |
| `globs.json`, `dirs.json` | glob and directory listings |
| `direrrs.json`, `links.json`, `stats.json`, `statfs.json` | failed listings, readlink, stat, statfs records |

`hw-snapshot.sh` tarballs are a second, file-layer-only input
(`FromSnapshot`); no committed fixture of that kind exists.

## Format changes per release

The format string has not changed since `raw-v1` was introduced. Tables
were added as optional files, so older bundles load with the table empty.
Release = first changelog entry dated on or after the commit (the repo
has no git tags; same-day releases are ambiguous).

| Change | Commit | Date | Release |
|--------|--------|------|---------|
| `raw-v1`, manifest, files, commands, globs, dirs | 04bfc8a2 | 2026-06-14 | 0.10.0 (commit title) |
| `links.json` (readlink) | 777ae8a2 | 2026-06-15 | 0.10.1 to 0.14.0 (same-day) |
| `stats.json` | 723bb340 | 2026-06-16 | 1.0.1 to 1.0.4 (same-day) |
| `statfs.json` | 086d5ad1 | 2026-06-16 | 1.0.1 to 1.0.4 (same-day) |
| manifest `goos` (cross-platform guard) | 4ad6f250 | 2026-06-19 | 1.4.1 to 1.5.1 (same-day) |
| manifest `distro_id`, `init_system` | 1791bfab | 2026-06-29 | 1.12.0 to 1.14.0 (same-day) |
| `direrrs.json` | 56b48e11 | 2026-10-27 | 2.5.0 |
| replay serves service-state probes from the bundle (#1324) | c697160d | 2026-12-21 | Unreleased (after 2.9.0) |

Nothing has been removed from the format. `PlatformFamily()` infers the
family from `os` when `goos` is absent.

## What is promised

- `COMPATIBILITY.md` covers `dsd health --json`, not the bundle. For
  bundles the commitment is: a `raw-v1` bundle written by any release
  loads on HEAD, and unknown fields, tables and recorded commands from a
  newer writer are ignored.
- Verdict class (`OK`/`WARN`/`CRIT`) and the exit code derived from it are
  expected to stay stable for a fixed bundle. A change is allowed only when
  it is listed in `testdata/compat/DOCUMENTED-CHANGES.tsv` with the
  changelog line that explains it.
- Not promised: wording, `raw` objects, per-check detail, a bundle with a
  different `format` value.

## Machinery

| Item | File | Runs in CI |
|------|------|------------|
| Fixture table | `testdata/compat/MANIFEST.tsv` | read by tests |
| Documented differences | `testdata/compat/DOCUMENTED-CHANGES.tsv` | read by tests |
| Parser shape pin | `internal/source/compat_shape_test.go`, `testdata/compat/SHAPE.tsv` | yes |
| Forward compatibility | same file (`TestCompatForwardUnknownFields`) and `cmd/compat_replay_test.go` | yes |
| Verdict replay vs manifest | `cmd/compat_replay_test.go` | yes |
| Old-binary differential | `scripts/compat-old-binary-diff.sh` | no, manual |

Regenerate the shape pin with `COMPAT_UPDATE_SHAPE=1 go test ./internal/source -run TestCompatBundleShape`.
When a fixture is added, add its row to `MANIFEST.tsv` (path, sha256,
first commit and release, content commit and release, expected verdict and
exit, basis).

## What the checks do not verify

- Expected verdicts in the manifest are derived from the committed golden
  check map at the content commit, not by running the old binary (an old
  tree cannot be built without network access to its module versions).
  They show agreement with what the project recorded then, not with an
  independent oracle.
- The shape pin is generated from HEAD; it detects change, not wrongness.
- Only two real bundles exist, both from one Debian 13 VMware guest.
  Other distros, container and cloud captures are not covered. The 27
  `fixtures/*.yaml` files are `dsd mock` inputs, not bundles, and are out
  of scope.
- Verdict class and exit code are coarse; the per-check map is compared to
  the golden file, but check detail text and insights are not.
- Forward compatibility is tested with synthetic additions (extra fields,
  one extra command, one extra file), not with a real newer release.
