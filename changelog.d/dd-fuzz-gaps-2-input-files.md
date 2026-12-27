### Behaviour changes (read before upgrading)

- **Input that was silently accepted is now an error** (`dsd compare`, `dsd decode`, `dsd tls`, `--policy`, `dsd fleet`). `dsd compare` and `dsd decode` reject a JSON document that is not a dsd report (`{}`, `null`, `{"error":"..."}`), also with `--json`; `dsd compare` rejects a stray `]`/`}` between reports instead of dropping the later hosts. A `--policy` file with an unknown key, a threshold or count written as `0`, a negative count, a warn level above its crit level, an empty file or a second YAML document exits 3. `dsd tls --endpoints-file` that is missing, unreadable or empty is an error. See COMPATIBILITY.md.

### Fixed

- `dsd tls <file>`: a certificate whose `NotBefore` is in the future is reported `CRIT` (`not_yet_valid`); the worst certificate of a chain is reported (an expired intermediate no longer hides behind a good leaf, locally and for `--endpoint`); the other certificates of a CA bundle and the root of the chain are not judged; a key followed by a cut-off certificate is `ERR`; OpenSSL `TRUSTED CERTIFICATE` blocks are checked.
- `dsd compare`: a check name listed twice in a report shows its worst status.
- `dsd fleet --hosts-file`: a UTF-8 byte order mark and a trailing `# comment` are ignored; an IPv6 zone with characters other than letters, digits, `.`, `_`, `-` is rejected.
- `dsd update`: a version with a sign (`v1.+2.3`) is not a clean release.

### Added

- Fuzz targets `FuzzGap2FleetHost`, `FuzzGap2Versions`, `FuzzGap2Policy`, `FuzzGap2PackedRefs`, `FuzzGap2CompareDecode`, `FuzzGap2CertFile`.
