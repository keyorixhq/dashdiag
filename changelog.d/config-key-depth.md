### Fixed
- `dsd services` no longer prints "No services configured yet" when `~/.dsd.yaml` exists but cannot be used (malformed, unreadable, rejected): it prints the reason to stderr, also with `--json`. The exit code was and stays `1`.
- A `~/.dsd.yaml` with settings nested deeper than 64 levels is refused right away, like any other config that cannot be parsed. A dot in a key counts as a level. A file of about 10 KB with one very deep path could take 10 seconds and 2.9 GB of memory before. The settings `dsd` knows are at most 3 levels deep.
