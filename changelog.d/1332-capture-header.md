### Fixed
- `dsd capture` now sanitizes the report it reads from standard input, and writes the host and OS values in the fixture header on a single line with control characters removed, so a line break in either value can no longer end the header comment and add lines to the fixture.
