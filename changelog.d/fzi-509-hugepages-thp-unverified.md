### Fixed
- The huge pages check no longer reads a transparent huge pages setting it could not parse (an empty or cut-off `/sys/kernel/mm/transparent_hugepage/enabled`) as "never". It now reports that the THP status was not verified, and keeps reporting the static huge page findings next to that note.
