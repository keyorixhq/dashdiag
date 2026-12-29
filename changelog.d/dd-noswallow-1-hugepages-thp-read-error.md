### Fixed
- The huge pages check no longer reads OK when `/sys/kernel/mm/transparent_hugepage/enabled` exists but cannot be read (permission denied, I/O error, or an input missing from a replay bundle). It now reports that the THP status was not verified and names the file. A kernel without transparent huge pages (no such file) still reports nothing.
