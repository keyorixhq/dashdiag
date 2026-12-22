### Testing
- Added a render parity oracle: one run is rendered as JSON, decode text, Markdown, HTML, share text, Prometheus and the Nagios line, each output is parsed back into a canonical fact set (verdict, counts, insights, check status, host) and compared with the run itself, and the exit code is checked to follow the overall verdict only. A fuzz target builds runs from bytes. The facts and the documented absences per format are listed in `docs/fuzzing/render-parity.md`.

### Fixed

- A needs-root unverified insight on a non-root run no longer raises the exit code of the standalone subcommands (disk, tls, processes, pve and the others that record severity); it is still shown, and `dsd health` already behaved this way. The exit code now follows the same verdict in every command.
