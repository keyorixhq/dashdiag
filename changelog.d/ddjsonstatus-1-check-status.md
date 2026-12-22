### Fixed
- **The JSON and YAML `checks[].status` of a collector is now its worst level.** A collector with its own insight no longer hides a worse insight filed under one of its subsystems, and an INFO insight is no longer reported as OK.
