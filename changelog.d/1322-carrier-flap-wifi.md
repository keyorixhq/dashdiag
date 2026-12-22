### Fixed
- `dsd health` and `dsd net` no longer report a Wi-Fi interface as a flapping link. Suspend/resume and access-point roaming raise the carrier-change counter, so a laptop read as having a bad cable or port. Wired interfaces are unchanged.
