### Fixed
- The SSH config audit now reads each `sshd_config` file at most once and stops after 512 files, so a wide or cross-referencing `Include` glob can no longer fan out. When the limit is hit the SSH audit is reported as incomplete ("couldn't audit SSH") instead of a verdict. On macOS, an unreadable `Include`d file is now reported the same way.
