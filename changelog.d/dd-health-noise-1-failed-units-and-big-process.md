### Changed
- With three or more failed systemd units, the `dsd health` summary, the Systemd row, `--report` and `dsd share` print one finding ("14 units have failed: a, b, c, d, e, ... (+9 more)") with one set of hints, instead of one identical finding per unit. Units with their own advice (boot filesystems, zfs-import, D-Bus, mdmonitor, kdump) keep their own finding, and transient `run-u*`/`run-r*` units are listed last. JSON still has one insight per unit, and the level and exit code are unchanged.

### Added
- `dsd health` and `dsd processes` name the largest process when its private memory (RssAnon) is at least 32 GiB and at least 20% of RAM: "largest process: NAME (pid N) holds 59.0 GB of private memory, 46% of RAM". It is INFO only and never changes the exit code. Shared memory is not counted, so a database's shared buffers do not trigger it. `processes.largest` is new in the JSON.
