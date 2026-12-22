### Fixed
- Prometheus output now includes the `not_recorded` and `unverified` series of `dsd_checks_not_checked{reason}`, and a check that could not run because a replay bundle never recorded its input is reported with the reason `not_recorded` in the coverage summary, JSON checks and Nagios line.
