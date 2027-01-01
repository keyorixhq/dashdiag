### Fixed
- Year-less syslog timestamps (cron log, auth log / PAM failures, top log errors) are now placed in the right year. Around New Year, a "Dec 31" line read on Jan 1 was dated a year in the future and counted as a fresh event, so stale failed logins and cron failures were reported as recent for the first day of the year.
