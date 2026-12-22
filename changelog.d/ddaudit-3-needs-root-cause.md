### Fixed
- The OOM and Logs checks show "needs root" for an unreadable kernel log or journal only when the read failed with a permission error. A timeout or a missing or failing tool is now reported as not verified with its own reason, and counts toward the verdict.
