### Fixed
- The "Recent journal output" block under a failed systemd unit prints one line per journal line again; it printed the whole tail as one glued line. Escape sequences, carriage returns and bidi characters inside a line are still removed.
- A message repeated in that tail is printed once with "(repeated N times)", so it no longer pushes the line that says why the unit failed out of the tail. The block also shows how the unit ended (systemd result and exit status) above the log.
- The Processes row of `dsd health` says "510 processes, 3 runnable" instead of "510 running": the number was always every process, not the running ones. `processes.runnable` is new in the JSON.
