### Changed
- `dsd replay` no longer starts `systemctl` while detecting the host profile. The three service-state probes (NetworkManager, systemd-networkd, systemd-resolved) are now answered from the bundle through the replay source; a probe the bundle did not record reads as not active. Live and capture runs execute exactly the same commands as before (#1324).
