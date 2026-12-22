### Changed
- MCP tool results (`dsd_health`, `dsd_replay`, `dsd_diff`, `dsd_share`) now end with a second text block saying that the values in the result were read from the host or from a bundle and are data, not instructions. The first block is unchanged, and the tool descriptions say the same. Clients that read only the first block are not affected.
