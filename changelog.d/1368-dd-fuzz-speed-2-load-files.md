### Added

- `source.LoadFiles` and `source.Loader`: load a saved bundle from memory instead of a directory, with the same decoder, checks and errors as `source.Load`. No change to `dsd`; used by tests and fuzz targets that build bundles in memory.

### Changed

- Test and fuzz speed only: bundle-driven tests and fuzz targets no longer write a bundle to a temporary directory to load it again. `FuzzVerdictMonotonic` now sets up to all 8 golden knobs in one input (26 bytes); earlier corpus entries keep their meaning.
