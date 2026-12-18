# Changelog

## [0.3.0]

### Changed

- Windows filesystem discovery now opens only supported program binaries, checks
  reparse points during directory traversal, and defaults to four concurrent
  operations per volume instead of two. ([#15](https://github.com/frederik256/ThreatInventory/pull/15))
- Windows discovery now detects additions, changes, and removals by comparing
  against a scan manifest saved in `state.json`. The baseline survives restarts,
  and evidence from unreadable paths or unavailable sources is retained.
  OS and filesystem watchers have been removed: discovery runs at startup, on
  schedule, or on demand with `threatinv scan --target discovery`.
  ([#16](https://github.com/frederik256/ThreatInventory/pull/16))
- Small binaries now use MD5 fingerprints for change detection only. Existing
  manifests remain readable, and eligible binaries are fingerprinted again on the
  next scan. Release archives still ship SHA-256 checksums.
  ([#17](https://github.com/frederik256/ThreatInventory/pull/17))

[0.3.0]: https://github.com/frederik256/ThreatInventory/compare/v0.2.1...v0.3.0
