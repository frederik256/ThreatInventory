# Changelog

## [0.6.0]

2026-12-19

### Added

- Opt-in NVD vulnerability checks cover Chrome, Firefox (including ESR),
  Blender, and LibreOffice when release or lifecycle data covers the product
  and no OSV package mapping applies. Enable them with
  `Intelligence:EnableNvd=true`. CPE applicability is evaluated locally; no
  installed products, versions, paths, or inventory are sent to NVD.
  ([#24](https://github.com/frederik256/ThreatInventory/pull/24),
  [#26](https://github.com/frederik256/ThreatInventory/pull/26))
- NVD checks build a local index from verified yearly archives and keep it
  current with incremental syncs. When enabled, checks use the public NVD
  rate limit by default; an optional NVD API key raises the request quota.
  ([#25](https://github.com/frederik256/ThreatInventory/pull/25))

## [0.5.0]

2026-12-18

### Changed

- Intelligence refreshes the Mozilla, Chrome, endoflife.date, and CISA KEV
  lists before matching installed apps. Fuzzy matching considers only
  products covered by the release and lifecycle feeds or explicitly
  configured for OSV. WinGet adds aliases and publisher information without
  adding new products to check.
  ([#22](https://github.com/frederik256/ThreatInventory/pull/22))

### Fixed

- Exact WinGet matches keep distinct products such as Visual Studio Code and
  Visual Studio apart without blocking a valid fuzzy match when the WinGet
  publisher conflicts. Update findings track the matched product so corrected
  matches can clear stale recommendations.
  ([#22](https://github.com/frederik256/ThreatInventory/pull/22))
- Missing release data no longer clears an outdated finding or its snooze,
  and an unavailable feed does not block resolution for unrelated products.
  Expired lifecycle releases are no longer offered as update targets.
  Findings for retired or promoted bundled versions no longer stay open as
  stale or duplicate recommendations.
  ([#22](https://github.com/frederik256/ThreatInventory/pull/22))

## [0.4.0]

2026-12-18

### Changed

- Discovery groups binaries under their parent applications by install location
  without folding bundled third-party binaries into the host app. Update and
  vulnerability checks evaluate each distinct version recorded for an app and
  report findings separately for each affected version.
  ([#19](https://github.com/frederik256/ThreatInventory/pull/19))
- Application matching uses endoflife.date and a cached WinGet catalog
  (`Intelligence:WingetCatalogUrl`). Publisher and Authenticode signer details
  help distinguish products; fuzzy matches for generic names require matching
  vendor evidence.
  ([#19](https://github.com/frederik256/ThreatInventory/pull/19))
- Windows filesystem scans skip known Registry and MSIX install folders and
  probe top-level executables first in other folders. Once a binary identifies
  an app, the scanner tracks that binary in the manifest and skips the subtree;
  configured scan roots are still traversed. Changes confined to other files in
  pruned folders are no longer tracked.
  ([#20](https://github.com/frederik256/ThreatInventory/pull/20))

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

[0.6.0]: https://github.com/frederik256/ThreatInventory/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/frederik256/ThreatInventory/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/frederik256/ThreatInventory/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/frederik256/ThreatInventory/compare/v0.2.1...v0.3.0
