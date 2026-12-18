# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-18

### Added

- Module scaffold (`src/PS-DMARC`) with the planned command surface.
- `ConvertFrom-DmarcRecord`: RFC 9989 parsing, including `t`, `np` and `psd`; flags removed `pct`, `rf` and `ri` tags.
- `Test-DmarcDomainHygiene`: DMARC validity, SPF lookup and void-lookup limits, `_report._dmarc` external destination verification, and parked-domain lockdown checks with proposed records.
- Provider catalog JSON schema and an empty catalog.
- Synthetic RFC 9990 and RFC 7489 aggregate report fixtures.
- Pester tests, PSScriptAnalyzer, CI, release workflow and Dependabot.
- Engineering plan in `docs/engineering-plan.md`.
