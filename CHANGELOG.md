# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added (v0.4 pilot readiness)

- `Remove-DmarcAssessmentAccess`: close-out against the consent baseline. Removes grants created during the engagement and scopes added to existing grants, keeps what existed before (`-RemoveEngagementScopes` to remove Mail.Read.Shared from a baseline grant), lists mailbox permissions and a new service principal as manual steps with exact commands, and writes a close-out record. `-WhatIf`, ConfirmImpact High.
- Error-path tests: tenant mismatch stops before retrieval in every signed-in command, missing scope, expired token and lost mailbox access give clear errors, unverified external `rua` blocks readiness.
- Edge-case fixture matrix: legacy and RFC 9990 together, `psl` versus tree walk, malformed archives and duplicates, IPv6 and shared infrastructure, multiple DKIM signatures, forwarding and missing report periods.
- `docs/pilot-runbook.md` for the Commercial and GCC/GCC High pilots.

### Changed

- Two providers tied for the best match now give *unknown* instead of picking one alphabetically.
- The consent baseline records the collection mailbox.

### Added (v0.3 attribution and readiness)

- Provider catalog with 10 verified providers, `dkimDomains`, `rdapNames` and `shared` fields, review expiry, and local catalogs (`-CatalogPath`).
- Deterministic sender attribution: published ranges, provider SPF ranges, forward-confirmed PTR, return path, DKIM signing domain and selector delegation, optional RDAP (`-EnrichmentPolicy Rdap`, cached for offline replay). Levels high/medium/low/unknown; conflicting evidence stays unknown.
- Forwarded mail and mailing lists are recognized and reported apart from direct senders.
- Organization overrides (`schemas/organization-overrides.schema.json`): `Add-DmarcSenderDecision` and `Add-DmarcReadinessApproval`, with history, expiry and revocation.
- `Test-DmarcReadiness`: observation window, critical streams, legitimate alignment, anomalies, DNS validity and approval checks, with a proposed record using `t=y`.
- Report sections for streams, evidence, conflicts, decision history, unknown-sender trends and readiness; `streams.csv`/`streams.json`/`readiness.json` exports.
- `docs/attribution-rules.md` and `docs/readiness-rules.md` (proposed defaults).

### Added (v0.2 MVP)

- `ConvertFrom-DmarcAggregateReport`: parses RFC 9990 and legacy RFC 7489 aggregate reports, including `discovery_method`, `testing`, `np`, `psd`, policy overrides and multiple DKIM signatures.
- Safe unpacking of XML, ZIP and GZIP attachments with size, decompression and entry limits; DTD processing prohibited; bad files quarantined with a reason.
- Evidence store (original bytes by SHA-256, with mailbox, message and attachment IDs), deduplication (exact, logical, conflicting) and overlapping-interval flags.
- Normalized dataset (`schemas/dmarc-dataset.schema.json`) that rebuilds offline from raw evidence, and a run manifest with versions, parameters and file hashes.
- Graph sign-in guard (tenant, cloud, account, `Mail.Read.Shared`, mailbox access) and a consent baseline at first connection.
- `Get-DmarcAssessmentData`: Inbox and Junk Email collection with paging and throttling back-off, `-ArrivalCheck`, and `-Path` for saved files.
- Alignment re-evaluation with the RFC 9989 DNS tree walk, flagging differences from the reporter and `psl` discovery.
- DNS snapshot recording and offline replay; `Test-DmarcDomainHygiene -DnsSnapshotPath`.
- `Initialize-DmarcAssessment`: preflight, monitoring/`_report._dmarc`/lockdown proposals and a collection checklist.
- `New-DmarcAssessmentReport`: self-contained, print-friendly HTML report with CSV and JSON exports.
- Synthetic fixtures for multi-row, archived, duplicate, overlapping and hostile reports.

## [0.1.0] - 2026-12-18

### Added

- Module scaffold (`src/PS-DMARC`) with the planned command surface.
- `ConvertFrom-DmarcRecord`: RFC 9989 parsing, including `t`, `np` and `psd`; flags removed `pct`, `rf` and `ri` tags.
- `Test-DmarcDomainHygiene`: DMARC validity, SPF lookup and void-lookup limits, `_report._dmarc` external destination verification, and parked-domain lockdown checks with proposed records.
- Provider catalog JSON schema and an empty catalog.
- Synthetic RFC 9990 and RFC 7489 aggregate report fixtures.
- Pester tests, PSScriptAnalyzer, CI, release workflow and Dependabot.
- Engineering plan in `docs/engineering-plan.md`.
