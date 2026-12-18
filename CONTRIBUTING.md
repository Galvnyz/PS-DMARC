# Contributing to PS-DMARC

Thanks for helping. PS-DMARC is free for everyone, and community contributions,
especially provider fingerprints, make it better for the organizations that rely
on it.

## Reporting Issues

- Use [GitHub Issues](https://github.com/Galvnyz/PS-DMARC/issues) for bugs and feature requests.
- Include the PowerShell version (`$PSVersionTable.PSVersion`), OS and module version.
- **Never paste real DMARC reports, tenant IDs, mailbox addresses or IP addresses.**
  Replace them with `example.org` and documentation ranges (`192.0.2.0/24`, `2001:db8::/32`).
- Report security issues privately; see [SECURITY.md](SECURITY.md).

## Submitting Changes

1. Fork the repository and create a branch (`git checkout -b feature/my-change`).
2. Make your change following the standards below, with tests.
3. Run PSScriptAnalyzer and Pester locally (see below).
4. Open a pull request using the template.

## Coding Standards

- `[CmdletBinding()]` and comment-based help (`.SYNOPSIS`, `.DESCRIPTION`, `.PARAMETER`, `.EXAMPLE`) on every function.
- One function per file, named `Verb-Noun.ps1` with an approved verb. Exported
  functions go in `src/PS-DMARC/Public/`, helpers in `Private/`. Add new files to
  `FileList` (and exports to `FunctionsToExport`) in `PS-DMARC.psd1`.
- PascalCase parameters, camelCase locals. No aliases, backtick continuations,
  `$global:` or `Invoke-Expression`. The module runs under `Set-StrictMode -Version Latest`.
- **Read-only.** Nothing may change DNS. Anything that changes tenant state must
  support `-WhatIf`/`-Confirm`.
- **Deterministic.** Functions that need DNS take a `-Resolver` script block so
  they can run offline against a recorded snapshot and be tested without network.

## Provider Catalog Submissions

The fingerprint catalog (`src/PS-DMARC/data/provider-catalog.json`, schema in
`schemas/provider-catalog.schema.json`) drives sender attribution. The catalog
and schemas are owned by the maintainers listed in `.github/CODEOWNERS`; every
change needs their review.

- Every entry needs at least one **public source URL** from the provider's own
  documentation (sending IP ranges, SPF include, DKIM setup, return-path domain).
  Third-party blog posts are not enough on their own.
- Set `verified` to the date you checked the sources and `reviewIntervalDays`
  to **180** unless the provider changes ranges often (then 90). Entries past
  their review date still work but count as weaker evidence, and the report
  says so.
- Prefer provider-specific signals: exact PTR suffixes, published CIDRs,
  provider-owned DKIM signing domains and bounce domains. Do not add broad
  cloud or hosting ranges as evidence for a single provider; mark shared
  infrastructure with `"shared": true` so its ranges count as weak.
- Try the entry first as a local catalog: save it in a file that matches the
  schema and pass it with `New-DmarcAssessmentReport -CatalogPath`.
- Re-verifying an entry (checking the sources again and updating `verified`)
  is a welcome pull request on its own.
- One provider per pull request. Bump `catalogVersion` (patch for fixes,
  minor for new providers) and `updated`.

Organization-specific decisions (which senders a customer approved) never go
in the catalog: they belong in that engagement's `overrides.json`.

## Testing

```powershell
Install-Module Pester -RequiredVersion 5.7.1 -Scope CurrentUser
Install-Module PSScriptAnalyzer -Scope CurrentUser

Invoke-ScriptAnalyzer -Path ./src/PS-DMARC -Settings ./PSScriptAnalyzerSettings.psd1 -Recurse
Invoke-Pester ./tests -Output Detailed
```

Fixtures live in `tests/Fixtures/` and must be synthetic: reserved domains
(`example.org`/`.net`/`.com`) and documentation IP ranges only. A test enforces this.

## Releasing to PSGallery

Releases are automated with GitHub Actions:

1. Update `ModuleVersion` (and `Prerelease`) in `src/PS-DMARC/PS-DMARC.psd1` and the README badge.
2. Add a `## [x.y.z] - YYYY-MM-DD` section to `CHANGELOG.md`.
3. Merge to `main`, then tag: `git tag v0.1.0 && git push origin v0.1.0`.
4. `release.yml` validates, creates a GitHub Release and publishes to the PowerShell Gallery.

Pre-release tags (for example `v0.2.0-alpha1`) create a GitHub Release but skip
the Gallery. Use `workflow_dispatch` with dry run to test packaging. The
`PSGALLERY_API_KEY` secret lives in the repository's `psgallery` environment.

## License

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
