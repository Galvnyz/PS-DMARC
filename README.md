<div align="center">

# PS-DMARC

**Free, open-source DMARC assessments for Microsoft 365, from PowerShell.**

[![CI](https://github.com/Galvnyz/PS-DMARC/actions/workflows/ci.yml/badge.svg)](https://github.com/Galvnyz/PS-DMARC/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-0.1.0-blue?labelColor=16243a&color=2864ff)](CHANGELOG.md)
[![PowerShell 7.6+](https://img.shields.io/badge/PowerShell-7.6%2B-2864ff?labelColor=16243a)](https://learn.microsoft.com/en-us/powershell/scripting/install/installing-powershell)
[![MIT license](https://img.shields.io/badge/license-MIT-00796e?labelColor=16243a)](LICENSE)

</div>

> **Status: early development (0.1.0-alpha).** Engagement setup, mailbox
> collection, safe report parsing, alignment re-evaluation, sender attribution,
> enforcement readiness and the HTML report work today and are covered by tests against synthetic data; they have not yet
> been piloted against a real tenant. See the
> [engineering plan](docs/engineering-plan.md).

PS-DMARC helps nonprofits, regulated organizations and the people who support
them set up DMARC reporting, find out who sends mail as their domains, and move
to enforcement based on evidence. There is nothing to host: aggregate reports go
to a mailbox the organization already owns, and a technician collects and
analyzes them on demand from a PowerShell 7 workstation.

- **No infrastructure.** No Azure resources, database, scheduled job or agent.
- **Read-only.** Collection uses delegated `Mail.Read.Shared` against one mailbox.
- **Never changes DNS.** Every fix is returned as a proposed record for a person to approve.
- **Deterministic attribution.** Senders are identified from IP ranges, PTR, SPF, DKIM
  and return-path evidence, with every matched rule recorded. No AI services.
- **Current standards.** DMARC per [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989.html)
  (`t=`, `np`, `psd`; `pct` is gone) and aggregate reports per
  [RFC 9990](https://www.rfc-editor.org/rfc/rfc9990.html), plus legacy RFC 7489 reports.

## Get started

Requires **PowerShell 7.6 or later**. Until the first PowerShell Gallery release,
run from source:

```powershell
git clone https://github.com/Galvnyz/PS-DMARC.git
Import-Module ./PS-DMARC/src/PS-DMARC/PS-DMARC.psd1

# Check DMARC, SPF lookup limits and rua delivery for a sending domain
Test-DmarcDomainHygiene -Domain example.org

# Check a parked domain and get the lockdown records to publish
Test-DmarcDomainHygiene -Domain example.net -Parked -ReportAddress dmarc@example.org |
    Select-Object -ExpandProperty ProposedRecords

# Parse a DMARC record
ConvertFrom-DmarcRecord 'v=DMARC1; p=quarantine; t=y; rua=mailto:dmarc@example.org'
```

Once published: `Install-Module PS-DMARC -Scope CurrentUser -AllowPrerelease`.

## Commands

| Command | Status | What it does |
|---|---|---|
| `Initialize-DmarcAssessment` | Available | Sign-in guard, consent baseline, hygiene checks for sending and parked domains, copy-ready monitoring, `_report._dmarc` and lockdown records, and a collection checklist. |
| `Get-DmarcAssessmentData` | Available | Reads reports from the collection mailbox (Inbox and Junk Email), stores the original attachments with SHA-256 hashes, parses and deduplicates them. `-ArrivalCheck` confirms reports are arriving; `-Path` imports saved files. |
| `New-DmarcAssessmentReport` | Available | Offline analysis: alignment re-evaluated with the RFC 9989 tree walk, sending streams attributed from the provider catalog with evidence and confidence, readiness per domain, a print-friendly HTML report, CSV/JSON exports and an evidence manifest. |
| `ConvertFrom-DmarcAggregateReport` | Available | Parses an RFC 9990 or RFC 7489 aggregate report (XML, ZIP or GZIP) safely. |
| `Test-DmarcDomainHygiene` | Available | DMARC validity, legacy `pct`, `sp`/`np` coverage, SPF 10-lookup and void-lookup limits, `_report._dmarc` verification for external report mailboxes, parked-domain lockdown (`p=reject`, `v=spf1 -all`, null MX). Runs offline from a DNS snapshot. |
| `ConvertFrom-DmarcRecord` | Available | Parses a DMARC record per RFC 9989 and flags problems. |
| `Test-DmarcReadiness` | Available | Explains whether evidence supports the next policy stage (`t=y` staging, never `pct`), what blocks it, and the exact proposed record. Never changes DNS. |
| `Add-DmarcSenderDecision` | Available | Records the organization's decision about a sending stream (approve, exception, revoke) with owner, purpose, rationale and expiry. |
| `Add-DmarcReadinessApproval` | Available | Records the organization's approval and rollback plan for the next policy stage. |
| `Remove-DmarcAssessmentAccess` | Available | Close-out: compares the tenant's Graph consent with the baseline, removes only the grants and scopes the engagement created (`-WhatIf`, confirms each change), lists the mailbox permission to remove, and writes a close-out record. |

### A typical engagement

```powershell
$tenant = '00000000-0000-0000-0000-000000000000'   # the organization's tenant ID
$folder = 'D:\Engagements\example'                  # approved, encrypted location

# Day 0: preflight, proposed records and checklist (nothing in DNS is changed)
Initialize-DmarcAssessment -TenantId $tenant -Domain example.org -ParkedDomain example.net `
    -ReportAddress dmarc@example.org -OutputPath $folder

# Day 2 or 3: are reports arriving?
Get-DmarcAssessmentData -TenantId $tenant -Mailbox dmarc@example.org -ArrivalCheck -Domain example.org

# Day 30: collect, then analyze offline
Get-DmarcAssessmentData -TenantId $tenant -Mailbox dmarc@example.org -OutputPath $folder
New-DmarcAssessmentReport -InputPath $folder

# Review the streams with the organization and record what they confirm
Add-DmarcSenderDecision -Path $folder -Organization 'Example' -Domain example.org `
    -ProviderId mailchimp -Label confirmed-legitimate -Owner 'Communications' `
    -Purpose 'Newsletter' -Rationale 'Confirmed with the communications lead'
Add-DmarcReadinessApproval -Path $folder -Domain example.org -Stage quarantine-test `
    -ApprovedBy 'IT director' -RollbackPlan 'Republish p=none; TTL is 300 seconds'
Test-DmarcReadiness -InputPath $folder -Domain example.org -Offline

# Close-out (an administrator signs in): see what would change, then do it
Remove-DmarcAssessmentAccess -TenantId $tenant -InputPath $folder -WhatIf
Remove-DmarcAssessmentAccess -TenantId $tenant -InputPath $folder
```

Attribution and readiness rules are in [attribution rules](docs/attribution-rules.md)
and [readiness rules](docs/readiness-rules.md).

Collection needs the `Microsoft.Graph.Authentication` module and an account
with read access to the collection mailbox. Everything else runs offline. See
[the engagement folder](docs/engagement-folder.md) for what is stored.

## How an engagement works

1. **Initial assessment.** Inventory domains (including parked ones) and senders.
   Publish a monitoring DMARC record pointing at a mailbox the organization owns,
   plus a `_report._dmarc` record if that mailbox is on another domain.
2. **Quick wins.** Lock down parked domains and fix SPF records over the lookup limit.
3. **Observation.** Let reports collect, 30 days by default. Nothing runs.
4. **Follow-up.** Collect and analyze, confirm senders with the organization.
5. **Remediation.** Fix alignment, then move to `quarantine` and `reject`, using `t=y` to test.
6. **Close-out.** Remove the engagement's Graph consent grant and mailbox access.

## Out of scope for v1

Forensic/failure reports (`ruf`, RFC 9991), automatic DNS changes, hosted
dashboards, continuous monitoring, BIMI, MTA-STS/TLS-RPT and lookalike-domain
detection. DMARC stops direct spoofing of your domain; it does not stop lookalike
domains or every kind of phishing.

## Data handling

Reports and evidence contain organization data (domains, IP addresses, sending
volumes). Keep engagement output in an approved, encrypted location and never
commit it. Test fixtures in this repository are synthetic and use only reserved
example domains and documentation IP ranges.

## Contributing

Contributions are welcome, especially provider fingerprints for the sender
catalog. See [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately
as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
