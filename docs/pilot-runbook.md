# Pilot runbook

For issues #34 (Commercial tenant) and #35 (GCC and GCC High). The pilot
runs against a real tenant, so **nothing from it is committed**: no reports,
tenant IDs, domains or screenshots with customer data. Write findings up as
issues in generic terms.

## Before you start

- A tenant you are allowed to test in, its tenant ID and cloud
  (`Global`, `USGov` for GCC High, `USGovDoD`). GCC uses `Global`.
- A collection mailbox that receives `rua` reports, and a technician account
  with Full Access to it.
- PowerShell 7.6+, `Microsoft.Graph.Authentication`, and this module built
  from the branch under test.
- An encrypted engagement folder outside any synced or repo folder.

## Steps and what to record

| # | Step | Command | Record |
| --- | --- | --- | --- |
| 1 | Preflight | `Initialize-DmarcAssessment -TenantId $t -Environment $cloud -Domain <d> -ReportAddress <mbx> -OutputPath $f` | Consent prompt shown? Admin consent needed? Baseline `Status` in `consent-baseline.json` |
| 2 | Arrival check (day 2-3) | `Get-DmarcAssessmentData -TenantId $t -Environment $cloud -Mailbox <mbx> -ArrivalCheck -Domain <d>` | Reports found per folder (Inbox/Junk) |
| 3 | Collect | `Get-DmarcAssessmentData -TenantId $t -Environment $cloud -Mailbox <mbx> -OutputPath $f -Verbose` | Messages, throttling retries (Verbose shows `Graph returned 429`), run time, quarantined files |
| 4 | Report | `New-DmarcAssessmentReport -InputPath $f` | Streams with unknown attribution that a catalog entry should have caught; wrong attributions |
| 5 | Offline replay | `New-DmarcAssessmentReport -InputPath $f -Offline -OutputPath $f\replay` | `streams.json` and `rows.csv` identical to step 4 |
| 6 | Readiness | `Test-DmarcReadiness -InputPath $f -Domain <d> -Offline` | Blocking reasons make sense to the customer? |
| 7 | Close-out (admin) | `Remove-DmarcAssessmentAccess -TenantId $t -InputPath $f -WhatIf`, then without `-WhatIf` | Planned actions match what was granted; grant gone afterwards in Entra ID > Enterprise apps > Microsoft Graph Command Line Tools > Permissions |

## Read-only and least privilege checks

- The token from steps 1-3 holds only `Mail.Read.Shared` plus `openid`,
  `profile`, `offline_access` (check `(Get-MgContext).Scopes`).
- The mailbox shows no read-state, move or delete changes after collection.
- Sign in to a different tenant on purpose and confirm the run stops with
  `PSDmarc.TenantMismatch` before anything is read.

## GCC and GCC High (issue #35)

For each cloud, record:

- the `-Environment` value that worked and the Graph host it used
  (`(Get-MgContext).Environment`, `Get-MgEnvironment`);
- whether the Microsoft Graph Command Line Tools app was already consented,
  and whether user consent or admin consent was needed for
  `Mail.Read.Shared` and, at close-out, `DelegatedPermissionGrant.ReadWrite.All`;
- whether `oauth2PermissionGrants` and `servicePrincipals` could be read by
  the technician (baseline `Status`), and by the administrator;
- any Conditional Access or cross-tenant restriction that blocked the flow.

Until a cloud is validated here, the README should not claim support for it.
