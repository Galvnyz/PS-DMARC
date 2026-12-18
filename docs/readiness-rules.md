# Enforcement readiness rules

Status: **proposed defaults**, for decision in issue #29. Every threshold
is a parameter of `Test-DmarcReadiness` (or a module setting) and is
written into the readiness result.

`Test-DmarcReadiness` never changes DNS. It explains whether evidence
supports the next stage and shows the exact record to publish; a person
decides.

## Stages

`p=none` → `p=quarantine; t=y` → `p=quarantine` → `p=reject; t=y` → `p=reject`

Staged rollout uses the `t=y` test flag from RFC 9989. `pct` is never
proposed. The proposed record keeps the current `sp`, `np`, `psd`,
`adkim`, `aspf`, `rua`, `ruf` and `fo` values.

## Checks

A domain is ready when no check fails. Warnings are shown but do not block.

| Check | Fails when | Default |
| --- | --- | --- |
| ObservationWindow | reports cover fewer days than the minimum (warns on gaps over 24 hours) | 30 days |
| CriticalStreams | a direct stream with at least this share of volume is not confirmed legitimate or unauthorized by the organization | 1% |
| LegitimateAligned | a legitimate stream passes DMARC below the threshold, or none is marked legitimate | 98% |
| Anomalies | failing mail from unreviewed sources is above the tolerance (warns on conflicting attribution or reporter disagreements) | 2% |
| DnsValid | the DMARC, SPF or reporting checks of `Test-DmarcDomainHygiene` have a High or Medium finding | |
| Approval | no approval and rollback plan is recorded for the next stage (`Add-DmarcReadinessApproval`) | |

Forwarded and mailing-list streams are excluded from the stream checks:
enforcement does not change how intermediaries are handled, and ARC is the
fix for them.
