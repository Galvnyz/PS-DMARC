# PS-DMARC: DMARC Assessment Toolkit — Engineering Plan

_Working draft, December 18, 2026. Supersedes the December 17 .docx draft and adds the review changes._

PS-DMARC is a free, open-source PowerShell toolkit. Anyone can use it, and it is aimed at community organizations and the people who support them.

## 1. Purpose and scope

PS-DMARC is a portable PowerShell toolkit for Microsoft 365 email security assessments. It helps nonprofits, regulated organizations and other Microsoft 365 tenants set up DMARC reporting, understand who sends mail as their domains, and move toward enforcement based on evidence. The aim is to leave a working control in the organization's own tenant, with no recurring vendor subscription and no hosted service.

- The collection mailbox belongs to the organization. No Azure compute, database, scheduled job, dashboard or persistent agent is needed.
- A technician runs collection and analysis from a managed workstation, signed in with the organization's approved identity.
- Sender attribution is deterministic and explainable. No LLM or external AI processing is used.
- It works with any DNS provider. It generates proposed records and never changes public DNS automatically in v1.

### Why build this instead of using existing tools

Open-source parsers such as [parsedmarc](https://github.com/domainaware/parsedmarc) already exist, but they assume you host infrastructure for them, such as Elasticsearch/OpenSearch, Splunk or a long-running service. PS-DMARC is for teams that want nothing to host. It runs on demand in PowerShell 7, reads a mailbox the organization already owns, and produces reports and evidence files that can be reviewed offline. Where parsedmarc or a commercial service is already in use, PS-DMARC is not meant to replace it.

### Out of scope for v1

- **Forensic/failure reports (`ruf`, RFC 9991).** Few receivers send them, and they can contain message content and personal data. The toolkit does not request or process them.
- Automatic DNS changes, hosted dashboards, continuous monitoring, BIMI, MTA-STS/TLS-RPT (possible later), and lookalike-domain detection.

## 2. Standards baseline

| Standard | Use in the toolkit |
|---|---|
| [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989.html) — DMARC (obsoletes RFC 7489) | Generating records and checking policy. `pct` is removed, so use the `t=` testing flag. Supports the `np` (non-existent subdomain) and `psd` tags. The organizational domain is found by DNS tree walk instead of the Public Suffix List. |
| [RFC 9990](https://www.rfc-editor.org/rfc/rfc9990.html) — Aggregate reporting | Parsing reports with namespace `urn:ietf:params:xml:ns:dmarc-2.0`, the `discovery_method` field (`psl`/`treewalk`), `np`/`testing` in published policy, and the required DKIM selector. |
| RFC 7489 (legacy) | Parsing reports from receivers that still send the legacy format. |
| RFC 7208 (SPF), RFC 6376 (DKIM) | Evaluating SPF and DKIM during analysis. |

When parsing, record both the reporter's alignment results and its `discovery_method`. When re-evaluating alignment, use the tree-walk algorithm and note any case where the result differs from what the reporter recorded.

## 3. Engagement workflow

| Stage | Technician and organization activity |
|---|---|
| Initial assessment | List the domains, including **parked or non-sending domains**, and the known senders. Capture DNS and Exchange configuration. Create or designate a collection mailbox and set its retention. Generate a monitoring DMARC record for approval, keeping any stronger existing policy. Generate the **`_report._dmarc` external destination verification record** whenever the mailbox is on a different organizational domain from a monitored domain. |
| Quick wins | Propose lockdown records for parked/non-sending domains right away: `v=DMARC1; p=reject;`, the null SPF record `v=spf1 -all`, and a null MX (`0 .`, RFC 7505). Flag SPF records that exceed the 10-DNS-lookup limit or have too many void lookups. |
| Observation | Aggregate reports collect in the mailbox. No toolkit process runs. Confirm early that reports are arriving, including in the **Junk Email folder**. Use a configurable window that defaults to 30 days and covers typical sending cycles. |
| Follow-up | Run the collector and analysis locally. Confirm sender classifications with the organization. Review authentication failures and readiness for enforcement. Export findings and evidence. |
| Remediation | The organization approves and applies DNS and provider fixes. Reassess after changes. Move to `p=quarantine` and then `p=reject` when the evidence supports it, using `t=y` for testing phases rather than a `pct` ramp. Repeat as needed to gather evidence and catch drift. |
| Close-out | Remove engagement access: revoke the technician's mailbox permissions and any Graph consent grant created for the engagement (see §4). Hand over the evidence according to the agreed retention. |

Thirty days is a planning default, not a guarantee of safety. Seasonal, donation, payroll and other infrequent mail streams may need longer observation or explicit testing. Low-volume senders may produce no reports at some receivers.

## 4. Technician workstation and authentication

- Use PowerShell 7 on an approved, encrypted workstation.
- Install a **signed, versioned release** from the PowerShell Gallery or GitHub Releases. Do not run an unpinned `main` branch. Pin the Microsoft Graph and Exchange Online module versions, and record the tool, ruleset and dependency versions in the evidence manifest.
- Sign in to Microsoft Graph interactively with delegated access, an explicit tenant ID and a process-scoped context (`Connect-MgGraph -TenantId … -Environment … -ContextScope Process`). Use an approved account that has access to the DMARC mailbox. MFA, Conditional Access, consent, PIM and any cross-tenant restrictions stay in effect. Check the tenant, cloud, identity and mailbox before retrieving anything, and stop if any of them don't match.
- **Permission:** delegated `Mail.Read.Shared`. It can read any mail the identity can already open, including its own mailbox, so use a dedicated, least-privileged technician identity and point it only at the collection mailbox. See the [Graph shared mailbox guidance](https://learn.microsoft.com/en-us/graph/outlook-share-messages-folders). No app-only tenant-wide mail permission, stored credential or dedicated app registration is needed.
- **Consent:** `Connect-MgGraph` signs in through Microsoft's first-party *Microsoft Graph Command Line Tools* app. Many tenants block user consent, so an admin may need to approve it. That consent grant (`oauth2PermissionGrant`) **stays after the engagement**. The toolkit records whether the grant existed before the engagement and offers to remove any grant it created at close-out.
- Exchange Online configuration and message trace are optional and use a separate connection with the right RBAC role.
- Validate the Commercial, GCC and GCC High cloud mappings and consent in a pilot. Do not assume the endpoints or privileges are the same.

## 5. Proposed command surface

| Command | Behavior |
|---|---|
| `Initialize-DmarcAssessment` | Checks access and DNS before starting. Can provision a mailbox using separately approved Exchange rights. Outputs copy-ready DMARC records, `_report._dmarc` verification records, parked-domain lockdown records and a collection checklist. |
| `Get-DmarcAssessmentData` | Reads only the specified mailbox and date range, **including the Junk Email folder**. Retrieves attachments with paging and retry/back-off for Graph throttling. Preserves the original bytes and normalizes the reports. |
| `New-DmarcAssessmentReport` | Analyzes saved data offline, or adds approved lookups. Applies the provider catalog and analyst overrides. Exports the report and evidence. |
| `Test-DmarcReadiness` | Evaluates known mail streams, coverage and unresolved findings, and explains what blocks the next policy stage. |
| `Test-DmarcDomainHygiene` | Checks SPF lookup count and void lookups, parked-domain lockdown, `sp`/`np` coverage, and `rua` destination verification. |
| `Remove-DmarcAssessmentAccess` | Close-out helper. Reports or removes the consent grants and mailbox permissions created for the engagement. |

These are proposed functions, not yet implemented. Separating collection from analysis lets reports be re-run offline without reconnecting to Microsoft 365. A convenience command can orchestrate collection and reporting later.

## 6. Deterministic sender attribution

Infrastructure attribution and the organization's authorization are evaluated **independently**. A provider can be identified with high confidence while it is still unknown whether the organization uses that provider. A DMARC failure alone is not proof of spoofing.

| Signal | Interpretation and limitations |
|---|---|
| IP ownership and ranges | Match IPv4/IPv6 against published vendor CIDRs and RDAP network registration. Broad cloud or hosting ASNs are weak evidence, and ranges change. |
| Reverse DNS | Match provider-specific PTR suffixes on exact domain boundaries, and confirm forward resolution where appropriate. A PTR record alone is not authentication. |
| SPF | Resolve includes, redirects and mechanisms safely, within the RFC 7208 10-lookup and void-lookup limits, and record the DNS snapshot. SPF authorization does not prove the organization intends the mail or that DMARC aligns. |
| DKIM | Evaluate the signing domain, selector, signature result and the current selector's DNS delegation. A valid aligned signature is stronger evidence than a selector name alone. |
| Envelope sender | Compare the return-path and SPF authentication domains against provider-specific patterns. Missing or generic values lower confidence. |
| Exchange evidence | Optionally compare outbound trace volume and dates, DKIM configuration and connectors. Aggregate reports have no reliable per-message join key. |
| Organization inventory | Confirm the provider account, business owner, purpose, expected domains and test messages. Track approvals, exceptions and revocations separately. |

**Provider catalog:** a versioned JSON fingerprint catalog. Each entry has a provider ID, exact suffixes, CIDRs, selectors, source URL, verification date and a review interval after which it expires. Seed it with the most common senders, such as Microsoft 365, Google Workspace, Amazon SES, SendGrid, Mailchimp/Mandrill, Salesforce, HubSpot, Constant Contact and Zendesk. Community contributions go through pull requests and need a source URL. Expired entries lower confidence instead of failing.

**Organization overrides** live in a separate file keyed to the organization and domain. Each override records the analyst's decision, rationale, author and timestamp.

**Attribution levels:** high (several independent, provider-specific signals), medium (one strong signal or several weak ones), low (ambiguous or generic infrastructure), unknown (not enough evidence, or conflicting evidence). Never force a match. Record every matched rule and every conflict. The score is not a calibrated probability.

**Authorization labels:** confirmed legitimate, suspected legitimate (pending review), confirmed unauthorized, unknown. Flag intermediaries and forwarding separately. Track authentication and alignment independently: a legitimate sender can fail DMARC, and a passing stream can still need investigation.

## 7. Collection, evidence and reporting

- **Parsing:** Support RFC 9990 and legacy RFC 7489 aggregate XML. Handle XML, ZIP and GZIP attachments with safe size and decompression limits, DTD and external entities disabled, and malformed files isolated. Preserve the raw bytes, SHA-256 hashes, mailbox and attachment IDs, reporter, report ID and time range. Deduplicate repeated files, and flag report intervals that conflict or overlap. Weighted counts must use each row's reported message count.
- **Message trace (optional):** `Get-MessageTraceV2` covers 90 days. Each query is limited to **10 days and 5,000 rows, with no paging**, so split queries by date and continue from the last row using `StartingRecipientAddress` plus `EndDate`. See [Get-MessageTraceV2](https://learn.microsoft.com/en-us/powershell/module/exchange/get-messagetracev2) and the [message trace FAQ](https://learn.microsoft.com/en-us/exchange/monitoring/trace-an-email-message/message-trace-faq).
- **Analysis:** Report by domain, service, source IP, reporter, authentication and alignment. DMARC passes when at least one aligned SPF or DKIM check passes. Keep this separate from the receiver's actual disposition and any forwarding overrides.
- **Summaries:** Cover observation dates, volumes, data gaps, report errors, unknown senders, trends, and current versus observed DNS policies, including `t`, `np` and `psd`. Never present aggregate report counts as a complete inventory of outbound mail.
- **Outputs:** A self-contained, **print-friendly HTML report** (print to PDF from the browser, so v1 has no PDF dependency), normalized CSV/JSON, raw XML archive, DNS snapshot, proposed DNS changes, and a manifest of tool and rule versions and hashes. Don't store credentials or any message content unrelated to DMARC.
- **Data handling:** Store evidence only in an approved encrypted location, kept separate for each engagement. Restrict access and document retention. Don't send organization-specific data to external enrichment services without approval. RDAP/DNS lookup policy and fully offline operation must be configurable.

### Example report findings

_Illustrative only: example.org, 30-day collection._ The report should show how each decision follows from the evidence, not just give a single percentage.

| Observed stream | Attribution and authorization | Recommended action |
|---|---|---|
| Microsoft 365 | High confidence; confirmed legitimate; aligned | Continue monitoring |
| Third-party mailing service | High confidence; confirmed legitimate; alignment failure | Fix the provider's DKIM or SPF alignment |
| Unidentified source | Low confidence; authorization unknown | Investigate ownership and purpose |
| Parked domain `example.net` | No legitimate mail expected | Publish `p=reject`, `v=spf1 -all`, null MX |

Example recommendation: hold enforcement until the confirmed third-party source is fixed and the unexplained failures are reviewed.

## 8. Enforcement readiness

Use a rule-based checklist. The organization is ready when:

- the collection window covered its normal sending cycles;
- its critical sending streams are confirmed;
- each legitimate stream has aligned SPF or DKIM;
- unresolved anomalies have been reviewed;
- the current DNS is validated, including SPF lookup limits and `rua` verification records;
- it has approved the change and has a rollback plan.

Give a recommendation, the reasoning and the exact proposed record, but require a person to decide before enforcement. Use `t=y` for a staged rollout under RFC 9989, since `pct` no longer exists. DMARC stops direct spoofing of the domain. It does not stop lookalike domains or every kind of phishing.

## 9. Delivery milestones and acceptance

1. **MVP:** read-only Graph collector (Inbox and Junk), safe RFC 9990/7489 parser, deduplication, offline data model, basic HTML/CSV reports, domain hygiene checks (SPF limits, parked domains, `rua` verification).
2. **Attribution:** DNS/RDAP enrichment, versioned fingerprint catalog with seed providers, evidence-based confidence, analyst overrides and deterministic replay.
3. **Pilot:** test legacy and new XML, `psl`/`treewalk` discovery, malformed archives, duplicates, IPv6, shared infrastructure, multiple DKIM signatures, forwarding, tenant mismatch, expired permissions, missing report periods, external `rua` destinations and consent cleanup. Confirm safe operation against a real tenant and synthetic fixtures.
4. **Release:** signed packages on the PowerShell Gallery and GitHub Releases, pinned dependencies, a setup guide and runbook, evidence-handling guidance, report templates, and contribution guidelines for the catalog. Optional message trace, provisioning and sovereign cloud support follow once validated.

## 10. Open-source project setup

- Public GitHub repository with an OSI-approved license (to be decided; MIT is the usual choice for PowerShell modules).
- CI: PSScriptAnalyzer, Pester tests with synthetic report fixtures (never real customer data), and signed release builds.
- `CONTRIBUTING.md` with rules for provider catalog submissions (source URL required, review interval), `SECURITY.md` for private vulnerability reports, and a code of conduct.
- Never commit real DMARC reports, tenant IDs or customer data. Fixtures are synthetic or fully anonymized.

## 11. Open decisions

- License and release signing method (code-signing certificate vs. other verification).
- Identity model in each sovereign cloud.
- Who maintains the provider catalog, how often it is reviewed, and how community submissions are accepted.
- Default evidence retention guidance.
- Confidence rules and readiness thresholds.
- Whether to add PDF output after v1.
