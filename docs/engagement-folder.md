# Engagement folder

Every engagement keeps its evidence in one folder, created by
`Initialize-DmarcAssessment` or `Get-DmarcAssessmentData`. Keep it in an
approved, encrypted location, one folder per organization and engagement.
Never commit it.

```
<engagement>/
  raw/                     Original report attachments, unchanged, named <sha256>.<xml|zip|gz|bin>
  quarantine/              Files that failed safe unpacking or parsing
    <sha256>.<ext>         The isolated file
    <sha256>.reason.json   Why it was isolated, and where it came from
  normalized/
    evidence.json          Evidence index: one entry per unique file (SHA-256, size, every
                           mailbox/folder/message/attachment ID it arrived as, status, reports)
    dataset.json           Parsed reports after deduplication (schemas/dmarc-dataset.schema.json)
  dns/
    snapshot.json          Every DNS answer used, with the time it was read, for offline replay
  output/
    report.html            Self-contained, print-friendly report (print to PDF from a browser)
    rows.csv, rows.json    Normalized rows with re-evaluated alignment
    summary.json           The report's figures
    proposed-records.csv   Proposed DNS records (also .json), for the organization to approve
    collection-checklist.md
    hygiene.json
  manifests/               One manifest per run: <timestamp>-<command>.json,
                           and closeout-<timestamp>.json from Remove-DmarcAssessmentAccess
  manifest.json            The latest run's manifest
  consent-baseline.json    Graph consent state at the engagement's first sign-in
```

## What is stored

- The report attachments, their file names and the IDs needed to trace them
  (mailbox, folder, message ID, attachment ID, received time).
- Nothing else from the mailbox: no message bodies or subjects, and never
  credentials or tokens. The arrival check reads subjects in memory only.

## Rebuilding and replaying

`normalized/dataset.json` can always be rebuilt from `raw/` with no network
access; `New-DmarcAssessmentReport` does this when the dataset is missing or
older than the evidence index. Each raw file is checked against its recorded
SHA-256 first, and a mismatch stops the run (`PSDmarc.EvidenceTampered`).

`New-DmarcAssessmentReport -Offline` and
`Test-DmarcDomainHygiene -DnsSnapshotPath <engagement>/dns/snapshot.json`
answer every DNS query from the snapshot and never touch the network.

## Deduplication

| Decision | Meaning |
|---|---|
| `ExactDuplicate` | Identical bytes arrived more than once (a resend, or Inbox and Junk). Stored once. |
| `LogicalDuplicate` | The same reporter, report ID and domain in different files. Counted once. |
| `ConflictingDuplicate` | The same report ID with different content. The most common version is counted; review both. |
| `OverlappingInterval` | Two reports from one reporter for one domain cover overlapping time. Both are counted and flagged. |

## Manifest

Each run records the PS-DMARC version, ruleset version, dataset schema version,
provider catalog version, the Microsoft Graph and Exchange Online module
versions, the PowerShell version and OS, the command's parameters (never
script blocks, credentials or secrets) and every file in the folder with its
SHA-256.
