# Test fixtures

Everything here is **synthetic**. Never add real DMARC reports, tenant IDs,
mailbox names, IP addresses or any customer data, even "anonymized" copies,
unless every identifying value has been replaced.

Use only reserved values:

- Domains: `example.org`, `example.net`, `example.com` (RFC 2606)
- IPv4: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` (RFC 5737)
- IPv6: `2001:db8::/32` (RFC 3849)

| File | Covers |
|---|---|
| `aggregate/rfc9990-basic.xml` | RFC 9990 namespace, `discovery_method`, `np`/`testing`, aligned and unaligned rows, IPv6 |
| `aggregate/rfc7489-legacy.xml` | Legacy format with `pct`, no namespace |
| `aggregate/rfc9990-multirow.xml` | Several rows, multiple DKIM signatures, `forwarded`/`mailing_list` overrides, `psl` discovery, `testing=y`, strict `adkim`, a receiver error |
| `aggregate/rfc7489-multirow.xml` | Legacy multi-row with IPv6 and SPF results without `scope` |
| `archives/*` | The reports above wrapped in GZIP and ZIP, named like real report attachments |
| `duplicates/rfc9990-basic-resend.xml` | Same report as `rfc9990-basic` reformatted (logical duplicate) |
| `duplicates/rfc9990-basic-conflict.xml` | Same reporter and report ID with different counts (conflicting duplicate) |
| `duplicates/rfc9990-overlap.xml` | Same reporter, new report ID, interval overlapping `rfc9990-basic` |
| `attribution/rfc9990-attribution.xml` | 31-day report with one row per attribution case: a provider with range, delegated selector and return path; weak-only evidence; conflicting evidence; forwarding; a mailing list; an unknown source; an IP in the organization's own SPF |
| `attribution/test-catalog.json` | Synthetic provider catalog (`test-esp`, `other-esp`) on documentation ranges, loaded with `-CatalogPath` |
| `matrix/rfc9990-psl-differs.xml` | IPv6 source; the reporter used `psl` and the DNS tree walk gives a different organizational domain |
| `matrix/rfc7489-gap-day1.xml`, `matrix/rfc7489-gap-day5.xml` | Legacy daily reports with a three-day gap between them |
| `matrix/shared-catalog.json` | Synthetic shared-infrastructure catalog entry |
| `hostile/*` | Malformed XML, XXE, entity expansion, a non-report, missing fields, zip and gzip bombs (64 MB of zeros), too many entries, a nested archive, truncated ZIP and GZIP |

The ZIP and GZIP files are generated deterministically by
`New-ArchiveFixtures.ps1`; re-run it after changing an XML fixture.
