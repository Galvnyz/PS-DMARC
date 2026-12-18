# Security Policy

## Scope

PS-DMARC is a **read-only** assessment tool. It reads DMARC aggregate reports
from one mailbox the organization owns, using delegated Microsoft Graph
`Mail.Read.Shared`, and reads public DNS. It never changes DNS or tenant
configuration. The one planned exception is `Remove-DmarcAssessmentAccess`,
which removes access created for an engagement and asks before every change.

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.x (pre-release) | Latest release only |

## Reporting a Vulnerability

1. **Do not** open a public GitHub issue for security vulnerabilities.
2. Use [GitHub private vulnerability reporting](https://github.com/Galvnyz/PS-DMARC/security/advisories/new).
3. Include steps to reproduce and any relevant output, with tenant, domain and
   IP details redacted.

You should receive a response within 72 hours. We will work with you to
understand the issue and coordinate a fix before any public disclosure.

Parser issues are in scope and especially welcome: XML external entities,
decompression bombs in ZIP/GZIP attachments, path traversal in archive entries,
and anything that lets a crafted report affect the technician's workstation.

## Security Design Principles

- **Least privilege**: delegated `Mail.Read.Shared` only, scoped by the technician
  identity's existing mailbox access. No app-only permissions, app registrations
  or stored credentials.
- **No credential storage**: tokens stay in process-scoped Microsoft identity
  library caches and are never written by this module.
- **Safe parsing**: DTD processing and external entities are disabled, archive
  size and expansion are limited, and malformed files are isolated.
- **Clean close-out**: consent grants created for an engagement are recorded and
  can be removed at the end.
- **Data in output**: reports and evidence contain organization data. Treat output
  folders as confidential. Test fixtures are synthetic.
