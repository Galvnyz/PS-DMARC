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
