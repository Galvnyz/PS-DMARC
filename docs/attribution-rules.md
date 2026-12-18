# Sender attribution rules

Status: **proposed defaults** (ruleset 0.2.0), for decision in issue #29.
The levels below are rule-based labels, not calibrated probabilities.

Attribution is deterministic: the same dataset, DNS snapshot, RDAP cache,
catalog and override file always give the same streams and levels.

## Evidence

Each row and source IP is checked against the provider catalog. Every match
becomes an evidence item with a *family* and a *strength*.

| Signal | Family | Strength |
| --- | --- | --- |
| Source IP in a published provider range | Network | Strong (Weak if the entry is marked `shared`) |
| Source IP authorized by the provider's own SPF include | Network | Medium |
| RDAP registration name matches the provider | Network | Weak |
| RDAP shows generic cloud or hosting | Network | Weak, and names no provider |
| PTR under a provider suffix, forward-confirmed | Ptr | Medium |
| PTR under a provider suffix, not forward-confirmed | Ptr | Weak |
| Envelope sender on the provider's bounce domain | Envelope | Medium |
| DKIM signature by a provider signing domain, passed | Dkim | Strong |
| DKIM signature by a provider signing domain, not passed | Dkim | Weak |
| Selector delegated to the provider by CNAME, passed | Dkim | Strong |
| Selector delegated to the provider by CNAME, not passed | Dkim | Medium |
| Selector name matches the provider convention only | Dkim | Weak |
| The organization's SPF includes the provider or lists the IP | Authorization | Hint only, never attribution |

A catalog entry past its review date (`verified` + `reviewIntervalDays`)
is still used, one step weaker (Strong becomes Medium, Medium becomes Weak).

## Levels

For each candidate provider:

| Level | Rule |
| --- | --- |
| high | two or more families with at least one Strong item, or three or more families |
| medium | one Strong item, or Medium-or-better items from two families |
| low | anything else (only Weak items, or Medium items from one family) |
| unknown | no evidence, or conflicting evidence |

**Conflicts.** When two providers both reach medium or better, or two
providers tie for the best match, the stream is *unknown* and the candidates
are shown. A match is never forced.

**Low matches** are named "Possibly <provider> (weak evidence only)" and are
kept apart from medium and high matches for the same provider.

## Streams

Rows are grouped into streams:

- `provider:<id>`: medium or high attribution to one provider;
- `possible:<id>`: low attribution;
- `intermediary:<kind>:<domain>`: forwarded mail or mailing lists, which are
  shown separately so they do not inflate spoofing findings;
- `unknown:<...>`: everything else, grouped by DKIM signer, envelope domain
  or /24 (IPv4) or /48 (IPv6) network.

Forwarding is recognized from receiver overrides (`forwarded`,
`trusted_forwarder`, `mailing_list`, `local_policy` with ARC pass) and from
patterns: aligned DKIM that survived while SPF failed for the organization's
own envelope sender (forwarding), or the organization's signature broken and
another domain re-signing (mailing list).

## Authorization labels

Separate from attribution. *Who sent it* is not *was it allowed*.

| Label | Set by |
| --- | --- |
| confirmed-legitimate, confirmed-unauthorized | the organization, recorded with `Add-DmarcSenderDecision` |
| suspected-legitimate | automatic: provider at medium or better with an authorization hint or aligned DKIM, or the organization's own SPF lists the IP and some mail passes |
| unknown | everything else |

Analyst decisions are appended, never edited, to `overrides.json`. The latest
unexpired decision wins; the full history shows in the report.
