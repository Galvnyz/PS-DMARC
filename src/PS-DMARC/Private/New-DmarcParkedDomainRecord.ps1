function New-DmarcParkedDomainRecord {
    <#
    .SYNOPSIS
        Builds the lockdown records for a domain that should never send or receive mail.

    .DESCRIPTION
        Parked and non-sending domains are easy to spoof and quick to protect.
        This returns the three records to propose:

          - DMARC  _dmarc.<domain>  "v=DMARC1; p=reject; ..."  (RFC 9989)
          - SPF    <domain>         "v=spf1 -all"              (RFC 7208)
          - MX     <domain>         0 .  (null MX, RFC 7505)

        sp and np are left to default to p (reject). An optional rua lets the
        organization confirm nothing legitimate is using the domain.
        The records are proposals for the customer to approve; nothing is
        published.

    .OUTPUTS
        PSDmarc.ProposedDnsRecord
    #>
    [CmdletBinding()]
    [OutputType('PSDmarc.ProposedDnsRecord')]
    param(
        [Parameter(Mandatory)]
        [ValidatePattern('^[A-Za-z0-9.-]+$')]
        [string] $Domain,

        # Optional aggregate report address, for example dmarc-reports@example.org.
        [ValidatePattern('^[^@\s;,]+@[A-Za-z0-9.-]+$')]
        [string] $ReportAddress
    )

    $zone  = $Domain.Trim('.').ToLowerInvariant()
    $dmarc = 'v=DMARC1; p=reject;'
    if ($ReportAddress) {
        $dmarc += " rua=mailto:$ReportAddress;"
    }

    $reason = "Parked domain $zone should not send mail."

    [pscustomobject]@{ PSTypeName = 'PSDmarc.ProposedDnsRecord'; Zone = $zone; Name = "_dmarc.$zone"; Type = 'TXT'; Value = $dmarc;         Reason = $reason }
    [pscustomobject]@{ PSTypeName = 'PSDmarc.ProposedDnsRecord'; Zone = $zone; Name = $zone;          Type = 'TXT'; Value = 'v=spf1 -all'; Reason = $reason }
    [pscustomobject]@{ PSTypeName = 'PSDmarc.ProposedDnsRecord'; Zone = $zone; Name = $zone;          Type = 'MX';  Value = '0 .';         Reason = "Null MX (RFC 7505): $zone accepts no mail." }
}
