function New-DmarcReportAuthorizationRecord {
    <#
    .SYNOPSIS
        Builds the external destination verification record a report mailbox domain must publish.

    .DESCRIPTION
        When a monitored domain sends aggregate reports (rua) to a mailbox on a
        different organizational domain, receivers only deliver them if the
        destination domain publishes:

            <monitored-domain>._report._dmarc.<destination-domain>  TXT  "v=DMARC1"

        (RFC 9990 section 4, carried over from RFC 7489 section 7.1.)
        Without this record the reports never arrive. This helper returns the
        record to propose; it never touches DNS.

        Returns nothing when both domains are the same. Comparing registrable
        domains properly needs the RFC 9989 tree walk, which is planned; for
        now the comparison is an exact, case-insensitive match plus a
        subdomain check.

    .OUTPUTS
        PSDmarc.ProposedDnsRecord
    #>
    [CmdletBinding()]
    [OutputType('PSDmarc.ProposedDnsRecord')]
    param(
        [Parameter(Mandatory)]
        [ValidatePattern('^[A-Za-z0-9.-]+$')]
        [string] $MonitoredDomain,

        [Parameter(Mandatory)]
        [ValidatePattern('^[A-Za-z0-9.-]+$')]
        [string] $ReportDomain
    )

    $monitored   = $MonitoredDomain.Trim('.').ToLowerInvariant()
    $destination = $ReportDomain.Trim('.').ToLowerInvariant()

    if ($monitored -eq $destination -or $monitored.EndsWith(".$destination")) {
        Write-Verbose "$monitored reports to its own domain; no authorization record is needed."
        return
    }

    [pscustomobject]@{
        PSTypeName = 'PSDmarc.ProposedDnsRecord'
        Zone       = $destination
        Name       = "$monitored._report._dmarc.$destination"
        Type       = 'TXT'
        Value      = 'v=DMARC1'
        Reason     = "Authorizes $destination to receive DMARC aggregate reports for $monitored."
    }
}
