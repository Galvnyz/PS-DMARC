function New-DmarcMonitoringRecord {
    <#
    .SYNOPSIS
        Proposes the DMARC record to publish for monitoring, keeping any stronger existing policy.

    .DESCRIPTION
        - No record: v=DMARC1; p=none; rua=mailto:<collection mailbox>;
        - A valid record: keeps p, sp, np, psd, t, adkim, aspf, fo and the
          existing rua/ruf destinations, and adds the collection mailbox to
          rua. The tags RFC 9989 removed (pct, rf, ri) are dropped.
        - Nothing is returned when the existing record already reports to the
          collection mailbox and has no removed tags.

        Only a proposal; nothing is published.
    #>
    [CmdletBinding()]
    [OutputType('PSDmarc.ProposedDnsRecord')]
    param(
        [Parameter(Mandatory)]
        [ValidatePattern('^[A-Za-z0-9.-]+$')]
        [string] $Domain,

        [Parameter(Mandatory)]
        [ValidatePattern('^[^@\s;,]+@[A-Za-z0-9.-]+$')]
        [string] $ReportAddress,

        [object] $Existing
    )

    $zone = $Domain.Trim('.').ToLowerInvariant()
    $ourUri = "mailto:$ReportAddress"

    if (-not $Existing -or -not $Existing.IsValid -or -not $Existing.Policy) {
        $reason = if ($Existing) { "The existing DMARC record for $zone is not valid; replace it with a monitoring record." }
                  else { "$zone has no DMARC record; start with monitoring (p=none) and aggregate reports." }
        return [pscustomobject]@{
            PSTypeName = 'PSDmarc.ProposedDnsRecord'
            Zone       = $zone
            Name       = "_dmarc.$zone"
            Type       = 'TXT'
            Value      = "v=DMARC1; p=none; rua=$ourUri;"
            Reason     = $reason
        }
    }

    $rua = [System.Collections.Generic.List[string]]::new()
    foreach ($uri in $Existing.AggregateReportUris) { $rua.Add($uri) }
    $hasOurs = @($rua | Where-Object { ($_ -replace '!.*$', '') -ieq $ourUri }).Count -gt 0
    if (-not $hasOurs) { $rua.Add($ourUri) }

    if ($hasOurs -and $Existing.LegacyTags.Count -eq 0) {
        Write-Verbose "_dmarc.$zone already reports to $ReportAddress."
        return
    }

    $parts = [System.Collections.Generic.List[string]]::new()
    $parts.Add('v=DMARC1')
    $parts.Add("p=$($Existing.Policy)")
    foreach ($tag in 'sp', 'np', 'psd', 't', 'adkim', 'aspf') {
        if ($Existing.Tags.Contains($tag)) { $parts.Add("$tag=$($Existing.Tags[$tag].ToLowerInvariant())") }
    }
    $parts.Add("rua=$($rua -join ',')")
    if ($Existing.FailureReportUris.Count -gt 0) { $parts.Add("ruf=$($Existing.FailureReportUris -join ',')") }
    if ($Existing.Tags.Contains('fo')) { $parts.Add("fo=$($Existing.Tags['fo'])") }

    $notes = [System.Collections.Generic.List[string]]::new()
    if (-not $hasOurs) { $notes.Add("adds $ReportAddress to rua") }
    if ($Existing.Policy -ne 'none') { $notes.Add("keeps the existing p=$($Existing.Policy)") }
    if ($Existing.LegacyTags.Count -gt 0) { $notes.Add("drops $($Existing.LegacyTags -join ', '), removed by RFC 9989") }

    [pscustomobject]@{
        PSTypeName = 'PSDmarc.ProposedDnsRecord'
        Zone       = $zone
        Name       = "_dmarc.$zone"
        Type       = 'TXT'
        Value      = ($parts -join '; ') + ';'
        Reason     = "Update the DMARC record for ${zone}: $($notes -join '; ')."
    }
}
