function Get-DmarcOrganizationalDomain {
    <#
    .SYNOPSIS
        Finds a domain's Organizational Domain with the RFC 9989 DNS tree walk.

    .DESCRIPTION
        RFC 9989 section 4.10 replaces the Public Suffix List with a walk up
        the DNS tree:

          1. Query _dmarc.<domain>. If the domain has more than eight labels,
             continue from its last seven labels, so at most eight queries run.
          2. Walk up one label at a time, keeping valid DMARC records, and stop
             at the first record with psd=n or psd=y.
          3. psd=n: that domain is the Organizational Domain.
             psd=y (not at the starting domain): the domain one label below it.
             Otherwise: the domain with the fewest labels that has a record.
             No record at all: the domain itself.

        Results are cached in -Cache. DNS is reached only through -Resolver.

    .OUTPUTS
        PSCustomObject with Domain, OrganizationalDomain, Record (the DMARC
        record found there, if any), Method and Queries.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [string] $Domain,

        [Parameter(Mandatory)]
        [scriptblock] $Resolver,

        [hashtable] $Cache
    )

    $name = $Domain.Trim().TrimEnd('.').ToLowerInvariant()
    if ($Cache -and $Cache.ContainsKey($name)) { return $Cache[$name] }

    $labels = @($name -split '\.' | Where-Object { $_ })
    $candidates = [System.Collections.Generic.List[string]]::new()
    $candidates.Add($name)
    $startCount = if ($labels.Count -gt 8) { 7 } else { $labels.Count - 1 }
    for ($n = $startCount; $n -ge 1; $n--) {
        $candidates.Add(($labels[($labels.Count - $n)..($labels.Count - 1)]) -join '.')
    }

    $found = [System.Collections.Generic.List[pscustomobject]]::new()
    $stop = $null
    $queries = 0
    foreach ($candidate in $candidates) {
        $queries++
        $records = @(& $Resolver "_dmarc.$candidate" 'TXT' | Where-Object { $_ -match '^\s*v\s*=\s*DMARC1\s*(;|$)' })
        if ($records.Count -ne 1) { continue }
        $parsed = ConvertFrom-DmarcRecord -Record $records[0]
        if (-not $parsed.IsValid) { continue }
        $hit = [pscustomobject]@{ Domain = $candidate; Record = $parsed }
        $found.Add($hit)
        if ($parsed.PublicSuffixDomain -in 'n', 'y') {
            $stop = $hit
            break
        }
    }

    $orgDomain = $name
    $record = $null
    $method = 'NoRecord'
    if ($stop -and $stop.Record.PublicSuffixDomain -eq 'n') {
        $orgDomain = $stop.Domain
        $record = $stop.Record
        $method = 'psd=n'
    }
    elseif ($stop -and $stop.Record.PublicSuffixDomain -eq 'y' -and $stop.Domain -ne $name) {
        $depth = @($stop.Domain -split '\.').Count + 1
        $orgDomain = ($labels[($labels.Count - $depth)..($labels.Count - 1)]) -join '.'
        $atOrg = @($found | Where-Object Domain -EQ $orgDomain)
        $record = if ($atOrg.Count -gt 0) { $atOrg[0].Record } else { $null }
        $method = 'psd=y'
    }
    elseif ($found.Count -gt 0) {
        $shortest = $found | Sort-Object { @($_.Domain -split '\.').Count } | Select-Object -First 1
        $orgDomain = $shortest.Domain
        $record = $shortest.Record
        $method = 'FewestLabels'
    }

    $result = [pscustomobject]@{
        PSTypeName           = 'PSDmarc.OrganizationalDomain'
        Domain               = $name
        OrganizationalDomain = $orgDomain
        Record               = $record
        Method               = $method
        Queries              = $queries
    }
    if ($Cache) { $Cache[$name] = $result }
    $result
}
