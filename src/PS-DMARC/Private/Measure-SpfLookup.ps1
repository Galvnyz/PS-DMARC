function Measure-SpfLookup {
    <#
    .SYNOPSIS
        Counts the DNS lookups an SPF record needs, against the RFC 7208 limits.

    .DESCRIPTION
        RFC 7208 section 4.6.4 allows at most 10 DNS-querying terms
        (include, a, mx, ptr, exists and the redirect modifier) across the whole
        evaluation, and at most 2 void lookups (names that return no record).
        Receivers return permerror past these limits, which breaks SPF for every
        sender on the domain.

        Includes and redirects are followed recursively. Loops are detected.
        DNS is reached only through -Resolver, so the function can run against
        a recorded DNS snapshot, offline and deterministically.

    .PARAMETER Domain
        Domain whose SPF record is evaluated.

    .PARAMETER Resolver
        Script block taking (Name, Type) and returning record strings, as
        Resolve-DmarcDnsRecord does. Defaults to Resolve-DmarcDnsRecord.

    .OUTPUTS
        PSDmarc.SpfLookupResult
    #>
    [CmdletBinding()]
    [OutputType('PSDmarc.SpfLookupResult')]
    param(
        [Parameter(Mandatory)]
        [ValidatePattern('^[A-Za-z0-9._-]+$')]
        [string] $Domain,

        [scriptblock] $Resolver = { param($Name, $Type) Resolve-DmarcDnsRecord -Name $Name -Type $Type },

        [ValidateRange(1, 50)]
        [int] $MaxDepth = 10
    )

    $state = @{
        Lookups     = 0
        VoidLookups = 0
        Visited     = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        Issues      = [System.Collections.Generic.List[string]]::new()
        Tree        = [System.Collections.Generic.List[pscustomobject]]::new()
    }

    $getSpf = {
        param($Name)
        @(& $Resolver $Name 'TXT' | Where-Object { $_ -match '^v=spf1(\s|$)' })
    }

    $walk = $null
    $walk = {
        param($Name, $Depth)

        if ($Depth -gt $MaxDepth) {
            $state.Issues.Add("Maximum include depth exceeded at $Name.")
            return
        }
        if (-not $state.Visited.Add($Name)) {
            $state.Issues.Add("Include loop detected at $Name.")
            return
        }

        $records = @(& $getSpf $Name)
        if ($records.Count -eq 0) {
            if ($Depth -gt 0) { $state.VoidLookups++ }
            $state.Issues.Add("No SPF record at $Name.")
            return
        }
        if ($records.Count -gt 1) {
            $state.Issues.Add("Multiple SPF records at $Name (permerror).")
            return
        }

        $state.Tree.Add([pscustomobject]@{ Name = $Name; Depth = $Depth; Record = $records[0] })

        foreach ($term in ($records[0] -split '\s+' | Select-Object -Skip 1)) {
            $mechanism = $term.TrimStart('+', '-', '~', '?').ToLowerInvariant()
            switch -Regex ($mechanism) {
                '^include:(.+)$' {
                    $state.Lookups++
                    & $walk $Matches[1] ($Depth + 1)
                }
                '^redirect=(.+)$' {
                    $state.Lookups++
                    & $walk $Matches[1] ($Depth + 1)
                }
                '^(a|mx|ptr)(:|/|$)' {
                    $state.Lookups++
                    if ($Matches[1] -eq 'ptr') {
                        $state.Issues.Add("$Name uses 'ptr', which RFC 7208 says SHOULD NOT be used.")
                    }
                }
                '^exists:' {
                    $state.Lookups++
                }
            }
        }
    }

    & $walk $Domain.ToLowerInvariant() 0

    $limit = $script:PSDmarcConfig.SpfDnsLookupLimit
    [pscustomobject]@{
        PSTypeName       = 'PSDmarc.SpfLookupResult'
        Domain           = $Domain.ToLowerInvariant()
        LookupCount      = $state.Lookups
        LookupLimit      = $limit
        VoidLookupCount  = $state.VoidLookups
        VoidLookupLimit  = 2
        ExceedsLimit     = ($state.Lookups -gt $limit -or $state.VoidLookups -gt 2)
        Records          = $state.Tree.ToArray()
        Issues           = $state.Issues.ToArray()
    }
}
