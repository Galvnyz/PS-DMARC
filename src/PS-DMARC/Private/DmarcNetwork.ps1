function Test-DmarcIpInCidr {
    <#
    .SYNOPSIS
        Returns $true when an IPv4 or IPv6 address is inside a CIDR range.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [string] $IpAddress,

        [Parameter(Mandatory)]
        [string] $Cidr
    )

    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($IpAddress, [ref]$ip)) { return $false }
    $text = if ($Cidr -match '/') { $Cidr } elseif ($Cidr -match ':') { "$Cidr/128" } else { "$Cidr/32" }
    $network = [System.Net.IPNetwork]::new([System.Net.IPAddress]::Any, 0)
    if (-not [System.Net.IPNetwork]::TryParse($text, [ref]$network)) {
        # Tolerate host bits set in published ranges (for example 192.0.2.1/24).
        $parts = $text -split '/'
        $base = $null
        if (-not [System.Net.IPAddress]::TryParse($parts[0], [ref]$base)) { return $false }
        $prefix = [int]$parts[1]
        $bytes = $base.GetAddressBytes()
        for ($i = 0; $i -lt $bytes.Length; $i++) {
            $bits = [math]::Max(0, [math]::Min(8, $prefix - (8 * $i)))
            $mask = if ($bits -eq 0) { 0 } else { (0xFF -shl (8 - $bits)) -band 0xFF }
            $bytes[$i] = $bytes[$i] -band $mask
        }
        $network = [System.Net.IPNetwork]::new([System.Net.IPAddress]::new($bytes), $prefix)
    }
    if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
    if ($ip.AddressFamily -ne $network.BaseAddress.AddressFamily) { return $false }
    $network.Contains($ip)
}

function Test-DmarcDomainSuffix {
    <#
    .SYNOPSIS
        Returns $true when a name equals a suffix or ends with "." + suffix (label boundary, no endswith false positives).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowEmptyString()]
        [AllowNull()]
        [string] $Name,

        [Parameter(Mandatory)]
        [string] $Suffix
    )

    if (-not $Name) { return $false }
    $n = $Name.Trim().TrimEnd('.').ToLowerInvariant()
    $s = $Suffix.Trim().TrimEnd('.').TrimStart('.').ToLowerInvariant()
    $n -eq $s -or $n.EndsWith(".$s")
}

function Get-DmarcReverseName {
    <#
    .SYNOPSIS
        Returns the in-addr.arpa or ip6.arpa name for an IP address.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string] $IpAddress
    )

    $ip = [System.Net.IPAddress]::Parse($IpAddress)
    if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        $octets = $ip.GetAddressBytes()
        [array]::Reverse($octets)
        return (($octets | ForEach-Object { "$_" }) -join '.') + '.in-addr.arpa'
    }
    $hex = -join ($ip.GetAddressBytes() | ForEach-Object { $_.ToString('x2') })
    $nibbles = $hex.ToCharArray()
    [array]::Reverse($nibbles)
    ($nibbles -join '.') + '.ip6.arpa'
}

function Get-DmarcSpfNetwork {
    <#
    .SYNOPSIS
        Collects the ip4/ip6 ranges an SPF record authorizes, following include and redirect.

    .DESCRIPTION
        Used to see whether a source IP is inside a provider's published
        sending ranges (or the organization's own SPF). Follows the RFC 7208
        limits: stops after 10 DNS-querying terms. a/mx/exists/ptr are not
        expanded. DNS only through -Resolver, so it replays from a snapshot.

    .OUTPUTS
        PSCustomObject with Networks (CIDR strings), Direct (ranges written in
        the top record itself), Includes and Truncated.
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

    $key = $Domain.TrimEnd('.').ToLowerInvariant()
    if ($Cache -and $Cache.ContainsKey($key)) { return $Cache[$key] }

    $networks = [System.Collections.Generic.List[string]]::new()
    $direct = [System.Collections.Generic.List[string]]::new()
    $includes = [System.Collections.Generic.List[string]]::new()
    $visited = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $state = @{ Lookups = 0; Truncated = $false }
    $limit = $script:PSDmarcConfig.SpfDnsLookupLimit

    $walk = $null
    $walk = {
        param($Name, $Depth)
        if (-not $visited.Add($Name)) { return }
        $record = @(& $Resolver $Name 'TXT' | Where-Object { $_ -match '^v=spf1(\s|$)' })
        if ($record.Count -ne 1) { return }
        foreach ($term in ($record[0] -split '\s+' | Select-Object -Skip 1)) {
            $mechanism = $term.TrimStart('+', '~', '?')
            if ($term.StartsWith('-')) { continue }
            switch -Regex ($mechanism.ToLowerInvariant()) {
                '^ip[46]:(.+)$' {
                    $networks.Add($Matches[1])
                    if ($Depth -eq 0) { $direct.Add($Matches[1]) }
                }
                '^(include:|redirect=)(.+)$' {
                    $target = $Matches[2].TrimEnd('.')
                    $state.Lookups++
                    if ($state.Lookups -gt $limit) { $state.Truncated = $true; break }
                    if ($Depth -eq 0) { $includes.Add($target) }
                    & $walk $target ($Depth + 1)
                }
                '^(a|mx|ptr|exists)' { $state.Lookups++ }
            }
        }
    }
    & $walk $key 0

    $result = [pscustomobject]@{
        Domain    = $key
        Networks  = $networks.ToArray()
        Direct    = $direct.ToArray()
        Includes  = $includes.ToArray()
        Truncated = $state.Truncated
    }
    if ($Cache) { $Cache[$key] = $result }
    $result
}
