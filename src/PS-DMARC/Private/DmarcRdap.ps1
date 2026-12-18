$script:LastRdapRequest = $null

function Invoke-DmarcRdapRequest {
    <#
    .SYNOPSIS
        Sends one RDAP query for an IP address (rdap.org redirects to the right registry).
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [string] $IpAddress
    )

    Invoke-RestMethod -Uri "https://rdap.org/ip/$([uri]::EscapeDataString($IpAddress))" -Headers @{ Accept = 'application/rdap+json' } -TimeoutSec 20 -ErrorAction Stop
}

function Get-DmarcRdapNetwork {
    <#
    .SYNOPSIS
        Returns RDAP network registration for an IP, from the engagement cache or, when allowed, a live query.

    .DESCRIPTION
        RDAP sends the source IP to a public registry service, so live
        lookups only run when -Mode is 'Live' (the -EnrichmentPolicy Rdap
        choice, made with the organization's approval). Answers are cached in
        the engagement folder and replayed in 'Cached' mode; 'Off' does
        nothing. Live queries are rate limited.

        Only IP addresses are sent: never domains, mailbox names or report data.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [string] $IpAddress,

        [ValidateSet('Off', 'Cached', 'Live')]
        [string] $Mode = 'Off',

        [hashtable] $Cache = @{},

        [double] $MinIntervalSeconds = 1.0
    )

    if ($Mode -eq 'Off') { return $null }
    if ($Cache.ContainsKey($IpAddress)) { return $Cache[$IpAddress] }
    if ($Mode -ne 'Live') { return $null }

    if ($script:LastRdapRequest) {
        $elapsed = ([datetime]::UtcNow - $script:LastRdapRequest).TotalSeconds
        if ($elapsed -lt $MinIntervalSeconds) { Wait-DmarcRetry -Seconds ($MinIntervalSeconds - $elapsed) }
    }
    $script:LastRdapRequest = [datetime]::UtcNow

    $entry = $null
    try {
        $response = Invoke-DmarcRdapRequest -IpAddress $IpAddress
        $names = [System.Collections.Generic.List[string]]::new()
        foreach ($property in 'name', 'handle') {
            if ($response.PSObject.Properties[$property] -and $response.$property) { $names.Add("$($response.$property)") }
        }
        if ($response.PSObject.Properties['entities']) {
            foreach ($entity in @($response.entities)) {
                if ($entity.PSObject.Properties['vcardArray'] -and $entity.vcardArray) {
                    foreach ($field in @($entity.vcardArray[1])) {
                        if (@($field)[0] -eq 'fn') { $names.Add("$(@($field)[3])") }
                    }
                }
            }
        }
        $entry = [pscustomobject]([ordered]@{
            Ip        = $IpAddress
            Network   = if ($response.PSObject.Properties['startAddress']) { "$($response.startAddress) - $($response.endAddress)" } else { $null }
            Names     = @($names | Select-Object -Unique)
            Country   = if ($response.PSObject.Properties['country']) { $response.country } else { $null }
            QueriedAt = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
            Error     = $null
        })
    }
    catch {
        $entry = [pscustomobject]([ordered]@{ Ip = $IpAddress; Network = $null; Names = @(); Country = $null; QueriedAt = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture); Error = (Get-DmarcExceptionMessage $_) })
    }
    $Cache[$IpAddress] = $entry
    $entry
}

function Read-DmarcRdapCache {
    <#
    .SYNOPSIS
        Loads rdap/cache.json from an engagement as a hashtable keyed by IP.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)]
        [string] $Path
    )

    $cache = @{}
    if (Test-Path -LiteralPath $Path) {
        foreach ($entry in @((Read-DmarcJson -Path $Path).Entries)) { $cache[$entry.Ip] = $entry }
    }
    $cache
}

function Save-DmarcRdapCache {
    <#
    .SYNOPSIS
        Writes the RDAP cache, sorted by IP for stable output.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $Path,

        [Parameter(Mandatory)]
        [hashtable] $Cache
    )

    $entries = @($Cache.Keys | Sort-Object | ForEach-Object { $Cache[$_] })
    Write-DmarcJson -Path $Path -InputObject ([ordered]@{ CacheVersion = '1.0'; Entries = $entries })
}
