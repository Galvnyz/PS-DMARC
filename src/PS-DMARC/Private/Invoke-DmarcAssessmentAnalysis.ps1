function Invoke-DmarcAssessmentAnalysis {
    <#
    .SYNOPSIS
        Runs the offline analysis pipeline for an engagement: dataset, alignment, attribution and overrides.

    .DESCRIPTION
        Shared by New-DmarcAssessmentReport and Test-DmarcReadiness.

        DNS: -Offline replays dns/snapshot.json only. Otherwise -Resolver is
        wrapped in a recorder and the caller saves the snapshot.

        RDAP (-EnrichmentPolicy): 'None' (default) sends nothing anywhere.
        'Rdap' queries rdap.org for source IPs, which needs the organization's
        approval because it shares their sending IPs with a third party.
        Answers are cached in rdap/cache.json; -Offline reuses the cache and
        never queries.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [pscustomobject] $Layout,
        [switch] $Offline,
        [scriptblock] $Resolver = { param($Name, $Type) Resolve-DmarcDnsRecord -Name $Name -Type $Type },
        [string] $OverridePath,
        [string[]] $CatalogPath,
        [ValidateSet('None', 'Rdap')] [string] $EnrichmentPolicy = 'None',
        [string[]] $Domain,
        [datetime] $AsOf = [datetime]::UtcNow
    )

    $dataset = Import-DmarcDataset -Layout $Layout

    $recorder = $null
    $replay = $null
    if ($Offline) {
        if (Test-Path -LiteralPath $Layout.DnsSnapshot) {
            $replay = New-DmarcSnapshotResolver -Path $Layout.DnsSnapshot
            $dns = $replay.Resolver
        }
        else {
            Write-Warning 'No DNS snapshot in this engagement; offline analysis treats every DNS lookup as empty.'
            $dns = { param($Name, $Type) $null = $Name, $Type }
        }
    }
    else {
        $recorder = New-DmarcDnsRecorder -Resolver $Resolver
        $dns = $recorder.Resolver
    }

    $rdapPath = Join-Path $Layout.Root 'rdap' 'cache.json'
    $rdapMode = if ($Offline) { if (Test-Path -LiteralPath $rdapPath) { 'Cached' } else { 'Off' } }
                elseif ($EnrichmentPolicy -eq 'Rdap') { 'Live' }
                else { 'Off' }
    $rdapCache = if ($rdapMode -ne 'Off') { Read-DmarcRdapCache -Path $rdapPath } else { @{} }

    if (-not $OverridePath) {
        $default = Join-Path $Layout.Root 'overrides.json'
        if (Test-Path -LiteralPath $default) { $OverridePath = $default }
    }
    $overrides = Read-DmarcOverride -Path $OverridePath
    $catalog = Get-DmarcProviderCatalog -ExtraPath $CatalogPath -AsOf $AsOf

    $analysis = Get-DmarcAnalysis -Dataset $dataset -Resolver $dns -Domain $Domain
    $attribution = Get-DmarcAttribution -Analysis $analysis -Catalog $catalog -Resolver $dns -Overrides $overrides -RdapMode $rdapMode -RdapCache $rdapCache -AsOf $AsOf

    [pscustomobject]@{
        Dataset     = $dataset
        Analysis    = $analysis
        Attribution = $attribution
        Overrides   = $overrides
        Catalog     = $catalog
        Resolver    = $dns
        Recorder    = $recorder
        Replay      = $replay
        RdapMode    = $rdapMode
        RdapPath    = $rdapPath
        AsOf        = $AsOf
    }
}

function Save-DmarcAnalysisCache {
    <#
    .SYNOPSIS
        Saves the DNS snapshot and RDAP cache gathered during a live analysis, for later offline replay.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [pscustomobject] $Layout,
        [Parameter(Mandatory)] [pscustomobject] $Result
    )

    if ($Result.Recorder) {
        Save-DmarcDnsSnapshot -Path $Layout.DnsSnapshot -Entries $Result.Recorder.Entries.ToArray()
    }
    if ($Result.RdapMode -eq 'Live' -and $Result.Attribution.RdapCache.Count -gt 0) {
        Save-DmarcRdapCache -Path $Result.RdapPath -Cache $Result.Attribution.RdapCache
    }
}
