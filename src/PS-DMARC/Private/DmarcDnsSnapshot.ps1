function New-DmarcDnsRecorder {
    <#
    .SYNOPSIS
        Wraps a resolver so every DNS answer used in a run is recorded, with a timestamp.

    .DESCRIPTION
        Returns an object with a Resolver script block (same (Name, Type)
        signature as Resolve-DmarcDnsRecord) and the Entries it recorded.
        Answers are cached per run so a name is only queried once. Save the
        entries with Save-DmarcDnsSnapshot to replay the run offline.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [scriptblock] $Resolver
    )

    $entries = [System.Collections.Generic.List[object]]::new()
    $cache = @{}
    $inner = $Resolver
    $recording = {
        param($Name, $Type)
        $key = '{0}|{1}' -f "$Name".TrimEnd('.').ToLowerInvariant(), "$Type".ToUpperInvariant()
        if (-not $cache.ContainsKey($key)) {
            $answers = @(& $inner $Name $Type | ForEach-Object { "$_" })
            $cache[$key] = $answers
            $entries.Add([pscustomobject]([ordered]@{
                Name      = "$Name".TrimEnd('.').ToLowerInvariant()
                Type      = "$Type".ToUpperInvariant()
                Answers   = $answers
                QueriedAt = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
            }))
        }
        $cache[$key]
    }.GetNewClosure()

    [pscustomobject]@{
        PSTypeName = 'PSDmarc.DnsRecorder'
        Resolver   = $recording
        Entries    = $entries
    }
}

function Save-DmarcDnsSnapshot {
    <#
    .SYNOPSIS
        Writes recorded DNS answers to dns/snapshot.json, merged with any earlier snapshot.

    .DESCRIPTION
        A newer answer for the same name and type replaces the older one.
        Entries are sorted so the file is stable between runs.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $Path,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Entries
    )

    $merged = [ordered]@{}
    if (Test-Path -LiteralPath $Path) {
        foreach ($entry in @((Read-DmarcJson -Path $Path).Entries)) {
            $merged["$($entry.Name)|$($entry.Type)"] = $entry
        }
    }
    foreach ($entry in $Entries) {
        $merged["$($entry.Name)|$($entry.Type)"] = $entry
    }

    $sorted = @($merged.Keys | Sort-Object | ForEach-Object {
        $entry = $merged[$_]
        [pscustomobject]([ordered]@{ Name = $entry.Name; Type = $entry.Type; Answers = @($entry.Answers); QueriedAt = $entry.QueriedAt })
    })
    Write-DmarcJson -Path $Path -InputObject ([ordered]@{ SnapshotVersion = '1.0'; Entries = $sorted })
}

function New-DmarcSnapshotResolver {
    <#
    .SYNOPSIS
        Returns a resolver that answers only from a recorded DNS snapshot, for offline replay.

    .DESCRIPTION
        Names that are not in the snapshot return nothing, exactly as a
        missing record would, and are listed in the returned Misses so a
        report can say which lookups could not be replayed. Never touches the
        network.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [string] $Path
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        throw (New-DmarcError -ErrorId 'SnapshotNotFound' -Message "DNS snapshot '$Path' does not exist." -Category ObjectNotFound -TargetObject $Path)
    }
    $answers = @{}
    foreach ($entry in @((Read-DmarcJson -Path $Path).Entries)) {
        $answers["$($entry.Name)|$($entry.Type)"] = @($entry.Answers)
    }
    $misses = [System.Collections.Generic.List[string]]::new()

    $replay = {
        param($Name, $Type)
        $key = '{0}|{1}' -f "$Name".TrimEnd('.').ToLowerInvariant(), "$Type".ToUpperInvariant()
        if ($answers.ContainsKey($key)) { return $answers[$key] }
        if (-not $misses.Contains($key)) { $misses.Add($key) }
    }.GetNewClosure()

    [pscustomobject]@{
        PSTypeName = 'PSDmarc.SnapshotResolver'
        Resolver   = $replay
        Misses     = $misses
        Path       = (Resolve-Path -LiteralPath $Path).ProviderPath
    }
}
