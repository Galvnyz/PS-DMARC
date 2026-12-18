function Read-DmarcOverride {
    <#
    .SYNOPSIS
        Loads an organization override file (analyst decisions and readiness approvals). Missing file = no overrides.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string] $Path
    )

    $empty = [pscustomobject]@{ Path = $Path; Organization = $null; Decisions = @(); Readiness = @() }
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $empty }

    $text = [System.IO.File]::ReadAllText($Path)
    $schema = [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot '..' 'data' 'organization-overrides.schema.json'))
    $valid = $false
    $reason = $null
    try { $valid = Test-Json -Json $text -Schema $schema -ErrorAction Stop } catch { $reason = Get-DmarcExceptionMessage $_ }
    if (-not $valid) {
        throw (New-DmarcError -ErrorId 'InvalidOverrides' -Message "Override file '$Path' does not match organization-overrides.schema.json. $reason" -Category InvalidData -TargetObject $Path)
    }
    $data = ConvertFrom-Json -InputObject $text -DateKind String
    [pscustomobject]@{
        Path         = $Path
        Organization = $data.organization
        Decisions    = @(if ($data.PSObject.Properties['decisions']) { $data.decisions })
        Readiness    = @(if ($data.PSObject.Properties['readiness']) { $data.readiness })
    }
}

function Resolve-DmarcStreamDecision {
    <#
    .SYNOPSIS
        Finds the analyst decision that applies to a stream: the latest unexpired matching decision wins.

    .DESCRIPTION
        A decision matches when its domain is '*' or one of the stream's
        Header From domains, and its target matches the stream (stream ID,
        provider ID, a source IP, or a CIDR containing a source IP). The full
        history of matching decisions is returned so approvals, exceptions and
        revocations can be shown over time. A 'revoke' without a label means
        the stream goes back to unknown.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Stream,
        [Parameter(Mandatory)] [object] $Overrides,
        [datetime] $AsOf = [datetime]::UtcNow
    )

    $matching = foreach ($decision in $Overrides.Decisions) {
        $domainOk = $decision.domain -eq '*' -or @($Stream.HeaderFromDomains) -contains "$($decision.domain)".ToLowerInvariant()
        if (-not $domainOk) { continue }
        $value = "$($decision.target.value)"
        $hit = switch ($decision.target.type) {
            'stream'   { $Stream.StreamId -eq $value }
            'provider' { $Stream.ProviderId -and $Stream.ProviderId -eq $value }
            'ip'       { @($Stream.SourceIps) -contains $value }
            'cidr'     { @($Stream.SourceIps | Where-Object { Test-DmarcIpInCidr -IpAddress $_ -Cidr $value }).Count -gt 0 }
            default    { $false }
        }
        if ($hit) { $decision }
    }
    $history = @($matching | Sort-Object -Property timestamp)
    $active = @($history | Where-Object {
        -not ($_.PSObject.Properties['expires'] -and $_.expires) -or
        [datetime]::Parse($_.expires, [cultureinfo]::InvariantCulture) -ge $AsOf.Date
    })
    $current = if ($active.Count -gt 0) { $active[-1] } else { $null }
    $label = if (-not $current) { $null }
             elseif ($current.action -eq 'revoke' -and -not $current.label) { 'unknown' }
             else { $current.label }
    [pscustomobject]@{ Current = $current; Label = $label; History = $history }
}

function Resolve-DmarcOverridePath {
    <#
    .SYNOPSIS
        Turns an engagement folder or a file path into the override file path.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Path)

    if (Test-Path -LiteralPath $Path -PathType Container) { return Join-Path (Resolve-Path -LiteralPath $Path).ProviderPath 'overrides.json' }
    $Path
}

function Read-DmarcOverrideDocument {
    <#
    .SYNOPSIS
        Loads an override file for editing, or starts a new one (which needs -Organization).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [string] $Organization
    )

    if (Test-Path -LiteralPath $Path) {
        $null = Read-DmarcOverride -Path $Path
        $data = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($Path)) -DateKind String
        if (-not $data.PSObject.Properties['decisions']) { $data | Add-Member -NotePropertyName decisions -NotePropertyValue @() }
        return $data
    }
    if (-not $Organization) {
        throw (New-DmarcError -ErrorId 'OrganizationRequired' -Message "Creating $Path needs -Organization." -Category InvalidArgument)
    }
    [pscustomobject]([ordered]@{ overridesVersion = '1.0'; organization = $Organization; decisions = @() })
}
