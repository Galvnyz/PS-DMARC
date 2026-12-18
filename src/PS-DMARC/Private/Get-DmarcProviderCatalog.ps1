function Get-DmarcProviderCatalog {
    <#
    .SYNOPSIS
        Loads and validates the provider fingerprint catalog, marking entries past their review date as expired.

    .DESCRIPTION
        Validates data/provider-catalog.json against provider-catalog.schema.json
        at load. An invalid catalog stops with PSDmarc.InvalidCatalog.

        Every entry has a verification date and a review interval. Entries past
        verified + reviewIntervalDays are returned with Expired = $true: the
        attribution engine still uses them but lowers their strength, instead
        of failing.

        -ExtraPath adds a local catalog file (same schema), for testing new
        entries before contributing them. A local entry with the same id
        replaces the shipped one.

    .OUTPUTS
        PSDmarc.ProviderCatalog
    #>
    [CmdletBinding()]
    [OutputType('PSDmarc.ProviderCatalog')]
    param(
        [string] $Path = (Join-Path $PSScriptRoot '..' 'data' 'provider-catalog.json'),

        [string[]] $ExtraPath,

        [datetime] $AsOf = [datetime]::UtcNow
    )

    $schema = [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot '..' 'data' 'provider-catalog.schema.json'))

    $load = {
        param($File, $Origin)
        if (-not (Test-Path -LiteralPath $File)) {
            throw (New-DmarcError -ErrorId 'InvalidCatalog' -Message "Provider catalog '$File' does not exist." -Category ObjectNotFound -TargetObject $File)
        }
        $text = [System.IO.File]::ReadAllText($File)
        $valid = $false
        try { $valid = Test-Json -Json $text -Schema $schema -ErrorAction Stop }
        catch { $valid = $false; $reason = Get-DmarcExceptionMessage $_ }
        if (-not $valid) {
            throw (New-DmarcError -ErrorId 'InvalidCatalog' -Message "Provider catalog '$File' does not match its schema. $reason" -Category InvalidData -TargetObject $File)
        }
        $data = ConvertFrom-Json -InputObject $text -DateKind String
        [pscustomobject]@{ Data = $data; Origin = $Origin; File = (Resolve-Path -LiteralPath $File).ProviderPath }
    }

    $sources = @(& $load $Path 'shipped')
    foreach ($extra in $ExtraPath) { $sources += & $load $extra 'local' }

    $providers = [ordered]@{}
    foreach ($source in $sources) {
        foreach ($p in @($source.Data.providers)) {
            $verified = [datetime]::ParseExact($p.verified, 'yyyy-MM-dd', [cultureinfo]::InvariantCulture)
            $expires = $verified.AddDays([int]$p.reviewIntervalDays)
            $get = { param($Name) if ($p.PSObject.Properties[$Name]) { @($p.$Name) } else { @() } }
            $providers[$p.id] = [pscustomobject]([ordered]@{
                PSTypeName         = 'PSDmarc.Provider'
                Id                 = $p.id
                Name               = $p.name
                PtrSuffixes        = @(& $get 'ptrSuffixes' | ForEach-Object { $_.Trim('.').ToLowerInvariant() })
                Cidrs              = & $get 'cidrs'
                SpfIncludes        = @(& $get 'spfIncludes' | ForEach-Object { $_.Trim('.').ToLowerInvariant() })
                DkimSelectors      = & $get 'dkimSelectors'
                DkimDomains        = @(& $get 'dkimDomains' | ForEach-Object { $_.Trim('.').ToLowerInvariant() })
                ReturnPathPatterns = @(& $get 'returnPathPatterns' | ForEach-Object { $_.Trim('.').ToLowerInvariant() })
                RdapNames          = & $get 'rdapNames'
                Sources            = & $get 'sources'
                Verified           = $p.verified
                ReviewIntervalDays = [int]$p.reviewIntervalDays
                ExpiresOn          = $expires.ToString('yyyy-MM-dd')
                Expired            = $AsOf.Date -gt $expires
                Shared             = if ($p.PSObject.Properties['shared']) { [bool]$p.shared } else { $false }
                Notes              = if ($p.PSObject.Properties['notes']) { $p.notes } else { $null }
                Origin             = $source.Origin
            })
        }
    }

    $expired = @($providers.Values | Where-Object Expired)
    foreach ($p in $expired) {
        Write-Verbose "Provider '$($p.Id)' was due for review on $($p.ExpiresOn); its evidence is weakened until it is re-verified."
    }

    [pscustomobject]@{
        PSTypeName     = 'PSDmarc.ProviderCatalog'
        CatalogVersion = $sources[0].Data.catalogVersion
        Updated        = $sources[0].Data.updated
        Files          = @($sources | ForEach-Object File)
        Providers      = @($providers.Values)
        Expired        = @($expired | ForEach-Object Id)
    }
}
