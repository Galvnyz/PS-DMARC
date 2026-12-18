function Write-DmarcManifest {
    <#
    .SYNOPSIS
        Writes the run manifest: versions, parameters and a SHA-256 for every evidence file.

    .DESCRIPTION
        The manifest makes a run reproducible and auditable. It records:

          - PS-DMARC, ruleset, dataset schema and provider catalog versions
          - Microsoft.Graph.Authentication and ExchangeOnlineManagement versions
            (the loaded version, else the newest installed, else null)
          - PowerShell version and OS
          - The command and its parameters (script blocks, credentials and
            secure strings are never written)
          - Every file in the engagement folder with its size and SHA-256

        Written to manifest.json and kept as manifests/<timestamp>-<command>.json.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Layout,

        [Parameter(Mandatory)]
        [string] $Command,

        [System.Collections.IDictionary] $Parameters = @{}
    )

    $safeParameters = [ordered]@{}
    foreach ($key in ($Parameters.Keys | Sort-Object)) {
        $value = $Parameters[$key]
        if ($null -eq $value -or $value -is [scriptblock] -or $value -is [securestring] -or
            $value -is [pscredential] -or $key -match '(?i)password|secret|token|credential|key$') {
            continue
        }
        $safeParameters[$key] = if ($value -is [switch]) { [bool]$value }
                                elseif ($value -is [datetime]) { $value.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture) }
                                elseif ($value -is [guid]) { $value.ToString() }
                                elseif ($value -is [System.Collections.IEnumerable] -and $value -isnot [string]) { @($value | ForEach-Object { "$_" }) }
                                else { "$value" }
    }

    $dependency = {
        param($Name)
        $loaded = Get-Module -Name $Name | Sort-Object Version -Descending | Select-Object -First 1
        if (-not $loaded) { $loaded = Get-Module -Name $Name -ListAvailable | Sort-Object Version -Descending | Select-Object -First 1 }
        if ($loaded) { $loaded.Version.ToString() } else { $null }
    }

    $catalogVersion = $null
    try { $catalogVersion = (Get-DmarcProviderCatalog -ErrorAction Stop).CatalogVersion } catch { Write-Verbose "Provider catalog not loaded: $_" }

    $now = [datetime]::UtcNow
    $files = @(Get-ChildItem -LiteralPath $Layout.Root -Recurse -File |
        Where-Object { $_.FullName -ne $Layout.Manifest -and $_.FullName -notlike (Join-Path $Layout.Manifests '*') } |
        Sort-Object FullName |
        ForEach-Object {
            [pscustomobject]([ordered]@{
                Path   = [System.IO.Path]::GetRelativePath($Layout.Root, $_.FullName).Replace('\', '/')
                Size   = $_.Length
                Sha256 = Get-DmarcSha256 -LiteralPath $_.FullName
            })
        })

    $manifest = [pscustomobject]([ordered]@{
        ManifestVersion        = '1.0'
        GeneratedAt            = $now.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
        Command                = $Command
        Tool                   = [ordered]@{ Name = 'PS-DMARC'; Version = (Get-DmarcModuleVersion) }
        RulesetVersion         = $script:PSDmarcConfig.RulesetVersion
        DatasetSchemaVersion   = $script:PSDmarcConfig.DatasetSchemaVersion
        ProviderCatalogVersion = $catalogVersion
        Dependencies           = [ordered]@{
            'Microsoft.Graph.Authentication' = & $dependency 'Microsoft.Graph.Authentication'
            'ExchangeOnlineManagement'       = & $dependency 'ExchangeOnlineManagement'
        }
        Runtime                = [ordered]@{
            PowerShell = $PSVersionTable.PSVersion.ToString()
            OS         = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
        }
        Parameters             = $safeParameters
        Files                  = $files
    })

    Write-DmarcJson -Path $Layout.Manifest -InputObject $manifest
    $history = Join-Path $Layout.Manifests ('{0}-{1}.json' -f $now.ToString('yyyyMMddTHHmmssZ', [cultureinfo]::InvariantCulture), $Command)
    Write-DmarcJson -Path $history -InputObject $manifest
    $manifest
}
