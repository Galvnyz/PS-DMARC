function Get-DmarcModuleVersion {
    <#
    .SYNOPSIS
        Returns this module's version, with the prerelease label if any (for example 0.2.0-alpha).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $module = $ExecutionContext.SessionState.Module
    $version = if ($module) { $module.Version.ToString() } else { '0.0.0' }
    $prerelease = if ($module -and $module.PrivateData -and $module.PrivateData.PSData) { $module.PrivateData.PSData.Prerelease } else { $null }
    if ($prerelease) { "$version-$prerelease" } else { $version }
}
