function Get-DmarcRowAlignment {
    <#
    .SYNOPSIS
        Re-evaluates DMARC alignment for one report row, independently of the reporter.

    .DESCRIPTION
        DMARC passes when at least one SPF or DKIM result passes and is
        aligned with the RFC5322.From domain (RFC 9989):

          - strict (s): the authenticated domain equals the From domain
          - relaxed (r, the default): both share an Organizational Domain,
            found with the RFC 9989 tree walk

        SPF counts only for the MAIL FROM identity (scope mfrom, or no scope in
        legacy reports). The result is kept apart from the receiver's
        disposition and overrides. The row is flagged when our result differs
        from the reporter's policy_evaluated result, and when the reporter
        says it used the Public Suffix List (discovery_method psl).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Row,

        [Parameter(Mandatory)]
        [object] $Policy,

        [Parameter(Mandatory)]
        [scriptblock] $Resolver,

        [hashtable] $Cache = @{}
    )

    $from = if ($Row.HeaderFrom) { $Row.HeaderFrom } else { $Policy.Domain }
    $adkim = if ($Policy.Adkim -eq 's') { 's' } else { 'r' }
    $aspf  = if ($Policy.Aspf -eq 's') { 's' } else { 'r' }

    $aligned = {
        param($Identifier, $Mode)
        if (-not $Identifier) { return $false }
        $id = $Identifier.TrimEnd('.').ToLowerInvariant()
        if ($id -eq $from) { return $true }
        if ($Mode -eq 's') { return $false }
        $a = (Get-DmarcOrganizationalDomain -Domain $id -Resolver $Resolver -Cache $Cache).OrganizationalDomain
        $b = (Get-DmarcOrganizationalDomain -Domain $from -Resolver $Resolver -Cache $Cache).OrganizationalDomain
        $a -eq $b
    }

    $dkimAligned = $false
    $alignedDkimDomain = $null
    foreach ($signature in @($Row.Dkim)) {
        if ($signature.Result -eq 'pass' -and (& $aligned $signature.Domain $adkim)) {
            $dkimAligned = $true
            $alignedDkimDomain = $signature.Domain
            break
        }
    }

    $spfAligned = $false
    foreach ($check in @($Row.Spf)) {
        $scope = if ($check.Scope) { $check.Scope } else { 'mfrom' }
        if ($scope -eq 'mfrom' -and $check.Result -eq 'pass' -and (& $aligned $check.Domain $aspf)) {
            $spfAligned = $true
            break
        }
    }

    $ours = if ($dkimAligned -or $spfAligned) { 'pass' } else { 'fail' }
    $reporterKnown = $Row.DkimEvaluated -or $Row.SpfEvaluated
    $reporter = if (-not $reporterKnown) { $null }
                elseif ($Row.DkimEvaluated -eq 'pass' -or $Row.SpfEvaluated -eq 'pass') { 'pass' }
                else { 'fail' }

    $flags = [System.Collections.Generic.List[string]]::new()
    if ($reporter -and $reporter -ne $ours) { $flags.Add('DmarcResultDiffers') }
    if ($Row.DkimEvaluated -and (($Row.DkimEvaluated -eq 'pass') -ne $dkimAligned)) { $flags.Add('DkimAlignmentDiffers') }
    if ($Row.SpfEvaluated -and (($Row.SpfEvaluated -eq 'pass') -ne $spfAligned)) { $flags.Add('SpfAlignmentDiffers') }
    if ($Policy.DiscoveryMethod -eq 'psl') { $flags.Add('ReporterUsedPsl') }

    [pscustomobject]@{
        PSTypeName        = 'PSDmarc.RowAlignment'
        HeaderFrom        = $from
        FromOrgDomain     = (Get-DmarcOrganizationalDomain -Domain $from -Resolver $Resolver -Cache $Cache).OrganizationalDomain
        DkimAligned       = $dkimAligned
        AlignedDkimDomain = $alignedDkimDomain
        SpfAligned        = $spfAligned
        Dmarc             = $ours
        ReporterDmarc     = $reporter
        Flags             = $flags.ToArray()
    }
}
