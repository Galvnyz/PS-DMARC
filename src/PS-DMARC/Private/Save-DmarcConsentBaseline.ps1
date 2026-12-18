function Save-DmarcConsentBaseline {
    <#
    .SYNOPSIS
        At the first Graph connection of an engagement, records the consent that already existed.

    .DESCRIPTION
        Connect-MgGraph signs in through the first-party "Microsoft Graph
        Command Line Tools" app. Its oauth2PermissionGrant stays after the
        engagement unless someone removes it. To clean up only what the
        engagement created, Remove-DmarcAssessmentAccess needs to know what
        existed before.

        This reads, with the token already in use and no extra privileges:
          - the scopes in the current token (what this user has consented to)
          - the Graph Command Line Tools service principal and its delegated
            grants for this user or for all principals, if the directory lets
            the user read them

        The baseline can only be read after signing in, so a grant that the
        first sign-in created or extended (Mail.Read.Shared) already shows
        here. Close-out therefore removes grants and scopes that appear after
        the baseline, and only removes the engagement's own scopes from a
        baseline grant when the technician asks (-RemoveEngagementScopes).

        If the grants cannot be read, the baseline says so and a warning is
        shown; nothing fails. Only runs once: an existing baseline is kept.

    .OUTPUTS
        The baseline object.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Layout,

        [Parameter(Mandatory)]
        [pscustomobject] $Connection
    )

    if (Test-Path -LiteralPath $Layout.ConsentBaseline) {
        Write-Verbose 'Consent baseline already recorded for this engagement; keeping it.'
        return Read-DmarcJson -Path $Layout.ConsentBaseline
    }

    $appId = $script:PSDmarcConfig.GraphCliAppId
    $baseline = [ordered]@{
        BaselineVersion    = '1.0'
        RecordedAt         = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
        TenantId           = $Connection.TenantId
        Environment        = $Connection.Environment
        Account            = $Connection.Account
        Mailbox            = if ($Connection.PSObject.Properties['Mailbox']) { $Connection.Mailbox } else { $null }
        ClientAppId        = $appId
        TokenScopes        = @($Connection.Scopes)
        UserId             = $null
        ServicePrincipalId = $null
        Grants             = @()
        RecordedAfterSignIn = $true
        Status             = 'Recorded'
        Reason             = $null
    }

    try {
        $me = Invoke-DmarcGraphRequest -Uri 'v1.0/me?$select=id,userPrincipalName'
        $baseline.UserId = $me.id
        $sp = @(Invoke-DmarcGraphRequest -All -Uri "v1.0/servicePrincipals?`$filter=appId eq '$appId'&`$select=id,appId,displayName")
        if ($sp.Count -eq 0) {
            $baseline.Status = 'NoServicePrincipal'
            $baseline.Reason = 'The Graph Command Line Tools app had no service principal in this tenant before the engagement, so any grant found later was created by it.'
        }
        else {
            $baseline.ServicePrincipalId = $sp[0].id
            $grants = @(Invoke-DmarcGraphRequest -All -Uri "v1.0/oauth2PermissionGrants?`$filter=clientId eq '$($sp[0].id)'")
            $baseline.Grants = @($grants | Where-Object { $_.consentType -eq 'AllPrincipals' -or $_.principalId -eq $me.id } | ForEach-Object {
                [ordered]@{
                    Id          = $_.id
                    ConsentType = $_.consentType
                    PrincipalId = $_.principalId
                    ResourceId  = $_.resourceId
                    Scope       = $_.scope
                }
            })
        }
    }
    catch {
        $baseline.Status = 'Unavailable'
        $baseline.Reason = "Could not read consent grants with the current permissions: $($_.Exception.Message)"
        Write-Warning ("Consent baseline incomplete: the existing Graph consent grants could not be read. The token scopes were recorded. " +
            "At close-out, review grants for app $appId manually. $($_.Exception.Message)")
    }

    Write-DmarcJson -Path $Layout.ConsentBaseline -InputObject $baseline
    [pscustomobject]$baseline
}
