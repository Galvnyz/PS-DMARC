function Remove-DmarcAssessmentAccess {
    <#
    .SYNOPSIS
        Close-out helper: reports and removes the Graph consent created for the engagement, and lists the mailbox access to remove.

    .DESCRIPTION
        Connect-MgGraph signs in through Microsoft's first-party "Microsoft
        Graph Command Line Tools" app. Its delegated consent grant
        (oauth2PermissionGrant) stays after the engagement unless someone
        removes it. Get-DmarcAssessmentData recorded the grants that existed
        at the first sign-in (consent-baseline.json). This command compares
        the tenant's current grants for that app (tenant-wide, and the
        technician's own) with the baseline:

          - a grant that is not in the baseline was created during the
            engagement: it is removed;
          - scopes added to a baseline grant since then are removed, and the
            grant goes back to its recorded scopes;
          - a grant that is unchanged is kept.

        The baseline is read just after the first sign-in, so if that sign-in
        itself created or extended a grant, Mail.Read.Shared already shows in
        the baseline. Such grants are kept and flagged for review; use
        -RemoveEngagementScopes when the organization confirms it did not
        grant Mail.Read.Shared before the engagement.

        Every change asks for confirmation (ConfirmImpact High) and supports
        -WhatIf. Mailbox permissions are Exchange settings that Graph cannot
        change: they are listed with the exact Exchange Online PowerShell
        command for an administrator to run.

        Signing in needs DelegatedPermissionGrant.ReadWrite.All, which an
        administrator must consent to. A close-out record is written to the
        engagement's manifests folder (not with -WhatIf).

    .PARAMETER TenantId
        The customer tenant ID. Must match the baseline.

    .PARAMETER InputPath
        Engagement folder containing consent-baseline.json.

    .PARAMETER Environment
        Graph cloud: Global, USGov (GCC High) or USGovDoD. Defaults to the cloud in the baseline.

    .PARAMETER Account
        Expected administrator account (UPN). Any other account stops the run.

    .PARAMETER RemoveEngagementScopes
        Also remove Mail.Read.Shared and DelegatedPermissionGrant.ReadWrite.All
        from grants that were already present in the baseline.

    .EXAMPLE
        Remove-DmarcAssessmentAccess -TenantId $tenant -InputPath D:\Engagements\example -WhatIf

        Shows what would be removed, without changing anything.

    .EXAMPLE
        Remove-DmarcAssessmentAccess -TenantId $tenant -InputPath D:\Engagements\example

        Removes the grants and scopes the engagement created, asking before each one.

    .OUTPUTS
        PSDmarc.CloseOutResult
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    [OutputType('PSDmarc.CloseOutResult')]
    param(
        [Parameter(Mandatory)]
        [guid] $TenantId,

        [Parameter(Mandatory)]
        [string] $InputPath,

        [ValidateSet('Global', 'USGov', 'USGovDoD')]
        [string] $Environment,

        [string] $Account,

        [switch] $RemoveEngagementScopes
    )

    try {
        $layout = Get-DmarcEngagementLayout -Path $InputPath
        if (-not (Test-Path -LiteralPath $layout.ConsentBaseline)) {
            throw (New-DmarcError -ErrorId 'BaselineMissing' -Category ObjectNotFound -TargetObject $layout.ConsentBaseline -Message (
                "No consent baseline in $($layout.Root), so there is no record of what existed before the engagement. Nothing was changed. " +
                "Review the delegated grants for app $($script:PSDmarcConfig.GraphCliAppId) in Entra ID manually."))
        }
        $baseline = Read-DmarcJson -Path $layout.ConsentBaseline
        if ("$($baseline.TenantId)" -ne $TenantId.ToString()) {
            throw (New-DmarcError -ErrorId 'TenantMismatch' -Category SecurityError -Message "The baseline is for tenant $($baseline.TenantId), not $TenantId. Nothing was changed.")
        }
        if (-not $Environment) { $Environment = if ($baseline.Environment) { $baseline.Environment } else { 'Global' } }

        $closeOutScope = $script:PSDmarcConfig.CloseOutScope
        $engagementScopes = @($script:PSDmarcConfig.GraphScope, $closeOutScope)
        $connection = Connect-DmarcGraph -TenantId $TenantId -Environment $Environment -Account $Account -Scope @($closeOutScope)

        $appId = $script:PSDmarcConfig.GraphCliAppId
        $actions = [System.Collections.Generic.List[object]]::new()
        $newAction = {
            param($Kind, $Target, $Action, $Reason, $Before, $After, $Command)
            [pscustomobject]([ordered]@{
                Kind    = $Kind
                Target  = $Target
                Action  = $Action
                Reason  = $Reason
                Before  = $Before
                After   = $After
                Command = $Command
                Result  = if ($Action -in 'Keep', 'Review', 'Manual') { $Action } else { 'Pending' }
            })
        }

        $sp = @(Invoke-DmarcGraphRequest -All -Uri "v1.0/servicePrincipals?`$filter=appId eq '$appId'&`$select=id,appId,displayName")
        $grants = @()
        if ($sp.Count -gt 0) {
            $grants = @(Invoke-DmarcGraphRequest -All -Uri "v1.0/oauth2PermissionGrants?`$filter=clientId eq '$($sp[0].id)'" |
                Where-Object { $_.consentType -eq 'AllPrincipals' -or ($baseline.UserId -and $_.principalId -eq $baseline.UserId) })
        }
        $split = { param($Text) @("$Text" -split '\s+' | Where-Object { $_ }) }

        foreach ($grant in $grants) {
            $target = "grant $($grant.id) ($($grant.consentType)$(if ($grant.principalId) { ", user $($grant.principalId)" }))"
            $current = & $split $grant.scope
            $base = @($baseline.Grants) | Where-Object { $_.Id -eq $grant.id } | Select-Object -First 1

            if ($baseline.Status -eq 'Unavailable') {
                $actions.Add((& $newAction 'ConsentGrant' $target 'Review' 'The baseline could not read grants, so it is unknown whether this grant existed before. Review it manually.' ($current -join ' ') $null $null))
                continue
            }
            if (-not $base) {
                $actions.Add((& $newAction 'ConsentGrant' $target 'Remove' 'Not in the baseline: created during the engagement.' ($current -join ' ') $null $null))
                continue
            }

            $keep = @(& $split $base.Scope)
            if ($RemoveEngagementScopes) { $keep = @($keep | Where-Object { $_ -notin $engagementScopes }) }
            $keep = @($current | Where-Object { $_ -in $keep })
            $removed = @($current | Where-Object { $_ -notin $keep })
            if ($removed.Count -eq 0) {
                $inBaseline = @($keep | Where-Object { $_ -in $engagementScopes })
                if ($inBaseline.Count -gt 0) {
                    $actions.Add((& $newAction 'ConsentGrant' $target 'Review' ("Existed at the baseline with $($inBaseline -join ', '), which the engagement's first sign-in may have added. " +
                        'If the organization did not grant it before, run again with -RemoveEngagementScopes.') ($current -join ' ') $null $null))
                }
                else {
                    $actions.Add((& $newAction 'ConsentGrant' $target 'Keep' 'Unchanged since the baseline.' ($current -join ' ') $null $null))
                }
            }
            elseif ($keep.Count -eq 0) {
                $actions.Add((& $newAction 'ConsentGrant' $target 'Remove' "Only engagement scopes remain ($($removed -join ', '))." ($current -join ' ') $null $null))
            }
            else {
                $actions.Add((& $newAction 'ConsentGrant' $target 'Narrow' "Scopes added during the engagement: $($removed -join ', ')." ($current -join ' ') ($keep -join ' ') $null))
            }
        }

        if ($baseline.Status -eq 'NoServicePrincipal' -and $sp.Count -gt 0) {
            $actions.Add((& $newAction 'ServicePrincipal' "service principal $($sp[0].id)" 'Manual' (
                    'The Microsoft Graph Command Line Tools app had no service principal before the engagement. If nobody else in the organization uses it, an administrator can delete it.') $null $null "Remove-MgServicePrincipal -ServicePrincipalId $($sp[0].id)"))
        }

        $technician = if ($baseline.Account) { $baseline.Account } else { '<technician account>' }
        $mailbox = if ($baseline.PSObject.Properties['Mailbox'] -and $baseline.Mailbox) { $baseline.Mailbox } else { '<collection mailbox>' }
        $actions.Add((& $newAction 'MailboxPermission' "$technician on $mailbox" 'Manual' (
                'Graph cannot change mailbox permissions. An Exchange administrator removes the access granted for the engagement (Full Access, or the folder permission that was used).') $null $null (
                "Remove-MailboxPermission -Identity '$mailbox' -User '$technician' -AccessRights FullAccess -InheritanceType All -Confirm:`$false")))

        foreach ($action in $actions | Where-Object { $_.Action -in 'Remove', 'Narrow' }) {
            $id = ($action.Target -split ' ')[1]
            $description = if ($action.Action -eq 'Remove') { 'Remove the delegated consent grant' } else { "Reduce the delegated consent grant to: $($action.After)" }
            if (-not $PSCmdlet.ShouldProcess($action.Target, $description)) {
                $action.Result = 'Skipped'
                continue
            }
            try {
                if ($action.Action -eq 'Remove') {
                    $null = Invoke-DmarcGraphRequest -Method DELETE -Uri "v1.0/oauth2PermissionGrants/$id"
                    $action.Result = 'Removed'
                }
                else {
                    $null = Invoke-DmarcGraphRequest -Method PATCH -Uri "v1.0/oauth2PermissionGrants/$id" -Body @{ scope = $action.After }
                    $action.Result = 'Narrowed'
                }
            }
            catch {
                $action.Result = "Failed: $(Get-DmarcExceptionMessage $_)"
                Write-Warning "Could not change $($action.Target): $(Get-DmarcExceptionMessage $_)"
            }
        }

        $open = @($actions | Where-Object { $_.Result -notin 'Removed', 'Narrowed', 'Keep' })
        $record = [ordered]@{
            CloseOutVersion = '1.0'
            ClosedAt        = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
            ModuleVersion   = Get-DmarcModuleVersion
            TenantId        = $TenantId.ToString()
            Environment     = $Environment
            Account         = $connection.Account
            BaselineStatus  = $baseline.Status
            BaselineAt      = $baseline.RecordedAt
            Actions         = $actions.ToArray()
            OpenItems       = $open.Count
        }
        $recordPath = $null
        if (-not $WhatIfPreference) {
            if (-not (Test-Path -LiteralPath $layout.Manifests)) { $null = New-Item -ItemType Directory -Path $layout.Manifests -Force }
            $recordPath = Join-Path $layout.Manifests ('closeout-' + [datetime]::UtcNow.ToString('yyyyMMddTHHmmssZ', [cultureinfo]::InvariantCulture) + '.json')
            Write-DmarcJson -Path $recordPath -InputObject $record
        }

        [pscustomobject]@{
            PSTypeName = 'PSDmarc.CloseOutResult'
            TenantId   = $TenantId.ToString()
            Actions    = $actions.ToArray()
            OpenItems  = $open.Count
            RecordPath = $recordPath
        }
    }
    catch {
        $PSCmdlet.ThrowTerminatingError($_)
    }
}
