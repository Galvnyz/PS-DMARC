function Remove-DmarcAssessmentAccess {
    <#
    .SYNOPSIS
        Close-out helper: reports or removes the access created for the engagement.

    .DESCRIPTION
        Planned behavior (not implemented yet):
          - Find the Microsoft Graph Command Line Tools delegated consent grant
            (oauth2PermissionGrant) and the technician's mailbox permissions.
          - Compare with the state recorded by Initialize-DmarcAssessment, so only
            what the engagement created is removed.
          - Ask before each removal; supports -WhatIf and -Confirm.

        Consent grants persist after an engagement unless someone removes them.

    .PARAMETER TenantId
        The customer tenant ID.

    .PARAMETER InputPath
        Engagement folder containing the pre-engagement access snapshot.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)]
        [guid] $TenantId,

        [Parameter(Mandatory)]
        [string] $InputPath
    )

    if (-not $PSCmdlet.ShouldProcess("tenant $TenantId", 'Remove engagement consent grants and mailbox permissions')) {
        return
    }

    $PSCmdlet.ThrowTerminatingError((New-NotImplementedError -CommandName $MyInvocation.MyCommand.Name))
}
