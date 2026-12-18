function Add-DmarcReadinessApproval {
    <#
    .SYNOPSIS
        Records the organization's approval and rollback plan for the next DMARC policy stage.

    .DESCRIPTION
        Test-DmarcReadiness requires a recorded approval and rollback plan
        before it reports a domain as ready. This appends one to the
        organization's override file. It does not change DNS.

    .PARAMETER Path
        Override file, or an engagement folder (uses <folder>/overrides.json).

    .PARAMETER Organization
        Organization name, required when the file is created.

    .PARAMETER Domain
        The DMARC policy domain.

    .PARAMETER Stage
        quarantine-test (p=quarantine; t=y), quarantine, reject-test (p=reject; t=y) or reject.

    .PARAMETER ApprovedBy
        The person at the organization who approved the change.

    .PARAMETER RollbackPlan
        How to go back if legitimate mail is affected (for example: republish the previous record; DNS TTL 300).

    .PARAMETER Author
        Who recorded it. Defaults to the current user name.

    .EXAMPLE
        Add-DmarcReadinessApproval -Path D:\Engagements\example -Domain example.org -Stage quarantine-test -ApprovedBy 'IT director' -RollbackPlan 'Republish p=none; TTL is 300 seconds'
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [string] $Organization,
        [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z0-9.-]+$')] [string] $Domain,
        [Parameter(Mandatory)] [ValidateSet('quarantine-test', 'quarantine', 'reject-test', 'reject')] [string] $Stage,
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $ApprovedBy,
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $RollbackPlan,
        [string] $Author = [Environment]::UserName
    )

    try {
        $file = Resolve-DmarcOverridePath -Path $Path
        $data = Read-DmarcOverrideDocument -Path $file -Organization $Organization
        $entry = [ordered]@{
            domain       = $Domain.ToLowerInvariant()
            stage        = $Stage
            approvedBy   = $ApprovedBy
            rollbackPlan = $RollbackPlan
            author       = $Author
            timestamp    = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
        }
        $existing = if ($data.PSObject.Properties['readiness']) { @($data.readiness) } else { @() }
        $data | Add-Member -NotePropertyName readiness -NotePropertyValue (@($existing) + [pscustomobject]$entry) -Force
        if ($PSCmdlet.ShouldProcess($file, "Record approval of $Stage for $Domain")) {
            Write-DmarcJson -Path $file -InputObject $data
            [pscustomobject]$entry
        }
    }
    catch {
        $PSCmdlet.ThrowTerminatingError($_)
    }
}
