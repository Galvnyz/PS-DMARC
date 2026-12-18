function Test-DmarcReadiness {
    <#
    .SYNOPSIS
        Explains whether a domain is ready for the next DMARC policy stage, and what blocks it.

    .DESCRIPTION
        Planned behavior (not implemented yet). A rule-based checklist:
          - the collection window covered normal sending cycles;
          - critical sending streams are confirmed;
          - every legitimate stream has aligned SPF or DKIM;
          - unresolved anomalies were reviewed;
          - current DNS is valid, including SPF lookup limits and rua verification;
          - the organization approved the change and has a rollback plan.

        Returns a recommendation, the reasoning and the exact proposed record.
        Staged rollouts use t=y (RFC 9989), not pct. A person always makes the
        enforcement decision.

    .PARAMETER InputPath
        Engagement folder with analyzed data.

    .PARAMETER Domain
        Domain to evaluate.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $InputPath,

        [Parameter(Mandatory)]
        [string] $Domain
    )

    $PSCmdlet.ThrowTerminatingError((New-NotImplementedError -CommandName $MyInvocation.MyCommand.Name))
}
