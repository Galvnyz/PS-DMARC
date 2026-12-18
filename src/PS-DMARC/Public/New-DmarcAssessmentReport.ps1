function New-DmarcAssessmentReport {
    <#
    .SYNOPSIS
        Analyzes collected data offline and exports the report and evidence.

    .DESCRIPTION
        Planned behavior (not implemented yet):
          - Load normalized data saved by Get-DmarcAssessmentData; no Microsoft 365
            connection is needed.
          - Apply the provider fingerprint catalog and the organization's overrides
            to attribute each sending source deterministically, tracking
            attribution and authorization separately.
          - Optionally enrich with approved DNS/RDAP lookups.
          - Export a self-contained, print-friendly HTML report (print to PDF from
            the browser), normalized CSV/JSON, a DNS snapshot, proposed DNS
            changes and a manifest of tool, rule and dependency versions and hashes.

    .PARAMETER InputPath
        Engagement folder written by Get-DmarcAssessmentData.

    .PARAMETER OverridePath
        Optional organization override file (analyst decisions).

    .PARAMETER OutputPath
        Folder for the report and evidence. Defaults to InputPath.

    .PARAMETER Offline
        Do not perform any DNS or RDAP lookups.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $InputPath,

        [string] $OverridePath,

        [string] $OutputPath,

        [switch] $Offline
    )

    $PSCmdlet.ThrowTerminatingError((New-NotImplementedError -CommandName $MyInvocation.MyCommand.Name))
}
