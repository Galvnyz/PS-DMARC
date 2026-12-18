function Initialize-DmarcAssessment {
    <#
    .SYNOPSIS
        Prepares an engagement: preflight checks, proposed records and a collection checklist.

    .DESCRIPTION
        Planned behavior (not implemented yet):
          - Verify tenant, cloud, identity and mailbox access; stop on any mismatch.
          - Record whether a Microsoft Graph Command Line Tools consent grant already
            exists, so Remove-DmarcAssessmentAccess can clean up only what the
            engagement created.
          - Run Test-DmarcDomainHygiene for every domain, including parked domains.
          - Output copy-ready monitoring DMARC records (keeping any stronger existing
            policy), _report._dmarc verification records, parked-domain lockdown
            records and a collection checklist.
          - Optionally provision the collection mailbox with separately approved
            Exchange rights.

        Never changes DNS.

    .PARAMETER TenantId
        The customer tenant ID. Required so sign-in never lands in the wrong tenant.

    .PARAMETER Domain
        Domains that send mail.

    .PARAMETER ParkedDomain
        Domains that should never send mail.

    .PARAMETER ReportAddress
        The customer-owned mailbox that receives aggregate reports.

    .PARAMETER OutputPath
        Engagement folder for the evidence. Use an approved, encrypted location.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [guid] $TenantId,

        [Parameter(Mandatory)]
        [string[]] $Domain,

        [string[]] $ParkedDomain,

        [Parameter(Mandatory)]
        [ValidatePattern('^[^@\s;,]+@[A-Za-z0-9.-]+$')]
        [string] $ReportAddress,

        [ValidateSet('Global', 'USGov', 'USGovDoD')]
        [string] $Environment = 'Global',

        [Parameter(Mandatory)]
        [string] $OutputPath
    )

    $PSCmdlet.ThrowTerminatingError((New-NotImplementedError -CommandName $MyInvocation.MyCommand.Name))
}
