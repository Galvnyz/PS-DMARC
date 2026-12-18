function Get-DmarcAssessmentData {
    <#
    .SYNOPSIS
        Collects DMARC aggregate reports from the customer-owned mailbox.

    .DESCRIPTION
        Planned behavior (not implemented yet):
          - Sign in with Connect-MgGraph using delegated Mail.Read.Shared, an explicit
            TenantId, the right -Environment and -ContextScope Process.
          - Read only the specified mailbox and date range, from both the Inbox
            and the Junk Email folder.
          - Page through results and retry with back-off on Graph throttling.
          - Save each attachment's original bytes with its SHA-256 hash, mailbox
            and attachment IDs; parse XML, ZIP and GZIP safely (size and
            decompression limits, DTD and external entities disabled, malformed
            files isolated); deduplicate; normalize RFC 9990 and RFC 7489 reports.

        Read-only. Stores no credentials and no unrelated message content.

    .PARAMETER TenantId
        The customer tenant ID.

    .PARAMETER Mailbox
        The collection mailbox (UPN or SMTP address).

    .PARAMETER Start
        Start of the collection window. Defaults to 30 days ago.

    .PARAMETER End
        End of the collection window. Defaults to now.

    .PARAMETER OutputPath
        Engagement folder for raw and normalized data.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [guid] $TenantId,

        [Parameter(Mandatory)]
        [string] $Mailbox,

        [datetime] $Start = (Get-Date).AddDays(-30),

        [datetime] $End = (Get-Date),

        [ValidateSet('Global', 'USGov', 'USGovDoD')]
        [string] $Environment = 'Global',

        [Parameter(Mandatory)]
        [string] $OutputPath
    )

    $PSCmdlet.ThrowTerminatingError((New-NotImplementedError -CommandName $MyInvocation.MyCommand.Name))
}
