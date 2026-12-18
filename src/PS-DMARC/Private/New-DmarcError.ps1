function New-DmarcError {
    <#
    .SYNOPSIS
        Builds an error record with a stable PSDmarc.* error ID.

    .DESCRIPTION
        Every error the module raises on purpose has an ID such as
        PSDmarc.TenantMismatch, so scripts and tests can tell them apart.
    #>
    [CmdletBinding()]
    [OutputType([System.Management.Automation.ErrorRecord])]
    param(
        [Parameter(Mandatory)]
        [string] $ErrorId,

        [Parameter(Mandatory)]
        [string] $Message,

        [System.Management.Automation.ErrorCategory] $Category = [System.Management.Automation.ErrorCategory]::InvalidOperation,

        [object] $TargetObject
    )

    [System.Management.Automation.ErrorRecord]::new(
        [System.InvalidOperationException]::new($Message),
        "PSDmarc.$ErrorId",
        $Category,
        $TargetObject
    )
}
