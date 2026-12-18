function New-NotImplementedError {
    <#
    .SYNOPSIS
        Builds a consistent error record for commands that are planned but not built yet.
    #>
    [CmdletBinding()]
    [OutputType([System.Management.Automation.ErrorRecord])]
    param(
        [Parameter(Mandatory)]
        [string] $CommandName
    )

    [System.Management.Automation.ErrorRecord]::new(
        [System.NotImplementedException]::new("$CommandName is planned but not implemented yet. See docs/engineering-plan.md and the project roadmap."),
        'PSDmarc.NotImplemented',
        [System.Management.Automation.ErrorCategory]::NotImplemented,
        $CommandName
    )
}
