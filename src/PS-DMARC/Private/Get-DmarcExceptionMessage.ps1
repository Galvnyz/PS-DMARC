function Get-DmarcExceptionMessage {
    <#
    .SYNOPSIS
        Returns the innermost useful message of an error, without PowerShell's "Exception calling ..." wrapper.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $ErrorRecord
    )

    $exception = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } else { $ErrorRecord }
    while ($exception -is [System.Management.Automation.MethodInvocationException] -and $exception.InnerException) {
        $exception = $exception.InnerException
    }
    $exception.Message
}
