function Get-DmarcMailboxMessage {
    <#
    .SYNOPSIS
        Lists messages in one folder of the collection mailbox received in a date range.

    .DESCRIPTION
        Only the fields needed are requested. The subject is requested only
        for the arrival check, which reads it to count reports per domain and
        never stores it.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [string] $Mailbox,

        [Parameter(Mandatory)]
        [string] $Folder,

        [Parameter(Mandatory)]
        [datetime] $Start,

        [Parameter(Mandatory)]
        [datetime] $End,

        [switch] $IncludeSubject
    )

    $format = 'yyyy-MM-ddTHH:mm:ssZ'
    $filter = 'receivedDateTime ge {0} and receivedDateTime lt {1}' -f
        $Start.ToUniversalTime().ToString($format, [cultureinfo]::InvariantCulture),
        $End.ToUniversalTime().ToString($format, [cultureinfo]::InvariantCulture)
    $select = 'id,receivedDateTime,hasAttachments,from'
    if ($IncludeSubject) { $select += ',subject' }

    $uri = 'v1.0/users/{0}/mailFolders/{1}/messages?$filter={2}&$select={3}&$orderby=receivedDateTime&$top=50' -f
        [uri]::EscapeDataString($Mailbox), $Folder.ToLowerInvariant(), [uri]::EscapeDataString($filter), $select

    Invoke-DmarcGraphRequest -Uri $uri -All
}
