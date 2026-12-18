function Get-DmarcReportArrival {
    <#
    .SYNOPSIS
        Counts arriving aggregate reports per domain, reporter and folder, without downloading them.

    .DESCRIPTION
        Uses the standard report subject ("Report Domain: <domain> Submitter:
        <reporter> Report-ID: <id>", RFC 7489 section 7.2.1.1 and RFC 9990)
        and the sender address. Subjects are read in memory only.
    #>
    [CmdletBinding()]
    [OutputType('PSDmarc.ArrivalCheck')]
    param(
        [Parameter(Mandatory)]
        [string] $Mailbox,

        [Parameter(Mandatory)]
        [datetime] $Start,

        [Parameter(Mandatory)]
        [datetime] $End,

        [string[]] $Domain,

        [pscustomobject] $Connection
    )

    $rows = [System.Collections.Generic.List[pscustomobject]]::new()
    foreach ($folder in $script:PSDmarcConfig.CollectionFolders) {
        foreach ($message in @(Get-DmarcMailboxMessage -Mailbox $Mailbox -Folder $folder -Start $Start -End $End -IncludeSubject)) {
            $subject = "$($message.subject)"
            $reportDomain = if ($subject -match '(?i)Report\s+Domain:\s*([A-Za-z0-9.-]+)') { $Matches[1].ToLowerInvariant().TrimEnd('.') } else { $null }
            $submitter = if ($subject -match '(?i)Submitter:\s*([A-Za-z0-9.-]+)') { $Matches[1].ToLowerInvariant() } else { $null }
            $fromAddress = "$($message.from.emailAddress.address)"
            if (-not $submitter -and $fromAddress -match '@(.+)$') { $submitter = $Matches[1].ToLowerInvariant() }
            if (-not $reportDomain -and -not $message.hasAttachments) { continue }
            $rows.Add([pscustomobject]@{ Folder = $folder; Domain = $reportDomain; Reporter = $submitter })
        }
    }

    $warnings = [System.Collections.Generic.List[string]]::new()
    $junk = @($rows | Where-Object Folder -EQ 'JunkEmail')
    if ($junk.Count -gt 0) {
        $warnings.Add(("{0} report message(s) are in Junk Email. The collector reads Junk, but add a mail flow rule or allow entry for report senders " +
            "so they reach the Inbox and are not deleted by Junk retention.") -f $junk.Count)
    }
    foreach ($name in $Domain) {
        $zone = $name.Trim('.').ToLowerInvariant()
        if (-not ($rows | Where-Object Domain -EQ $zone)) {
            $warnings.Add("No reports yet for $zone. Check its DMARC rua tag and, for an external mailbox, the _report._dmarc verification record.")
        }
    }
    $unparsed = @($rows | Where-Object { -not $_.Domain })
    if ($unparsed.Count -gt 0) {
        $warnings.Add("$($unparsed.Count) message(s) with attachments did not have a standard report subject; they are counted under an unknown domain.")
    }
    foreach ($warning in $warnings) { Write-Warning $warning }

    $group = {
        param($Property)
        @($rows | Group-Object -Property $Property | Sort-Object Name | ForEach-Object {
            [pscustomobject]@{
                Name      = if ($_.Name) { $_.Name } else { '(unknown)' }
                Reports   = $_.Count
                Inbox     = @($_.Group | Where-Object Folder -EQ 'Inbox').Count
                JunkEmail = @($_.Group | Where-Object Folder -EQ 'JunkEmail').Count
            }
        })
    }

    [pscustomobject]@{
        PSTypeName = 'PSDmarc.ArrivalCheck'
        Mailbox    = $Mailbox
        Start      = $Start.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
        End        = $End.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
        Total      = $rows.Count
        Inbox      = @($rows | Where-Object Folder -EQ 'Inbox').Count
        JunkEmail  = $junk.Count
        ByDomain   = & $group 'Domain'
        ByReporter = & $group 'Reporter'
        Warnings   = $warnings.ToArray()
    }
}
