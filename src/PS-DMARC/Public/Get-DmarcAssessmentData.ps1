function Get-DmarcAssessmentData {
    <#
    .SYNOPSIS
        Collects DMARC aggregate reports from the organization's collection mailbox (Inbox and Junk Email).

    .DESCRIPTION
        Read-only collection into an engagement folder:

          1. Signs in with delegated Mail.Read.Shared, an explicit tenant and
             cloud, in a process-scoped context, and stops if the tenant, cloud,
             account, permission or mailbox access is not what was asked for.
          2. On the engagement's first connection, records the existing Graph
             consent so close-out removes only what the engagement created.
          3. Reads only the given mailbox's Inbox and Junk Email folders, for
             messages received in the date range, paging through results and
             backing off when Graph throttles (429/503/504, honouring Retry-After).
          4. Saves each report attachment's original bytes with its SHA-256,
             mailbox, message and attachment IDs. No message bodies, subjects
             or credentials are stored.
          5. Unpacks and parses safely, quarantines bad files, deduplicates and
             writes normalized/dataset.json, then the run manifest.

        Re-running for the same range is idempotent.

        -ArrivalCheck is a lightweight check for early in the observation
        window: it counts report messages per domain, reporter and folder
        without downloading anything, and warns when reports land in Junk or
        a monitored domain has none yet.

        -Path imports report files saved on disk instead of reading a mailbox,
        for offline work or reports exported by other means.

    .PARAMETER TenantId
        The organization's tenant ID. Sign-in to any other tenant stops the run.

    .PARAMETER Mailbox
        The collection mailbox (UPN or SMTP address). Nothing else is read.

    .PARAMETER Start
        Start of the received-date range. Defaults to 30 days ago.

    .PARAMETER End
        End of the received-date range (exclusive). Defaults to now.

    .PARAMETER Environment
        Graph cloud: Global (Commercial and GCC), USGov (GCC High) or USGovDoD.

    .PARAMETER Account
        Expected technician account. When given, any other signed-in account stops the run.

    .PARAMETER Domain
        Monitored domains, used by -ArrivalCheck to warn about domains with no reports.

    .PARAMETER ArrivalCheck
        Count arriving reports without downloading them.

    .PARAMETER Path
        Report files (.xml, .zip, .gz) to import instead of reading a mailbox.

    .PARAMETER OutputPath
        Engagement folder. Use an approved, encrypted location.

    .EXAMPLE
        Get-DmarcAssessmentData -TenantId $tenant -Mailbox dmarc@example.org -OutputPath D:\Engagements\example

    .EXAMPLE
        Get-DmarcAssessmentData -TenantId $tenant -Mailbox dmarc@example.org -ArrivalCheck -Domain example.org, example.net -Start (Get-Date).AddDays(-3)

    .EXAMPLE
        Get-DmarcAssessmentData -Path .\exported\*.xml.gz -OutputPath D:\Engagements\example

    .OUTPUTS
        PSDmarc.CollectionResult, or PSDmarc.ArrivalCheck with -ArrivalCheck.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Mailbox')]
    [OutputType('PSDmarc.CollectionResult', 'PSDmarc.ArrivalCheck')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Mailbox')]
        [Parameter(Mandatory, ParameterSetName = 'ArrivalCheck')]
        [guid] $TenantId,

        [Parameter(Mandatory, ParameterSetName = 'Mailbox')]
        [Parameter(Mandatory, ParameterSetName = 'ArrivalCheck')]
        [ValidatePattern('^[^@\s;,]+@[A-Za-z0-9.-]+$')]
        [string] $Mailbox,

        [Parameter(ParameterSetName = 'Mailbox')]
        [Parameter(ParameterSetName = 'ArrivalCheck')]
        [datetime] $Start = (Get-Date).AddDays(-30),

        [Parameter(ParameterSetName = 'Mailbox')]
        [Parameter(ParameterSetName = 'ArrivalCheck')]
        [datetime] $End = (Get-Date),

        [Parameter(ParameterSetName = 'Mailbox')]
        [Parameter(ParameterSetName = 'ArrivalCheck')]
        [ValidateSet('Global', 'USGov', 'USGovDoD')]
        [string] $Environment = 'Global',

        [Parameter(ParameterSetName = 'Mailbox')]
        [Parameter(ParameterSetName = 'ArrivalCheck')]
        [string] $Account,

        [Parameter(ParameterSetName = 'Mailbox')]
        [Parameter(ParameterSetName = 'ArrivalCheck')]
        [ValidatePattern('^[A-Za-z0-9.-]+$')]
        [string[]] $Domain,

        [Parameter(Mandatory, ParameterSetName = 'ArrivalCheck')]
        [switch] $ArrivalCheck,

        [Parameter(Mandatory, ParameterSetName = 'File')]
        [string[]] $Path,

        [Parameter(Mandatory, ParameterSetName = 'Mailbox')]
        [Parameter(Mandatory, ParameterSetName = 'File')]
        [string] $OutputPath
    )

    if ($PSCmdlet.ParameterSetName -ne 'File' -and $End -le $Start) {
        $PSCmdlet.ThrowTerminatingError((New-DmarcError -ErrorId 'InvalidRange' -Message 'End must be later than Start.' -Category InvalidArgument))
    }

    try {
        if ($PSCmdlet.ParameterSetName -eq 'ArrivalCheck') {
            $connection = Connect-DmarcGraph -TenantId $TenantId -Environment $Environment -Account $Account -Mailbox $Mailbox
            return Get-DmarcReportArrival -Mailbox $Mailbox -Start $Start -End $End -Domain $Domain -Connection $connection
        }

        $layout = Get-DmarcEngagementLayout -Path $OutputPath -Create
        $index = Read-DmarcEvidenceIndex -Layout $layout
        $stats = [ordered]@{ Messages = 0; SkippedMessages = 0; Attachments = 0; IgnoredAttachments = 0; NewEvidence = 0; OversizedAttachments = 0 }

        if ($PSCmdlet.ParameterSetName -eq 'File') {
            $files = @($Path | ForEach-Object { Get-Item -Path $_ -ErrorAction Stop } | Where-Object { -not $_.PSIsContainer })
            foreach ($file in $files) {
                $stats.Attachments++
                $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
                $entry = Add-DmarcEvidence -Layout $layout -Index $index -Bytes $bytes -FileName $file.Name -Source @{ File = $file.Name }
                if ($entry.IsNew) { $stats.NewEvidence++ }
            }
        }
        else {
            $connection = Connect-DmarcGraph -TenantId $TenantId -Environment $Environment -Account $Account -Mailbox $Mailbox
            $null = Save-DmarcConsentBaseline -Layout $layout -Connection $connection

            $seen = [System.Collections.Generic.HashSet[string]]::new()
            foreach ($entry in $index) {
                foreach ($source in $entry.Sources) {
                    if ($source.MessageId) { $null = $seen.Add("$($source.Folder)|$($source.MessageId)") }
                }
            }

            $mailboxPath = [uri]::EscapeDataString($Mailbox)
            foreach ($folder in $script:PSDmarcConfig.CollectionFolders) {
                $messages = @(Get-DmarcMailboxMessage -Mailbox $Mailbox -Folder $folder -Start $Start -End $End)
                Write-Verbose "$folder`: $($messages.Count) messages in range."
                foreach ($message in $messages) {
                    $stats.Messages++
                    if (-not $message.hasAttachments) { continue }
                    if ($seen.Contains("$folder|$($message.id)")) {
                        $stats.SkippedMessages++
                        continue
                    }
                    $attachments = @(Invoke-DmarcGraphRequest -All -Uri ('v1.0/users/{0}/messages/{1}/attachments' -f $mailboxPath, [uri]::EscapeDataString($message.id)))
                    foreach ($attachment in $attachments) {
                        $isFile = "$($attachment.'@odata.type')" -eq '#microsoft.graph.fileAttachment'
                        $looksLikeReport = "$($attachment.name)" -match '(?i)\.(xml|zip|gz|gzip)$' -or
                            "$($attachment.contentType)" -match '(?i)(xml|zip|gzip)'
                        if (-not $isFile -or -not $looksLikeReport) {
                            $stats.IgnoredAttachments++
                            continue
                        }
                        $stats.Attachments++
                        if ([long]$attachment.size -gt $script:PSDmarcConfig.MaxAttachmentBytes -or -not $attachment.contentBytes) {
                            $stats.OversizedAttachments++
                            Write-Warning "Skipped attachment '$($attachment.name)' in message $($message.id): $($attachment.size) bytes is over the $($script:PSDmarcConfig.MaxAttachmentBytes)-byte limit or has no content."
                            continue
                        }
                        $bytes = [System.Convert]::FromBase64String($attachment.contentBytes)
                        $entry = Add-DmarcEvidence -Layout $layout -Index $index -Bytes $bytes -FileName $attachment.name -Source ([ordered]@{
                            Mailbox          = $Mailbox
                            Folder           = $folder
                            MessageId        = $message.id
                            AttachmentId     = $attachment.id
                            ReceivedDateTime = "$($message.receivedDateTime)"
                        })
                        if ($entry.IsNew) { $stats.NewEvidence++ }
                    }
                }
            }
        }

        Save-DmarcEvidenceIndex -Layout $layout -Index $index
        $dataset = Update-DmarcDataset -Layout $layout
        $null = Write-DmarcManifest -Layout $layout -Command $MyInvocation.MyCommand.Name -Parameters $PSBoundParameters

        [pscustomobject]@{
            PSTypeName         = 'PSDmarc.CollectionResult'
            OutputPath         = $layout.Root
            Messages           = $stats.Messages
            SkippedMessages    = $stats.SkippedMessages
            Attachments        = $stats.Attachments
            IgnoredAttachments = $stats.IgnoredAttachments
            OversizedAttachments = $stats.OversizedAttachments
            NewEvidence        = $stats.NewEvidence
            EvidenceFiles      = $dataset.Summary.EvidenceFiles
            Reports            = $dataset.Summary.IncludedReports
            ReportedMessages   = $dataset.Summary.Messages
            Quarantined        = $dataset.Summary.Quarantined
            Decisions          = @($dataset.Decisions).Count
        }
    }
    catch {
        $PSCmdlet.ThrowTerminatingError($_)
    }
}
