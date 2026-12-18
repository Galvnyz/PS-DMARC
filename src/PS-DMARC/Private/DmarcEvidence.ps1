function Read-DmarcEvidenceIndex {
    <#
    .SYNOPSIS
        Loads normalized/evidence.json as a list of entries (empty if none yet).
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.List[object]])]
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Layout
    )

    $list = [System.Collections.Generic.List[object]]::new()
    if (Test-Path -LiteralPath $Layout.EvidenceIndex) {
        $data = Read-DmarcJson -Path $Layout.EvidenceIndex
        foreach ($entry in @($data.Entries)) {
            $entry.Sources = [System.Collections.Generic.List[object]]::new([object[]]@($entry.Sources))
            $list.Add($entry)
        }
    }
    , $list
}

function Save-DmarcEvidenceIndex {
    <#
    .SYNOPSIS
        Writes the evidence index, sorted by SHA-256 so it is stable between runs.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Layout,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[object]] $Index
    )

    $entries = @($Index | Sort-Object -Property Sha256 | Select-Object -Property * -ExcludeProperty IsNew)
    Write-DmarcJson -Path $Layout.EvidenceIndex -InputObject ([ordered]@{
        IndexVersion = '1.0'
        Entries      = $entries
    })
}

function Add-DmarcEvidence {
    <#
    .SYNOPSIS
        Stores an attachment's original bytes once, by SHA-256, and records where it came from.

    .DESCRIPTION
        The bytes are written unchanged to raw/<sha256>.<ext>. The same bytes
        seen again (a resend, or the same message in Inbox and Junk) add a
        source to the existing entry instead of a second copy, which makes
        re-running collection idempotent.

        Only DMARC evidence is stored: the attachment, its name and the
        mailbox/message/attachment IDs. No message body, subject or other
        content, and never credentials or tokens.

    .OUTPUTS
        The index entry, with an IsNew property for this call.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Layout,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[object]] $Index,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [byte[]] $Bytes,

        [string] $FileName = 'attachment',

        # Where the bytes came from: Mailbox, Folder, MessageId, AttachmentId,
        # ReceivedDateTime for mailbox collection, or File for a local import.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Source
    )

    $sha = Get-DmarcSha256 -Bytes $Bytes
    $extension = if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0x1f -and $Bytes[1] -eq 0x8b) { 'gz' }
                 elseif ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0x50 -and $Bytes[1] -eq 0x4b) { 'zip' }
                 elseif ($FileName -match '\.xml$') { 'xml' }
                 else { 'bin' }

    $safeName = ($FileName -replace '[^A-Za-z0-9._!@+=-]', '_')
    if ($safeName.Length -gt 200) { $safeName = $safeName.Substring(0, 200) }

    $sourceRecord = [pscustomobject]([ordered]@{
        Mailbox          = $Source['Mailbox']
        Folder           = $Source['Folder']
        MessageId        = $Source['MessageId']
        AttachmentId     = $Source['AttachmentId']
        ReceivedDateTime = $Source['ReceivedDateTime']
        File             = $Source['File']
        FileName         = $safeName
    })

    $entry = $Index | Where-Object { $_.Sha256 -eq $sha } | Select-Object -First 1
    $isNew = $false
    if (-not $entry) {
        $isNew = $true
        $relative = "raw/$sha.$extension"
        $target = Join-Path $Layout.Root $relative
        if (-not (Test-Path -LiteralPath $target)) {
            [System.IO.File]::WriteAllBytes($target, $Bytes)
        }
        $entry = [pscustomobject]([ordered]@{
            Sha256    = $sha
            FileName  = $safeName
            Extension = $extension
            Size      = $Bytes.Length
            Path      = $relative
            Status    = 'Stored'
            Reason    = $null
            FirstSeen = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
            Sources   = [System.Collections.Generic.List[object]]::new()
            Reports   = @()
        })
        $Index.Add($entry)
    }

    $known = $entry.Sources | Where-Object {
        $_.MessageId -eq $sourceRecord.MessageId -and $_.AttachmentId -eq $sourceRecord.AttachmentId -and
        $_.File -eq $sourceRecord.File -and $_.Folder -eq $sourceRecord.Folder
    }
    if (-not $known) {
        $entry.Sources.Add($sourceRecord)
    }

    $entry | Add-Member -NotePropertyName IsNew -NotePropertyValue $isNew -Force -PassThru
}
