function Expand-DmarcReportAttachment {
    <#
    .SYNOPSIS
        Unpacks an aggregate report attachment (XML, ZIP or GZIP) within safe limits.

    .DESCRIPTION
        The attachment is untrusted input. The container type is detected from
        the bytes, not the file name. Limits apply to the attachment size, the
        decompressed size (counted while reading, never trusting the sizes an
        archive claims) and the number of archive entries, so zip and gzip
        bombs stop early. Nested archives are not unpacked.

        Never throws for bad input: returns Status 'Quarantined' with a reason
        so the run can continue and the file can be isolated.

    .OUTPUTS
        PSCustomObject with Status ('Ok' or 'Quarantined'), Container, Reason
        and Documents (each with Name and Bytes).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [byte[]] $Bytes,

        [string] $Name = 'attachment',

        [long] $MaxAttachmentBytes = $script:PSDmarcConfig.MaxAttachmentBytes,

        [long] $MaxDecompressedBytes = $script:PSDmarcConfig.MaxDecompressedBytes,

        [int] $MaxEntries = $script:PSDmarcConfig.MaxArchiveEntries
    )

    $result = {
        param($Status, $Container, $Reason, $Documents)
        [pscustomobject]@{
            PSTypeName = 'PSDmarc.ExpandedAttachment'
            Name       = $Name
            Status     = $Status
            Container  = $Container
            Reason     = $Reason
            Documents  = @($Documents)
        }
    }

    # Reads a decompression stream into memory, stopping past the limit.
    $readCapped = {
        param([System.IO.Stream] $Source, [long] $Limit)
        $buffer = [byte[]]::new(81920)
        $output = [System.IO.MemoryStream]::new()
        $total  = [long]0
        while (($read = $Source.Read($buffer, 0, $buffer.Length)) -gt 0) {
            $total += $read
            if ($total -gt $Limit) {
                $output.Dispose()
                return $null
            }
            $output.Write($buffer, 0, $read)
        }
        , $output.ToArray()
    }

    if ($Bytes.Length -eq 0) {
        return & $result 'Quarantined' 'Unknown' 'Attachment is empty.' @()
    }
    if ($Bytes.Length -gt $MaxAttachmentBytes) {
        return & $result 'Quarantined' 'Unknown' "Attachment is $($Bytes.Length) bytes, over the $MaxAttachmentBytes-byte limit." @()
    }

    $isGzip = $Bytes.Length -ge 2 -and $Bytes[0] -eq 0x1f -and $Bytes[1] -eq 0x8b
    $isZip  = $Bytes.Length -ge 4 -and $Bytes[0] -eq 0x50 -and $Bytes[1] -eq 0x4b -and $Bytes[2] -eq 0x03 -and $Bytes[3] -eq 0x04

    if ($isGzip) {
        try {
            $sourceStream = [System.IO.MemoryStream]::new($Bytes, $false)
            $gzip  = [System.IO.Compression.GZipStream]::new($sourceStream, [System.IO.Compression.CompressionMode]::Decompress)
            try { $xml = & $readCapped $gzip $MaxDecompressedBytes }
            finally { $gzip.Dispose() }
        }
        catch {
            return & $result 'Quarantined' 'Gzip' "GZIP data is corrupt: $(Get-DmarcExceptionMessage $_)" @()
        }
        if ($null -eq $xml) {
            return & $result 'Quarantined' 'Gzip' "Decompressed size exceeds the $MaxDecompressedBytes-byte limit (possible gzip bomb)." @()
        }
        $inner = [System.IO.Path]::GetFileNameWithoutExtension($Name)
        if (-not $inner) { $inner = 'report.xml' }
        return & $result 'Ok' 'Gzip' $null @([pscustomobject]@{ Name = $inner; Bytes = $xml })
    }

    if ($isZip) {
        $documents = [System.Collections.Generic.List[pscustomobject]]::new()
        try {
            $sourceStream   = [System.IO.MemoryStream]::new($Bytes, $false)
            $archive = [System.IO.Compression.ZipArchive]::new($sourceStream, [System.IO.Compression.ZipArchiveMode]::Read)
            try {
                $files = @($archive.Entries | Where-Object { $_.FullName -notmatch '/$' })
                if ($files.Count -gt $MaxEntries) {
                    return & $result 'Quarantined' 'Zip' "Archive has $($files.Count) entries, over the limit of $MaxEntries." @()
                }
                if ($files.Count -eq 0) {
                    return & $result 'Quarantined' 'Zip' 'Archive has no files.' @()
                }
                $remaining = $MaxDecompressedBytes
                foreach ($entry in $files) {
                    $stream = $entry.Open()
                    try { $data = & $readCapped $stream $remaining }
                    finally { $stream.Dispose() }
                    if ($null -eq $data) {
                        return & $result 'Quarantined' 'Zip' "Decompressed size exceeds the $MaxDecompressedBytes-byte limit (possible zip bomb)." @()
                    }
                    $remaining -= $data.Length
                    $nested = $data.Length -ge 2 -and (($data[0] -eq 0x1f -and $data[1] -eq 0x8b) -or ($data[0] -eq 0x50 -and $data[1] -eq 0x4b))
                    if ($nested) {
                        return & $result 'Quarantined' 'Zip' "Entry '$($entry.FullName)' is itself an archive; nested archives are not unpacked." @()
                    }
                    $documents.Add([pscustomobject]@{ Name = $entry.Name; Bytes = $data })
                }
            }
            finally { $archive.Dispose() }
        }
        catch {
            return & $result 'Quarantined' 'Zip' "ZIP data is corrupt: $(Get-DmarcExceptionMessage $_)" @()
        }
        return & $result 'Ok' 'Zip' $null $documents
    }

    # Otherwise it must look like XML: optional BOM and whitespace, then '<'.
    $offset = 0
    if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) { $offset = 3 }
    while ($offset -lt $Bytes.Length -and $Bytes[$offset] -in 0x20, 0x09, 0x0A, 0x0D) { $offset++ }
    if ($offset -lt $Bytes.Length -and $Bytes[$offset] -eq 0x3C) {
        if ($Bytes.Length -gt $MaxDecompressedBytes) {
            return & $result 'Quarantined' 'Xml' "XML is over the $MaxDecompressedBytes-byte limit." @()
        }
        return & $result 'Ok' 'Xml' $null @([pscustomobject]@{ Name = $Name; Bytes = $Bytes })
    }

    & $result 'Quarantined' 'Unknown' 'Not XML, ZIP or GZIP data.' @()
}
