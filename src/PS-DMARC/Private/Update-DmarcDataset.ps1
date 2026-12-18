function Update-DmarcDataset {
    <#
    .SYNOPSIS
        Rebuilds normalized/dataset.json from the evidence in an engagement folder.

    .DESCRIPTION
        Works only from files on disk, with no network access, so it can run
        offline and gives the same dataset for the same evidence:

          1. Verifies each stored file against its recorded SHA-256.
          2. Unpacks it safely and parses every report it contains.
          3. Moves files that fail to quarantine/ with a reason, and continues.
          4. Deduplicates and flags overlapping intervals.
          5. Writes the dataset and the updated evidence index.

    .OUTPUTS
        The dataset object.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Layout
    )

    $index   = Read-DmarcEvidenceIndex -Layout $Layout
    $reports = [System.Collections.Generic.List[object]]::new()

    foreach ($entry in ($index | Sort-Object Sha256)) {
        if ($entry.Status -eq 'Quarantined') { continue }

        $file = Join-Path $Layout.Root $entry.Path
        if (-not (Test-Path -LiteralPath $file)) {
            throw (New-DmarcError -ErrorId 'EvidenceMissing' -Message "Evidence file $($entry.Path) is missing." -Category ObjectNotFound -TargetObject $entry.Path)
        }
        $bytes = [System.IO.File]::ReadAllBytes($file)
        if ((Get-DmarcSha256 -Bytes $bytes) -ne $entry.Sha256) {
            throw (New-DmarcError -ErrorId 'EvidenceTampered' -Message "Evidence file $($entry.Path) no longer matches its SHA-256. Restore the original file." -Category InvalidData -TargetObject $entry.Path)
        }

        $reason = $null
        $parsed = [System.Collections.Generic.List[object]]::new()
        $expanded = Expand-DmarcReportAttachment -Bytes $bytes -Name $entry.FileName
        if ($expanded.Status -ne 'Ok') {
            $reason = $expanded.Reason
        }
        else {
            foreach ($document in $expanded.Documents) {
                try {
                    $report = ConvertFrom-DmarcAggregateXml -Bytes $document.Bytes -Name $document.Name
                    $report | Add-Member -NotePropertyName EvidenceSha256 -NotePropertyValue $entry.Sha256
                    $parsed.Add($report)
                }
                catch {
                    $reason = "$($document.Name): $(Get-DmarcExceptionMessage $_)"
                    break
                }
            }
        }

        if ($reason) {
            Move-DmarcEvidenceToQuarantine -Layout $Layout -Entry $entry -Reason $reason
            continue
        }

        $entry.Status = 'Parsed'
        $entry.Reason = $null
        $entry.Reports = @($parsed | ForEach-Object {
            [pscustomobject]([ordered]@{
                OrgName  = $_.OrgName
                ReportId = $_.ReportId
                Domain   = $_.Policy.Domain
                Begin    = $_.Begin
                End      = $_.End
            })
        })
        foreach ($report in $parsed) { $reports.Add($report) }
    }

    $dedup = Resolve-DmarcReportDuplicate -Reports $reports.ToArray() -EvidenceEntries $index.ToArray()

    $quarantine = @($index | Where-Object Status -EQ 'Quarantined' | Sort-Object Sha256 | ForEach-Object {
        [pscustomobject]([ordered]@{ Sha256 = $_.Sha256; FileName = $_.FileName; Path = $_.Path; Reason = $_.Reason })
    })

    $included = @($dedup.Reports | Where-Object Included)
    $messages = [long]0
    $rowCount = [long]0
    foreach ($report in $included) {
        $messages += $report.MessageCount
        $rowCount += $report.RowCount
    }

    $dataset = [pscustomobject]([ordered]@{
        SchemaVersion  = $script:PSDmarcConfig.DatasetSchemaVersion
        GeneratedAt    = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
        Tool           = [ordered]@{ Name = 'PS-DMARC'; Version = (Get-DmarcModuleVersion) }
        RulesetVersion = $script:PSDmarcConfig.RulesetVersion
        Summary        = [ordered]@{
            EvidenceFiles    = $index.Count
            Quarantined      = $quarantine.Count
            Reports          = @($dedup.Reports).Count
            IncludedReports  = $included.Count
            Rows             = $rowCount
            Messages         = $messages
        }
        Reports        = @($dedup.Reports | ForEach-Object { $_ | Select-Object -Property * -ExcludeProperty PSTypeName })
        Quarantine     = $quarantine
        Decisions      = @($dedup.Decisions)
    })

    Write-DmarcJson -Path $Layout.Dataset -InputObject $dataset
    Save-DmarcEvidenceIndex -Layout $Layout -Index $index
    $dataset
}

function Move-DmarcEvidenceToQuarantine {
    <#
    .SYNOPSIS
        Isolates an evidence file that failed unpacking or parsing, with a reason file.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Layout,

        [Parameter(Mandatory)]
        [object] $Entry,

        [Parameter(Mandatory)]
        [string] $Reason
    )

    $source = Join-Path $Layout.Root $Entry.Path
    $relative = "quarantine/$($Entry.Sha256).$($Entry.Extension)"
    $target = Join-Path $Layout.Root $relative
    if ((Test-Path -LiteralPath $source) -and $source -ne $target) {
        Move-Item -LiteralPath $source -Destination $target -Force
    }
    $Entry.Path   = $relative
    $Entry.Status = 'Quarantined'
    $Entry.Reason = $Reason
    Write-DmarcJson -Path (Join-Path $Layout.Quarantine "$($Entry.Sha256).reason.json") -InputObject ([ordered]@{
        Sha256   = $Entry.Sha256
        FileName = $Entry.FileName
        Reason   = $Reason
        Sources  = @($Entry.Sources)
    })
    Write-Warning "Quarantined $($Entry.FileName) ($($Entry.Sha256.Substring(0, 12))): $Reason"
}
