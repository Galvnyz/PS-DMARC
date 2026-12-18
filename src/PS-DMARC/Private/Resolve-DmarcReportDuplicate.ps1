function Resolve-DmarcReportDuplicate {
    <#
    .SYNOPSIS
        Decides which parsed reports count, so each report is counted once.

    .DESCRIPTION
        Three checks, all recorded as decisions in the evidence:

          - Exact duplicates: identical bytes (same SHA-256). The evidence
            store already keeps one copy; every extra source is recorded.
          - Logical duplicates: the same reporter, report ID and policy
            domain in different files (a resend, or recompressed). The first
            version received most often is kept (ties: first in a stable
            order). Copies whose content differs are 'ConflictingDuplicate'
            and flagged on both sides.
          - Overlapping intervals: different reports from the same reporter
            for the same domain whose date ranges overlap. Both are kept and
            flagged; nothing is merged silently.

    .OUTPUTS
        PSCustomObject with Reports (each with Included, DuplicateOf and
        Flags set) and Decisions.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Reports,

        [AllowEmptyCollection()]
        [object[]] $EvidenceEntries = @()
    )

    $decisions = [System.Collections.Generic.List[pscustomobject]]::new()

    foreach ($entry in ($EvidenceEntries | Sort-Object Sha256)) {
        $sources = @($entry.Sources)
        if ($sources.Count -gt 1) {
            $decisions.Add([pscustomobject]@{
                Decision = 'ExactDuplicate'
                Key      = $entry.Sha256
                Kept     = $entry.Sha256
                Dropped  = $null
                Detail   = "Identical bytes received $($sources.Count) times; stored and counted once."
            })
        }
    }

    $fingerprint = {
        param($Report)
        $content = [ordered]@{ Begin = $Report.Begin; End = $Report.End; Policy = $Report.Policy; Rows = $Report.Rows }
        Get-DmarcSha256 -Bytes ([System.Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $content -Depth 10 -Compress)))
    }

    foreach ($report in $Reports) {
        $report | Add-Member -NotePropertyName Key -NotePropertyValue ('{0}|{1}|{2}' -f $report.OrgName.ToLowerInvariant(), $report.ReportId, $report.Policy.Domain) -Force
        $report | Add-Member -NotePropertyName Included -NotePropertyValue $true -Force
        $report | Add-Member -NotePropertyName DuplicateOf -NotePropertyValue $null -Force
        $report | Add-Member -NotePropertyName Flags -NotePropertyValue @() -Force
    }

    $ordered = @($Reports | Sort-Object -Property Key, Begin, EvidenceSha256, DocumentName)
    foreach ($keyGroup in ($ordered | Group-Object -Property Key)) {
        if ($keyGroup.Count -eq 1) { continue }

        # Copies with identical content form a variant. The variant received
        # most often is counted (ties: the first in stable order).
        $variants = @($keyGroup.Group | Group-Object -Property { & $fingerprint $_ } |
            Sort-Object -Property @{ Expression = 'Count'; Descending = $true }, @{ Expression = { $_.Group[0].EvidenceSha256 } })
        $kept = $variants[0].Group[0]

        foreach ($variant in $variants) {
            $isKeptVariant = $variant -eq $variants[0]
            foreach ($report in $variant.Group) {
                if ($report -eq $kept) { continue }
                $report.Included = $false
                $report.DuplicateOf = $kept.EvidenceSha256
                if ($isKeptVariant) {
                    $report.Flags = @('LogicalDuplicate')
                    $decisions.Add([pscustomobject]@{
                        Decision = 'LogicalDuplicate'
                        Key      = $report.Key
                        Kept     = $kept.EvidenceSha256
                        Dropped  = $report.EvidenceSha256
                        Detail   = "Report $($report.ReportId) from $($report.OrgName) received again in another file; counted once."
                    })
                }
                else {
                    $report.Flags = @('ConflictingDuplicate')
                }
            }
            if (-not $isKeptVariant) {
                $kept.Flags = @($kept.Flags + 'ConflictingDuplicate' | Select-Object -Unique)
                $decisions.Add([pscustomobject]@{
                    Decision = 'ConflictingDuplicate'
                    Key      = $keyGroup.Name
                    Kept     = $kept.EvidenceSha256
                    Dropped  = $variant.Group[0].EvidenceSha256
                    Detail   = "Report $($kept.ReportId) from $($kept.OrgName) was received with different content ($($variant.Count) cop$(if ($variant.Count -eq 1) { 'y' } else { 'ies' }) differ from the $($variants[0].Count) counted). Review both; only the counted version is included."
                })
            }
        }
    }

    $groups = $ordered | Where-Object Included | Group-Object -Property { '{0}|{1}' -f $_.OrgName.ToLowerInvariant(), $_.Policy.Domain }
    foreach ($group in $groups) {
        $previous = $null
        foreach ($report in ($group.Group | Sort-Object -Property Begin, End, ReportId)) {
            if ($previous -and [string]::CompareOrdinal($report.Begin, $previous.End) -lt 0) {
                foreach ($flagged in $previous, $report) {
                    $flagged.Flags = @($flagged.Flags + 'OverlappingInterval' | Select-Object -Unique)
                }
                $decisions.Add([pscustomobject]@{
                    Decision = 'OverlappingInterval'
                    Key      = $group.Name
                    Kept     = $previous.EvidenceSha256
                    Dropped  = $null
                    Detail   = "Reports $($previous.ReportId) ($($previous.Begin) to $($previous.End)) and $($report.ReportId) ($($report.Begin) to $($report.End)) from $($report.OrgName) overlap. Both are counted; volumes in the overlap may be double counted."
                })
            }
            if (-not $previous -or [string]::CompareOrdinal($report.End, $previous.End) -gt 0) {
                $previous = $report
            }
        }
    }

    [pscustomobject]@{
        Reports   = $ordered
        Decisions = $decisions.ToArray()
    }
}
