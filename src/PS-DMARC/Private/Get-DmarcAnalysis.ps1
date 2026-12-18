function Get-DmarcAnalysis {
    <#
    .SYNOPSIS
        Analyzes a normalized dataset: flattened rows with re-evaluated alignment, summaries, policies and gaps.

    .DESCRIPTION
        Works only from the dataset and the given resolver (live, recording or
        snapshot replay). Volumes are always weighted by each row's message
        count. Only reports marked Included (after deduplication) are counted.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Dataset,

        [Parameter(Mandatory)]
        [scriptblock] $Resolver,

        [string[]] $Domain
    )

    $cache = @{}
    $filter = @($Domain | Where-Object { $_ } | ForEach-Object { $_.Trim('.').ToLowerInvariant() })
    $reports = @($Dataset.Reports | Where-Object { $_.Included -and (-not $filter -or $_.Policy.Domain -in $filter) })

    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($report in ($reports | Sort-Object Begin, OrgName, ReportId)) {
        $rowIndex = 0
        foreach ($row in @($report.Rows)) {
            $rowIndex++
            $alignment = Get-DmarcRowAlignment -Row $row -Policy $report.Policy -Resolver $Resolver -Cache $cache
            $overrideTypes = @($row.Overrides | ForEach-Object { $_.Type } | Where-Object { $_ })
            $rows.Add([pscustomobject]([ordered]@{
                RowId           = '{0}#{1}' -f $report.EvidenceSha256.Substring(0, 12), $rowIndex
                ReportKey       = $report.Key
                Reporter        = $report.OrgName
                ReportId        = $report.ReportId
                Begin           = $report.Begin
                End             = $report.End
                PolicyDomain    = $report.Policy.Domain
                Format          = $report.Format
                DiscoveryMethod = $report.Policy.DiscoveryMethod
                SourceIp        = $row.SourceIp
                Count           = [long]$row.Count
                Disposition     = $row.Disposition
                DkimEvaluated   = $row.DkimEvaluated
                SpfEvaluated    = $row.SpfEvaluated
                Overrides       = ($overrideTypes -join ';')
                HeaderFrom      = $alignment.HeaderFrom
                EnvelopeFrom    = $row.EnvelopeFrom
                DkimDomains     = (@($row.Dkim | ForEach-Object { $_.Domain }) -join ';')
                DkimSelectors   = (@($row.Dkim | ForEach-Object { $_.Selector }) -join ';')
                DkimResults     = (@($row.Dkim | ForEach-Object { $_.Result }) -join ';')
                SpfDomains      = (@($row.Spf | ForEach-Object { $_.Domain }) -join ';')
                SpfResults      = (@($row.Spf | ForEach-Object { $_.Result }) -join ';')
                DkimAligned     = $alignment.DkimAligned
                SpfAligned      = $alignment.SpfAligned
                Dmarc           = $alignment.Dmarc
                ReporterDmarc   = $alignment.ReporterDmarc
                AlignmentFlags  = ($alignment.Flags -join ';')
                EvidenceSha256  = $report.EvidenceSha256
                Row             = $row
            }))
        }
    }

    $sum = {
        param($Items)
        $t = [long]0
        foreach ($item in @($Items)) { if ($null -ne $item) { $t += [long]$item.Count } }
        $t
    }
    $total = & $sum $rows
    $percent = { param($Part, $Whole) if ($Whole -gt 0) { [math]::Round(100.0 * $Part / $Whole, 1) } else { 0 } }

    $summarize = {
        param($Property)
        @($rows | Group-Object -Property $Property | ForEach-Object {
            $messages = & $sum $_.Group
            $pass = & $sum @($_.Group | Where-Object Dmarc -EQ 'pass')
            [pscustomobject]([ordered]@{
                Name        = if ($_.Name) { $_.Name } else { '(none)' }
                Messages    = $messages
                DmarcPass   = $pass
                DmarcFail   = $messages - $pass
                PassPercent = & $percent $pass $messages
                Rows        = $_.Count
            })
        } | Sort-Object -Property @{ Expression = 'Messages'; Descending = $true }, Name)
    }

    $authCombos = @(
        @{ Name = 'DKIM and SPF aligned'; Test = { $_.DkimAligned -and $_.SpfAligned } }
        @{ Name = 'DKIM aligned only';    Test = { $_.DkimAligned -and -not $_.SpfAligned } }
        @{ Name = 'SPF aligned only';     Test = { -not $_.DkimAligned -and $_.SpfAligned } }
        @{ Name = 'Neither aligned';      Test = { -not $_.DkimAligned -and -not $_.SpfAligned } }
    ) | ForEach-Object {
        $matched = @($rows | Where-Object $_.Test)
        $messages = & $sum $matched
        [pscustomobject]([ordered]@{ Name = $_.Name; Messages = $messages; Percent = & $percent $messages $total })
    }

    $authResults = @(
        foreach ($kind in 'Dkim', 'Spf') {
            $results = @{}
            foreach ($row in $rows) {
                $values = @($row.Row.$kind | ForEach-Object { $_.Result } | Where-Object { $_ } | Select-Object -Unique)
                if (-not $values) { $values = @('none') }
                foreach ($value in $values) { $results[$value] = [long]$results[$value] + $row.Count }
            }
            foreach ($key in ($results.Keys | Sort-Object)) {
                [pscustomobject]([ordered]@{ Mechanism = $kind.ToUpperInvariant(); Result = $key; Messages = $results[$key] })
            }
        }
    )

    # Current (DNS) versus observed (reported) policy per domain.
    $domains = @($reports | ForEach-Object { $_.Policy.Domain } | Select-Object -Unique | Sort-Object)
    $policies = foreach ($zone in $domains) {
        $txt = @(& $Resolver "_dmarc.$zone" 'TXT' | Where-Object { $_ -match '^\s*v\s*=\s*DMARC1' })
        $current = if ($txt.Count -eq 1) { ConvertFrom-DmarcRecord -Record $txt[0] } else { $null }
        $observed = @($reports | Where-Object { $_.Policy.Domain -eq $zone } | ForEach-Object {
            $p = $_.Policy
            $parts = @("p=$($p.P)")
            foreach ($tag in 'Sp', 'Np', 'Testing', 'Adkim', 'Aspf', 'Psd', 'Pct') {
                if ($p.$tag) { $parts += '{0}={1}' -f $tag.ToLowerInvariant(), $p.$tag }
            }
            $parts -join '; '
        } | Group-Object | Sort-Object Count -Descending | ForEach-Object { [pscustomobject]@{ Policy = $_.Name; Reports = $_.Count } })
        [pscustomobject]([ordered]@{
            Domain         = $zone
            CurrentRecord  = if ($current) { $current.Raw } elseif ($txt.Count -gt 1) { '(multiple records)' } else { $null }
            CurrentPolicy  = if ($current) { $current.Policy } else { $null }
            CurrentSp      = if ($current) { $current.SubdomainPolicy } else { $null }
            CurrentNp      = if ($current) { $current.NonexistentSubdomainPolicy } else { $null }
            CurrentTesting = if ($current) { $current.TestMode } else { $null }
            CurrentPsd     = if ($current) { $current.PublicSuffixDomain } else { $null }
            Observed       = $observed
            Messages       = & $sum @($rows | Where-Object PolicyDomain -EQ $zone)
        })
    }

    # Coverage and gaps: periods inside the observation window with no report for a domain.
    $parse = { param($Text) [datetime]::ParseExact($Text, 'yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal) }
    $windowStart = $null
    $windowEnd = $null
    if ($reports.Count -gt 0) {
        $windowStart = ($reports | ForEach-Object { $_.Begin } | Sort-Object | Select-Object -First 1)
        $windowEnd = ($reports | ForEach-Object { $_.End } | Sort-Object -Descending | Select-Object -First 1)
    }
    $gaps = [System.Collections.Generic.List[object]]::new()
    foreach ($zone in $domains) {
        if (-not $windowStart) { break }
        $cursor = & $parse $windowStart
        $finish = & $parse $windowEnd
        foreach ($report in ($reports | Where-Object { $_.Policy.Domain -eq $zone } | Sort-Object Begin)) {
            $b = & $parse $report.Begin
            $e = & $parse $report.End
            if (($b - $cursor).TotalHours -gt 24) {
                $gaps.Add([pscustomobject]([ordered]@{ Domain = $zone; From = $cursor.ToString('yyyy-MM-ddTHH:mm:ssZ'); To = $b.ToString('yyyy-MM-ddTHH:mm:ssZ'); Hours = [math]::Round(($b - $cursor).TotalHours) }))
            }
            if ($e -gt $cursor) { $cursor = $e }
        }
        if (($finish - $cursor).TotalHours -gt 24) {
            $gaps.Add([pscustomobject]([ordered]@{ Domain = $zone; From = $cursor.ToString('yyyy-MM-ddTHH:mm:ssZ'); To = $finish.ToString('yyyy-MM-ddTHH:mm:ssZ'); Hours = [math]::Round(($finish - $cursor).TotalHours) }))
        }
    }

    $reportErrors = @($reports | Where-Object { @($_.Errors).Count -gt 0 } | ForEach-Object {
        [pscustomobject]([ordered]@{ Reporter = $_.OrgName; ReportId = $_.ReportId; Errors = (@($_.Errors) -join '; ') })
    })

    $pass = & $sum @($rows | Where-Object Dmarc -EQ 'pass')
    [pscustomobject]([ordered]@{
        PSTypeName       = 'PSDmarc.Analysis'
        WindowStart      = $windowStart
        WindowEnd        = $windowEnd
        Domains          = $domains
        Reports          = $reports.Count
        Reporters        = @($reports | ForEach-Object { $_.OrgName.ToLowerInvariant() } | Select-Object -Unique).Count
        Rows             = $rows.ToArray()
        Messages         = $total
        DmarcPass        = $pass
        DmarcFail        = $total - $pass
        PassPercent      = & $percent $pass $total
        ByDomain         = & $summarize 'HeaderFrom'
        BySourceIp       = & $summarize 'SourceIp'
        ByReporter       = & $summarize 'Reporter'
        Alignment        = $authCombos
        AuthResults      = $authResults
        Policies         = @($policies)
        Gaps             = $gaps.ToArray()
        ReportErrors     = $reportErrors
        Mismatches       = @($rows | Where-Object { $_.AlignmentFlags -match 'Differs' })
        PslReports       = @($reports | Where-Object { $_.Policy.DiscoveryMethod -eq 'psl' }).Count
        Quarantine       = @($Dataset.Quarantine)
        Decisions        = @($Dataset.Decisions)
        ExcludedReports  = @($Dataset.Reports | Where-Object { -not $_.Included }).Count
    })
}
