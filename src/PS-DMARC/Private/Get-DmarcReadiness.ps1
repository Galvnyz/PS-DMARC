function Get-DmarcReadiness {
    <#
    .SYNOPSIS
        Evaluates the rule-based enforcement readiness checklist for one domain.

    .DESCRIPTION
        Checks (docs/readiness-rules.md):
          1. ObservationWindow  reports cover at least the minimum window, with no long gaps
          2. CriticalStreams    every stream above the critical share is confirmed by an analyst
          3. LegitimateAligned  every legitimate stream passes DMARC at or above the threshold
          4. Anomalies          failing volume from unknown streams is under the tolerance;
                                conflicts and reporter disagreements are reviewed
          5. DnsValid           DMARC valid, SPF within limits, rua destinations verified
          6. Approval           the organization approved this stage and has a rollback plan

        Stages: none -> quarantine with t=y -> quarantine -> reject with t=y
        -> reject. Staging uses t=y (RFC 9989); pct is never proposed.
        Nothing is applied: a person decides.
    #>
    [CmdletBinding()]
    [OutputType('PSDmarc.ReadinessResult')]
    param(
        [Parameter(Mandatory)] [string] $Domain,
        [Parameter(Mandatory)] [object] $Result,
        [double] $MinimumDays = $script:PSDmarcConfig.MinimumObservationDays,
        [double] $AlignedPassThreshold = $script:PSDmarcConfig.AlignedPassThreshold,
        [double] $CriticalStreamPercent = $script:PSDmarcConfig.CriticalStreamPercent,
        [double] $MaxUnexplainedFailPercent = $script:PSDmarcConfig.MaxUnexplainedFailPercent
    )

    $zone = $Domain.Trim('.').ToLowerInvariant()
    $dns = $Result.Resolver
    $analysis = $Result.Analysis
    $checks = [System.Collections.Generic.List[object]]::new()
    $add = { param($Name, $Status, $Detail) $checks.Add([pscustomobject]([ordered]@{ Name = $Name; Status = $Status; Detail = $Detail })) }

    # Current record and stage.
    $txt = @(& $dns "_dmarc.$zone" 'TXT' | Where-Object { $_ -match '^\s*v\s*=\s*DMARC1' })
    $current = if ($txt.Count -eq 1) { ConvertFrom-DmarcRecord -Record $txt[0] } else { $null }
    $stage = if (-not $current -or -not $current.IsValid -or $current.Policy -eq 'none') { 'none' }
             elseif ($current.Policy -eq 'quarantine') { if ($current.TestMode) { 'quarantine-test' } else { 'quarantine' } }
             else { if ($current.TestMode) { 'reject-test' } else { 'reject' } }
    $next = switch ($stage) { 'none' { 'quarantine-test' } 'quarantine-test' { 'quarantine' } 'quarantine' { 'reject-test' } 'reject-test' { 'reject' } default { $null } }

    # Rows and streams for this domain.
    $rows = @($analysis.Rows | Where-Object { $_.PolicyDomain -eq $zone })
    $rowStream = @{}
    foreach ($stream in $Result.Attribution.Streams) { foreach ($id in $stream.RowIds) { $rowStream[$id] = $stream } }
    $total = [long]0; foreach ($r in $rows) { $total += $r.Count }

    $perStream = foreach ($group in ($rows | Group-Object { $rowStream[$_.RowId].StreamId })) {
        $stream = $rowStream[$group.Group[0].RowId]
        $messages = [long]0; $pass = [long]0
        foreach ($r in $group.Group) { $messages += $r.Count; if ($r.Dmarc -eq 'pass') { $pass += $r.Count } }
        [pscustomobject]@{
            Stream      = $stream
            Messages    = $messages
            Failing     = $messages - $pass
            Share       = if ($total -gt 0) { 100.0 * $messages / $total } else { 0 }
            PassPercent = if ($messages -gt 0) { [math]::Round(100.0 * $pass / $messages, 1) } else { 0 }
        }
    }
    $perStream = @($perStream)
    $direct = @($perStream | Where-Object { $_.Stream.Category -eq 'Direct' })

    # 1. Observation window.
    $domainReports = @($Result.Dataset.Reports | Where-Object { $_.Included -and $_.Policy.Domain -eq $zone })
    if ($domainReports.Count -eq 0) {
        & $add 'ObservationWindow' 'Fail' "No aggregate reports for $zone."
    }
    else {
        $parse = { param($t) [datetime]::ParseExact($t, 'yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal) }
        $start = & $parse (@($domainReports | ForEach-Object Begin | Sort-Object)[0])
        $end = & $parse (@($domainReports | ForEach-Object End | Sort-Object)[-1])
        $days = [math]::Round(($end - $start).TotalDays, 1)
        $gaps = @($analysis.Gaps | Where-Object Domain -EQ $zone)
        if ($days -lt $MinimumDays) {
            & $add 'ObservationWindow' 'Fail' "Reports cover $days days; at least $MinimumDays are needed to see normal sending cycles."
        }
        elseif ($gaps.Count -gt 0) {
            & $add 'ObservationWindow' 'Warn' "Reports cover $days days, with $($gaps.Count) gap(s) longer than 24 hours. Confirm infrequent mail (payroll, campaigns) was seen."
        }
        else {
            & $add 'ObservationWindow' 'Pass' "Reports cover $days days."
        }
    }

    # 2. Critical streams confirmed.
    $critical = @($direct | Where-Object { $_.Share -ge $CriticalStreamPercent })
    $unconfirmed = @($critical | Where-Object { $_.Stream.Authorization -notin 'confirmed-legitimate', 'confirmed-unauthorized' })
    if ($unconfirmed.Count -gt 0) {
        & $add 'CriticalStreams' 'Fail' ("Not yet confirmed by the organization: " + (($unconfirmed | ForEach-Object { "$($_.Stream.Name) ($([math]::Round($_.Share, 1))%, $($_.Stream.Authorization))" }) -join '; ') + '.')
    }
    else {
        & $add 'CriticalStreams' 'Pass' "All $($critical.Count) stream(s) with at least $CriticalStreamPercent% of volume are confirmed."
    }

    # 3. Legitimate streams aligned.
    $legit = @($direct | Where-Object { $_.Stream.Authorization -in 'confirmed-legitimate', 'suspected-legitimate' })
    $failingLegit = @($legit | Where-Object { $_.PassPercent -lt $AlignedPassThreshold })
    if ($failingLegit.Count -gt 0) {
        & $add 'LegitimateAligned' 'Fail' ("Legitimate streams below $AlignedPassThreshold% DMARC pass: " + (($failingLegit | ForEach-Object { "$($_.Stream.Name) ($($_.PassPercent)%)" }) -join '; ') + '. Enforcement would block their failing mail.')
    }
    elseif ($legit.Count -eq 0) {
        & $add 'LegitimateAligned' 'Fail' 'No stream is marked legitimate yet, so alignment cannot be judged.'
    }
    else {
        & $add 'LegitimateAligned' 'Pass' "All $($legit.Count) legitimate stream(s) pass DMARC at or above $AlignedPassThreshold%."
    }

    # 4. Anomalies.
    $unknownFail = [long]0
    foreach ($s in ($direct | Where-Object { $_.Stream.Authorization -eq 'unknown' })) { $unknownFail += $s.Failing }
    $unknownPct = if ($total -gt 0) { [math]::Round(100.0 * $unknownFail / $total, 2) } else { 0 }
    $conflicted = @($perStream | Where-Object { @($_.Stream.Conflicts).Count -gt 0 -and $_.Stream.AuthorizationSource -notlike 'analyst*' })
    $mismatch = @($rows | Where-Object { $_.AlignmentFlags -match 'Differs' })
    if ($unknownPct -gt $MaxUnexplainedFailPercent) {
        & $add 'Anomalies' 'Fail' "$unknownPct% of messages fail DMARC from sources nobody has reviewed (tolerance $MaxUnexplainedFailPercent%). Review the unidentified streams."
    }
    elseif ($conflicted.Count -gt 0 -or $mismatch.Count -gt 0) {
        & $add 'Anomalies' 'Warn' "$($conflicted.Count) stream(s) with conflicting attribution and $($mismatch.Count) row(s) where a reporter disagrees with our alignment result need a look."
    }
    else {
        & $add 'Anomalies' 'Pass' "Unreviewed failing volume is $unknownPct% (tolerance $MaxUnexplainedFailPercent%)."
    }

    # 5. DNS.
    $hygiene = Test-DmarcDomainHygiene -Domain $zone -Resolver $dns
    $blocking = @($hygiene.Findings | Where-Object { $_.Severity -in 'High', 'Medium' -and $_.Check -in 'DMARC', 'SPF', 'Reporting' })
    if ($blocking.Count -gt 0) {
        & $add 'DnsValid' 'Fail' (($blocking | ForEach-Object Message) -join ' ')
    }
    else {
        & $add 'DnsValid' 'Pass' "DMARC record valid, SPF uses $($hygiene.Spf.LookupCount) of $($hygiene.Spf.LookupLimit) lookups, report destinations verified."
    }

    # 6. Approval and rollback plan.
    $approval = @($Result.Overrides.Readiness | Where-Object { "$($_.domain)".ToLowerInvariant() -eq $zone -and $_.stage -eq $next } | Sort-Object timestamp) | Select-Object -Last 1
    if (-not $next) {
        & $add 'Approval' 'Pass' 'Already at p=reject; nothing to approve.'
    }
    elseif ($approval) {
        & $add 'Approval' 'Pass' "Approved by $($approval.approvedBy) on $($approval.timestamp.Substring(0, 10)). Rollback: $($approval.rollbackPlan)"
    }
    else {
        & $add 'Approval' 'Fail' "No recorded approval and rollback plan for '$next'. Record them with Add-DmarcReadinessApproval."
    }

    # Proposed record for the next stage.
    $proposed = $null
    if ($next) {
        $p = if ($next -like 'quarantine*') { 'quarantine' } else { 'reject' }
        $parts = [System.Collections.Generic.List[string]]::new()
        $parts.Add('v=DMARC1'); $parts.Add("p=$p")
        if ($current) {
            foreach ($tag in 'sp', 'np', 'psd', 'adkim', 'aspf') {
                if ($current.Tags.Contains($tag)) { $parts.Add("$tag=$($current.Tags[$tag].ToLowerInvariant())") }
            }
        }
        if ($next -like '*-test') { $parts.Add('t=y') }
        if ($current -and $current.AggregateReportUris.Count -gt 0) { $parts.Add("rua=$($current.AggregateReportUris -join ',')") }
        if ($current -and $current.FailureReportUris.Count -gt 0) { $parts.Add("ruf=$($current.FailureReportUris -join ',')") }
        if ($current -and $current.Tags.Contains('fo')) { $parts.Add("fo=$($current.Tags['fo'])") }
        $proposed = ($parts -join '; ') + ';'
    }

    $failed = @($checks | Where-Object Status -EQ 'Fail')
    $ready = $next -and $failed.Count -eq 0
    $stageText = @{ 'quarantine-test' = 'p=quarantine in test mode (t=y)'; 'quarantine' = 'p=quarantine'; 'reject-test' = 'p=reject in test mode (t=y)'; 'reject' = 'p=reject' }
    $recommendation = if (-not $next) { 'At full enforcement. Keep monitoring for new senders and drift.' }
                      elseif ($ready) { "Evidence supports moving to $($stageText[$next]). A person decides; publish the proposed record only after approval." }
                      else { "Hold at the current stage. Blocking: $(($failed | ForEach-Object Name) -join ', ')." }

    [pscustomobject]@{
        PSTypeName     = 'PSDmarc.ReadinessResult'
        Domain         = $zone
        CurrentRecord  = if ($current) { $current.Raw } else { '(none)' }
        CurrentStage   = $stage
        NextStage      = if ($next) { $stageText[$next] } else { '(none)' }
        NextStageId    = $next
        Ready          = [bool]$ready
        Checks         = $checks.ToArray()
        Blocking       = @($failed | ForEach-Object Name)
        Recommendation = $recommendation
        ProposedRecord = $proposed
        Thresholds     = [pscustomobject]@{ MinimumDays = $MinimumDays; AlignedPassThreshold = $AlignedPassThreshold; CriticalStreamPercent = $CriticalStreamPercent; MaxUnexplainedFailPercent = $MaxUnexplainedFailPercent }
    }
}
