function New-DmarcAssessmentReport {
    <#
    .SYNOPSIS
        Analyzes collected data offline and exports the HTML report, CSV/JSON data and evidence manifest.

    .DESCRIPTION
        Runs entirely from the engagement folder written by
        Get-DmarcAssessmentData; no Microsoft 365 connection is needed.

          - Loads the normalized dataset (rebuilding it from raw evidence if needed).
          - Re-evaluates alignment with the RFC 9989 tree walk and flags rows
            where the result differs from the reporter's.
          - Groups rows into sending streams and attributes them with the
            provider catalog (IP ranges, SPF, PTR, DKIM, return path), keeping
            forwarded and mailing-list mail apart, and applies the
            organization's analyst decisions (overrides.json).
          - Evaluates enforcement readiness for each domain.
          - Summarizes by domain, source IP, reporter, authentication and
            alignment; shows observation dates, volumes, coverage gaps, report
            errors, quarantined files and current versus observed policy
            (including t, np and psd).
          - Writes output/report.html (self-contained, print to PDF from the
            browser), rows.csv/json, streams.csv/json, readiness.json,
            summary.json and the manifest.

        DNS: with -Offline, every lookup is answered from dns/snapshot.json and
        nothing goes to the network. Otherwise lookups use -Resolver and are
        added to the snapshot for later replay.

    .PARAMETER InputPath
        Engagement folder written by Get-DmarcAssessmentData.

    .PARAMETER OverridePath
        Organization override file (analyst decisions). Defaults to overrides.json in the engagement folder if present.

    .PARAMETER OutputPath
        Folder for the report files. Defaults to <InputPath>/output.

    .PARAMETER Domain
        Only include reports for these policy domains.

    .PARAMETER Offline
        Do not perform any DNS or RDAP lookups; replay the recorded snapshot.

    .PARAMETER CatalogPath
        Extra local provider catalog files (same schema), for testing new entries.

    .PARAMETER EnrichmentPolicy
        None (default): no lookups outside DNS. Rdap: look up source IPs at
        rdap.org. Only with the organization's approval, because it shares
        their sending IPs with a third party. Answers are cached for replay.

    .PARAMETER Resolver
        DNS resolver script block taking (Name, Type). Defaults to live DNS.

    .EXAMPLE
        New-DmarcAssessmentReport -InputPath D:\Engagements\example -Offline

    .OUTPUTS
        PSDmarc.AssessmentReport
    #>
    [CmdletBinding()]
    [OutputType('PSDmarc.AssessmentReport')]
    param(
        [Parameter(Mandatory)]
        [string] $InputPath,

        [string] $OverridePath,

        [string] $OutputPath,

        [ValidatePattern('^[A-Za-z0-9.-]+$')]
        [string[]] $Domain,

        [switch] $Offline,

        [string[]] $CatalogPath,

        [ValidateSet('None', 'Rdap')]
        [string] $EnrichmentPolicy = 'None',

        [scriptblock] $Resolver = { param($Name, $Type) Resolve-DmarcDnsRecord -Name $Name -Type $Type }
    )

    try {
        $layout = Get-DmarcEngagementLayout -Path $InputPath
        $out = if ($OutputPath) { $OutputPath } else { $layout.Output }
        if (-not (Test-Path -LiteralPath $out)) { $null = New-Item -ItemType Directory -Path $out -Force }

        $result = Invoke-DmarcAssessmentAnalysis -Layout $layout -Offline:$Offline -Resolver $Resolver -OverridePath $OverridePath `
            -CatalogPath $CatalogPath -EnrichmentPolicy $EnrichmentPolicy -Domain $Domain
        $analysis = $result.Analysis
        $streams = @($result.Attribution.Streams)
        $readiness = @($analysis.Domains | ForEach-Object { Get-DmarcReadiness -Domain $_ -Result $result })

        $streamOf = @{}
        foreach ($stream in $streams) { foreach ($id in $stream.RowIds) { $streamOf[$id] = $stream } }
        $rowExport = @($analysis.Rows | ForEach-Object {
            $stream = $streamOf[$_.RowId]
            $_ | Select-Object -Property * -ExcludeProperty Row |
                Add-Member -NotePropertyName StreamId -NotePropertyValue $stream.StreamId -PassThru |
                Add-Member -NotePropertyName Stream -NotePropertyValue $stream.Name -PassThru
        })
        $rowExport | Export-Csv -LiteralPath (Join-Path $out 'rows.csv') -NoTypeInformation -Encoding utf8NoBOM
        Write-DmarcJson -Path (Join-Path $out 'rows.json') -InputObject $rowExport

        Write-DmarcJson -Path (Join-Path $out 'streams.json') -InputObject $streams
        $streams | Select-Object StreamId, Name, Category, ProviderId, Confidence, Authorization, AuthorizationSource, Messages, PassPercent,
            DkimAlignedPercent, SpfAlignedPercent, @{ n = 'SourceIps'; e = { $_.SourceIps -join ';' } }, @{ n = 'HeaderFromDomains'; e = { $_.HeaderFromDomains -join ';' } },
            FirstSeen, LastSeen, Action |
            Export-Csv -LiteralPath (Join-Path $out 'streams.csv') -NoTypeInformation -Encoding utf8NoBOM
        Write-DmarcJson -Path (Join-Path $out 'readiness.json') -InputObject $readiness

        Save-DmarcAnalysisCache -Layout $layout -Result $result

        $summary = [ordered]@{
            WindowStart  = $analysis.WindowStart
            WindowEnd    = $analysis.WindowEnd
            Domains      = $analysis.Domains
            Reports      = $analysis.Reports
            Messages     = $analysis.Messages
            DmarcPass    = $analysis.DmarcPass
            DmarcFail    = $analysis.DmarcFail
            PassPercent  = $analysis.PassPercent
            ByDomain     = $analysis.ByDomain
            ByReporter   = $analysis.ByReporter
            BySourceIp   = $analysis.BySourceIp
            Alignment    = $analysis.Alignment
            AuthResults  = $analysis.AuthResults
            Policies     = $analysis.Policies
            Gaps         = $analysis.Gaps
            ReportErrors = $analysis.ReportErrors
            Mismatches   = @($analysis.Mismatches).Count
            Streams      = @($streams | ForEach-Object { [ordered]@{ StreamId = $_.StreamId; Name = $_.Name; Confidence = $_.Confidence; Authorization = $_.Authorization; Messages = $_.Messages; PassPercent = $_.PassPercent } })
            Readiness    = @($readiness | ForEach-Object { [ordered]@{ Domain = $_.Domain; Ready = $_.Ready; NextStage = $_.NextStage; Blocking = $_.Blocking } })
            CatalogVersion    = $result.Catalog.CatalogVersion
            ExpiredProviders  = @($result.Catalog.Expired)
            DnsSnapshotMisses = if ($result.Replay) { @($result.Replay.Misses) } else { @() }
        }
        Write-DmarcJson -Path (Join-Path $out 'summary.json') -InputObject $summary

        $findings = @($streams | ForEach-Object {
            [pscustomobject]@{
                StreamId      = $_.StreamId
                Stream        = $_.Name
                Messages      = $_.Messages
                Confidence    = $_.Confidence
                Authorization = $_.Authorization
                Alignment     = if ($_.PassPercent -ge $script:PSDmarcConfig.AlignedPassThreshold) { "aligned ($($_.PassPercent)% pass)" } else { "alignment failure ($($_.PassPercent)% pass)" }
                Action        = $_.Action
            }
        })

        $manifest = Write-DmarcManifest -Layout $layout -Command $MyInvocation.MyCommand.Name -Parameters $PSBoundParameters
        $htmlPath = Join-Path $out 'report.html'
        $html = ConvertTo-DmarcHtmlReport -Analysis $analysis -Manifest $manifest -Streams $streams -Readiness $readiness -Findings $findings
        [System.IO.File]::WriteAllText($htmlPath, $html, [System.Text.UTF8Encoding]::new($false))

        [pscustomobject]@{
            PSTypeName     = 'PSDmarc.AssessmentReport'
            ReportPath     = $htmlPath
            OutputPath     = (Resolve-Path -LiteralPath $out).ProviderPath
            Domains        = $analysis.Domains
            Reports        = $analysis.Reports
            Messages       = $analysis.Messages
            PassPercent    = $analysis.PassPercent
            Streams        = $streams.Count
            UnknownStreams = @($streams | Where-Object { $_.Category -eq 'Direct' -and $_.Authorization -eq 'unknown' }).Count
            Ready          = @($readiness | Where-Object Ready | ForEach-Object Domain)
            Mismatches     = @($analysis.Mismatches).Count
            Gaps           = @($analysis.Gaps).Count
            Quarantined    = @($analysis.Quarantine).Count
            Manifest       = $layout.Manifest
            Offline        = [bool]$Offline
            RulesetVersion = $manifest.RulesetVersion
        }
    }
    catch {
        $PSCmdlet.ThrowTerminatingError($_)
    }
}
