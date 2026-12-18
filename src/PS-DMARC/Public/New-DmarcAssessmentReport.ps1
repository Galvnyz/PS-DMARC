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
          - Summarizes by domain, source IP, reporter, authentication and
            alignment; shows observation dates, volumes, coverage gaps, report
            errors, quarantined files and current versus observed policy
            (including t, np and psd).
          - Writes output/report.html (self-contained, print to PDF from the
            browser), output/rows.csv, output/rows.json, output/summary.json
            and the manifest.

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

        [scriptblock] $Resolver = { param($Name, $Type) Resolve-DmarcDnsRecord -Name $Name -Type $Type }
    )

    try {
        $layout = Get-DmarcEngagementLayout -Path $InputPath
        $dataset = Import-DmarcDataset -Layout $layout
        $out = if ($OutputPath) { $OutputPath } else { $layout.Output }
        if (-not (Test-Path -LiteralPath $out)) { $null = New-Item -ItemType Directory -Path $out -Force }

        $recorder = $null
        $replay = $null
        if ($Offline) {
            if (Test-Path -LiteralPath $layout.DnsSnapshot) {
                $replay = New-DmarcSnapshotResolver -Path $layout.DnsSnapshot
                $dns = $replay.Resolver
            }
            else {
                Write-Warning 'No DNS snapshot in this engagement; offline analysis treats every DNS lookup as empty.'
                $dns = { param($Name, $Type) $null = $Name, $Type }
            }
        }
        else {
            $recorder = New-DmarcDnsRecorder -Resolver $Resolver
            $dns = $recorder.Resolver
        }

        $analysis = Get-DmarcAnalysis -Dataset $dataset -Resolver $dns -Domain $Domain

        $rowExport = @($analysis.Rows | Select-Object -Property * -ExcludeProperty Row)
        $rowExport | Export-Csv -LiteralPath (Join-Path $out 'rows.csv') -NoTypeInformation -Encoding utf8NoBOM
        Write-DmarcJson -Path (Join-Path $out 'rows.json') -InputObject $rowExport

        if ($recorder) {
            Save-DmarcDnsSnapshot -Path $layout.DnsSnapshot -Entries $recorder.Entries.ToArray()
        }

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
            DnsSnapshotMisses = if ($replay) { @($replay.Misses) } else { @() }
        }
        Write-DmarcJson -Path (Join-Path $out 'summary.json') -InputObject $summary

        $htmlPath = Join-Path $out 'report.html'
        $html = ConvertTo-DmarcHtmlReport -Analysis $analysis
        [System.IO.File]::WriteAllText($htmlPath, $html, [System.Text.UTF8Encoding]::new($false))

        $manifest = Write-DmarcManifest -Layout $layout -Command $MyInvocation.MyCommand.Name -Parameters $PSBoundParameters

        [pscustomobject]@{
            PSTypeName  = 'PSDmarc.AssessmentReport'
            ReportPath  = $htmlPath
            OutputPath  = (Resolve-Path -LiteralPath $out).ProviderPath
            Domains     = $analysis.Domains
            Reports     = $analysis.Reports
            Messages    = $analysis.Messages
            PassPercent = $analysis.PassPercent
            Mismatches  = @($analysis.Mismatches).Count
            Gaps        = @($analysis.Gaps).Count
            Quarantined = @($analysis.Quarantine).Count
            Manifest    = $layout.Manifest
            Offline     = [bool]$Offline
            RulesetVersion = $manifest.RulesetVersion
        }
    }
    catch {
        $PSCmdlet.ThrowTerminatingError($_)
    }
}
