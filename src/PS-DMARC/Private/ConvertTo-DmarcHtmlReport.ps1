function ConvertTo-DmarcHtmlReport {
    <#
    .SYNOPSIS
        Renders the analysis as one self-contained, print-friendly HTML page.

    .DESCRIPTION
        No external assets, scripts or fonts: the page opens offline and
        prints cleanly to PDF from any browser. Every value from report data
        is HTML-encoded, because aggregate reports are untrusted input.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Analysis,

        [string] $Title = 'DMARC assessment report',

        [object] $Manifest,

        # Optional sections added by attribution and readiness (v0.3).
        [object[]] $Streams,

        [object[]] $Readiness,

        [object[]] $Findings
    )

    $e = { param($Value) [System.Net.WebUtility]::HtmlEncode("$Value") }
    $n = { param($Value) ([long]$Value).ToString('N0', [cultureinfo]::InvariantCulture) }
    $sb = [System.Text.StringBuilder]::new()
    $w = { param($Text) $null = $sb.Append($Text) }

    $table = {
        param([string[]] $Headers, [object[]] $Items, [scriptblock[]] $Cells, [string] $Empty = 'None.')
        if (-not $Items -or $Items.Count -eq 0) {
            & $w "<p class=""muted"">$(& $e $Empty)</p>"
            return
        }
        & $w '<table><thead><tr>'
        foreach ($h in $Headers) { & $w "<th>$(& $e $h)</th>" }
        & $w '</tr></thead><tbody>'
        foreach ($item in $Items) {
            & $w '<tr>'
            foreach ($cell in $Cells) {
                $value = & $cell $item
                & $w "<td>$value</td>"
            }
            & $w '</tr>'
        }
        & $w '</tbody></table>'
    }

    $badge = {
        param($Text, $Kind)
        "<span class=""badge $Kind"">$(& $e $Text)</span>"
    }

    $window = if ($Analysis.WindowStart) { "$($Analysis.WindowStart.Substring(0, 10)) to $($Analysis.WindowEnd.Substring(0, 10))" } else { 'no reports' }
    $generated = [datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture) + ' UTC'

    & $w @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="PS-DMARC $(& $e (Get-DmarcModuleVersion))">
<title>$(& $e $Title)</title>
<style>
:root { --ink:#16243a; --muted:#5b6878; --line:#d8dee6; --accent:#2864ff; --pass:#00796e; --fail:#b3261e; --warn:#8a5a00; --bg:#f6f8fb; }
* { box-sizing: border-box; }
body { font: 14px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; color: var(--ink); margin: 0; background: #fff; }
main { max-width: 1100px; margin: 0 auto; padding: 32px 24px 64px; }
h1 { font-size: 26px; margin: 0 0 4px; }
h2 { font-size: 19px; margin: 36px 0 8px; padding-bottom: 4px; border-bottom: 2px solid var(--line); }
h3 { font-size: 15px; margin: 20px 0 6px; }
p { margin: 6px 0; }
.muted { color: var(--muted); }
.meta { color: var(--muted); margin-bottom: 20px; }
.note { background: var(--bg); border-left: 4px solid var(--accent); padding: 10px 14px; margin: 16px 0; }
.note.warn { border-left-color: var(--warn); }
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin: 16px 0; }
.kpi { border: 1px solid var(--line); border-radius: 8px; padding: 12px; }
.kpi .v { font-size: 22px; font-weight: 600; }
.kpi .l { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
table { width: 100%; border-collapse: collapse; margin: 8px 0 16px; font-size: 13px; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { background: var(--bg); font-weight: 600; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
code { font: 12px ui-monospace, SFMono-Regular, Consolas, monospace; background: var(--bg); padding: 1px 4px; border-radius: 3px; word-break: break-all; }
.badge { display: inline-block; padding: 0 6px; border-radius: 10px; font-size: 12px; font-weight: 600; border: 1px solid currentColor; }
.badge.pass { color: var(--pass); } .badge.fail { color: var(--fail); } .badge.warn { color: var(--warn); } .badge.info { color: var(--accent); }
.bar { height: 8px; background: var(--line); border-radius: 4px; overflow: hidden; min-width: 80px; }
.bar > span { display: block; height: 100%; background: var(--pass); }
footer { margin-top: 40px; color: var(--muted); font-size: 12px; }
@media print {
  main { max-width: none; padding: 0; }
  h2 { break-after: avoid; }
  table, .kpi, .note { break-inside: avoid; }
  a { color: inherit; text-decoration: none; }
  @page { margin: 16mm; }
}
</style>
</head>
<body>
<main>
<h1>$(& $e $Title)</h1>
<div class="meta">Domains: $(& $e ($Analysis.Domains -join ', ')) &middot; Observation: $(& $e $window) &middot; Generated $(& $e $generated) by PS-DMARC $(& $e (Get-DmarcModuleVersion))</div>
<div class="note"><strong>Read this first.</strong> Aggregate reports come only from receivers that choose to send them, and low-volume senders may not appear at every receiver. The counts below are evidence about mail that receivers saw; they are <strong>not a complete inventory of outbound mail</strong>. A DMARC failure alone is not proof of spoofing.</div>
"@

    & $w '<section><h2>Summary</h2><div class="kpis">'
    foreach ($kpi in @(
        @('Messages reported', (& $n $Analysis.Messages)),
        @('DMARC pass', "$($Analysis.PassPercent)%"),
        @('Reports', (& $n $Analysis.Reports)),
        @('Reporters', (& $n $Analysis.Reporters)),
        @('Source IPs', (& $n @($Analysis.BySourceIp).Count)),
        @('Quarantined files', (& $n @($Analysis.Quarantine).Count))
    )) {
        & $w "<div class=""kpi""><div class=""v"">$(& $e $kpi[1])</div><div class=""l"">$(& $e $kpi[0])</div></div>"
    }
    & $w '</div></section>'

    if ($Findings) {
        & $w '<section><h2>Findings and recommended actions</h2>'
        & $table @('Stream', 'Messages', 'Attribution', 'Authorization', 'Alignment', 'Recommended action', 'Evidence') $Findings @(
            { & $e $args[0].Stream },
            { & $n $args[0].Messages },
            { & $badge $args[0].Confidence $(if ($args[0].Confidence -eq 'high') { 'pass' } elseif ($args[0].Confidence -eq 'unknown') { 'fail' } else { 'warn' }) },
            { & $e $args[0].Authorization },
            { & $e $args[0].Alignment },
            { & $e $args[0].Action },
            { "<a href=""#stream-$(& $e $args[0].StreamId)"">$(& $e $args[0].StreamId)</a>" }
        )
        & $w '</section>'
    }

    if ($Readiness) {
        & $w '<section><h2>Enforcement readiness</h2>'
        foreach ($item in $Readiness) {
            $state = if ($item.Ready) { & $badge 'Ready for next stage' 'pass' } else { & $badge 'Not ready' 'fail' }
            & $w "<h3>$(& $e $item.Domain) $state</h3><p>Current: <code>$(& $e $item.CurrentRecord)</code></p><p>Next stage: <strong>$(& $e $item.NextStage)</strong>. $(& $e $item.Recommendation)</p>"
            if ($item.ProposedRecord) { & $w "<p>Proposed record (a person decides): <code>$(& $e $item.ProposedRecord)</code></p>" }
            & $table @('Check', 'Result', 'Detail') @($item.Checks) @(
                { & $e $args[0].Name },
                { & $badge $args[0].Status $(switch ($args[0].Status) { 'Pass' { 'pass' } 'Fail' { 'fail' } default { 'warn' } }) },
                { & $e $args[0].Detail }
            )
        }
        & $w '<p class="muted">Readiness is a rule-based checklist, not a guarantee. Staged rollouts use <code>t=y</code> (RFC 9989); <code>pct</code> no longer exists.</p></section>'
    }

    & $w '<section><h2>Policy: current DNS versus what receivers saw</h2>'
    & $table @('Domain', 'Current record (DNS)', 'p', 'sp', 'np', 't', 'psd', 'Observed in reports', 'Messages') @($Analysis.Policies) @(
        { & $e $args[0].Domain },
        { if ($args[0].CurrentRecord) { "<code>$(& $e $args[0].CurrentRecord)</code>" } else { & $badge 'No record' 'fail' } },
        { & $e $args[0].CurrentPolicy },
        { & $e $args[0].CurrentSp },
        { & $e $args[0].CurrentNp },
        { if ($null -ne $args[0].CurrentTesting) { & $e $(if ($args[0].CurrentTesting) { 'y' } else { 'n' }) } },
        { & $e $args[0].CurrentPsd },
        { (@($args[0].Observed) | ForEach-Object { "<code>$(& $e $_.Policy)</code> ($($_.Reports))" }) -join '<br>' },
        { & $n $args[0].Messages }
    ) 'No reports.'
    & $w '</section>'

    & $w '<section><h2>Authentication and alignment</h2><p>Re-evaluated by PS-DMARC with the RFC 9989 DNS tree walk, independently of each reporter. DMARC passes when at least one SPF or DKIM result passes and is aligned.</p>'
    & $table @('Alignment', 'Messages', 'Share') @($Analysis.Alignment) @(
        { & $e $args[0].Name },
        { & $n $args[0].Messages },
        { "<div class=""bar""><span style=""width:$([math]::Min(100, [double]$args[0].Percent))%""></span></div> $($args[0].Percent)%" }
    )
    & $w '<h3>Raw authentication results</h3>'
    & $table @('Mechanism', 'Result', 'Messages') @($Analysis.AuthResults) @(
        { & $e $args[0].Mechanism }, { & $e $args[0].Result }, { & $n $args[0].Messages }
    )
    & $w "<h3>Where our result differs from the reporter's</h3>"
    if ($Analysis.PslReports -gt 0) {
        & $w "<div class=""note warn"">$($Analysis.PslReports) report(s) say the receiver used the Public Suffix List (discovery_method psl) rather than the RFC 9989 tree walk. Their alignment results may differ from ours.</div>"
    }
    & $table @('Reporter', 'Source IP', 'Header From', 'Messages', 'Ours', 'Reporter', 'Flags') @($Analysis.Mismatches | Select-Object -First 100) @(
        { & $e $args[0].Reporter }, { "<code>$(& $e $args[0].SourceIp)</code>" }, { & $e $args[0].HeaderFrom }, { & $n $args[0].Count },
        { & $e $args[0].Dmarc }, { & $e $args[0].ReporterDmarc }, { & $e $args[0].AlignmentFlags }
    ) 'No differences.'
    & $w '</section>'

    & $w '<section><h2>By domain (Header From)</h2>'
    $summaryCells = @(
        { & $e $args[0].Name }, { & $n $args[0].Messages }, { & $n $args[0].DmarcPass }, { & $n $args[0].DmarcFail },
        { "<div class=""bar""><span style=""width:$([math]::Min(100, [double]$args[0].PassPercent))%""></span></div> $($args[0].PassPercent)%" }
    )
    & $table @('Domain', 'Messages', 'Pass', 'Fail', 'Pass rate') @($Analysis.ByDomain) $summaryCells
    & $w '</section>'

    $sparkline = {
        param($Daily)
        $points = @($Daily.PSObject.Properties | ForEach-Object { [double]$_.Value })
        if ($points.Count -lt 2) { return '' }
        $max = ($points | Measure-Object -Maximum).Maximum
        if ($max -le 0) { $max = 1 }
        $step = 120.0 / ($points.Count - 1)
        $coords = for ($i = 0; $i -lt $points.Count; $i++) {
            '{0:0.#},{1:0.#}' -f ($i * $step), (22 - 20 * $points[$i] / $max)
        }
        "<svg width=""120"" height=""24"" viewBox=""0 0 120 24"" role=""img"" aria-label=""Daily volume""><polyline fill=""none"" stroke=""#2864ff"" stroke-width=""1.5"" points=""$($coords -join ' ')""/></svg>"
    }

    if ($Streams) {
        $unknown = @($Streams | Where-Object { $_.Category -eq 'Direct' -and $_.Authorization -eq 'unknown' })
        & $w '<section><h2>Unknown senders and trends</h2>'
        if ($unknown.Count -gt 0) {
            & $w "<p>$($unknown.Count) direct stream(s) have no confirmed owner. Each needs a decision (Add-DmarcSenderDecision) before enforcement.</p>"
        }
        & $table @('Stream', 'Authorization', 'First seen', 'Last seen', 'Messages', 'Daily volume') @($Streams) @(
            { "<a href=""#stream-$(& $e $args[0].StreamId)"">$(& $e $args[0].Name)</a>" },
            { & $e $args[0].Authorization },
            { & $e $args[0].FirstSeen.Substring(0, 10) },
            { & $e $args[0].LastSeen.Substring(0, 10) },
            { & $n $args[0].Messages },
            { & $sparkline $args[0].Daily }
        )
        & $w '</section>'

        & $w '<section><h2>Sending streams</h2><p>Attribution (who operates the infrastructure) and authorization (whether the organization uses it) are tracked separately. Levels are rule-based, not calibrated probabilities. Forwarded and mailing-list mail is shown separately so it does not inflate spoofing findings.</p>'
        foreach ($stream in $Streams) {
            & $w "<h3 id=""stream-$(& $e $stream.StreamId)"">$(& $e $stream.Name) <span class=""muted"">($(& $e $stream.StreamId))</span></h3>"
            & $w "<p>$(& $badge "Attribution: $($stream.Confidence)" 'info') $(& $badge "Authorization: $($stream.Authorization)" $(if ($stream.Authorization -like 'confirmed-legitimate') { 'pass' } elseif ($stream.Authorization -eq 'confirmed-unauthorized') { 'fail' } else { 'warn' })) <span class=""muted"">($(& $e $stream.AuthorizationSource))</span></p>"
            & $w "<p>$(& $n $stream.Messages) messages, $($stream.PassPercent)% DMARC pass (DKIM aligned $($stream.DkimAlignedPercent)%, SPF aligned $($stream.SpfAlignedPercent)%). Sources: <code>$(& $e ((@($stream.SourceIps) | Select-Object -First 8) -join ', '))</code>$(if (@($stream.SourceIps).Count -gt 8) { ' and ' + (@($stream.SourceIps).Count - 8) + ' more' }). From: $(& $e ($stream.HeaderFromDomains -join ', ')).</p>"
            & $w "<p><strong>Recommended action:</strong> $(& $e $stream.Action)$(if ($stream.Note) { ' <span class=""muted"">' + (& $e $stream.Note) + '</span>' })</p>"
            & $table @('Signal', 'Rule', 'Strength', 'Detail') @($stream.Evidence) @(
                { & $e $args[0].Signal }, { & $e $args[0].Rule }, { & $e $args[0].Strength }, { & $e $args[0].Detail }
            ) 'No matching rules.'
            if (@($stream.Conflicts).Count -gt 0) {
                & $w "<div class=""note warn"">Conflicting evidence, so no provider was chosen: $(& $e (@($stream.Conflicts) -join ' '))</div>"
            }
            if (@($stream.DecisionHistory).Count -gt 0) {
                & $w '<p class="muted">Decision history:</p>'
                & $table @('When', 'Action', 'Label', 'Author', 'Rationale') @($stream.DecisionHistory) @(
                    { & $e $args[0].timestamp }, { & $e $args[0].action }, { & $e $args[0].label }, { & $e $args[0].author }, { & $e $args[0].rationale }
                )
            }
            & $w "<p class=""muted"">Evidence rows: $(& $e ((@($stream.RowIds) | Select-Object -First 10) -join ', '))$(if (@($stream.RowIds).Count -gt 10) { ' ...' }) (rows.csv, column RowId).</p>"
        }
        & $w '</section>'
    }

    & $w '<section><h2>By source IP</h2>'
    & $table @('Source IP', 'Messages', 'Pass', 'Fail', 'Pass rate') @($Analysis.BySourceIp | Select-Object -First 50) @(
        { "<code>$(& $e $args[0].Name)</code>" }, $summaryCells[1], $summaryCells[2], $summaryCells[3], $summaryCells[4]
    )
    if (@($Analysis.BySourceIp).Count -gt 50) { & $w "<p class=""muted"">Top 50 of $(@($Analysis.BySourceIp).Count). All rows are in rows.csv.</p>" }
    & $w '</section>'

    & $w '<section><h2>By reporter</h2>'
    & $table @('Reporter', 'Messages', 'Pass', 'Fail', 'Pass rate') @($Analysis.ByReporter) $summaryCells
    & $w '</section>'

    & $w '<section><h2>Data quality</h2><h3>Coverage gaps</h3>'
    & $table @('Domain', 'From', 'To', 'Hours') @($Analysis.Gaps) @(
        { & $e $args[0].Domain }, { & $e $args[0].From }, { & $e $args[0].To }, { & $n $args[0].Hours }
    ) 'No gaps longer than 24 hours.'
    & $w '<h3>Errors reported by receivers</h3>'
    & $table @('Reporter', 'Report ID', 'Errors') @($Analysis.ReportErrors) @(
        { & $e $args[0].Reporter }, { & $e $args[0].ReportId }, { & $e $args[0].Errors }
    )
    & $w '<h3>Quarantined files</h3>'
    & $table @('File', 'SHA-256', 'Reason') @($Analysis.Quarantine) @(
        { & $e $args[0].FileName }, { "<code>$(& $e $args[0].Sha256.Substring(0, 16))</code>" }, { & $e $args[0].Reason }
    )
    & $w '<h3>Deduplication decisions</h3>'
    & $table @('Decision', 'Detail') @($Analysis.Decisions) @(
        { & $e $args[0].Decision }, { & $e $args[0].Detail }
    )
    & $w '</section>'

    $manifestLine = if ($Manifest) { "Ruleset $(& $e $Manifest.RulesetVersion), provider catalog $(& $e $Manifest.ProviderCatalogVersion)." } else { '' }
    & $w @"
<footer>
<p>Generated offline by PS-DMARC from saved evidence. $manifestLine Each figure can be traced to the normalized rows (rows.csv) and the original report files listed in manifest.json with their SHA-256 hashes.</p>
<p>DMARC stops direct spoofing of these domains. It does not stop lookalike domains or every kind of phishing. Proposed records are recommendations; a person decides, and PS-DMARC never changes DNS.</p>
</footer>
</main>
</body>
</html>
"@
    $sb.ToString()
}
