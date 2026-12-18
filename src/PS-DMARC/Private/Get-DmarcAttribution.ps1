function Get-DmarcAttribution {
    <#
    .SYNOPSIS
        Groups analyzed rows into sending streams and attributes each one deterministically.

    .DESCRIPTION
        For every row: classify it (direct, forwarded, mailing list), collect
        IP and row evidence, and pick a provider with Get-DmarcConfidence.
        Rows are then grouped into streams:

          provider:<id>          attributed to a catalog provider (medium or high)
          possible:<id>          only weak evidence for a provider (low)
          intermediary:<kind>    forwarded and mailing-list traffic, kept apart
          unknown:<key>          not attributed; keyed by signing domain,
                                 envelope domain or network prefix

        Each stream records every matched rule and conflict, its
        authorization label (from analyst overrides, else automatic:
        suspected-legitimate only with provider evidence plus an authorization
        hint, otherwise unknown), alignment, daily volumes and a recommended
        action. Attribution and authorization are tracked independently.

        Deterministic: the same rows, catalog, overrides and DNS/RDAP
        snapshot give the same streams.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Analysis,
        [Parameter(Mandatory)] [object] $Catalog,
        [Parameter(Mandatory)] [scriptblock] $Resolver,
        [object] $Overrides = [pscustomobject]@{ Decisions = @(); Readiness = @() },
        [ValidateSet('Off', 'Cached', 'Live')] [string] $RdapMode = 'Off',
        [hashtable] $RdapCache = @{},
        [datetime] $AsOf = [datetime]::UtcNow
    )

    $context = @{
        IpEvidence = @{}
        SpfCache   = @{}
        PtrNames   = @{}
        RdapMode   = $RdapMode
        RdapCache  = $RdapCache
        OrgCache   = @{}
    }
    $providers = @{}
    foreach ($p in $Catalog.Providers) { $providers[$p.Id] = $p }

    $assigned = [System.Collections.Generic.List[object]]::new()
    foreach ($row in $Analysis.Rows) {
        $category = Get-DmarcRowCategory -Row $row
        $evidence = @(Get-DmarcIpEvidence -IpAddress $row.SourceIp -Catalog $Catalog -Resolver $Resolver -Context $context) +
                    @(Get-DmarcRowEvidence -Row $row -Catalog $Catalog -Resolver $Resolver -Context $context)
        $confidence = Get-DmarcConfidence -Evidence $evidence

        $orgOf = {
            param($Name)
            if (-not $Name) { return $null }
            (Get-DmarcOrganizationalDomain -Domain $Name -Resolver $Resolver -Cache $context.OrgCache).OrganizationalDomain
        }

        if ($category.Category -ne 'Direct') {
            $via = & $orgOf "$($row.Row.EnvelopeFrom)"
            if (-not $via) { $via = $row.Reporter }
            $key = "intermediary:$($category.Category.ToLowerInvariant()):$via"
            $name = if ($category.Category -eq 'Forwarded') { "Forwarded mail ($via)" } else { "Mailing list ($via)" }
        }
        elseif ($confidence.ProviderId) {
            $key = "provider:$($confidence.ProviderId)"
            $name = $providers[$confidence.ProviderId].Name
            if ($confidence.Level -eq 'low') {
                $key = "possible:$($confidence.ProviderId)"
                $name = "Possibly $name (weak evidence only)"
            }
        }
        else {
            $signer = @($row.Row.Dkim | Where-Object { $_.Result -eq 'pass' -and $_.Domain } | ForEach-Object Domain) | Select-Object -First 1
            $basis = if ($signer) { & $orgOf $signer }
                     elseif ($row.Row.EnvelopeFrom -and $row.Row.EnvelopeFrom -ne $row.HeaderFrom) { & $orgOf $row.Row.EnvelopeFrom }
                     else { $null }
            if (-not $basis) {
                $ip = [System.Net.IPAddress]::Parse($row.SourceIp)
                $basis = if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                    ($row.SourceIp -replace '\.\d+$', '.0') + '/24'
                }
                else {
                    $bytes = $ip.GetAddressBytes(); for ($i = 6; $i -lt 16; $i++) { $bytes[$i] = 0 }
                    "$([System.Net.IPAddress]::new($bytes))/48"
                }
            }
            $key = "unknown:$basis"
            $name = "Unidentified source ($basis)"
        }
        $assigned.Add([pscustomobject]@{ Row = $row; Key = $key; Name = $name; Category = $category; Evidence = $evidence; Confidence = $confidence })
    }

    $parseDay = { param($Text) $Text.Substring(0, 10) }
    $streams = foreach ($group in ($assigned | Group-Object Key | Sort-Object Name)) {
        $items = @($group.Group)
        $first = $items[0]
        $streamId = 'S-' + (Get-DmarcSha256 -Bytes ([System.Text.Encoding]::UTF8.GetBytes($group.Name))).Substring(0, 8)
        $rows = @($items | ForEach-Object Row)
        $messages = [long]0; $pass = [long]0; $dkimOk = [long]0; $spfOk = [long]0
        foreach ($r in $rows) {
            $messages += $r.Count
            if ($r.Dmarc -eq 'pass') { $pass += $r.Count }
            if ($r.DkimAligned) { $dkimOk += $r.Count }
            if ($r.SpfAligned) { $spfOk += $r.Count }
        }
        $pct = { param($Part) if ($messages -gt 0) { [math]::Round(100.0 * $Part / $messages, 1) } else { 0 } }

        $allEvidence = @($items | ForEach-Object Evidence | Where-Object { $_ })
        $providerId = if ($first.Key -match '^(provider|possible):(.+)$') { $Matches[2] } else { $null }
        $streamConfidence = if ($providerId) {
            Get-DmarcConfidence -Evidence @($allEvidence | Where-Object { $_.ProviderId -eq $providerId -or -not $_.ProviderId })
        }
        else {
            Get-DmarcConfidence -Evidence $allEvidence
        }
        $level = if ($providerId) { $streamConfidence.Level } elseif ($first.Category.Category -ne 'Direct') { 'n/a' } else { 'unknown' }
        if ($providerId -and $streamConfidence.ProviderId -ne $providerId) { $level = 'unknown' }

        $shown = @($allEvidence | Where-Object { -not $providerId -or -not $_.ProviderId -or $_.ProviderId -eq $providerId } |
            Sort-Object Family, Signal, Rule -Unique)
        $conflicts = @($items | ForEach-Object { $_.Confidence.Conflicts } | Where-Object { $_ } | Select-Object -Unique)

        $daily = [ordered]@{}
        foreach ($r in ($rows | Sort-Object Begin)) {
            $day = & $parseDay $r.Begin
            $daily[$day] = [long]$daily[$day] + $r.Count
        }

        $stream = [pscustomobject]([ordered]@{
            StreamId          = $streamId
            Key               = $group.Name
            Name              = $first.Name
            Category          = $first.Category.Category
            CategoryReason    = $first.Category.Reason
            ProviderId        = $providerId
            Confidence        = $level
            Authorization     = $null
            AuthorizationSource = $null
            Decision          = $null
            DecisionHistory   = @()
            Messages          = $messages
            DmarcPass         = $pass
            PassPercent       = & $pct $pass
            DkimAlignedPercent = & $pct $dkimOk
            SpfAlignedPercent = & $pct $spfOk
            SourceIps         = @($rows | ForEach-Object SourceIp | Sort-Object -Unique)
            PtrNames          = @($rows | ForEach-Object { $context.PtrNames[$_.SourceIp] } | Where-Object { $_ } | Sort-Object -Unique)
            HeaderFromDomains = @($rows | ForEach-Object HeaderFrom | Sort-Object -Unique)
            EnvelopeDomains   = @($rows | ForEach-Object { $_.Row.EnvelopeFrom } | Where-Object { $_ } | Sort-Object -Unique)
            DkimDomains       = @($rows | ForEach-Object { $_.Row.Dkim } | Where-Object { $_.Domain } | ForEach-Object { "$($_.Domain) ($($_.Selector))" } | Sort-Object -Unique)
            Reporters         = @($rows | ForEach-Object Reporter | Sort-Object -Unique)
            FirstSeen         = @($rows | ForEach-Object Begin | Sort-Object)[0]
            LastSeen          = @($rows | ForEach-Object End | Sort-Object)[-1]
            Daily             = [pscustomobject]$daily
            Evidence          = $shown
            Conflicts         = $conflicts
            RowIds            = @($rows | ForEach-Object RowId)
            Action            = $null
            Note              = $null
        })

        # Authorization: analyst decisions first, then a conservative automatic label.
        $decision = Resolve-DmarcStreamDecision -Stream $stream -Overrides $Overrides -AsOf $AsOf
        $hint = @($allEvidence | Where-Object { $_.Family -eq 'Authorization' -and (-not $_.ProviderId -or $_.ProviderId -eq $providerId) })
        if ($decision.Label) {
            $stream.Authorization = $decision.Label
            $stream.AuthorizationSource = "analyst ($($decision.Current.author), $($decision.Current.timestamp.Substring(0, 10)))"
            $stream.Decision = $decision.Current
        }
        elseif ($stream.Category -ne 'Direct') {
            $stream.Authorization = 'n/a (intermediary)'
            $stream.AuthorizationSource = 'automatic'
        }
        elseif ($providerId -and $level -in 'high', 'medium' -and ($hint.Count -gt 0 -or $stream.DkimAlignedPercent -gt 0)) {
            $stream.Authorization = 'suspected-legitimate'
            $stream.AuthorizationSource = 'automatic (pending review)'
        }
        elseif (@($hint | Where-Object Signal -EQ 'OrgSpf').Count -gt 0 -and $stream.PassPercent -gt 0) {
            $stream.Authorization = 'suspected-legitimate'
            $stream.AuthorizationSource = 'automatic (pending review)'
        }
        else {
            $stream.Authorization = 'unknown'
            $stream.AuthorizationSource = 'automatic'
        }
        $stream.DecisionHistory = @($decision.History)

        $advice = Get-DmarcStreamAction -Stream $stream -Provider $(if ($providerId) { $providers[$providerId] } else { $null })
        $stream.Action = $advice.Action
        $stream.Note = $advice.Note
        $stream
    }

    [pscustomobject]@{
        Streams    = @($streams | Sort-Object -Property @{ Expression = 'Messages'; Descending = $true }, StreamId)
        PtrNames   = $context.PtrNames
        RdapCache  = $context.RdapCache
        Catalog    = [pscustomobject]@{ Version = $Catalog.CatalogVersion; Expired = $Catalog.Expired }
    }
}

function Get-DmarcStreamAction {
    <#
    .SYNOPSIS
        Recommends the next action for a stream from its category, authorization, attribution and alignment.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Stream,
        [object] $Provider
    )

    $threshold = $script:PSDmarcConfig.AlignedPassThreshold
    $who = if ($Provider) { $Provider.Name } else { 'this sender' }
    $domains = $Stream.HeaderFromDomains -join ', '

    if ($Stream.Category -ne 'Direct') {
        return [pscustomobject]@{
            Action = 'No action: forwarded or mailing-list mail. Not counted as spoofing.'
            Note   = "$($Stream.CategoryReason) Enforcement can affect forwarded mail that loses its DKIM signature; receivers that honour ARC reduce this."
        }
    }
    switch ($Stream.Authorization) {
        'confirmed-unauthorized' {
            return [pscustomobject]@{ Action = 'Unauthorized: enforcement (quarantine, then reject) will block it. Investigate if the volume is significant.'; Note = $null }
        }
        { $_ -in 'confirmed-legitimate', 'suspected-legitimate' } {
            $confirm = if ($_ -eq 'suspected-legitimate') { ' Confirm with the organization that this service is in use and who owns it.' } else { '' }
            if ($Stream.PassPercent -ge $threshold) {
                return [pscustomobject]@{ Action = "Continue monitoring.$confirm"; Note = "Aligned and passing for $($Stream.PassPercent)% of messages." }
            }
            $fix = if ($Stream.DkimAlignedPercent -lt $threshold) {
                "Fix alignment: set up DKIM signing with a $domains signing domain in $who (custom domain authentication)"
            }
            else { "Fix alignment for $who" }
            if ($Stream.SpfAlignedPercent -lt $threshold -and $Provider -and @($Provider.ReturnPathPatterns).Count -gt 0) {
                $fix += ', or a custom return-path (MAIL FROM) domain for SPF alignment'
            }
            return [pscustomobject]@{ Action = "$fix.$confirm"; Note = "Only $($Stream.PassPercent)% of messages pass DMARC; enforcement would quarantine or reject the rest." }
        }
        default {
            $level = $Stream.Confidence
            $action = if ($level -in 'high', 'medium') {
                "Ask the organization whether it uses $who for $domains; record the decision."
            }
            else {
                'Investigate ownership and purpose; record a decision once known.'
            }
            return [pscustomobject]@{ Action = $action; Note = $null }
        }
    }
}
