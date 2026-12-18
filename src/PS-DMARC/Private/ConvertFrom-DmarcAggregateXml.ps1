function ConvertFrom-DmarcAggregateXml {
    <#
    .SYNOPSIS
        Parses one aggregate report XML document. Throws on invalid input.

    .DESCRIPTION
        Internal worker for ConvertFrom-DmarcAggregateReport and the dataset
        builder. Dates are returned as UTC ISO 8601 strings so the normalized
        JSON round-trips exactly.
    #>
    [CmdletBinding()]
    [OutputType('PSDmarc.AggregateReport')]
    param(
        [Parameter(Mandatory)]
        [byte[]] $Bytes,

        [string] $Name = 'report.xml'
    )

    $doc  = Read-DmarcXmlDocument -Bytes $Bytes
    $root = $doc.DocumentElement
    if ($null -eq $root -or $root.LocalName -ne 'feedback') {
        throw "Root element is not <feedback>; this is not a DMARC aggregate report."
    }

    $format = if ($root.NamespaceURI -eq 'urn:ietf:params:xml:ns:dmarc-2.0') { 'rfc9990' } else { 'rfc7489' }

    $text = { param($Node, $Path) Get-DmarcXmlValue -Node $Node -Path $Path }
    $lower = { param($Value) if ($null -ne $Value) { $Value.ToLowerInvariant() } }

    $toDate = {
        param($Value, $Field)
        $seconds = [long]0
        if (-not [long]::TryParse($Value, [ref]$seconds) -or $seconds -lt 0 -or $seconds -gt 253402300799) {
            throw "date_range/$Field is missing or not a Unix timestamp."
        }
        [System.DateTimeOffset]::FromUnixTimeSeconds($seconds).UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
    }

    $orgName  = & $text $root 'report_metadata/org_name'
    $reportId = & $text $root 'report_metadata/report_id'
    if (-not $orgName)  { throw 'report_metadata/org_name is missing.' }
    if (-not $reportId) { throw 'report_metadata/report_id is missing.' }

    $begin = & $toDate (& $text $root 'report_metadata/date_range/begin') 'begin'
    $end   = & $toDate (& $text $root 'report_metadata/date_range/end') 'end'
    if ([string]::CompareOrdinal($end, $begin) -lt 0) {
        throw 'date_range end is before begin.'
    }

    $errors = @(Get-DmarcXmlNode -Node $root -Path 'report_metadata/error' |
        ForEach-Object { $_.InnerText.Trim() } | Where-Object { $_ })

    $policyDomain = & $lower (& $text $root 'policy_published/domain')
    if (-not $policyDomain) { throw 'policy_published/domain is missing.' }

    $policy = [pscustomobject]@{
        Domain          = $policyDomain
        P               = & $lower (& $text $root 'policy_published/p')
        Sp              = & $lower (& $text $root 'policy_published/sp')
        Np              = & $lower (& $text $root 'policy_published/np')
        Adkim           = & $lower (& $text $root 'policy_published/adkim')
        Aspf            = & $lower (& $text $root 'policy_published/aspf')
        Testing         = & $lower (& $text $root 'policy_published/testing')
        DiscoveryMethod = & $lower (& $text $root 'policy_published/discovery_method')
        Psd             = & $lower (& $text $root 'policy_published/psd')
        Pct             = & $text $root 'policy_published/pct'
        Fo              = & $text $root 'policy_published/fo'
    }

    $rows = [System.Collections.Generic.List[pscustomobject]]::new()
    $index = 0
    foreach ($record in (Get-DmarcXmlNode -Node $root -Path 'record')) {
        $index++
        $sourceIp = & $text $record 'row/source_ip'
        $parsedIp = $null
        if (-not $sourceIp -or -not [System.Net.IPAddress]::TryParse($sourceIp, [ref]$parsedIp)) {
            throw "record $index has a missing or invalid source_ip."
        }
        $countText = & $text $record 'row/count'
        $count = [long]0
        if (-not [long]::TryParse($countText, [ref]$count) -or $count -lt 0) {
            throw "record $index has a missing or invalid count."
        }

        $overrides = @(Get-DmarcXmlNode -Node $record -Path 'row/policy_evaluated/reason' | ForEach-Object {
            [pscustomobject]@{
                Type    = & $lower (& $text $_ 'type')
                Comment = & $text $_ 'comment'
            }
        })

        $dkim = @(Get-DmarcXmlNode -Node $record -Path 'auth_results/dkim' | ForEach-Object {
            [pscustomobject]@{
                Domain      = & $lower (& $text $_ 'domain')
                Selector    = & $text $_ 'selector'
                Result      = & $lower (& $text $_ 'result')
                HumanResult = & $text $_ 'human_result'
            }
        })

        $spf = @(Get-DmarcXmlNode -Node $record -Path 'auth_results/spf' | ForEach-Object {
            [pscustomobject]@{
                Domain      = & $lower (& $text $_ 'domain')
                Scope       = & $lower (& $text $_ 'scope')
                Result      = & $lower (& $text $_ 'result')
                HumanResult = & $text $_ 'human_result'
            }
        })

        $headerFrom = & $lower (& $text $record 'identifiers/header_from')

        $rows.Add([pscustomobject]@{
            PSTypeName    = 'PSDmarc.AggregateRow'
            SourceIp      = $parsedIp.ToString()
            Count         = $count
            Disposition   = & $lower (& $text $record 'row/policy_evaluated/disposition')
            DkimEvaluated = & $lower (& $text $record 'row/policy_evaluated/dkim')
            SpfEvaluated  = & $lower (& $text $record 'row/policy_evaluated/spf')
            Overrides     = $overrides
            HeaderFrom    = if ($headerFrom) { $headerFrom } else { $policyDomain }
            EnvelopeFrom  = & $lower (& $text $record 'identifiers/envelope_from')
            EnvelopeTo    = & $lower (& $text $record 'identifiers/envelope_to')
            Dkim          = $dkim
            Spf           = $spf
        })
    }

    $messageCount = [long]0
    foreach ($row in $rows) { $messageCount += $row.Count }

    [pscustomobject]@{
        PSTypeName       = 'PSDmarc.AggregateReport'
        Format           = $format
        FormatVersion    = & $text $root 'version'
        OrgName          = $orgName
        Email            = & $text $root 'report_metadata/email'
        ExtraContactInfo = & $text $root 'report_metadata/extra_contact_info'
        ReportId         = $reportId
        Begin            = $begin
        End              = $end
        Errors           = $errors
        Generator        = & $text $root 'report_metadata/generator'
        Policy           = $policy
        Rows             = $rows.ToArray()
        RowCount         = $rows.Count
        MessageCount     = $messageCount
        DocumentName     = $Name
    }
}
