function ConvertFrom-DmarcRecord {
    <#
    .SYNOPSIS
        Parses a DMARC policy record into an object, following RFC 9989.

    .DESCRIPTION
        Parses the TXT value published at _dmarc.<domain>. Recognizes the
        RFC 9989 tags (v, p, sp, np, psd, t, adkim, aspf, rua, ruf, fo).

        Tags that RFC 9989 removed (pct, rf, ri) are still parsed so an
        assessment can report them, but they are flagged as legacy: receivers
        following RFC 9989 ignore them. In particular, pct=0 is not a safe way
        to stage enforcement any more; use t=y (test mode) instead.

        The command never contacts DNS; pass the record text you captured.

    .PARAMETER Record
        The DMARC TXT record value, for example 'v=DMARC1; p=none; rua=mailto:dmarc@example.org'.

    .EXAMPLE
        ConvertFrom-DmarcRecord 'v=DMARC1; p=quarantine; t=y; rua=mailto:dmarc@example.org'

    .OUTPUTS
        PSDmarc.DmarcRecord
    #>
    [CmdletBinding()]
    [OutputType('PSDmarc.DmarcRecord')]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipeline)]
        [AllowEmptyString()]
        [string] $Record
    )

    process {
        $known  = 'v', 'p', 'sp', 'np', 'psd', 't', 'adkim', 'aspf', 'rua', 'ruf', 'fo'
        $legacy = 'pct', 'rf', 'ri'
        $policyValues = 'none', 'quarantine', 'reject'

        $tags   = [ordered]@{}
        $issues = [System.Collections.Generic.List[string]]::new()

        foreach ($part in ($Record -split ';')) {
            $part = $part.Trim()
            if (-not $part) { continue }
            $eq = $part.IndexOf('=')
            if ($eq -lt 1) {
                $issues.Add("Malformed tag '$part'.")
                continue
            }
            $name  = $part.Substring(0, $eq).Trim().ToLowerInvariant()
            $value = $part.Substring($eq + 1).Trim()
            if ($tags.Contains($name)) {
                $issues.Add("Duplicate tag '$name'; first value kept.")
                continue
            }
            $tags[$name] = $value
        }

        $version = $tags['v']
        if ($version -cne 'DMARC1') {
            $issues.Add("Record must start with v=DMARC1.")
        }
        elseif ($tags.Keys[0] -ne 'v') {
            $issues.Add("v=DMARC1 must be the first tag.")
        }

        foreach ($policyTag in 'p', 'sp', 'np') {
            if ($tags.Contains($policyTag) -and $tags[$policyTag].ToLowerInvariant() -notin $policyValues) {
                $issues.Add("Tag '$policyTag' has invalid value '$($tags[$policyTag])'.")
            }
        }
        if (-not $tags.Contains('p')) {
            $issues.Add("No p= tag. Under RFC 9989 a record with valid rua but no p is treated as p=none.")
        }

        foreach ($alignTag in 'adkim', 'aspf') {
            if ($tags.Contains($alignTag) -and $tags[$alignTag].ToLowerInvariant() -notin 'r', 's') {
                $issues.Add("Tag '$alignTag' must be 'r' or 's'.")
            }
        }
        if ($tags.Contains('t') -and $tags['t'].ToLowerInvariant() -notin 'y', 'n') {
            $issues.Add("Tag 't' must be 'y' or 'n'.")
        }
        if ($tags.Contains('psd') -and $tags['psd'].ToLowerInvariant() -notin 'y', 'n', 'u') {
            $issues.Add("Tag 'psd' must be 'y', 'n' or 'u'.")
        }

        $legacyFound = @($tags.Keys | Where-Object { $_ -in $legacy })
        foreach ($tag in $legacyFound) {
            $issues.Add("Tag '$tag' was removed by RFC 9989 and is ignored by conforming receivers.")
        }
        $unknown = @($tags.Keys | Where-Object { $_ -notin $known -and $_ -notin $legacy })
        foreach ($tag in $unknown) {
            $issues.Add("Unknown tag '$tag' is ignored.")
        }

        $splitUris = {
            param($value)
            if (-not $value) { return @() }
            @($value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        }

        $policy = if ($tags.Contains('p')) { $tags['p'].ToLowerInvariant() } else { $null }

        [pscustomobject]@{
            PSTypeName      = 'PSDmarc.DmarcRecord'
            Raw             = $Record
            Version         = $version
            Policy          = $policy
            SubdomainPolicy = if ($tags.Contains('sp')) { $tags['sp'].ToLowerInvariant() } else { $policy }
            NonexistentSubdomainPolicy = if ($tags.Contains('np')) { $tags['np'].ToLowerInvariant() }
                                         elseif ($tags.Contains('sp')) { $tags['sp'].ToLowerInvariant() }
                                         else { $policy }
            TestMode        = ($tags.Contains('t') -and $tags['t'].ToLowerInvariant() -eq 'y')
            PublicSuffixDomain = if ($tags.Contains('psd')) { $tags['psd'].ToLowerInvariant() } else { 'u' }
            DkimAlignment   = if ($tags.Contains('adkim')) { $tags['adkim'].ToLowerInvariant() } else { 'r' }
            SpfAlignment    = if ($tags.Contains('aspf'))  { $tags['aspf'].ToLowerInvariant() }  else { 'r' }
            AggregateReportUris = @(& $splitUris $tags['rua'])
            FailureReportUris   = @(& $splitUris $tags['ruf'])
            FailureOptions  = $tags['fo']
            LegacyTags      = $legacyFound
            Tags            = $tags
            IsValid         = ($version -ceq 'DMARC1' -and $tags.Keys[0] -eq 'v' -and
                               -not ($issues | Where-Object { $_ -like '*invalid value*' -or $_ -like '*must be*' -or $_ -like 'Malformed*' }))
            Issues          = $issues.ToArray()
        }
    }
}
