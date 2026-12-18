# Attribution signals. Each returns evidence items:
#   ProviderId  catalog provider the evidence points at ($null for context only)
#   Signal      IpRange | SpfRange | Rdap | Hosting | Ptr | ReturnPath | Dkim | DkimSelector | OrgSpf
#   Family      Network | Ptr | Envelope | Dkim | Authorization (independent signal families)
#   Strength    Strong | Medium | Weak (one level lower when the catalog entry is past review)
#   Rule        the rule that matched, for the evidence table
#   Detail      human explanation

function New-DmarcEvidence {
    <#
    .SYNOPSIS
        Builds one attribution evidence item, weakening it when the provider entry is expired.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [object] $Provider,
        [Parameter(Mandatory)] [string] $Signal,
        [Parameter(Mandatory)] [ValidateSet('Network', 'Ptr', 'Envelope', 'Dkim', 'Authorization')] [string] $Family,
        [Parameter(Mandatory)] [ValidateSet('Strong', 'Medium', 'Weak')] [string] $Strength,
        [Parameter(Mandatory)] [string] $Rule,
        [string] $Detail
    )

    $expired = [bool]($Provider -and $Provider.Expired)
    if ($expired) {
        $Strength = switch ($Strength) { 'Strong' { 'Medium' } default { 'Weak' } }
        $Detail = "$Detail Catalog entry is past its review date ($($Provider.ExpiresOn)), so this evidence is weakened."
    }
    [pscustomobject]([ordered]@{
        ProviderId = if ($Provider) { $Provider.Id } else { $null }
        Signal     = $Signal
        Family     = $Family
        Strength   = $Strength
        Rule       = $Rule
        Detail     = $Detail.Trim()
        Expired    = $expired
    })
}

function Get-DmarcIpEvidence {
    <#
    .SYNOPSIS
        Collects IP-based evidence for one source IP: catalog CIDRs, provider SPF ranges, PTR and RDAP.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $IpAddress,
        [Parameter(Mandatory)] [object] $Catalog,
        [Parameter(Mandatory)] [scriptblock] $Resolver,
        [Parameter(Mandatory)] [hashtable] $Context
    )

    if ($Context.IpEvidence.ContainsKey($IpAddress)) { return $Context.IpEvidence[$IpAddress] }
    $items = [System.Collections.Generic.List[object]]::new()

    foreach ($provider in $Catalog.Providers) {
        foreach ($cidr in $provider.Cidrs) {
            if (Test-DmarcIpInCidr -IpAddress $IpAddress -Cidr $cidr) {
                $strength = if ($provider.Shared) { 'Weak' } else { 'Strong' }
                $items.Add((New-DmarcEvidence -Provider $provider -Signal 'IpRange' -Family 'Network' -Strength $strength -Rule "ip in $cidr" -Detail "$IpAddress is in a published $($provider.Name) sending range."))
                break
            }
        }
        foreach ($include in $provider.SpfIncludes) {
            $spf = Get-DmarcSpfNetwork -Domain $include -Resolver $Resolver -Cache $Context.SpfCache
            $hit = $spf.Networks | Where-Object { Test-DmarcIpInCidr -IpAddress $IpAddress -Cidr $_ } | Select-Object -First 1
            if ($hit) {
                $items.Add((New-DmarcEvidence -Provider $provider -Signal 'SpfRange' -Family 'Network' -Strength 'Medium' -Rule "ip in include:$include ($hit)" -Detail "$IpAddress is authorized by $($provider.Name)'s SPF record. SPF authorization shows the provider can send, not that the organization uses it."))
                break
            }
        }
    }

    # Reverse DNS, forward-confirmed where possible. PTR is never authentication.
    $reverse = Get-DmarcReverseName -IpAddress $IpAddress
    foreach ($ptr in @(& $Resolver $reverse 'PTR')) {
        $hostName = "$ptr".TrimEnd('.').ToLowerInvariant()
        if (-not $hostName) { continue }
        $type = if ($IpAddress -match ':') { 'AAAA' } else { 'A' }
        $forward = @(& $Resolver $hostName $type)
        $confirmed = @($forward | Where-Object { $_ -and [System.Net.IPAddress]::Parse($_).Equals([System.Net.IPAddress]::Parse($IpAddress)) }).Count -gt 0
        foreach ($provider in $Catalog.Providers) {
            $suffix = $provider.PtrSuffixes | Where-Object { Test-DmarcDomainSuffix -Name $hostName -Suffix $_ } | Select-Object -First 1
            if (-not $suffix) { continue }
            if ($confirmed) {
                $items.Add((New-DmarcEvidence -Provider $provider -Signal 'Ptr' -Family 'Ptr' -Strength 'Medium' -Rule "PTR *.$suffix, forward-confirmed" -Detail "$IpAddress reverse-resolves to $hostName, which resolves back to it."))
            }
            else {
                $items.Add((New-DmarcEvidence -Provider $provider -Signal 'Ptr' -Family 'Ptr' -Strength 'Weak' -Rule "PTR *.$suffix, not forward-confirmed" -Detail "$IpAddress reverse-resolves to $hostName, but the name does not resolve back to it."))
            }
        }
        if (-not $Context.PtrNames.ContainsKey($IpAddress)) { $Context.PtrNames[$IpAddress] = $hostName }
    }

    # RDAP registration: context only, and weak, because hosting networks are shared.
    $rdap = Get-DmarcRdapNetwork -IpAddress $IpAddress -Mode $Context.RdapMode -Cache $Context.RdapCache
    if ($rdap -and -not $rdap.Error) {
        $joined = (@($rdap.Names) -join ' ').ToUpperInvariant()
        $matched = $false
        foreach ($provider in $Catalog.Providers) {
            $name = @($provider.RdapNames) | Where-Object { $_ -and $joined.Contains($_.ToUpperInvariant()) } | Select-Object -First 1
            if ($name) {
                $matched = $true
                $items.Add((New-DmarcEvidence -Provider $provider -Signal 'Rdap' -Family 'Network' -Strength 'Weak' -Rule "RDAP name contains '$name'" -Detail "$IpAddress is registered to $(@($rdap.Names) -join ', '). Registration alone is weak evidence."))
            }
        }
        $hosting = $script:PSDmarcHostingNetworks | Where-Object { $joined.Contains($_) } | Select-Object -First 1
        if ($hosting) {
            $items.Add((New-DmarcEvidence -Provider $null -Signal 'Hosting' -Family 'Network' -Strength 'Weak' -Rule "RDAP name contains '$hosting'" -Detail "$IpAddress is on shared cloud or hosting infrastructure ($(@($rdap.Names) -join ', ')); anyone can rent it, so it says little about who sent the mail."))
        }
        elseif (-not $matched) {
            $items.Add((New-DmarcEvidence -Provider $null -Signal 'Rdap' -Family 'Network' -Strength 'Weak' -Rule 'RDAP registration' -Detail "$IpAddress is registered to $(@($rdap.Names) -join ', ')."))
        }
    }

    $result = $items.ToArray()
    $Context.IpEvidence[$IpAddress] = $result
    $result
}

function Get-DmarcRowEvidence {
    <#
    .SYNOPSIS
        Collects per-row evidence: return-path domain, DKIM signing domains and selector delegation, and the organization's own SPF.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Row,
        [Parameter(Mandatory)] [object] $Catalog,
        [Parameter(Mandatory)] [scriptblock] $Resolver,
        [Parameter(Mandatory)] [hashtable] $Context
    )

    $items = [System.Collections.Generic.List[object]]::new()
    $raw = $Row.Row
    $envelope = if ($raw.EnvelopeFrom) { $raw.EnvelopeFrom } else { @($raw.Spf | Where-Object { -not $_.Scope -or $_.Scope -eq 'mfrom' } | ForEach-Object { $_.Domain }) | Select-Object -First 1 }

    if ($envelope) {
        foreach ($provider in $Catalog.Providers) {
            $pattern = $provider.ReturnPathPatterns | Where-Object { Test-DmarcDomainSuffix -Name $envelope -Suffix $_ } | Select-Object -First 1
            if ($pattern) {
                $items.Add((New-DmarcEvidence -Provider $provider -Signal 'ReturnPath' -Family 'Envelope' -Strength 'Medium' -Rule "envelope *.$pattern" -Detail "The envelope sender $envelope is on $($provider.Name)'s bounce domain."))
            }
        }
    }

    foreach ($signature in @($raw.Dkim)) {
        if (-not $signature.Domain) { continue }
        $passed = $signature.Result -eq 'pass'
        foreach ($provider in $Catalog.Providers) {
            $domainMatch = $provider.DkimDomains | Where-Object { Test-DmarcDomainSuffix -Name $signature.Domain -Suffix $_ } | Select-Object -First 1
            if ($domainMatch) {
                $strength = if ($passed) { 'Strong' } else { 'Weak' }
                $items.Add((New-DmarcEvidence -Provider $provider -Signal 'Dkim' -Family 'Dkim' -Strength $strength -Rule "DKIM d=*.$domainMatch ($($signature.Result))" -Detail "Signed by $($signature.Domain), a $($provider.Name) signing domain; result $($signature.Result)."))
                continue
            }
            if (-not $signature.Selector) { continue }
            $selectorMatch = $provider.DkimSelectors | Where-Object { $signature.Selector -like $_ } | Select-Object -First 1
            if (-not $selectorMatch) { continue }
            $selectorName = "$($signature.Selector)._domainkey.$($signature.Domain)"
            $cname = @(& $Resolver $selectorName 'CNAME') | Select-Object -First 1
            $delegated = $cname -and @($provider.DkimDomains | Where-Object { Test-DmarcDomainSuffix -Name $cname -Suffix $_ }).Count -gt 0
            if ($delegated -and $passed) {
                $items.Add((New-DmarcEvidence -Provider $provider -Signal 'DkimSelector' -Family 'Dkim' -Strength 'Strong' -Rule "selector $($signature.Selector) delegated to $cname" -Detail "$selectorName is a CNAME to $($provider.Name) ($cname) and the signature passed."))
            }
            elseif ($delegated) {
                $items.Add((New-DmarcEvidence -Provider $provider -Signal 'DkimSelector' -Family 'Dkim' -Strength 'Medium' -Rule "selector $($signature.Selector) delegated to $cname" -Detail "$selectorName is a CNAME to $($provider.Name), but the signature result was $($signature.Result)."))
            }
            else {
                $items.Add((New-DmarcEvidence -Provider $provider -Signal 'DkimSelector' -Family 'Dkim' -Strength 'Weak' -Rule "selector name '$($signature.Selector)'" -Detail "The selector name matches $($provider.Name)'s convention, but it is not delegated to the provider in DNS. A selector name alone is weak evidence."))
            }
        }
    }

    # The organization's own SPF lists this IP directly: an authorization hint, not attribution.
    $fromOrg = $Row.HeaderFrom
    if ($fromOrg) {
        $own = Get-DmarcSpfNetwork -Domain $fromOrg -Resolver $Resolver -Cache $Context.SpfCache
        $hit = $own.Direct | Where-Object { Test-DmarcIpInCidr -IpAddress $Row.SourceIp -Cidr $_ } | Select-Object -First 1
        if ($hit) {
            $items.Add((New-DmarcEvidence -Provider $null -Signal 'OrgSpf' -Family 'Authorization' -Strength 'Medium' -Rule "$fromOrg SPF ip:$hit" -Detail "$fromOrg's own SPF record lists $($Row.SourceIp) directly."))
        }
        foreach ($provider in $Catalog.Providers) {
            $listed = $provider.SpfIncludes | Where-Object { $own.Includes -contains $_ } | Select-Object -First 1
            if ($listed) {
                $items.Add((New-DmarcEvidence -Provider $provider -Signal 'OrgSpf' -Family 'Authorization' -Strength 'Medium' -Rule "$fromOrg SPF include:$listed" -Detail "$fromOrg's SPF record includes $($provider.Name), so the organization has authorized it at some point."))
            }
        }
    }
    $items.ToArray()
}

function Get-DmarcRowCategory {
    <#
    .SYNOPSIS
        Classifies a row as Direct, Forwarded or MailingList, so intermediaries do not inflate spoofing findings.

    .DESCRIPTION
        Uses the receiver's policy overrides first (forwarded,
        trusted_forwarder, mailing_list, local_policy with arc=pass), then
        signal patterns:
          - Forwarded: a passing, aligned DKIM signature survives, the envelope
            sender is the organization's, and SPF did not pass (the forwarder's
            IP is not in the organization's SPF).
          - MailingList: the organization's DKIM signature failed (content was
            changed) and a different domain re-signed and passed SPF.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Row
    )

    $raw = $Row.Row
    $types = @($raw.Overrides | ForEach-Object { $_.Type })
    $comments = (@($raw.Overrides | ForEach-Object { $_.Comment }) -join ' ')
    if ($types -contains 'mailing_list') { return [pscustomobject]@{ Category = 'MailingList'; Reason = 'Receiver override: mailing_list.' } }
    if ($types -contains 'forwarded' -or $types -contains 'trusted_forwarder') { return [pscustomobject]@{ Category = 'Forwarded'; Reason = "Receiver override: $(@($types | Where-Object { $_ -in 'forwarded', 'trusted_forwarder' }) -join ', ')." } }
    if ($types -contains 'local_policy' -and $comments -match '(?i)arc\s*=\s*pass') { return [pscustomobject]@{ Category = 'Forwarded'; Reason = 'Receiver applied local policy after an ARC pass.' } }

    $from = $Row.HeaderFrom
    $envelope = "$($raw.EnvelopeFrom)"
    $spfPassed = @($raw.Spf | Where-Object { $_.Result -eq 'pass' }).Count -gt 0
    if ($Row.DkimAligned -and -not $Row.SpfAligned -and -not $spfPassed -and $envelope -and (Test-DmarcDomainSuffix -Name $envelope -Suffix $from)) {
        return [pscustomobject]@{ Category = 'Forwarded'; Reason = 'Aligned DKIM survived but SPF failed for the organization''s own envelope sender: typical of forwarding.' }
    }
    $ownFailed = @($raw.Dkim | Where-Object { $_.Domain -and (Test-DmarcDomainSuffix -Name $_.Domain -Suffix $from) -and $_.Result -ne 'pass' }).Count -gt 0
    $other = @($raw.Dkim | Where-Object { $_.Domain -and -not (Test-DmarcDomainSuffix -Name $_.Domain -Suffix $from) -and $_.Result -eq 'pass' } | ForEach-Object Domain)
    if ($ownFailed -and $other.Count -gt 0 -and @($raw.Spf | Where-Object { $_.Result -eq 'pass' -and $other -contains $_.Domain }).Count -gt 0) {
        return [pscustomobject]@{ Category = 'MailingList'; Reason = "The organization's signature broke and $($other[0]) re-signed: typical of a mailing list." }
    }
    [pscustomobject]@{ Category = 'Direct'; Reason = $null }
}
