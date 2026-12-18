function Test-DmarcDomainHygiene {
    <#
    .SYNOPSIS
        Checks a domain's DMARC, SPF and report-delivery setup and proposes fixes.

    .DESCRIPTION
        Runs the quick-win checks from the engagement workflow:

          - DMARC record present and valid under RFC 9989; legacy pct/rf/ri flagged;
            sp/np coverage for subdomains and non-existent subdomains.
          - SPF lookup count and void lookups against the RFC 7208 limits.
          - External report destination verification: when rua points at another
            domain, the <domain>._report._dmarc.<destination> record must exist or
            reports are never delivered.
          - Parked domains (-Parked): p=reject, "v=spf1 -all" and a null MX.

        Read-only. It reads DNS through -Resolver and never changes DNS; any
        fix is returned as a proposed record for the organization to approve.

    .PARAMETER Domain
        One or more domains to check.

    .PARAMETER Parked
        Treat the domains as parked or non-sending and check the lockdown records.

    .PARAMETER ReportAddress
        The collection mailbox address, used when proposing records.

    .PARAMETER Resolver
        Script block taking (Name, Type) with Type 'TXT' or 'MX' and returning
        record strings. Defaults to live DNS. Pass a snapshot-backed resolver to
        re-run checks offline.

    .PARAMETER DnsSnapshotPath
        Answer every DNS query from a recorded snapshot (dns/snapshot.json in
        an engagement folder) instead of live DNS. Fully offline; names not in
        the snapshot are treated as having no record.

    .EXAMPLE
        Test-DmarcDomainHygiene -Domain example.org

    .EXAMPLE
        Test-DmarcDomainHygiene -Domain example.net -Parked -ReportAddress dmarc@example.org

    .EXAMPLE
        Test-DmarcDomainHygiene -Domain example.org -DnsSnapshotPath D:\Engagements\example\dns\snapshot.json

    .OUTPUTS
        PSDmarc.DomainHygieneResult
    #>
    [CmdletBinding()]
    [OutputType('PSDmarc.DomainHygieneResult')]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidatePattern('^[A-Za-z0-9.-]+$')]
        [string[]] $Domain,

        [switch] $Parked,

        [ValidatePattern('^[^@\s;,]+@[A-Za-z0-9.-]+$')]
        [string] $ReportAddress,

        [scriptblock] $Resolver = { param($Name, $Type) Resolve-DmarcDnsRecord -Name $Name -Type $Type },

        [string] $DnsSnapshotPath
    )

    begin {
        if ($DnsSnapshotPath) {
            $Resolver = (New-DmarcSnapshotResolver -Path $DnsSnapshotPath).Resolver
        }
    }

    process {
        foreach ($name in $Domain) {
            $zone     = $name.Trim('.').ToLowerInvariant()
            $findings = [System.Collections.Generic.List[pscustomobject]]::new()
            $proposed = [System.Collections.Generic.List[pscustomobject]]::new()

            $addFinding = {
                param($Check, $Severity, $Message)
                $findings.Add([pscustomobject]@{ Check = $Check; Severity = $Severity; Message = $Message })
            }

            # --- DMARC -------------------------------------------------------
            $dmarcTxt = @(& $Resolver "_dmarc.$zone" 'TXT' | Where-Object { $_ -match '^\s*v\s*=\s*DMARC1' })
            $dmarc = $null
            if ($dmarcTxt.Count -eq 0) {
                & $addFinding 'DMARC' 'High' "No DMARC record at _dmarc.$zone."
            }
            elseif ($dmarcTxt.Count -gt 1) {
                & $addFinding 'DMARC' 'High' "Multiple DMARC records at _dmarc.$zone; receivers ignore all of them."
            }
            else {
                $dmarc = ConvertFrom-DmarcRecord -Record $dmarcTxt[0]
                foreach ($issue in $dmarc.Issues) {
                    & $addFinding 'DMARC' 'Medium' $issue
                }
                if ($dmarc.TestMode) {
                    & $addFinding 'DMARC' 'Info' 't=y is set: receivers apply one policy level lower while testing.'
                }
                if ($dmarc.Policy -in 'quarantine', 'reject' -and $dmarc.NonexistentSubdomainPolicy -eq 'none') {
                    & $addFinding 'DMARC' 'Medium' 'Non-existent subdomains are not protected (np/sp resolve to none).'
                }
                if ($dmarc.AggregateReportUris.Count -eq 0) {
                    & $addFinding 'Reporting' 'High' 'No rua tag: no aggregate reports will be sent.'
                }

                # --- External report destination verification ----------------
                foreach ($uri in $dmarc.AggregateReportUris) {
                    if ($uri -notmatch '^mailto:[^@]+@([^!,;\s]+)') { continue }
                    $destination = $Matches[1].ToLowerInvariant()
                    $authRecord = New-DmarcReportAuthorizationRecord -MonitoredDomain $zone -ReportDomain $destination
                    if (-not $authRecord) { continue }
                    $published = @(& $Resolver $authRecord.Name 'TXT' | Where-Object { $_ -match '^\s*v\s*=\s*DMARC1' })
                    if ($published.Count -eq 0) {
                        & $addFinding 'Reporting' 'High' "Reports go to $destination, which does not publish $($authRecord.Name). Receivers will not deliver them."
                        $proposed.Add($authRecord)
                    }
                }
            }

            # --- SPF ---------------------------------------------------------
            $spf = Measure-SpfLookup -Domain $zone -Resolver $Resolver
            if ($spf.ExceedsLimit) {
                & $addFinding 'SPF' 'High' ("SPF needs {0} DNS lookups (limit {1}) and {2} void lookups (limit {3}); receivers return permerror." -f
                    $spf.LookupCount, $spf.LookupLimit, $spf.VoidLookupCount, $spf.VoidLookupLimit)
            }
            foreach ($issue in $spf.Issues) {
                & $addFinding 'SPF' $(if ($issue -like 'No SPF record*') { 'Medium' } else { 'Low' }) $issue
            }

            # --- Parked domain lockdown -------------------------------------
            if ($Parked) {
                $lockdownParams = @{ Domain = $zone }
                if ($ReportAddress) { $lockdownParams.ReportAddress = $ReportAddress }
                $lockdown = @(New-DmarcParkedDomainRecord @lockdownParams)
                $spfRoot  = @(& $Resolver $zone 'TXT' | Where-Object { $_ -match '^v=spf1(\s|$)' })
                $mx       = @(& $Resolver $zone 'MX')

                if (-not $dmarc -or $dmarc.Policy -ne 'reject' -or $dmarc.TestMode) {
                    & $addFinding 'Parked' 'High' 'Parked domain is not at p=reject.'
                    $proposed.Add($lockdown[0])
                }
                if ($spfRoot.Count -ne 1 -or $spfRoot[0].Trim() -ne 'v=spf1 -all') {
                    & $addFinding 'Parked' 'High' 'Parked domain does not publish "v=spf1 -all".'
                    $proposed.Add($lockdown[1])
                }
                if ($mx.Count -ne 1 -or $mx[0] -notmatch '^0\s+\.?$') {
                    & $addFinding 'Parked' 'Medium' 'Parked domain does not publish a null MX (0 .).'
                    $proposed.Add($lockdown[2])
                }
            }

            [pscustomobject]@{
                PSTypeName      = 'PSDmarc.DomainHygieneResult'
                Domain          = $zone
                Parked          = [bool]$Parked
                Dmarc           = $dmarc
                Spf             = $spf
                Findings        = $findings.ToArray()
                ProposedRecords = $proposed.ToArray()
                Passed          = -not ($findings | Where-Object { $_.Severity -in 'High', 'Medium' })
            }
        }
    }
}
