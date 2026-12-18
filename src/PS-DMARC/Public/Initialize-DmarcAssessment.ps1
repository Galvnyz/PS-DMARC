function Initialize-DmarcAssessment {
    <#
    .SYNOPSIS
        Prepares an engagement: preflight checks, proposed DNS records and a collection checklist.

    .DESCRIPTION
        Sets up the engagement folder and produces everything the organization
        needs to approve before observation starts:

          - Hygiene checks (Test-DmarcDomainHygiene) for every sending and
            parked domain, with every DNS answer saved to dns/snapshot.json.
          - Copy-ready monitoring DMARC records that keep any stronger existing
            policy and add the collection mailbox to rua.
          - The <domain>._report._dmarc.<mailbox domain> verification record for
            each domain whose Organizational Domain differs from the mailbox's.
          - Lockdown records for parked domains: p=reject, v=spf1 -all, null MX.
          - A collection checklist (mailbox, retention, Junk Email, observation
            window).

        Unless -SkipSignIn is given, it also runs the Graph sign-in guard
        (tenant, cloud, account, Mail.Read.Shared, mailbox access) and records
        the consent baseline for close-out.

        Never changes DNS. Outputs go to <OutputPath>/output.

    .PARAMETER TenantId
        The organization's tenant ID.

    .PARAMETER Domain
        Domains that send mail.

    .PARAMETER ParkedDomain
        Domains that should never send mail.

    .PARAMETER ReportAddress
        The organization-owned mailbox that receives aggregate reports.

    .PARAMETER Environment
        Graph cloud: Global (Commercial and GCC), USGov (GCC High) or USGovDoD.

    .PARAMETER Account
        Expected technician account; any other signed-in account stops the run.

    .PARAMETER ObservationDays
        Planned observation window. Defaults to 30 days.

    .PARAMETER SkipSignIn
        Only do the DNS work; do not sign in to Graph.

    .PARAMETER Resolver
        DNS resolver script block taking (Name, Type). Defaults to live DNS.

    .PARAMETER OutputPath
        Engagement folder. Use an approved, encrypted location.

    .EXAMPLE
        Initialize-DmarcAssessment -TenantId $tenant -Domain example.org -ParkedDomain example.net -ReportAddress dmarc@example.org -OutputPath D:\Engagements\example

    .OUTPUTS
        PSDmarc.AssessmentInitialization
    #>
    [CmdletBinding()]
    [OutputType('PSDmarc.AssessmentInitialization')]
    param(
        [Parameter(Mandatory)]
        [guid] $TenantId,

        [Parameter(Mandatory)]
        [ValidatePattern('^[A-Za-z0-9.-]+$')]
        [string[]] $Domain,

        [ValidatePattern('^[A-Za-z0-9.-]+$')]
        [string[]] $ParkedDomain,

        [Parameter(Mandatory)]
        [ValidatePattern('^[^@\s;,]+@[A-Za-z0-9.-]+$')]
        [string] $ReportAddress,

        [ValidateSet('Global', 'USGov', 'USGovDoD')]
        [string] $Environment = 'Global',

        [string] $Account,

        [ValidateRange(1, 365)]
        [int] $ObservationDays = 30,

        [switch] $SkipSignIn,

        [scriptblock] $Resolver = { param($Name, $Type) Resolve-DmarcDnsRecord -Name $Name -Type $Type },

        [Parameter(Mandatory)]
        [string] $OutputPath
    )

    try {
        $layout = Get-DmarcEngagementLayout -Path $OutputPath -Create

        $connection = $null
        $baseline = $null
        if (-not $SkipSignIn) {
            $connection = Connect-DmarcGraph -TenantId $TenantId -Environment $Environment -Account $Account -Mailbox $ReportAddress
            $baseline = Save-DmarcConsentBaseline -Layout $layout -Connection $connection
        }

        $recorder = New-DmarcDnsRecorder -Resolver $Resolver
        $dns = $recorder.Resolver
        $cache = @{}
        $mailboxDomain = ($ReportAddress -split '@')[1].ToLowerInvariant()
        $mailboxOrg = (Get-DmarcOrganizationalDomain -Domain $mailboxDomain -Resolver $dns -Cache $cache).OrganizationalDomain

        $sending = @($Domain | ForEach-Object { $_.Trim('.').ToLowerInvariant() } | Select-Object -Unique)
        $parked = @($ParkedDomain | Where-Object { $_ } | ForEach-Object { $_.Trim('.').ToLowerInvariant() } | Select-Object -Unique)

        $hygiene = [System.Collections.Generic.List[object]]::new()
        $proposed = [System.Collections.Generic.List[object]]::new()
        $addProposal = {
            param($Record)
            if (-not $Record) { return }
            if (-not ($proposed | Where-Object { $_.Name -eq $Record.Name -and $_.Type -eq $Record.Type -and $_.Value -eq $Record.Value })) {
                $proposed.Add($Record)
            }
        }

        foreach ($zone in $sending) {
            $result = Test-DmarcDomainHygiene -Domain $zone -ReportAddress $ReportAddress -Resolver $dns
            $hygiene.Add($result)
            & $addProposal (New-DmarcMonitoringRecord -Domain $zone -ReportAddress $ReportAddress -Existing $result.Dmarc)
        }
        foreach ($zone in $parked) {
            $result = Test-DmarcDomainHygiene -Domain $zone -Parked -ReportAddress $ReportAddress -Resolver $dns
            $hygiene.Add($result)
            foreach ($record in $result.ProposedRecords) { & $addProposal $record }
        }

        # External destination verification for the collection mailbox.
        foreach ($zone in @($sending + $parked)) {
            $zoneOrg = (Get-DmarcOrganizationalDomain -Domain $zone -Resolver $dns -Cache $cache).OrganizationalDomain
            if ($zoneOrg -eq $mailboxOrg) { continue }
            $auth = [pscustomobject]@{
                PSTypeName = 'PSDmarc.ProposedDnsRecord'
                Zone       = $mailboxDomain
                Name       = "$zone._report._dmarc.$mailboxDomain"
                Type       = 'TXT'
                Value      = 'v=DMARC1'
                Reason     = "Authorizes $mailboxDomain to receive DMARC aggregate reports for $zone. Without it, receivers do not send them."
            }
            $published = @(& $dns $auth.Name 'TXT' | Where-Object { $_ -match '^\s*v\s*=\s*DMARC1' })
            if ($published.Count -eq 0) { & $addProposal $auth }
        }

        # Hygiene proposals for sending domains (e.g. a _report._dmarc record for an existing external rua).
        foreach ($result in ($hygiene | Where-Object { -not $_.Parked })) {
            foreach ($record in $result.ProposedRecords) { & $addProposal $record }
        }

        Save-DmarcDnsSnapshot -Path $layout.DnsSnapshot -Entries $recorder.Entries.ToArray()

        $proposedArray = @($proposed | Sort-Object Zone, Name, Type)
        Write-DmarcJson -Path (Join-Path $layout.Output 'proposed-records.json') -InputObject $proposedArray
        $proposedArray | Select-Object Zone, Name, Type, Value, Reason |
            Export-Csv -LiteralPath (Join-Path $layout.Output 'proposed-records.csv') -NoTypeInformation -Encoding utf8NoBOM
        Write-DmarcJson -Path (Join-Path $layout.Output 'hygiene.json') -InputObject @($hygiene | ForEach-Object {
            [ordered]@{ Domain = $_.Domain; Parked = $_.Parked; Passed = $_.Passed; Findings = $_.Findings; DmarcRecord = if ($_.Dmarc) { $_.Dmarc.Raw } else { $null }; SpfLookups = $_.Spf.LookupCount; SpfVoidLookups = $_.Spf.VoidLookupCount }
        })

        $checklistPath = Join-Path $layout.Output 'collection-checklist.md'
        $checklist = New-DmarcCollectionChecklist -ReportAddress $ReportAddress -Domain $sending -ParkedDomain $parked -ObservationDays $ObservationDays -Proposed $proposedArray -Hygiene $hygiene.ToArray() -Baseline $baseline
        [System.IO.File]::WriteAllText($checklistPath, $checklist, [System.Text.UTF8Encoding]::new($false))

        $null = Write-DmarcManifest -Layout $layout -Command $MyInvocation.MyCommand.Name -Parameters $PSBoundParameters

        [pscustomobject]@{
            PSTypeName      = 'PSDmarc.AssessmentInitialization'
            OutputPath      = $layout.Root
            SignedIn        = [bool]$connection
            Account         = if ($connection) { $connection.Account } else { $null }
            ConsentBaseline = if ($baseline) { $baseline.Status } else { 'NotRecorded' }
            Hygiene         = $hygiene.ToArray()
            ProposedRecords = $proposedArray
            Checklist       = $checklistPath
            ObservationEnds = (Get-Date).Date.AddDays($ObservationDays)
        }
    }
    catch {
        $PSCmdlet.ThrowTerminatingError($_)
    }
}
