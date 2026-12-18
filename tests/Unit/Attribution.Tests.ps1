BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'TestHelpers.ps1')
    Import-Module $script:ModuleManifest -Force

    $script:Catalog = Get-FixturePath 'attribution/test-catalog.json'
    $script:Zone = @{
        '_dmarc.example.org|TXT'            = @('v=DMARC1; p=none; adkim=r; rua=mailto:dmarc@example.org')
        'example.org|TXT'                   = @('v=spf1 ip4:192.0.2.5 include:spf.example.net -all')
        'spf.example.net|TXT'               = @('v=spf1 ip4:198.51.100.0/24 -all')
        'esp1._domainkey.example.org|CNAME' = @('esp1.example-org.dkim.example.net')
        '20.113.0.203.in-addr.arpa|PTR'     = @('o20.out.example.com')
        '10.100.51.198.in-addr.arpa|PTR'    = @('o10.mta.example.net')
        'o10.mta.example.net|A'             = @('198.51.100.10')
    }

    function script:New-AttributionEngagement {
        param([string] $Name)
        $path = Join-Path $TestDrive $Name
        $null = Get-DmarcAssessmentData -Path (Get-FixturePath 'attribution/rfc9990-attribution.xml') -OutputPath $path
        $path
    }

    function script:Invoke-AttributionReport {
        param([string] $Engagement, [switch] $Offline, [string] $OutputPath)
        $params = @{ InputPath = $Engagement; CatalogPath = $script:Catalog; WarningAction = 'SilentlyContinue' }
        if ($Offline) { $params.Offline = $true } else { $params.Resolver = New-FakeResolver $script:Zone }
        if ($OutputPath) { $params.OutputPath = $OutputPath }
        $result = New-DmarcAssessmentReport @params
        $out = if ($OutputPath) { $OutputPath } else { Join-Path $Engagement 'output' }
        $streams = Get-Content (Join-Path $out 'streams.json') -Raw | ConvertFrom-Json -DateKind String
        [pscustomobject]@{ Result = $result; Streams = $streams; Output = $out }
    }
}

Describe 'Network helpers' {
    It 'matches <Ip> in <Cidr>: <Expected>' -ForEach @(
        @{ Ip = '198.51.100.10'; Cidr = '198.51.100.0/24'; Expected = $true }
        @{ Ip = '198.51.101.10'; Cidr = '198.51.100.0/24'; Expected = $false }
        @{ Ip = '2001:db8:10::5'; Cidr = '2001:db8::/32'; Expected = $true }
        @{ Ip = '2001:db9::5'; Cidr = '2001:db8::/32'; Expected = $false }
        @{ Ip = '192.0.2.5'; Cidr = '192.0.2.5/24'; Expected = $true }
        @{ Ip = '192.0.2.5'; Cidr = '2001:db8::/32'; Expected = $false }
    ) {
        InModuleScope PS-DMARC -Parameters $_ { Test-DmarcIpInCidr -IpAddress $Ip -Cidr $Cidr } | Should -Be $Expected
    }

    It 'matches domain suffixes on label boundaries only' {
        InModuleScope PS-DMARC {
            Test-DmarcDomainSuffix -Name 'a.mta.example.net' -Suffix 'mta.example.net' | Should -BeTrue
            Test-DmarcDomainSuffix -Name 'mta.example.net' -Suffix 'mta.example.net' | Should -BeTrue
            Test-DmarcDomainSuffix -Name 'evilmta.example.net' -Suffix 'mta.example.net' | Should -BeFalse
        }
    }

    It 'builds reverse names for IPv4 and IPv6' {
        InModuleScope PS-DMARC {
            Get-DmarcReverseName -IpAddress '192.0.2.5' | Should -Be '5.2.0.192.in-addr.arpa'
            Get-DmarcReverseName -IpAddress '2001:db8::1' | Should -BeLike '1.0.0.0.*.8.b.d.0.1.0.0.2.ip6.arpa'
        }
    }

    It 'collects SPF networks through include and redirect, ignoring -all terms' {
        InModuleScope PS-DMARC {
            $zone = @{
                'example.org|TXT'  = @('v=spf1 ip4:192.0.2.0/25 -ip4:192.0.2.200 include:a.example.net redirect=b.example.net')
                'a.example.net|TXT' = @('v=spf1 ip6:2001:db8:1::/48 ~all')
                'b.example.net|TXT' = @('v=spf1 ip4:203.0.113.0/24 -all')
            }
            $resolver = { param($Name, $Type) $zone["$Name|$Type"] }.GetNewClosure()
            $spf = Get-DmarcSpfNetwork -Domain 'example.org' -Resolver $resolver -Cache @{}
            $spf.Networks | Should -Contain '192.0.2.0/25'
            $spf.Networks | Should -Contain '2001:db8:1::/48'
            $spf.Networks | Should -Contain '203.0.113.0/24'
            $spf.Networks | Should -Not -Contain '192.0.2.200'
            $spf.Direct | Should -Contain '192.0.2.0/25'
            $spf.Includes | Should -Contain 'a.example.net'
        }
    }
}

Describe 'Get-DmarcConfidence' {
    BeforeAll {
        function script:E { param($P, $F, $S) [pscustomobject]@{ ProviderId = $P; Family = $F; Strength = $S } }
    }

    It 'is unknown with no evidence' {
        InModuleScope PS-DMARC { (Get-DmarcConfidence -Evidence @()).Level } | Should -Be 'unknown'
    }

    It 'is <Level> for <Case>' -ForEach @(
        @{ Case = 'two families with a strong item'; Level = 'high'; Items = @(@('a', 'Network', 'Strong'), @('a', 'Envelope', 'Medium')) }
        @{ Case = 'three weak families'; Level = 'high'; Items = @(@('a', 'Network', 'Weak'), @('a', 'Ptr', 'Weak'), @('a', 'Dkim', 'Weak')) }
        @{ Case = 'one strong item'; Level = 'medium'; Items = @(, @('a', 'Network', 'Strong')) }
        @{ Case = 'two medium families'; Level = 'medium'; Items = @(@('a', 'Network', 'Medium'), @('a', 'Ptr', 'Medium')) }
        @{ Case = 'medium items from one family'; Level = 'low'; Items = @(@('a', 'Network', 'Medium'), @('a', 'Network', 'Medium')) }
        @{ Case = 'one weak item'; Level = 'low'; Items = @(, @('a', 'Dkim', 'Weak')) }
    ) {
        $evidence = @($Items | ForEach-Object { E $_[0] $_[1] $_[2] })
        $r = InModuleScope PS-DMARC -Parameters @{ Evidence = $evidence } { param($Evidence) Get-DmarcConfidence -Evidence $Evidence }
        $r.Level | Should -Be $Level
        $r.ProviderId | Should -Be 'a'
    }

    It 'ignores authorization hints when attributing' {
        $evidence = @((E 'a' 'Authorization' 'Medium'))
        (InModuleScope PS-DMARC -Parameters @{ Evidence = $evidence } { param($Evidence) Get-DmarcConfidence -Evidence $Evidence }).Level | Should -Be 'unknown'
    }

    It 'returns unknown with both candidates when two providers reach medium' {
        $evidence = @((E 'a' 'Network' 'Strong'), (E 'b' 'Dkim' 'Strong'))
        $r = InModuleScope PS-DMARC -Parameters @{ Evidence = $evidence } { param($Evidence) Get-DmarcConfidence -Evidence $Evidence }
        $r.Level | Should -Be 'unknown'
        $r.ProviderId | Should -BeNullOrEmpty
        $r.Conflicts.Count | Should -Be 1
        $r.Candidates.Count | Should -Be 2
    }

    It 'returns unknown when two providers tie on weak evidence' {
        $evidence = @((E 'a' 'Dkim' 'Weak'), (E 'b' 'Network' 'Weak'))
        $r = InModuleScope PS-DMARC -Parameters @{ Evidence = $evidence } { param($Evidence) Get-DmarcConfidence -Evidence $Evidence }
        $r.Level | Should -Be 'unknown'
        $r.Conflicts.Count | Should -Be 1
    }

    It 'keeps the stronger provider when the rival is only low' {
        $evidence = @((E 'a' 'Network' 'Strong'), (E 'a' 'Envelope' 'Medium'), (E 'b' 'Ptr' 'Weak'))
        $r = InModuleScope PS-DMARC -Parameters @{ Evidence = $evidence } { param($Evidence) Get-DmarcConfidence -Evidence $Evidence }
        $r.ProviderId | Should -Be 'a'
        $r.Level | Should -Be 'high'
    }
}

Describe 'Evidence strength rules' {
    It 'weakens evidence from an expired catalog entry' {
        InModuleScope PS-DMARC {
            $provider = [pscustomobject]@{ Id = 'a'; Expired = $true; ExpiresOn = '2020-01-01' }
            $e = New-DmarcEvidence -Provider $provider -Signal 'IpRange' -Family 'Network' -Strength 'Strong' -Rule 'r' -Detail 'd'
            $e.Strength | Should -Be 'Medium'
            $e.Expired | Should -BeTrue
            $e.Detail | Should -Match 'past its review date'
        }
    }

    It 'treats a shared-infrastructure range as weak' {
        InModuleScope PS-DMARC {
            $catalog = [pscustomobject]@{ Providers = @([pscustomobject]@{
                        Id = 'cloud'; Name = 'Cloud'; Shared = $true; Expired = $false; Cidrs = @('198.51.100.0/24')
                        SpfIncludes = @(); PtrSuffixes = @(); RdapNames = @()
                    }) }
            $context = @{ IpEvidence = @{}; SpfCache = @{}; PtrNames = @{}; RdapMode = 'Off'; RdapCache = @{} }
            $items = Get-DmarcIpEvidence -IpAddress '198.51.100.7' -Catalog $catalog -Resolver { param($Name, $Type) $null = $Name, $Type } -Context $context
            $items[0].Strength | Should -Be 'Weak'
        }
    }

    It 'loads a local catalog that adds to the shipped one' {
        InModuleScope PS-DMARC -Parameters @{ Extra = $script:Catalog } {
            param($Extra)
            $catalog = Get-DmarcProviderCatalog -ExtraPath $Extra
            $catalog.Providers.Id | Should -Contain 'test-esp'
            $catalog.Providers.Id | Should -Contain 'microsoft-365'
        }
    }

    It 'marks an entry past its review interval as expired' {
        InModuleScope PS-DMARC -Parameters @{ Extra = $script:Catalog } {
            param($Extra)
            $catalog = Get-DmarcProviderCatalog -ExtraPath $Extra -AsOf ([datetime]'2030-01-01')
            ($catalog.Providers | Where-Object Id -EQ 'test-esp').Expired | Should -BeTrue
        }
    }
}

Describe 'Sender attribution' {
    BeforeAll {
        $script:Engagement = New-AttributionEngagement 'attr'
        $script:Run = Invoke-AttributionReport -Engagement $script:Engagement
        $script:ByIp = { param($Ip) $script:Run.Streams | Where-Object { $_.SourceIps -contains $Ip } }
    }

    It 'attributes a provider with high confidence from range, delegated selector and return path' {
        $s = & $script:ByIp '198.51.100.10'
        $s.ProviderId | Should -Be 'test-esp'
        $s.Confidence | Should -Be 'high'
        $s.Evidence.Signal | Should -Contain 'IpRange'
        $s.Evidence.Signal | Should -Contain 'DkimSelector'
        $s.Evidence.Signal | Should -Contain 'ReturnPath'
        ($s.Evidence | Where-Object Signal -EQ 'Ptr').Strength | Should -Be 'Medium'
    }

    It 'shows weak-only evidence as a possible match, not an attribution' {
        $s = & $script:ByIp '203.0.113.20'
        $s.Confidence | Should -Be 'low'
        $s.Name | Should -Match '^Possibly Other ESP'
        $s.Authorization | Should -Be 'unknown'
        ($s.Evidence | Where-Object Signal -EQ 'Ptr').Strength | Should -Be 'Weak'
    }

    It 'does not force a match when evidence conflicts' {
        $s = & $script:ByIp '198.51.100.30'
        $s.Confidence | Should -Be 'unknown'
        $s.ProviderId | Should -BeNullOrEmpty
        @($s.Conflicts).Count | Should -BeGreaterThan 0
    }

    It 'separates forwarded mail and mailing lists from direct sending' {
        (& $script:ByIp '192.0.2.50').Category | Should -Be 'Forwarded'
        (& $script:ByIp '192.0.2.60').Category | Should -Be 'MailingList'
    }

    It 'treats the organization''s own SPF as an authorization hint only' {
        $s = & $script:ByIp '192.0.2.5'
        $s.Confidence | Should -Be 'unknown'
        $s.Authorization | Should -Be 'suspected-legitimate'
        $s.Evidence.Signal | Should -Contain 'OrgSpf'
    }

    It 'leaves an unexplained source unknown' {
        $s = & $script:ByIp '192.0.2.99'
        $s.Authorization | Should -Be 'unknown'
        $s.Action | Should -Not -BeNullOrEmpty
    }

    It 'writes streams to CSV and links rows to streams' {
        Join-Path $script:Run.Output 'streams.csv' | Should -Exist
        $rows = Import-Csv (Join-Path $script:Run.Output 'rows.csv')
        @($rows | Where-Object { -not $_.StreamId }).Count | Should -Be 0
    }

    It 'shows streams, evidence and conflicts in the HTML report' {
        $html = Get-Content $script:Run.Result.ReportPath -Raw
        $html | Should -Match 'Test ESP'
        $html | Should -Match 'Evidence points to both'
        $html | Should -Match 'Unknown senders and trends'
    }
}

Describe 'Analyst decisions' {
    BeforeAll {
        $script:Engagement = New-AttributionEngagement 'decisions'
    }

    It 'needs -Organization to create the override file' {
        { Add-DmarcSenderDecision -Path $script:Engagement -Domain example.org -ProviderId test-esp -Label confirmed-legitimate -Rationale 'x' } |
            Should -Throw -ErrorId 'PSDmarc.OrganizationRequired*'
    }

    It 'needs a label for an approval' {
        { Add-DmarcSenderDecision -Path $script:Engagement -Organization 'Example' -Domain example.org -ProviderId test-esp -Rationale 'x' } |
            Should -Throw -ErrorId 'PSDmarc.LabelRequired*'
    }

    It 'does not write with -WhatIf' {
        Add-DmarcSenderDecision -Path $script:Engagement -Organization 'Example' -Domain example.org -ProviderId test-esp -Label confirmed-legitimate -Rationale 'x' -WhatIf
        Join-Path $script:Engagement 'overrides.json' | Should -Not -Exist
    }

    It 'applies the latest decision and keeps the history' {
        $d1 = Add-DmarcSenderDecision -Path $script:Engagement -Organization 'Example' -Domain example.org -ProviderId test-esp -Label confirmed-legitimate -Owner 'Marketing' -Purpose 'Newsletter' -Rationale 'Confirmed with marketing' -Author 'analyst'
        $d1.id | Should -Match '^D-'
        $run = Invoke-AttributionReport -Engagement $script:Engagement
        $s = $run.Streams | Where-Object ProviderId -EQ 'test-esp'
        $s.Authorization | Should -Be 'confirmed-legitimate'
        $s.AuthorizationSource | Should -BeLike 'analyst*'

        Start-Sleep -Milliseconds 1100
        $null = Add-DmarcSenderDecision -Path $script:Engagement -Domain example.org -ProviderId test-esp -Action revoke -Rationale 'Contract ended' -Author 'analyst'
        $run = Invoke-AttributionReport -Engagement $script:Engagement
        $s = $run.Streams | Where-Object ProviderId -EQ 'test-esp'
        $s.Authorization | Should -Be 'unknown'
        @($s.DecisionHistory).Count | Should -Be 2
        (Get-Content (Join-Path $script:Engagement 'overrides.json') -Raw | ConvertFrom-Json).decisions.Count | Should -Be 2
    }

    It 'ignores an expired exception' {
        $path = Join-Path $TestDrive 'expired-overrides.json'
        $null = Add-DmarcSenderDecision -Path $path -Organization 'Example' -Domain example.org -IpAddress 192.0.2.99 -Label confirmed-legitimate -Action exception -Rationale 'Temporary' -Expires ([datetime]'2020-01-01')
        $o = InModuleScope PS-DMARC -Parameters @{ P = $path } { param($P) Read-DmarcOverride -Path $P }
        $stream = [pscustomobject]@{ StreamId = 'S-00000000'; ProviderId = $null; SourceIps = @('192.0.2.99'); HeaderFromDomains = @('example.org') }
        $r = InModuleScope PS-DMARC -Parameters @{ S = $stream; O = $o } { param($S, $O) Resolve-DmarcStreamDecision -Stream $S -Overrides $O }
        $r.Current | Should -BeNullOrEmpty
        @($r.History).Count | Should -Be 1
    }

    It 'matches decisions by CIDR and by domain' {
        $path = Join-Path $TestDrive 'cidr-overrides.json'
        $null = Add-DmarcSenderDecision -Path $path -Organization 'Example' -Domain example.org -Cidr 192.0.2.0/24 -Label confirmed-unauthorized -Rationale 'Not ours'
        $o = InModuleScope PS-DMARC -Parameters @{ P = $path } { param($P) Read-DmarcOverride -Path $P }
        $hit = [pscustomobject]@{ StreamId = 'S-00000000'; ProviderId = $null; SourceIps = @('192.0.2.99'); HeaderFromDomains = @('example.org') }
        $otherDomain = [pscustomobject]@{ StreamId = 'S-00000000'; ProviderId = $null; SourceIps = @('192.0.2.99'); HeaderFromDomains = @('example.com') }
        (InModuleScope PS-DMARC -Parameters @{ S = $hit; O = $o } { param($S, $O) Resolve-DmarcStreamDecision -Stream $S -Overrides $O }).Label | Should -Be 'confirmed-unauthorized'
        (InModuleScope PS-DMARC -Parameters @{ S = $otherDomain; O = $o } { param($S, $O) Resolve-DmarcStreamDecision -Stream $S -Overrides $O }).Label | Should -BeNullOrEmpty
    }

    It 'rejects an override file that does not match the schema' {
        $bad = Join-Path $TestDrive 'bad-overrides.json'
        Set-Content -LiteralPath $bad -Value '{ "overridesVersion": "1.0", "decisions": [ { "domain": "example.org" } ] }'
        { InModuleScope PS-DMARC -Parameters @{ P = $bad } { param($P) Read-DmarcOverride -Path $P } } | Should -Throw -ErrorId 'PSDmarc.InvalidOverrides*'
    }
}

Describe 'Test-DmarcReadiness' {
    BeforeAll {
        $script:Engagement = New-AttributionEngagement 'readiness'
        $null = Invoke-AttributionReport -Engagement $script:Engagement
    }

    It 'holds a domain with unconfirmed streams and no approval, and says why' {
        $r = Test-DmarcReadiness -InputPath $script:Engagement -Domain example.org -CatalogPath $script:Catalog -Offline -WarningAction SilentlyContinue
        $r.Ready | Should -BeFalse
        $r.CurrentStage | Should -Be 'none'
        $r.NextStageId | Should -Be 'quarantine-test'
        $r.Blocking | Should -Contain 'CriticalStreams'
        $r.Blocking | Should -Contain 'Approval'
        ($r.Checks | Where-Object Name -EQ 'ObservationWindow').Status | Should -Be 'Pass'
        $r.Recommendation | Should -Match 'Hold'
    }

    It 'fails the observation window when it is shorter than the minimum' {
        $r = Test-DmarcReadiness -InputPath $script:Engagement -Domain example.org -CatalogPath $script:Catalog -Offline -MinimumDays 60 -WarningAction SilentlyContinue
        ($r.Checks | Where-Object Name -EQ 'ObservationWindow').Status | Should -Be 'Fail'
    }

    It 'is ready once streams are confirmed and the change is approved, and proposes t=y without pct' {
        $common = @{ Path = $script:Engagement; Organization = 'Example'; Domain = 'example.org'; Author = 'analyst' }
        $null = Add-DmarcSenderDecision @common -ProviderId test-esp -Label confirmed-legitimate -Rationale 'Newsletter platform'
        $null = Add-DmarcSenderDecision @common -IpAddress 192.0.2.5 -Label confirmed-legitimate -Rationale 'On-premises relay'
        $null = Add-DmarcSenderDecision @common -IpAddress 203.0.113.20 -Label confirmed-unauthorized -Rationale 'Not ours'
        $null = Add-DmarcSenderDecision @common -IpAddress 198.51.100.30 -Label confirmed-unauthorized -Rationale 'Not ours'
        $null = Add-DmarcReadinessApproval -Path $script:Engagement -Domain example.org -Stage quarantine-test -ApprovedBy 'IT director' -RollbackPlan 'Republish p=none'

        $r = Test-DmarcReadiness -InputPath $script:Engagement -Domain example.org -CatalogPath $script:Catalog -Offline -WarningAction SilentlyContinue
        $r.Blocking | Should -BeNullOrEmpty
        $r.Ready | Should -BeTrue
        $r.ProposedRecord | Should -Match '^v=DMARC1; p=quarantine; .*t=y'
        $r.ProposedRecord | Should -Match 'rua=mailto:dmarc@example.org'
        $r.ProposedRecord | Should -Not -Match 'pct='
    }

    It 'never changes DNS' {
        (Get-Command Test-DmarcReadiness).Parameters.Keys | Should -Not -Contain 'Apply'
    }
}

Describe 'Deterministic replay' {
    It 'produces identical output offline, twice, with no live DNS or RDAP' {
        $engagement = New-AttributionEngagement 'replay'
        $null = Invoke-AttributionReport -Engagement $engagement
        Mock -ModuleName PS-DMARC Resolve-DmarcDnsRecord { throw 'live DNS must not be used' }
        Mock -ModuleName PS-DMARC Invoke-DmarcRdapRequest { throw 'live RDAP must not be used' }

        $a = Invoke-AttributionReport -Engagement $engagement -Offline -OutputPath (Join-Path $TestDrive 'replay-a')
        $b = Invoke-AttributionReport -Engagement $engagement -Offline -OutputPath (Join-Path $TestDrive 'replay-b')
        foreach ($file in 'streams.json', 'streams.csv', 'rows.csv', 'rows.json', 'readiness.json') {
            $left = Get-Content (Join-Path $a.Output $file) -Raw
            $right = Get-Content (Join-Path $b.Output $file) -Raw
            $right | Should -BeExactly $left -Because "$file must be reproducible"
        }
        Should -Invoke -ModuleName PS-DMARC Resolve-DmarcDnsRecord -Times 0
        Should -Invoke -ModuleName PS-DMARC Invoke-DmarcRdapRequest -Times 0
    }
}

Describe 'RDAP enrichment' {
    It 'adds weak registration evidence and replays it from the cache offline' {
        $engagement = New-AttributionEngagement 'rdap'
        Mock -ModuleName PS-DMARC Wait-DmarcRetry { }
        Mock -ModuleName PS-DMARC Invoke-DmarcRdapRequest {
            [pscustomobject]@{ name = 'EXAMPLE-HOSTING'; handle = 'NET-192-0-2-0-1'; entities = @(); startAddress = '192.0.2.0'; endAddress = '192.0.2.255' }
        }
        $null = New-DmarcAssessmentReport -InputPath $engagement -CatalogPath $script:Catalog -Resolver (New-FakeResolver $script:Zone) -EnrichmentPolicy Rdap -WarningAction SilentlyContinue
        Join-Path $engagement 'rdap' 'cache.json' | Should -Exist
        Should -Invoke -ModuleName PS-DMARC Invoke-DmarcRdapRequest

        Mock -ModuleName PS-DMARC Invoke-DmarcRdapRequest { throw 'live RDAP must not be used' }
        $run = Invoke-AttributionReport -Engagement $engagement -Offline -OutputPath (Join-Path $TestDrive 'rdap-offline')
        $s = $run.Streams | Where-Object { $_.SourceIps -contains '192.0.2.99' }
        ($s.Evidence | Where-Object Signal -EQ 'Rdap').Strength | Should -Be 'Weak'
    }
}
