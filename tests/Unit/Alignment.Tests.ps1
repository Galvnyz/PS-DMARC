BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'TestHelpers.ps1')
    Import-Module $script:ModuleManifest -Force
}

Describe 'Get-DmarcOrganizationalDomain (RFC 9989 tree walk)' {
    It '<Case>' -ForEach @(
        @{ Case = 'uses the record with the fewest labels'
           Zone = @{ '_dmarc.example.org|TXT' = @('v=DMARC1; p=none'); '_dmarc.mail.example.org|TXT' = @('v=DMARC1; p=reject') }
           Domain = 'a.mail.example.org'; Expected = 'example.org'; Method = 'FewestLabels' }
        @{ Case = 'stops at psd=n'
           Zone = @{ '_dmarc.example.org|TXT' = @('v=DMARC1; p=none'); '_dmarc.dept.example.org|TXT' = @('v=DMARC1; p=reject; psd=n') }
           Domain = 'x.dept.example.org'; Expected = 'dept.example.org'; Method = 'psd=n' }
        @{ Case = 'takes the domain below a psd=y record'
           Zone = @{ '_dmarc.org|TXT' = @('v=DMARC1; p=none; psd=y') }
           Domain = 'a.b.example.org'; Expected = 'example.org'; Method = 'psd=y' }
        @{ Case = 'falls back to the domain itself with no record'
           Zone = @{ }
           Domain = 'mail.example.net'; Expected = 'mail.example.net'; Method = 'NoRecord' }
        @{ Case = 'ignores invalid records'
           Zone = @{ '_dmarc.example.org|TXT' = @('v=DMARC1; p=bogus'); '_dmarc.mail.example.org|TXT' = @('v=DMARC1; p=none') }
           Domain = 'mail.example.org'; Expected = 'mail.example.org'; Method = 'FewestLabels' }
    ) {
        $resolver = New-FakeResolver $Zone
        InModuleScope PS-DMARC -Parameters @{ Resolver = $resolver; Domain = $Domain; Expected = $Expected; Method = $Method } {
            param($Resolver, $Domain, $Expected, $Method)
            $r = Get-DmarcOrganizationalDomain -Domain $Domain -Resolver $Resolver
            $r.OrganizationalDomain | Should -Be $Expected
            $r.Method | Should -Be $Method
        }
    }

    It 'queries at most eight names for a long domain' {
        $script:queried = [System.Collections.Generic.List[string]]::new()
        $resolver = { param($Name, $Type) $script:queried.Add($Name) }
        InModuleScope PS-DMARC -Parameters @{ Resolver = $resolver } {
            param($Resolver)
            $null = Get-DmarcOrganizationalDomain -Domain 'a.b.c.d.e.f.g.h.i.j.example.org' -Resolver $Resolver
        }
        $script:queried.Count | Should -Be 8
        $script:queried[0] | Should -Be '_dmarc.a.b.c.d.e.f.g.h.i.j.example.org'
        $script:queried[1] | Should -Be '_dmarc.f.g.h.i.j.example.org'
        $script:queried[-1] | Should -Be '_dmarc.org'
    }
}

Describe 'Get-DmarcRowAlignment' {
    BeforeAll {
        $script:Resolver = New-FakeResolver @{
            '_dmarc.example.org|TXT' = @('v=DMARC1; p=none; rua=mailto:dmarc@example.org')
        }
        $script:Report = ConvertFrom-DmarcAggregateReport -Path (Get-FixturePath 'aggregate/rfc9990-multirow.xml')
    }

    It 'passes a row with aligned DKIM even under strict adkim' {
        InModuleScope PS-DMARC -Parameters @{ Resolver = $script:Resolver; Report = $script:Report } {
            param($Resolver, $Report)
            $a = Get-DmarcRowAlignment -Row $Report.Rows[0] -Policy $Report.Policy -Resolver $Resolver
            $a.DkimAligned | Should -BeTrue
            $a.Dmarc | Should -Be 'pass'
        }
    }

    It 'aligns SPF in relaxed mode through the organizational domain' {
        InModuleScope PS-DMARC -Parameters @{ Resolver = $script:Resolver; Report = $script:Report } {
            param($Resolver, $Report)
            # news.example.org From, bounce.example.org SPF pass, aspf=r
            $a = Get-DmarcRowAlignment -Row $Report.Rows[1] -Policy $Report.Policy -Resolver $Resolver
            $a.SpfAligned | Should -BeTrue
            $a.DkimAligned | Should -BeFalse
            $a.FromOrgDomain | Should -Be 'example.org'
        }
    }

    It 'does not align a third-party DKIM signature' {
        InModuleScope PS-DMARC -Parameters @{ Resolver = $script:Resolver; Report = $script:Report } {
            param($Resolver, $Report)
            $a = Get-DmarcRowAlignment -Row $Report.Rows[4] -Policy $Report.Policy -Resolver $Resolver
            $a.Dmarc | Should -Be 'fail'
        }
    }

    It 'flags rows from reporters that used the Public Suffix List' {
        InModuleScope PS-DMARC -Parameters @{ Resolver = $script:Resolver; Report = $script:Report } {
            param($Resolver, $Report)
            (Get-DmarcRowAlignment -Row $Report.Rows[0] -Policy $Report.Policy -Resolver $Resolver).Flags | Should -Contain 'ReporterUsedPsl'
        }
    }

    It 'flags a row where the reporter disagrees' {
        $row = [pscustomobject]@{
            HeaderFrom = 'example.org'; DkimEvaluated = 'fail'; SpfEvaluated = 'fail'
            Dkim = @([pscustomobject]@{ Domain = 'mail.example.org'; Result = 'pass' }); Spf = @()
        }
        $policy = [pscustomobject]@{ Domain = 'example.org'; Adkim = 'r'; Aspf = 'r'; DiscoveryMethod = 'treewalk' }
        InModuleScope PS-DMARC -Parameters @{ Resolver = $script:Resolver; Row = $row; Policy = $policy } {
            param($Resolver, $Row, $Policy)
            $a = Get-DmarcRowAlignment -Row $Row -Policy $Policy -Resolver $Resolver
            $a.Dmarc | Should -Be 'pass'
            $a.Flags | Should -Contain 'DmarcResultDiffers'
            $a.Flags | Should -Contain 'DkimAlignmentDiffers'
        }
    }

    It 'only counts SPF for the mfrom scope' {
        $row = [pscustomobject]@{
            HeaderFrom = 'example.org'; DkimEvaluated = $null; SpfEvaluated = $null; Dkim = @()
            Spf = @([pscustomobject]@{ Domain = 'example.org'; Scope = 'helo'; Result = 'pass' })
        }
        $policy = [pscustomobject]@{ Domain = 'example.org'; Adkim = $null; Aspf = $null; DiscoveryMethod = $null }
        InModuleScope PS-DMARC -Parameters @{ Resolver = $script:Resolver; Row = $row; Policy = $policy } {
            param($Resolver, $Row, $Policy)
            (Get-DmarcRowAlignment -Row $Row -Policy $Policy -Resolver $Resolver).SpfAligned | Should -BeFalse
        }
    }
}

Describe 'DNS snapshot' {
    It 'records answers once and replays them offline' {
        $script:liveCalls = 0
        $live = { param($Name, $Type) $script:liveCalls++; if ($Name -eq '_dmarc.example.org') { 'v=DMARC1; p=none' } }
        $path = Join-Path $TestDrive 'snapshot.json'
        InModuleScope PS-DMARC -Parameters @{ Live = $live; Path = $path } {
            param($Live, $Path)
            $rec = New-DmarcDnsRecorder -Resolver $Live
            & $rec.Resolver '_dmarc.example.org' 'TXT' | Should -Be 'v=DMARC1; p=none'
            & $rec.Resolver '_DMARC.example.org.' 'TXT' | Should -Be 'v=DMARC1; p=none'
            & $rec.Resolver 'missing.example.org' 'TXT' | Should -BeNullOrEmpty
            $rec.Entries.Count | Should -Be 2
            Save-DmarcDnsSnapshot -Path $Path -Entries $rec.Entries.ToArray()

            $replay = New-DmarcSnapshotResolver -Path $Path
            & $replay.Resolver '_dmarc.example.org' 'TXT' | Should -Be 'v=DMARC1; p=none'
            & $replay.Resolver 'other.example.org' 'MX' | Should -BeNullOrEmpty
            $replay.Misses | Should -Be @('other.example.org|MX')
        }
        $script:liveCalls | Should -Be 2
    }

    It 'merges with an earlier snapshot, newer answers winning' {
        $path = Join-Path $TestDrive 'merge.json'
        InModuleScope PS-DMARC -Parameters @{ Path = $path } {
            param($Path)
            Save-DmarcDnsSnapshot -Path $Path -Entries @([pscustomobject]@{ Name = 'a.example.org'; Type = 'TXT'; Answers = @('old'); QueriedAt = '2026-12-01T00:00:00Z' })
            Save-DmarcDnsSnapshot -Path $Path -Entries @(
                [pscustomobject]@{ Name = 'a.example.org'; Type = 'TXT'; Answers = @('new'); QueriedAt = '2026-12-02T00:00:00Z' }
                [pscustomobject]@{ Name = 'b.example.org'; Type = 'MX'; Answers = @('0 .'); QueriedAt = '2026-12-02T00:00:00Z' }
            )
            $replay = New-DmarcSnapshotResolver -Path $Path
            & $replay.Resolver 'a.example.org' 'TXT' | Should -Be 'new'
            & $replay.Resolver 'b.example.org' 'MX' | Should -Be '0 .'
        }
    }

    It 'lets Test-DmarcDomainHygiene run fully offline from a snapshot' {
        $path = Join-Path $TestDrive 'hygiene.json'
        InModuleScope PS-DMARC -Parameters @{ Path = $path } {
            param($Path)
            Save-DmarcDnsSnapshot -Path $Path -Entries @(
                [pscustomobject]@{ Name = '_dmarc.example.net'; Type = 'TXT'; Answers = @('v=DMARC1; p=reject; rua=mailto:dmarc@example.net'); QueriedAt = '2026-12-01T00:00:00Z' }
                [pscustomobject]@{ Name = 'example.net'; Type = 'TXT'; Answers = @('v=spf1 -all'); QueriedAt = '2026-12-01T00:00:00Z' }
                [pscustomobject]@{ Name = 'example.net'; Type = 'MX'; Answers = @('0 .'); QueriedAt = '2026-12-01T00:00:00Z' }
            )
        }
        Mock -ModuleName PS-DMARC Resolve-DmarcDnsRecord { throw 'live DNS must not be used' }
        $r = Test-DmarcDomainHygiene -Domain example.net -Parked -DnsSnapshotPath $path
        $r.Passed | Should -BeTrue
        Should -Invoke -ModuleName PS-DMARC Resolve-DmarcDnsRecord -Times 0 -Exactly
    }
}
