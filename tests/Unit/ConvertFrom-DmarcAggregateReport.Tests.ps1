BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'TestHelpers.ps1')
    Import-Module $script:ModuleManifest -Force
}

Describe 'ConvertFrom-DmarcAggregateReport' {
    Context 'RFC 9990' {
        BeforeAll {
            $script:Report = ConvertFrom-DmarcAggregateReport -Path (Get-FixturePath 'aggregate/rfc9990-basic.xml')
        }

        It 'detects the format from the namespace' {
            $script:Report.Format | Should -Be 'rfc9990'
            $script:Report.FormatVersion | Should -Be '1.0'
        }

        It 'captures report metadata' {
            $script:Report.OrgName | Should -Be 'receiver.example.com'
            $script:Report.ReportId | Should -Be 'synthetic-9990-0001'
            $script:Report.Begin | Should -Be '2026-12-05T00:00:00Z'
            $script:Report.End | Should -Be '2026-12-05T23:59:59Z'
        }

        It 'captures the published policy including np, testing and discovery_method' {
            $script:Report.Policy.Domain | Should -Be 'example.org'
            $script:Report.Policy.Np | Should -Be 'reject'
            $script:Report.Policy.Testing | Should -Be 'n'
            $script:Report.Policy.DiscoveryMethod | Should -Be 'treewalk'
        }

        It 'captures rows with IPv6, selectors and weighted counts' {
            $script:Report.RowCount | Should -Be 2
            $script:Report.MessageCount | Should -Be 49
            $script:Report.Rows[1].SourceIp | Should -Be '2001:db8::25'
            $script:Report.Rows[1].Dkim[0].Selector | Should -Be 's1'
            $script:Report.Rows[1].Spf[0].Scope | Should -Be 'mfrom'
        }
    }

    Context 'multi-row RFC 9990' {
        BeforeAll {
            $script:Multi = ConvertFrom-DmarcAggregateReport -Path (Get-FixturePath 'aggregate/rfc9990-multirow.xml')
        }

        It 'reads errors, psl discovery and testing=y' {
            $script:Multi.Errors | Should -HaveCount 1
            $script:Multi.Policy.DiscoveryMethod | Should -Be 'psl'
            $script:Multi.Policy.Testing | Should -Be 'y'
            $script:Multi.Policy.Adkim | Should -Be 's'
        }

        It 'keeps multiple DKIM signatures on a row' {
            $script:Multi.Rows[0].Dkim.Domain | Should -Be @('example.org', 'esp.example.com')
        }

        It 'reads policy overrides such as forwarded and mailing_list' {
            $script:Multi.Rows[2].Overrides.Type | Should -Be @('local_policy', 'forwarded')
            $script:Multi.Rows[2].Overrides[0].Comment | Should -Be 'arc=pass'
            $script:Multi.Rows[4].Overrides.Type | Should -Be 'mailing_list'
        }

        It 'weights volume by count' {
            $script:Multi.MessageCount | Should -Be (120 + 15 + 4 + 9 + 6)
        }
    }

    Context 'RFC 7489 legacy' {
        It 'parses a report with no namespace and keeps pct' {
            $r = ConvertFrom-DmarcAggregateReport -Path (Get-FixturePath 'aggregate/rfc7489-legacy.xml')
            $r.Format | Should -Be 'rfc7489'
            $r.Policy.Pct | Should -Be '100'
            $r.Rows[0].Spf[0].Result | Should -Be 'softfail'
        }

        It 'treats a missing SPF scope as absent' {
            $r = ConvertFrom-DmarcAggregateReport -Path (Get-FixturePath 'aggregate/rfc7489-multirow.xml')
            $r.Rows[0].Spf[0].Scope | Should -BeNullOrEmpty
            $r.Rows[1].SourceIp | Should -Be '2001:db8:20::1'
        }
    }

    Context 'containers' {
        It 'reads <Name>' -ForEach @(
            @{ Name = 'gzip';  Path = 'archives/receiver.example.com!example.org!1796428800!1796515199.xml.gz'; Id = 'synthetic-9990-0001' }
            @{ Name = 'zip';   Path = 'archives/legacy-receiver.example.com!example.org!1796428800!1796515199.zip'; Id = 'synthetic-7489-0001' }
        ) {
            (ConvertFrom-DmarcAggregateReport -Path (Get-FixturePath $Path)).ReportId | Should -Be $Id
        }

        It 'accepts raw bytes' {
            $bytes = [System.IO.File]::ReadAllBytes((Get-FixturePath 'aggregate/rfc9990-basic.xml'))
            (ConvertFrom-DmarcAggregateReport -Content $bytes).OrgName | Should -Be 'receiver.example.com'
        }

        It 'accepts pipeline input from Get-ChildItem' {
            $reports = Get-ChildItem (Get-FixturePath 'aggregate') -Filter '*.xml' | ConvertFrom-DmarcAggregateReport
            $reports | Should -HaveCount 4
        }
    }

    Context 'invalid input' {
        It 'writes a PSDmarc.InvalidReport error for <Name>' -ForEach @(
            @{ Name = 'malformed XML';      Path = 'hostile/malformed.xml' }
            @{ Name = 'an XXE attempt';     Path = 'hostile/xxe.xml' }
            @{ Name = 'entity expansion';   Path = 'hostile/entity-expansion.xml' }
            @{ Name = 'a non-report';       Path = 'hostile/not-a-report.xml' }
            @{ Name = 'missing fields';     Path = 'hostile/missing-fields.xml' }
            @{ Name = 'a zip bomb';         Path = 'hostile/zip-bomb.zip' }
        ) {
            { ConvertFrom-DmarcAggregateReport -Path (Get-FixturePath $Path) -ErrorAction Stop } | Should -Throw -ErrorId 'PSDmarc.InvalidReport*'
        }

        It 'never resolves the external entity' {
            $err = $null
            $null = ConvertFrom-DmarcAggregateReport -Path (Get-FixturePath 'hostile/xxe.xml') -ErrorAction SilentlyContinue -ErrorVariable err
            "$err" | Should -Match 'DTD is prohibited'
        }
    }
}
