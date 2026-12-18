BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'TestHelpers.ps1')
    Import-Module $script:ModuleManifest -Force
}

Describe 'Split-DmarcTimeWindow' {
    It 'splits 30 days into three 10-day message trace windows' {
        InModuleScope PS-DMARC {
            $start = [datetime]::new(2026, 11, 1, 0, 0, 0, [DateTimeKind]::Utc)
            $w = @(Split-DmarcTimeWindow -Start $start -End $start.AddDays(30))
            $w.Count | Should -Be 3
            $w[0].Start | Should -Be $start
            $w[2].End | Should -Be $start.AddDays(30)
            $w[1].Start | Should -Be $w[0].End
        }
    }

    It 'keeps a short last window' {
        InModuleScope PS-DMARC {
            $start = [datetime]::new(2026, 11, 1, 0, 0, 0, [DateTimeKind]::Utc)
            $w = @(Split-DmarcTimeWindow -Start $start -End $start.AddDays(23))
            $w.Count | Should -Be 3
            ($w[2].End - $w[2].Start).TotalDays | Should -Be 3
        }
    }

    It 'rejects an inverted range' {
        InModuleScope PS-DMARC {
            { Split-DmarcTimeWindow -Start (Get-Date) -End (Get-Date).AddDays(-1) } | Should -Throw
        }
    }
}

Describe 'New-DmarcReportAuthorizationRecord' {
    It 'builds the _report._dmarc record for an external destination' {
        InModuleScope PS-DMARC {
            $r = New-DmarcReportAuthorizationRecord -MonitoredDomain 'Example.org' -ReportDomain 'reports.example.net'
            $r.Name | Should -Be 'example.org._report._dmarc.reports.example.net'
            $r.Type | Should -Be 'TXT'
            $r.Value | Should -Be 'v=DMARC1'
        }
    }

    It 'returns nothing when reports stay in the same domain' {
        InModuleScope PS-DMARC {
            New-DmarcReportAuthorizationRecord -MonitoredDomain 'example.org' -ReportDomain 'example.org' | Should -BeNullOrEmpty
            New-DmarcReportAuthorizationRecord -MonitoredDomain 'mail.example.org' -ReportDomain 'example.org' | Should -BeNullOrEmpty
        }
    }
}

Describe 'New-DmarcParkedDomainRecord' {
    It 'proposes p=reject, a null SPF record and a null MX' {
        InModuleScope PS-DMARC {
            $r = @(New-DmarcParkedDomainRecord -Domain 'example.net' -ReportAddress 'dmarc@example.org')
            $r.Count | Should -Be 3
            $r[0].Name | Should -Be '_dmarc.example.net'
            $r[0].Value | Should -Be 'v=DMARC1; p=reject; rua=mailto:dmarc@example.org;'
            $r[1].Value | Should -Be 'v=spf1 -all'
            $r[2].Type | Should -Be 'MX'
            $r[2].Value | Should -Be '0 .'
        }
    }
}

Describe 'Measure-SpfLookup' {
    BeforeAll {
        $script:Zone = @{
            'example.org|TXT'      = @('v=spf1 include:_spf.example.com include:mailer.example.net mx -all', 'unrelated=txt')
            '_spf.example.com|TXT' = @('v=spf1 ip4:192.0.2.0/24 include:_spf2.example.com ~all')
            '_spf2.example.com|TXT'= @('v=spf1 a ip6:2001:db8::/32 ~all')
            'mailer.example.net|TXT' = @('v=spf1 exists:%{i}.ex.example.net -all')
        }
    }

    It 'counts nested lookups' {
        $resolver = New-FakeResolver $script:Zone
        InModuleScope PS-DMARC -Parameters @{ Resolver = $resolver } {
            param($Resolver)
            $r = Measure-SpfLookup -Domain 'example.org' -Resolver $Resolver
            # include x2, mx, include, a, exists = 6
            $r.LookupCount | Should -Be 6
            $r.ExceedsLimit | Should -BeFalse
            $r.Records.Count | Should -Be 4
        }
    }

    It 'flags more than 10 lookups' {
        $zone = @{ 'example.org|TXT' = @('v=spf1 ' + ((1..11 | ForEach-Object { "a:h$_.example.org" }) -join ' ') + ' -all') }
        $resolver = New-FakeResolver $zone
        InModuleScope PS-DMARC -Parameters @{ Resolver = $resolver } {
            param($Resolver)
            $r = Measure-SpfLookup -Domain 'example.org' -Resolver $Resolver
            $r.LookupCount | Should -Be 11
            $r.ExceedsLimit | Should -BeTrue
        }
    }

    It 'flags more than 2 void lookups' {
        $zone = @{ 'example.org|TXT' = @('v=spf1 include:gone1.example.com include:gone2.example.com include:gone3.example.com -all') }
        $resolver = New-FakeResolver $zone
        InModuleScope PS-DMARC -Parameters @{ Resolver = $resolver } {
            param($Resolver)
            $r = Measure-SpfLookup -Domain 'example.org' -Resolver $Resolver
            $r.VoidLookupCount | Should -Be 3
            $r.ExceedsLimit | Should -BeTrue
        }
    }

    It 'detects include loops' {
        $zone = @{
            'example.org|TXT' = @('v=spf1 include:loop.example.org -all')
            'loop.example.org|TXT' = @('v=spf1 include:example.org -all')
        }
        $resolver = New-FakeResolver $zone
        InModuleScope PS-DMARC -Parameters @{ Resolver = $resolver } {
            param($Resolver)
            (Measure-SpfLookup -Domain 'example.org' -Resolver $Resolver).Issues | Should -Match 'loop'
        }
    }

    It 'reports multiple SPF records' {
        $zone = @{ 'example.org|TXT' = @('v=spf1 -all', 'v=spf1 mx -all') }
        $resolver = New-FakeResolver $zone
        InModuleScope PS-DMARC -Parameters @{ Resolver = $resolver } {
            param($Resolver)
            (Measure-SpfLookup -Domain 'example.org' -Resolver $Resolver).Issues | Should -Match 'Multiple SPF records'
        }
    }
}
