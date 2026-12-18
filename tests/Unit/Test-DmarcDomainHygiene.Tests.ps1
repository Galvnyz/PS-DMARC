BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'TestHelpers.ps1')
    Import-Module $script:ModuleManifest -Force
}

Describe 'Test-DmarcDomainHygiene' {
    It 'passes a healthy domain that reports to itself' {
        $resolver = New-FakeResolver @{
            '_dmarc.example.org|TXT' = @('v=DMARC1; p=reject; rua=mailto:dmarc@example.org')
            'example.org|TXT'        = @('v=spf1 ip4:192.0.2.0/24 -all')
        }
        $r = Test-DmarcDomainHygiene -Domain 'example.org' -Resolver $resolver
        $r.Passed | Should -BeTrue
        $r.ProposedRecords | Should -BeNullOrEmpty
    }

    It 'flags a missing DMARC record' {
        $resolver = New-FakeResolver @{ 'example.org|TXT' = @('v=spf1 -all') }
        $r = Test-DmarcDomainHygiene -Domain 'example.org' -Resolver $resolver
        $r.Passed | Should -BeFalse
        $r.Findings.Message | Should -Contain 'No DMARC record at _dmarc.example.org.'
    }

    It 'proposes the _report._dmarc record when an external rua is not authorized' {
        $resolver = New-FakeResolver @{
            '_dmarc.example.org|TXT' = @('v=DMARC1; p=none; rua=mailto:reports@example.net')
            'example.org|TXT'        = @('v=spf1 -all')
        }
        $r = Test-DmarcDomainHygiene -Domain 'example.org' -Resolver $resolver
        $r.Passed | Should -BeFalse
        $r.ProposedRecords.Name | Should -Contain 'example.org._report._dmarc.example.net'
    }

    It 'accepts an external rua that is authorized' {
        $resolver = New-FakeResolver @{
            '_dmarc.example.org|TXT' = @('v=DMARC1; p=none; rua=mailto:reports@example.net')
            'example.org._report._dmarc.example.net|TXT' = @('v=DMARC1')
            'example.org|TXT'        = @('v=spf1 -all')
        }
        $r = Test-DmarcDomainHygiene -Domain 'example.org' -Resolver $resolver
        $r.ProposedRecords | Should -BeNullOrEmpty
        $r.Passed | Should -BeTrue
    }

    It 'flags pct as removed by RFC 9989' {
        $resolver = New-FakeResolver @{
            '_dmarc.example.org|TXT' = @('v=DMARC1; p=quarantine; pct=50; rua=mailto:dmarc@example.org')
            'example.org|TXT'        = @('v=spf1 -all')
        }
        $r = Test-DmarcDomainHygiene -Domain 'example.org' -Resolver $resolver
        $r.Findings.Message | Should -Match 'pct'
    }

    It 'proposes all three lockdown records for an unprotected parked domain' {
        $resolver = New-FakeResolver @{}
        $r = Test-DmarcDomainHygiene -Domain 'example.net' -Parked -Resolver $resolver
        $r.Passed | Should -BeFalse
        $r.ProposedRecords.Value | Should -Contain 'v=spf1 -all'
        $r.ProposedRecords.Value | Should -Contain '0 .'
        ($r.ProposedRecords | Where-Object Name -EQ '_dmarc.example.net').Value | Should -Match 'p=reject'
    }

    It 'passes a locked-down parked domain' {
        $resolver = New-FakeResolver @{
            '_dmarc.example.net|TXT' = @('v=DMARC1; p=reject; rua=mailto:dmarc@example.net')
            'example.net|TXT'        = @('v=spf1 -all')
            'example.net|MX'         = @('0 .')
        }
        $r = Test-DmarcDomainHygiene -Domain 'example.net' -Parked -Resolver $resolver
        $r.Passed | Should -BeTrue
    }
}
