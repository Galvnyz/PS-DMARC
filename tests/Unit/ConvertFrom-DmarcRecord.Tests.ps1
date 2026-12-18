BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'TestHelpers.ps1')
    Import-Module $script:ModuleManifest -Force
}

Describe 'ConvertFrom-DmarcRecord' {
    It 'parses a monitoring record' {
        $r = ConvertFrom-DmarcRecord -Record 'v=DMARC1; p=none; rua=mailto:dmarc@example.org'
        $r.IsValid | Should -BeTrue
        $r.Policy | Should -Be 'none'
        $r.SubdomainPolicy | Should -Be 'none'
        $r.AggregateReportUris | Should -Be @('mailto:dmarc@example.org')
        $r.DkimAlignment | Should -Be 'r'
        $r.Issues | Should -BeNullOrEmpty
    }

    It 'reads the RFC 9989 t, np and psd tags' {
        $r = ConvertFrom-DmarcRecord -Record 'v=DMARC1; p=quarantine; sp=none; np=reject; psd=n; t=y'
        $r.TestMode | Should -BeTrue
        $r.SubdomainPolicy | Should -Be 'none'
        $r.NonexistentSubdomainPolicy | Should -Be 'reject'
        $r.PublicSuffixDomain | Should -Be 'n'
    }

    It 'falls back np -> sp -> p' {
        (ConvertFrom-DmarcRecord 'v=DMARC1; p=reject').NonexistentSubdomainPolicy | Should -Be 'reject'
        (ConvertFrom-DmarcRecord 'v=DMARC1; p=reject; sp=quarantine').NonexistentSubdomainPolicy | Should -Be 'quarantine'
    }

    It 'flags tags removed by RFC 9989' {
        $r = ConvertFrom-DmarcRecord -Record 'v=DMARC1; p=quarantine; pct=25; ri=86400'
        $r.LegacyTags | Should -Be @('pct', 'ri')
        $r.Issues | Should -Match 'removed by RFC 9989'
        $r.IsValid | Should -BeTrue
    }

    It 'splits multiple rua URIs' {
        $r = ConvertFrom-DmarcRecord -Record 'v=DMARC1; p=none; rua=mailto:a@example.org, mailto:b@example.net'
        $r.AggregateReportUris | Should -Be @('mailto:a@example.org', 'mailto:b@example.net')
    }

    It 'rejects <Case>' -ForEach @(
        @{ Case = 'a wrong version';        Record = 'v=DMARC2; p=none' }
        @{ Case = 'v not first';            Record = 'p=none; v=DMARC1' }
        @{ Case = 'an invalid policy';      Record = 'v=DMARC1; p=block' }
        @{ Case = 'an invalid t value';     Record = 'v=DMARC1; p=none; t=maybe' }
        @{ Case = 'an invalid alignment';   Record = 'v=DMARC1; p=none; adkim=x' }
    ) {
        (ConvertFrom-DmarcRecord -Record $Record).IsValid | Should -BeFalse
    }

    It 'accepts pipeline input' {
        @('v=DMARC1; p=none', 'v=DMARC1; p=reject') | ConvertFrom-DmarcRecord |
            ForEach-Object Policy | Should -Be @('none', 'reject')
    }
}
