BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'TestHelpers.ps1')
    Import-Module $script:ModuleManifest -Force
}

Describe 'New-DmarcAssessmentReport' {
    BeforeAll {
        $script:Engagement = Join-Path $TestDrive 'report'
        $null = Get-DmarcAssessmentData -Path (Get-FixturePath 'aggregate/*.xml'), (Get-FixturePath 'duplicates/*.xml'), (Get-FixturePath 'hostile/malformed.xml') `
            -OutputPath $script:Engagement -WarningAction SilentlyContinue
        $script:Resolver = New-FakeResolver @{ '_dmarc.example.org|TXT' = @('v=DMARC1; p=quarantine; np=reject; t=y; rua=mailto:dmarc@example.org') }
        $script:Result = New-DmarcAssessmentReport -InputPath $script:Engagement -Resolver $script:Resolver
        $script:Html = Get-Content $script:Result.ReportPath -Raw
    }

    It 'writes the HTML report, CSV and JSON exports and a summary' {
        foreach ($file in 'report.html', 'rows.csv', 'rows.json', 'summary.json') {
            Join-Path $script:Engagement 'output' $file | Should -Exist
        }
    }

    It 'weights volumes by row counts and counts duplicates once' {
        $rows = Import-Csv (Join-Path $script:Engagement 'output' 'rows.csv')
        $total = ($rows | Measure-Object -Property Count -Sum).Sum
        $script:Result.Messages | Should -Be $total
        @($rows | Where-Object ReportId -EQ 'synthetic-9990-0001' | Select-Object -ExpandProperty EvidenceSha256 -Unique).Count | Should -Be 1
    }

    It 'is self-contained: no external scripts, styles or images' {
        $script:Html | Should -Not -Match '<script'
        $script:Html | Should -Not -Match '<link'
        $script:Html | Should -Not -Match 'src="http'
        $script:Html | Should -Match '@media print'
    }

    It 'states that aggregate counts are not a complete inventory' {
        $script:Html | Should -Match 'not a complete inventory of outbound mail'
    }

    It 'shows current versus observed policy including t, np and psd' {
        $script:Html | Should -Match 'p=quarantine; np=reject; t=y'
        $script:Html | Should -Match 'testing=y'
        $script:Html | Should -Match '>psd<'
    }

    It 'shows observation dates, gaps, errors, quarantine and dedup decisions' {
        $script:Html | Should -Match '2026-12-05 to 2026-12-06'
        $script:Html | Should -Match 'synthetic error'
        $script:Html | Should -Match 'malformed.xml'
        $script:Html | Should -Match 'LogicalDuplicate'
        $script:Html | Should -Match 'Coverage gaps'
    }

    It 'summarizes by domain, source IP, reporter, authentication and alignment' {
        foreach ($heading in 'By domain', 'By source IP', 'By reporter', 'Raw authentication results', 'Neither aligned') {
            $script:Html | Should -Match ([regex]::Escape($heading))
        }
    }

    It 'flags reports that used the Public Suffix List' {
        $script:Html | Should -Match 'discovery_method psl'
    }

    It 'HTML-encodes report data' {
        $engagement = Join-Path $TestDrive 'xss'
        $xml = (Get-Content (Get-FixturePath 'aggregate/rfc9990-basic.xml') -Raw).Replace('<report_id>synthetic-9990-0001</report_id>', '<report_id>&lt;script&gt;alert(1)&lt;/script&gt;</report_id>').Replace('<!-- Synthetic', '<!-- x').Replace('receiver.example.com</org_name>', 'receiver.example.com</org_name>')
        $xml = $xml.Replace('<error>', '<error>')
        $file = Join-Path $TestDrive 'xss.xml'
        Set-Content -LiteralPath $file -Value ($xml.Replace('</report_id>', '</report_id><error>&lt;img src=x onerror=alert(1)&gt;</error>'))
        $null = Get-DmarcAssessmentData -Path $file -OutputPath $engagement
        $r = New-DmarcAssessmentReport -InputPath $engagement -Resolver $script:Resolver
        $html = Get-Content $r.ReportPath -Raw
        $html | Should -Not -Match '<img src=x'
        $html | Should -Match '&lt;img src=x'
    }

    It 'runs offline from the DNS snapshot with no live lookups' {
        Mock -ModuleName PS-DMARC Resolve-DmarcDnsRecord { throw 'live DNS must not be used' }
        $offline = New-DmarcAssessmentReport -InputPath $script:Engagement -Offline -OutputPath (Join-Path $TestDrive 'offline')
        $offline.Messages | Should -Be $script:Result.Messages
        $offline.PassPercent | Should -Be $script:Result.PassPercent
        Should -Invoke -ModuleName PS-DMARC Resolve-DmarcDnsRecord -Times 0 -Exactly
        (Get-Content (Join-Path $TestDrive 'offline' 'report.html') -Raw) | Should -Match 'p=quarantine; np=reject; t=y'
    }

    It 'filters to the requested domains' {
        $r = New-DmarcAssessmentReport -InputPath $script:Engagement -Offline -Domain example.net -OutputPath (Join-Path $TestDrive 'filtered')
        $r.Messages | Should -Be 0
    }
}
