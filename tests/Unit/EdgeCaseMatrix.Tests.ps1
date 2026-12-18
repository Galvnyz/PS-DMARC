BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'TestHelpers.ps1')
    Import-Module $script:ModuleManifest -Force

    # One engagement over every fixture family, analyzed once.
    $script:Engagement = Join-Path $TestDrive 'matrix'
    $paths = foreach ($folder in 'aggregate', 'archives', 'duplicates', 'hostile', 'attribution', 'matrix') {
        Get-ChildItem (Get-FixturePath $folder) -File | Where-Object Extension -In '.xml', '.zip', '.gz' | ForEach-Object FullName
    }
    $null = Get-DmarcAssessmentData -Path $paths -OutputPath $script:Engagement -WarningAction SilentlyContinue
    $zone = @{
        '_dmarc.example.org|TXT' = @('v=DMARC1; p=none; psd=y; rua=mailto:dmarc@example.org')
        '_dmarc.example.net|TXT' = @('v=DMARC1; p=none; rua=mailto:dmarc@example.net')
    }
    $script:Result = New-DmarcAssessmentReport -InputPath $script:Engagement -Resolver (New-FakeResolver $zone) `
        -CatalogPath (Get-FixturePath 'matrix/shared-catalog.json') -WarningAction SilentlyContinue
    $out = Join-Path $script:Engagement 'output'
    $script:Rows = Import-Csv (Join-Path $out 'rows.csv')
    $script:Streams = Get-Content (Join-Path $out 'streams.json') -Raw | ConvertFrom-Json -DateKind String
    $script:Summary = Get-Content (Join-Path $out 'summary.json') -Raw | ConvertFrom-Json -DateKind String
    $script:Dataset = Get-Content (Join-Path $script:Engagement 'normalized' 'dataset.json') -Raw | ConvertFrom-Json -DateKind String
}

Describe 'Edge-case matrix' {
    It 'reads legacy RFC 7489 and RFC 9990 reports side by side' {
        $formats = @($script:Rows | Select-Object -ExpandProperty Format -Unique)
        $formats | Should -Contain 'rfc9990'
        $formats | Should -Contain 'rfc7489'
    }

    It 'flags rows where psl and treewalk discovery give different results' {
        $row = $script:Rows | Where-Object HeaderFrom -EQ 'a.mail.example.org'
        $row.DiscoveryMethod | Should -Be 'psl'
        $row.AlignmentFlags | Should -Match 'ReporterUsedPsl'
        $row.AlignmentFlags | Should -Match 'DkimAlignmentDiffers'
        $row.Dmarc | Should -Be 'fail'
    }

    It 'quarantines malformed archives and counts duplicates once' {
        @($script:Dataset.Quarantine).Count | Should -BeGreaterOrEqual 11
        @($script:Dataset.Quarantine | Where-Object { $_.FileName -like 'truncated*' }).Count | Should -Be 2
        @($script:Rows | Where-Object ReportId -EQ 'synthetic-9990-0001' | Select-Object -ExpandProperty EvidenceSha256 -Unique).Count | Should -Be 1
    }

    It 'handles IPv6 sources' {
        @($script:Rows | Where-Object { $_.SourceIp -like '2001:db8:*' }).Count | Should -BeGreaterThan 0
        $stream = $script:Streams | Where-Object { $_.SourceIps -contains '2001:db8:20::25' }
        $stream | Should -Not -BeNullOrEmpty
    }

    It 'treats shared infrastructure as weak evidence only' {
        $stream = $script:Streams | Where-Object { $_.SourceIps -contains '2001:db8:20::25' }
        ($stream.Evidence | Where-Object Signal -EQ 'IpRange').Strength | Should -Be 'Weak'
        $stream.Confidence | Should -Be 'unknown'
        $stream.Name | Should -Not -Match 'Test Cloud'
    }

    It 'keeps every DKIM signature of a row' {
        $multi = $script:Rows | Where-Object { ($_.DkimDomains -split ';').Count -ge 2 } | Select-Object -First 1
        $multi | Should -Not -BeNullOrEmpty
        ($multi.DkimResults -split ';').Count | Should -Be ($multi.DkimDomains -split ';').Count
    }

    It 'separates forwarded mail and mailing lists' {
        @($script:Streams | Where-Object Category -EQ 'Forwarded').Count | Should -BeGreaterThan 0
        @($script:Streams | Where-Object Category -EQ 'MailingList').Count | Should -BeGreaterThan 0
    }

    It 'reports missing report periods' {
        $gap = $script:Summary.Gaps | Where-Object { $_.Domain -eq 'example.net' -and $_.From -like '2026-12-01*' }
        $gap | Should -Not -BeNullOrEmpty
        $gap.Hours | Should -BeGreaterOrEqual 72
    }
}
