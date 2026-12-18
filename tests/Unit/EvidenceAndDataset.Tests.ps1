BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'TestHelpers.ps1')
    Import-Module $script:ModuleManifest -Force

    function Import-Fixtures {
        param([string] $Engagement, [string[]] $Paths)
        Get-DmarcAssessmentData -Path ($Paths | ForEach-Object { Get-FixturePath $_ }) -OutputPath $Engagement -WarningAction SilentlyContinue
    }
}

Describe 'Evidence store and dataset' {
    Context 'a mixed import' {
        BeforeAll {
            $script:Engagement = Join-Path $TestDrive 'mixed'
            $script:Result = Import-Fixtures $script:Engagement @(
                'aggregate/*.xml', 'duplicates/*.xml', 'archives/*', 'hostile/*'
            )
            $script:Dataset = Get-Content (Join-Path $script:Engagement 'normalized' 'dataset.json') -Raw | ConvertFrom-Json -DateKind String
            $script:Index = (Get-Content (Join-Path $script:Engagement 'normalized' 'evidence.json') -Raw | ConvertFrom-Json -DateKind String).Entries
        }

        It 'creates the engagement layout' {
            foreach ($folder in 'raw', 'quarantine', 'normalized', 'dns', 'output', 'manifests') {
                Join-Path $script:Engagement $folder | Should -Exist
            }
            Join-Path $script:Engagement 'manifest.json' | Should -Exist
        }

        It 'stores original bytes unchanged under their SHA-256' {
            $source = Get-FixturePath 'aggregate/rfc9990-basic.xml'
            $sha = (Get-FileHash $source -Algorithm SHA256).Hash.ToLowerInvariant()
            $entry = $script:Index | Where-Object Sha256 -EQ $sha
            $entry.Path | Should -Be "raw/$sha.xml"
            (Get-FileHash (Join-Path $script:Engagement $entry.Path) -Algorithm SHA256).Hash.ToLowerInvariant() | Should -Be $sha
        }

        It 'records reporter, report ID and time range per evidence file' {
            $entry = $script:Index | Where-Object { $_.Reports.ReportId -contains 'synthetic-9990-0100' } | Select-Object -First 1
            $entry.Reports[0].OrgName | Should -Be 'mail.example.com'
            $entry.Reports[0].Begin | Should -Be '2026-12-06T00:00:00Z'
        }

        It 'quarantines every hostile file with a reason, without stopping' {
            $hostile = @(Get-ChildItem (Get-FixturePath 'hostile') -File).Count
            @($script:Dataset.Quarantine).Count | Should -Be $hostile
            $script:Dataset.Quarantine | ForEach-Object {
                Join-Path $script:Engagement $_.Path | Should -Exist
                Join-Path $script:Engagement 'quarantine' "$($_.Sha256).reason.json" | Should -Exist
                $_.Reason | Should -Not -BeNullOrEmpty
            }
        }

        It 'counts each report once and records logical duplicates' {
            $keys = @($script:Dataset.Reports | Where-Object Included | ForEach-Object Key)
            $keys | Should -HaveCount (@($keys | Select-Object -Unique).Count)
            $script:Dataset.Decisions.Decision | Should -Contain 'LogicalDuplicate'
        }

        It 'flags a conflicting duplicate instead of merging it' {
            $script:Dataset.Decisions.Decision | Should -Contain 'ConflictingDuplicate'
            @($script:Dataset.Reports | Where-Object { $_.Flags -contains 'ConflictingDuplicate' }).Count | Should -BeGreaterOrEqual 2
        }

        It 'flags overlapping intervals from the same reporter and keeps both' {
            $overlap = @($script:Dataset.Reports | Where-Object { $_.Included -and $_.Flags -contains 'OverlappingInterval' })
            $overlap.ReportId | Should -Contain 'synthetic-9990-0002'
        }

        It 'matches the dataset JSON schema' {
            $schema = Join-Path $PSScriptRoot '..' '..' 'schemas' 'dmarc-dataset.schema.json'
            Test-Json -Path (Join-Path $script:Engagement 'normalized' 'dataset.json') -SchemaFile $schema | Should -BeTrue
        }

        It 'stores no message content beyond the attachments' {
            $script:Index | ForEach-Object { $_.Sources | ForEach-Object { $_.PSObject.Properties.Name | Should -Not -Contain 'Subject' } }
        }
    }

    Context 'idempotency and exact duplicates' {
        It 'adds sources, not copies, for identical bytes and gives the same dataset on re-run' {
            $engagement = Join-Path $TestDrive 'idempotent'
            $folder = Join-Path $TestDrive 'copies'
            $null = New-Item -ItemType Directory -Path $folder
            Copy-Item (Get-FixturePath 'aggregate/rfc9990-basic.xml') (Join-Path $folder 'a.xml')
            Copy-Item (Get-FixturePath 'aggregate/rfc9990-basic.xml') (Join-Path $folder 'b.xml')

            $first = Get-DmarcAssessmentData -Path (Join-Path $folder '*.xml') -OutputPath $engagement
            $first.NewEvidence | Should -Be 1
            @(Get-ChildItem (Join-Path $engagement 'raw')).Count | Should -Be 1

            $before = (Get-Content (Join-Path $engagement 'normalized' 'dataset.json') -Raw | ConvertFrom-Json).Reports | ConvertTo-Json -Depth 20
            $second = Get-DmarcAssessmentData -Path (Join-Path $folder '*.xml') -OutputPath $engagement
            $second.NewEvidence | Should -Be 0
            $after = (Get-Content (Join-Path $engagement 'normalized' 'dataset.json') -Raw | ConvertFrom-Json).Reports | ConvertTo-Json -Depth 20
            $after | Should -Be $before

            $dataset = Get-Content (Join-Path $engagement 'normalized' 'dataset.json') -Raw | ConvertFrom-Json
            $dataset.Decisions.Decision | Should -Contain 'ExactDuplicate'
        }
    }

    Context 'offline loader' {
        It 'rebuilds the dataset from raw evidence when it is missing' {
            $engagement = Join-Path $TestDrive 'rebuild'
            $null = Import-Fixtures $engagement @('aggregate/rfc9990-basic.xml')
            Remove-Item (Join-Path $engagement 'normalized' 'dataset.json')
            InModuleScope PS-DMARC -Parameters @{ Engagement = $engagement } {
                param($Engagement)
                $dataset = Import-DmarcDataset -Layout (Get-DmarcEngagementLayout -Path $Engagement)
                $dataset.Summary.Messages | Should -Be 49
            }
        }

        It 'stops when evidence was altered' {
            $engagement = Join-Path $TestDrive 'tampered'
            $null = Import-Fixtures $engagement @('aggregate/rfc9990-basic.xml')
            $raw = Get-ChildItem (Join-Path $engagement 'raw') -File | Select-Object -First 1
            Add-Content -LiteralPath $raw.FullName -Value '<!-- changed -->'
            InModuleScope PS-DMARC -Parameters @{ Engagement = $engagement } {
                param($Engagement)
                { Import-DmarcDataset -Layout (Get-DmarcEngagementLayout -Path $Engagement) -Rebuild } | Should -Throw -ErrorId 'PSDmarc.EvidenceTampered*'
            }
        }
    }

    Context 'manifest' {
        BeforeAll {
            $script:ManifestEngagement = Join-Path $TestDrive 'manifest'
            $null = Import-Fixtures $script:ManifestEngagement @('aggregate/rfc9990-basic.xml')
            $script:Manifest = Get-Content (Join-Path $script:ManifestEngagement 'manifest.json') -Raw | ConvertFrom-Json -DateKind String
        }

        It 'records tool, ruleset, catalog and dependency versions' {
            $script:Manifest.Tool.Name | Should -Be 'PS-DMARC'
            $script:Manifest.Tool.Version | Should -Match '^\d+\.\d+\.\d+'
            $script:Manifest.RulesetVersion | Should -Not -BeNullOrEmpty
            $script:Manifest.ProviderCatalogVersion | Should -Match '^\d+\.\d+\.\d+$'
            $script:Manifest.Dependencies.PSObject.Properties.Name | Should -Contain 'Microsoft.Graph.Authentication'
            $script:Manifest.Dependencies.PSObject.Properties.Name | Should -Contain 'ExchangeOnlineManagement'
        }

        It 'lists every evidence file with a correct SHA-256' {
            $script:Manifest.Files.Path | Should -Contain 'normalized/dataset.json'
            foreach ($file in $script:Manifest.Files) {
                $actual = (Get-FileHash (Join-Path $script:ManifestEngagement $file.Path) -Algorithm SHA256).Hash.ToLowerInvariant()
                $actual | Should -Be $file.Sha256
            }
        }

        It 'records run parameters and keeps a history copy' {
            $script:Manifest.Command | Should -Be 'Get-DmarcAssessmentData'
            $script:Manifest.Parameters.OutputPath | Should -Be $script:ManifestEngagement
            @(Get-ChildItem (Join-Path $script:ManifestEngagement 'manifests')).Count | Should -BeGreaterOrEqual 1
        }

        It 'never writes script blocks or secrets' {
            InModuleScope PS-DMARC -Parameters @{ Engagement = $script:ManifestEngagement } {
                param($Engagement)
                $layout = Get-DmarcEngagementLayout -Path $Engagement
                $m = Write-DmarcManifest -Layout $layout -Command 'Test' -Parameters @{ Resolver = { 'x' }; ApiToken = 'abc'; Domain = @('example.org') }
                $m.Parameters.Keys | Should -Be @('Domain')
            }
        }
    }
}
