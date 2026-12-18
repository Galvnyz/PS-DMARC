BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'TestHelpers.ps1')
    $script:SourceRoot = Split-Path $script:ModuleManifest -Parent
    Import-Module $script:ModuleManifest -Force
}

AfterAll {
    Remove-Module PS-DMARC -ErrorAction SilentlyContinue
}

Describe 'Module manifest' {
    It 'is valid' {
        { Test-ModuleManifest -Path $script:ModuleManifest -ErrorAction Stop } | Should -Not -Throw
    }

    It 'exports exactly the functions in Public/' {
        $publicFiles = Get-ChildItem (Join-Path $script:SourceRoot 'Public') -Filter '*.ps1' | ForEach-Object BaseName
        $manifest = Import-PowerShellDataFile $script:ModuleManifest
        ($manifest.FunctionsToExport | Sort-Object) | Should -Be ($publicFiles | Sort-Object)
        ((Get-Command -Module PS-DMARC).Name | Sort-Object) | Should -Be ($publicFiles | Sort-Object)
    }

    It 'lists every shipped file in FileList' {
        $manifest = Import-PowerShellDataFile $script:ModuleManifest
        $onDisk = Get-ChildItem $script:SourceRoot -Recurse -File |
            ForEach-Object { [System.IO.Path]::GetRelativePath($script:SourceRoot, $_.FullName).Replace('/', '\') }
        ($manifest.FileList | Sort-Object) | Should -Be ($onDisk | Sort-Object)
    }
}

Describe 'Public command <_>' -ForEach @(
    'Initialize-DmarcAssessment'
    'Get-DmarcAssessmentData'
    'New-DmarcAssessmentReport'
    'Test-DmarcReadiness'
    'Test-DmarcDomainHygiene'
    'Remove-DmarcAssessmentAccess'
    'ConvertFrom-DmarcRecord'
    'ConvertFrom-DmarcAggregateReport'
    'Add-DmarcSenderDecision'
    'Add-DmarcReadinessApproval'
) {
    It 'has comment-based help with a synopsis' {
        (Get-Help $_).Synopsis | Should -Not -BeNullOrEmpty
        (Get-Help $_).Synopsis | Should -Not -Match "^\s*$_\s"
    }

    It 'uses CmdletBinding' {
        (Get-Command $_).CmdletBinding | Should -BeTrue
    }
}

Describe 'Planned commands' {
    It '<Name> reports that it is not implemented yet' -ForEach @(
        @{ Name = 'Remove-DmarcAssessmentAccess'; Params = @{ TenantId = [guid]::Empty; InputPath = 'TestDrive:\'; Confirm = $false } }
    ) {
        { & $Name @Params } | Should -Throw -ErrorId 'PSDmarc.NotImplemented*'
    }

    It 'Remove-DmarcAssessmentAccess supports -WhatIf' {
        (Get-Command Remove-DmarcAssessmentAccess).Parameters.Keys | Should -Contain 'WhatIf'
    }
}

Describe 'Shipped schemas' {
    It 'ships an identical copy of the provider catalog schema' {
        $repo = Get-Content (Join-Path $PSScriptRoot '..' '..' 'schemas' 'provider-catalog.schema.json') -Raw
        $shipped = Get-Content (Join-Path $script:SourceRoot 'data' 'provider-catalog.schema.json') -Raw
        $shipped | Should -Be $repo
    }

    It 'ships an identical copy of the organization overrides schema' {
        $repo = Get-Content (Join-Path $PSScriptRoot '..' '..' 'schemas' 'organization-overrides.schema.json') -Raw
        $shipped = Get-Content (Join-Path $script:SourceRoot 'data' 'organization-overrides.schema.json') -Raw
        $shipped | Should -Be $repo
    }
}
