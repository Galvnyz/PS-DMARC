BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'TestHelpers.ps1')
    Import-Module $script:ModuleManifest -Force
    $script:Tenant = [guid]'11111111-1111-1111-1111-111111111111'
}

Describe 'Sign-in error paths' {
    BeforeEach {
        Mock -ModuleName PS-DMARC Test-DmarcGraphModule { $true }
        Mock -ModuleName PS-DMARC Invoke-DmarcMgConnect { }
        Mock -ModuleName PS-DMARC Wait-DmarcRetry { }
        Mock -ModuleName PS-DMARC Get-DmarcMgContext { New-GraphContext }
        Mock -ModuleName PS-DMARC Invoke-DmarcMgRequest { New-GraphResponse -Body ([pscustomobject]@{ id = 'x'; value = @() }) }
    }

    Context 'tenant mismatch stops before retrieval' {
        BeforeEach {
            Mock -ModuleName PS-DMARC Get-DmarcMgContext { New-GraphContext -TenantId '22222222-2222-2222-2222-222222222222' }
        }

        It 'in <Name>' -ForEach @(
            @{ Name = 'Get-DmarcAssessmentData'; Run = { param($T, $D) Get-DmarcAssessmentData -TenantId $T -Mailbox 'dmarc@example.org' -OutputPath $D } }
            @{ Name = 'Get-DmarcAssessmentData -ArrivalCheck'; Run = { param($T, $D) $null = $D; Get-DmarcAssessmentData -TenantId $T -Mailbox 'dmarc@example.org' -ArrivalCheck -Domain example.org } }
            @{ Name = 'Initialize-DmarcAssessment'; Run = { param($T, $D) Initialize-DmarcAssessment -TenantId $T -Domain example.org -ReportAddress 'dmarc@example.org' -Resolver { param($Name, $Type) $null = $Name, $Type } -OutputPath $D } }
        ) {
            $folder = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
            { & $Run $script:Tenant $folder } | Should -Throw -ErrorId 'PSDmarc.TenantMismatch*'
            Should -Invoke -ModuleName PS-DMARC Invoke-DmarcMgRequest -Times 0 -Exactly
            Join-Path $folder 'consent-baseline.json' | Should -Not -Exist
            @(Get-ChildItem (Join-Path $folder 'raw') -File -ErrorAction SilentlyContinue).Count | Should -Be 0
        }
    }

    It 'explains a missing permission and who can fix it' {
        Mock -ModuleName PS-DMARC Get-DmarcMgContext { New-GraphContext -Scopes @('User.Read') }
        $err = { Get-DmarcAssessmentData -TenantId $script:Tenant -Mailbox 'dmarc@example.org' -OutputPath (Join-Path $TestDrive 'scope') } |
            Should -Throw -ErrorId 'PSDmarc.ScopeMissing*' -PassThru
        $err.Exception.Message | Should -Match 'Mail\.Read\.Shared'
        $err.Exception.Message | Should -Match 'administrator may need to grant consent'
        $err.Exception.Message | Should -Match 'Nothing was retrieved'
    }

    It 'explains an expired or revoked token during collection' {
        Mock -ModuleName PS-DMARC Invoke-DmarcMgRequest -ParameterFilter { $Uri -like '*/messages*' } {
            New-GraphResponse -StatusCode 401 -Body ([pscustomobject]@{ error = [pscustomobject]@{ message = 'Lifetime validation failed, the token is expired.' } })
        }
        $err = { Get-DmarcAssessmentData -TenantId $script:Tenant -Mailbox 'dmarc@example.org' -OutputPath (Join-Path $TestDrive 'expired') -WarningAction SilentlyContinue } |
            Should -Throw -ErrorId 'PSDmarc.GraphAccessDenied*' -PassThru
        $err.Exception.Message | Should -Match 'token expired'
        $err.Exception.Message | Should -Match 'Sign in again'
        $err.Exception.Message | Should -Match 'Lifetime validation failed'
    }

    It 'explains lost mailbox access' {
        Mock -ModuleName PS-DMARC Invoke-DmarcMgRequest -ParameterFilter { $Uri -like '*/mailFolders/inbox?*' } { New-GraphResponse -StatusCode 403 }
        $err = { Get-DmarcAssessmentData -TenantId $script:Tenant -Mailbox 'dmarc@example.org' -OutputPath (Join-Path $TestDrive 'mbx') } |
            Should -Throw -ErrorId 'PSDmarc.MailboxAccessDenied*' -PassThru
        $err.Exception.Message | Should -Match 'Full Access'
    }
}

Describe 'External report destinations' {
    BeforeAll {
        $script:External = @{
            '_dmarc.example.org|TXT' = @('v=DMARC1; p=none; rua=mailto:reports@example.net')
            'example.org|TXT'        = @('v=spf1 -all')
        }
    }

    It 'flags an external rua without _report._dmarc in the hygiene check and proposes the record' {
        $r = Test-DmarcDomainHygiene -Domain example.org -Resolver (New-FakeResolver $script:External)
        ($r.Findings | Where-Object Check -EQ 'Reporting').Severity | Should -BeIn 'High', 'Medium'
        $r.ProposedRecords.Name | Should -Contain 'example.org._report._dmarc.example.net'
    }

    It 'blocks readiness until the external destination is verified' {
        $engagement = Join-Path $TestDrive 'external'
        $null = Get-DmarcAssessmentData -Path (Get-FixturePath 'attribution/rfc9990-attribution.xml') -OutputPath $engagement
        $r = Test-DmarcReadiness -InputPath $engagement -Domain example.org -Resolver (New-FakeResolver $script:External) -WarningAction SilentlyContinue
        ($r.Checks | Where-Object Name -EQ 'DnsValid').Status | Should -Be 'Fail'
        ($r.Checks | Where-Object Name -EQ 'DnsValid').Detail | Should -Match '_report\._dmarc'

        $verified = $script:External.Clone()
        $verified['example.org._report._dmarc.example.net|TXT'] = @('v=DMARC1')
        $r = Test-DmarcReadiness -InputPath $engagement -Domain example.org -Resolver (New-FakeResolver $verified) -WarningAction SilentlyContinue
        ($r.Checks | Where-Object Name -EQ 'DnsValid').Status | Should -Be 'Pass'
    }
}
