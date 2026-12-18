BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'TestHelpers.ps1')
    Import-Module $script:ModuleManifest -Force
    $script:Tenant = [guid]'11111111-1111-1111-1111-111111111111'

    function script:New-Baseline {
        param([string] $Path, [string] $Status = 'Recorded', [object[]] $Grants = @(), [string] $TenantId = '11111111-1111-1111-1111-111111111111')
        $null = New-Item -ItemType Directory -Path $Path -Force
        $baseline = [ordered]@{
            BaselineVersion = '1.0'; RecordedAt = '2026-12-01T09:00:00Z'; TenantId = $TenantId; Environment = 'Global'
            Account = 'tech@example.org'; Mailbox = 'dmarc@example.org'; ClientAppId = '14d82eec-204b-4c2f-b7e8-296a70dab67e'
            TokenScopes = @('Mail.Read.Shared'); UserId = 'user-1'; ServicePrincipalId = 'sp-1'; Grants = $Grants
            RecordedAfterSignIn = $true; Status = $Status; Reason = $null
        }
        $baseline | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $Path 'consent-baseline.json')
    }

    function script:G { param($Id, $Scope, $Type = 'Principal', $Principal = 'user-1') [pscustomobject]@{ id = $Id; consentType = $Type; principalId = $Principal; resourceId = 'r'; scope = $Scope } }
}

Describe 'Remove-DmarcAssessmentAccess' {
    BeforeEach {
        Mock -ModuleName PS-DMARC Test-DmarcGraphModule { $true }
        Mock -ModuleName PS-DMARC Invoke-DmarcMgConnect { }
        Mock -ModuleName PS-DMARC Get-DmarcMgContext { New-GraphContext -Scopes @('DelegatedPermissionGrant.ReadWrite.All', 'Mail.Read.Shared') }
        $script:CurrentGrants = @()
        $script:ServicePrincipals = @([pscustomobject]@{ id = 'sp-1'; appId = '14d82eec-204b-4c2f-b7e8-296a70dab67e' })
        Mock -ModuleName PS-DMARC Invoke-DmarcMgRequest {
            switch -Wildcard ($Uri) {
                'v1.0/servicePrincipals*' { return New-GraphResponse -Body ([pscustomobject]@{ value = $script:ServicePrincipals }) }
                'v1.0/oauth2PermissionGrants/*' { return New-GraphResponse -StatusCode 204 }
                'v1.0/oauth2PermissionGrants*' { return New-GraphResponse -Body ([pscustomobject]@{ value = $script:CurrentGrants }) }
                default { throw "Unexpected Graph call: $Uri" }
            }
        }
    }

    It 'stops without a baseline and changes nothing' {
        $path = Join-Path $TestDrive 'nobaseline'
        $null = New-Item -ItemType Directory -Path $path
        { Remove-DmarcAssessmentAccess -TenantId $script:Tenant -InputPath $path -Confirm:$false } | Should -Throw -ErrorId 'PSDmarc.BaselineMissing*'
        Should -Invoke -ModuleName PS-DMARC Invoke-DmarcMgConnect -Times 0 -Exactly
    }

    It 'stops when the baseline is for another tenant' {
        $path = Join-Path $TestDrive 'othertenant'
        New-Baseline -Path $path -TenantId '22222222-2222-2222-2222-222222222222'
        { Remove-DmarcAssessmentAccess -TenantId $script:Tenant -InputPath $path -Confirm:$false } | Should -Throw -ErrorId 'PSDmarc.TenantMismatch*'
        Should -Invoke -ModuleName PS-DMARC Invoke-DmarcMgConnect -Times 0 -Exactly
    }

    It 'signs in with only the close-out scope and runs the sign-in guard' {
        $path = Join-Path $TestDrive 'scope'
        New-Baseline -Path $path
        $null = Remove-DmarcAssessmentAccess -TenantId $script:Tenant -InputPath $path -Confirm:$false
        Should -Invoke -ModuleName PS-DMARC Invoke-DmarcMgConnect -Times 1 -Exactly -ParameterFilter { ($Scopes -join ',') -eq 'DelegatedPermissionGrant.ReadWrite.All' }
    }

    It 'stops when the admin token lacks the close-out scope' {
        Mock -ModuleName PS-DMARC Get-DmarcMgContext { New-GraphContext -Scopes @('Mail.Read.Shared') }
        $path = Join-Path $TestDrive 'noscope'
        New-Baseline -Path $path
        { Remove-DmarcAssessmentAccess -TenantId $script:Tenant -InputPath $path -Confirm:$false } | Should -Throw -ErrorId 'PSDmarc.ScopeMissing*'
    }

    It 'removes a grant created during the engagement, narrows an extended one and keeps an unchanged one' {
        $path = Join-Path $TestDrive 'mixed'
        New-Baseline -Path $path -Grants @(
            [ordered]@{ Id = 'g-old'; ConsentType = 'Principal'; PrincipalId = 'user-1'; ResourceId = 'r'; Scope = 'User.Read' }
            [ordered]@{ Id = 'g-tenant'; ConsentType = 'AllPrincipals'; PrincipalId = $null; ResourceId = 'r'; Scope = 'User.Read' }
        )
        $script:CurrentGrants = @(
            (G 'g-old' 'User.Read Mail.Read.Shared DelegatedPermissionGrant.ReadWrite.All')
            (G 'g-tenant' 'User.Read' 'AllPrincipals' $null)
            (G 'g-new' 'Mail.Read.Shared')
            (G 'g-other' 'Mail.Read' 'Principal' 'someone-else')
        )
        $r = Remove-DmarcAssessmentAccess -TenantId $script:Tenant -InputPath $path -Confirm:$false

        ($r.Actions | Where-Object Target -Like 'grant g-new*').Result | Should -Be 'Removed'
        $narrow = $r.Actions | Where-Object Target -Like 'grant g-old*'
        $narrow.Result | Should -Be 'Narrowed'
        $narrow.After | Should -Be 'User.Read'
        ($r.Actions | Where-Object Target -Like 'grant g-tenant*').Result | Should -Be 'Keep'
        @($r.Actions | Where-Object Target -Like 'grant g-other*').Count | Should -Be 0

        Should -Invoke -ModuleName PS-DMARC Invoke-DmarcMgRequest -Times 1 -Exactly -ParameterFilter { $Method -eq 'DELETE' -and $Uri -eq 'v1.0/oauth2PermissionGrants/g-new' }
        Should -Invoke -ModuleName PS-DMARC Invoke-DmarcMgRequest -Times 1 -Exactly -ParameterFilter { $Method -eq 'PATCH' -and $Uri -eq 'v1.0/oauth2PermissionGrants/g-old' -and $Body -eq '{"scope":"User.Read"}' }
        Should -Invoke -ModuleName PS-DMARC Invoke-DmarcMgRequest -Times 0 -Exactly -ParameterFilter { $Uri -like '*g-tenant*' -or $Uri -like '*g-other*' }
    }

    It 'keeps a baseline grant that already had Mail.Read.Shared, unless asked to remove engagement scopes' {
        $path = Join-Path $TestDrive 'review'
        New-Baseline -Path $path -Grants @([ordered]@{ Id = 'g1'; ConsentType = 'Principal'; PrincipalId = 'user-1'; ResourceId = 'r'; Scope = 'User.Read Mail.Read.Shared' })
        $script:CurrentGrants = @((G 'g1' 'User.Read Mail.Read.Shared'))

        $r = Remove-DmarcAssessmentAccess -TenantId $script:Tenant -InputPath $path -Confirm:$false
        ($r.Actions | Where-Object Kind -EQ 'ConsentGrant').Result | Should -Be 'Review'
        Should -Invoke -ModuleName PS-DMARC Invoke-DmarcMgRequest -Times 0 -Exactly -ParameterFilter { $Method -in 'PATCH', 'DELETE' }

        $r = Remove-DmarcAssessmentAccess -TenantId $script:Tenant -InputPath $path -RemoveEngagementScopes -Confirm:$false
        ($r.Actions | Where-Object Kind -EQ 'ConsentGrant').After | Should -Be 'User.Read'
        Should -Invoke -ModuleName PS-DMARC Invoke-DmarcMgRequest -Times 1 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
    }

    It 'changes nothing and writes no record with -WhatIf' {
        $path = Join-Path $TestDrive 'whatif'
        New-Baseline -Path $path
        $script:CurrentGrants = @((G 'g-new' 'Mail.Read.Shared'))
        $r = Remove-DmarcAssessmentAccess -TenantId $script:Tenant -InputPath $path -WhatIf
        ($r.Actions | Where-Object Kind -EQ 'ConsentGrant').Result | Should -Be 'Skipped'
        $r.RecordPath | Should -BeNullOrEmpty
        Should -Invoke -ModuleName PS-DMARC Invoke-DmarcMgRequest -Times 0 -Exactly -ParameterFilter { $Method -in 'PATCH', 'DELETE' }
        @(Get-ChildItem $path -Recurse -Filter 'closeout-*').Count | Should -Be 0
    }

    It 'only reviews when the baseline could not read grants' {
        $path = Join-Path $TestDrive 'unavailable'
        New-Baseline -Path $path -Status 'Unavailable'
        $script:CurrentGrants = @((G 'g1' 'Mail.Read.Shared'))
        $r = Remove-DmarcAssessmentAccess -TenantId $script:Tenant -InputPath $path -Confirm:$false
        ($r.Actions | Where-Object Kind -EQ 'ConsentGrant').Result | Should -Be 'Review'
        Should -Invoke -ModuleName PS-DMARC Invoke-DmarcMgRequest -Times 0 -Exactly -ParameterFilter { $Method -in 'PATCH', 'DELETE' }
    }

    It 'lists the mailbox permission and a new service principal as manual steps with exact commands' {
        $path = Join-Path $TestDrive 'manual'
        New-Baseline -Path $path -Status 'NoServicePrincipal'
        $r = Remove-DmarcAssessmentAccess -TenantId $script:Tenant -InputPath $path -Confirm:$false
        ($r.Actions | Where-Object Kind -EQ 'MailboxPermission').Command | Should -Be "Remove-MailboxPermission -Identity 'dmarc@example.org' -User 'tech@example.org' -AccessRights FullAccess -InheritanceType All -Confirm:`$false"
        ($r.Actions | Where-Object Kind -EQ 'ServicePrincipal').Command | Should -Be 'Remove-MgServicePrincipal -ServicePrincipalId sp-1'
    }

    It 'writes a close-out record and reports failures without stopping' {
        $path = Join-Path $TestDrive 'record'
        New-Baseline -Path $path
        $script:CurrentGrants = @((G 'g-a' 'Mail.Read.Shared'), (G 'g-b' 'Mail.Read.Shared'))
        Mock -ModuleName PS-DMARC Invoke-DmarcMgRequest -ParameterFilter { $Uri -eq 'v1.0/oauth2PermissionGrants/g-a' } { New-GraphResponse -StatusCode 403 }
        $r = Remove-DmarcAssessmentAccess -TenantId $script:Tenant -InputPath $path -Confirm:$false -WarningAction SilentlyContinue
        ($r.Actions | Where-Object Target -Like 'grant g-a*').Result | Should -BeLike 'Failed:*'
        ($r.Actions | Where-Object Target -Like 'grant g-b*').Result | Should -Be 'Removed'
        $r.RecordPath | Should -Exist
        $record = Get-Content $r.RecordPath -Raw | ConvertFrom-Json
        $record.TenantId | Should -Be $script:Tenant.ToString()
        $record.Actions.Count | Should -Be $r.Actions.Count
        $record.OpenItems | Should -Be 2
    }
}
