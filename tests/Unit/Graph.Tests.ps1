BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'TestHelpers.ps1')
    Import-Module $script:ModuleManifest -Force
    $script:Tenant = [guid]'11111111-1111-1111-1111-111111111111'
}

Describe 'Connect-DmarcGraph (sign-in guard)' {
    BeforeEach {
        Mock -ModuleName PS-DMARC Test-DmarcGraphModule { $true }
        Mock -ModuleName PS-DMARC Invoke-DmarcMgConnect { }
        Mock -ModuleName PS-DMARC Get-DmarcMgContext { New-GraphContext }
        Mock -ModuleName PS-DMARC Invoke-DmarcMgRequest { New-GraphResponse -Body ([pscustomobject]@{ id = 'folder' }) }
    }

    It 'connects with an explicit tenant, cloud, process scope and only Mail.Read.Shared' {
        InModuleScope PS-DMARC -Parameters @{ Tenant = $script:Tenant } {
            param($Tenant)
            $c = Connect-DmarcGraph -TenantId $Tenant -Environment Global -Mailbox 'dmarc@example.org'
            $c.Account | Should -Be 'tech@example.org'
            Should -Invoke Invoke-DmarcMgConnect -Times 1 -Exactly -ParameterFilter {
                $TenantId -eq $Tenant -and $Environment -eq 'Global' -and ($Scopes -join ',') -eq 'Mail.Read.Shared'
            }
        }
    }

    It 'checks the mailbox Inbox and Junk Email before anything else' {
        InModuleScope PS-DMARC -Parameters @{ Tenant = $script:Tenant } {
            param($Tenant)
            $null = Connect-DmarcGraph -TenantId $Tenant -Mailbox 'dmarc@example.org'
            Should -Invoke Invoke-DmarcMgRequest -Times 1 -Exactly -ParameterFilter { $Uri -like '*dmarc%40example.org/mailFolders/inbox*' }
            Should -Invoke Invoke-DmarcMgRequest -Times 1 -Exactly -ParameterFilter { $Uri -like '*/mailFolders/junkemail*' }
        }
    }

    It 'stops with <ErrorId> when <Case>' -ForEach @(
        @{ Case = 'the tenant differs';            ErrorId = 'PSDmarc.TenantMismatch';      Context = @{ TenantId = '22222222-2222-2222-2222-222222222222' }; Params = @{} }
        @{ Case = 'the cloud differs';             ErrorId = 'PSDmarc.EnvironmentMismatch'; Context = @{ Environment = 'USGov' }; Params = @{} }
        @{ Case = 'the account differs';           ErrorId = 'PSDmarc.AccountMismatch';     Context = @{ Account = 'someone@example.net' }; Params = @{ Account = 'tech@example.org' } }
        @{ Case = 'the context is app-only';       ErrorId = 'PSDmarc.AppOnlyContext';      Context = @{ AuthType = 'AppOnly' }; Params = @{} }
        @{ Case = 'Mail.Read.Shared is missing';   ErrorId = 'PSDmarc.ScopeMissing';        Context = @{ Scopes = @('User.Read') }; Params = @{} }
    ) {
        $script:Ctx = New-GraphContext @Context
        Mock -ModuleName PS-DMARC Get-DmarcMgContext { $script:Ctx }
        InModuleScope PS-DMARC -Parameters @{ Tenant = $script:Tenant; Params = $Params; ErrorId = $ErrorId } {
            param($Tenant, $Params, $ErrorId)
            { Connect-DmarcGraph -TenantId $Tenant -Mailbox 'dmarc@example.org' @Params } | Should -Throw -ErrorId "$ErrorId*"
            Should -Invoke Invoke-DmarcMgRequest -Times 0 -Exactly
        }
    }

    It 'stops when there is no context' {
        Mock -ModuleName PS-DMARC Get-DmarcMgContext { $null }
        InModuleScope PS-DMARC -Parameters @{ Tenant = $script:Tenant } {
            param($Tenant)
            { Connect-DmarcGraph -TenantId $Tenant -Mailbox 'dmarc@example.org' } | Should -Throw -ErrorId 'PSDmarc.NotSignedIn*'
        }
    }

    It 'stops with a clear error when the account cannot open the mailbox' {
        Mock -ModuleName PS-DMARC Invoke-DmarcMgRequest { New-GraphResponse -StatusCode 403 -Body ([pscustomobject]@{ error = [pscustomobject]@{ message = 'Access is denied.' } }) }
        InModuleScope PS-DMARC -Parameters @{ Tenant = $script:Tenant } {
            param($Tenant)
            { Connect-DmarcGraph -TenantId $Tenant -Mailbox 'dmarc@example.org' } | Should -Throw -ErrorId 'PSDmarc.MailboxAccessDenied*'
        }
    }

    It 'explains how to install the Graph module when it is missing' {
        Mock -ModuleName PS-DMARC Test-DmarcGraphModule { $false }
        InModuleScope PS-DMARC -Parameters @{ Tenant = $script:Tenant } {
            param($Tenant)
            { Connect-DmarcGraph -TenantId $Tenant -Mailbox 'dmarc@example.org' } | Should -Throw '*Install-Module Microsoft.Graph.Authentication*'
        }
    }
}

Describe 'Invoke-DmarcGraphRequest' {
    BeforeEach {
        Mock -ModuleName PS-DMARC Wait-DmarcRetry { }
    }

    It 'follows @odata.nextLink across pages' {
        Mock -ModuleName PS-DMARC Invoke-DmarcMgRequest -ParameterFilter { $Uri -eq 'v1.0/items' } {
            New-GraphResponse -Body ([pscustomobject]@{ value = @(1, 2); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/items?page=2' })
        }
        Mock -ModuleName PS-DMARC Invoke-DmarcMgRequest -ParameterFilter { $Uri -like '*page=2' } {
            New-GraphResponse -Body ([pscustomobject]@{ value = @(3) })
        }
        InModuleScope PS-DMARC {
            @(Invoke-DmarcGraphRequest -Uri 'v1.0/items' -All) | Should -Be @(1, 2, 3)
        }
    }

    It 'retries 429 honouring Retry-After, then succeeds' {
        $script:calls = 0
        Mock -ModuleName PS-DMARC Invoke-DmarcMgRequest {
            $script:calls++
            if ($script:calls -lt 3) { New-GraphResponse -StatusCode 429 -Headers @{ 'Retry-After' = @('7') } }
            else { New-GraphResponse -Body ([pscustomobject]@{ value = @('ok') }) }
        }
        InModuleScope PS-DMARC {
            @(Invoke-DmarcGraphRequest -Uri 'v1.0/x' -All) | Should -Be @('ok')
            Should -Invoke Wait-DmarcRetry -Times 2 -Exactly -ParameterFilter { $Seconds -eq 7 }
        }
    }

    It 'backs off exponentially on 503 without Retry-After' {
        $script:calls = 0
        Mock -ModuleName PS-DMARC Invoke-DmarcMgRequest {
            $script:calls++
            if ($script:calls -lt 3) { New-GraphResponse -StatusCode 503 } else { New-GraphResponse -Body ([pscustomobject]@{ id = 1 }) }
        }
        InModuleScope PS-DMARC {
            (Invoke-DmarcGraphRequest -Uri 'v1.0/x').id | Should -Be 1
            Should -Invoke Wait-DmarcRetry -Times 1 -Exactly -ParameterFilter { $Seconds -eq 2 }
            Should -Invoke Wait-DmarcRetry -Times 1 -Exactly -ParameterFilter { $Seconds -eq 4 }
        }
    }

    It 'gives up after the retry limit' {
        Mock -ModuleName PS-DMARC Invoke-DmarcMgRequest { New-GraphResponse -StatusCode 429 }
        InModuleScope PS-DMARC {
            { Invoke-DmarcGraphRequest -Uri 'v1.0/x' } | Should -Throw -ErrorId 'PSDmarc.GraphThrottled*'
            Should -Invoke Wait-DmarcRetry -Times $script:PSDmarcConfig.GraphMaxRetries -Exactly
        }
    }

    It 'maps <Status> to <ErrorId>' -ForEach @(
        @{ Status = 401; ErrorId = 'PSDmarc.GraphAccessDenied' }
        @{ Status = 403; ErrorId = 'PSDmarc.GraphAccessDenied' }
        @{ Status = 404; ErrorId = 'PSDmarc.GraphNotFound' }
        @{ Status = 500; ErrorId = 'PSDmarc.GraphError' }
    ) {
        $script:Status = $Status
        Mock -ModuleName PS-DMARC Invoke-DmarcMgRequest { New-GraphResponse -StatusCode $script:Status }
        InModuleScope PS-DMARC -Parameters @{ ErrorId = $ErrorId } {
            param($ErrorId)
            { Invoke-DmarcGraphRequest -Uri 'v1.0/x' } | Should -Throw -ErrorId "$ErrorId*"
        }
    }
}

Describe 'Get-DmarcAssessmentData from a mailbox' {
    BeforeAll {
        $script:Basic = ConvertTo-Base64File (Get-FixturePath 'archives/receiver.example.com!example.org!1796428800!1796515199.xml.gz')
        $script:Legacy = ConvertTo-Base64File (Get-FixturePath 'archives/legacy-receiver.example.com!example.org!1796428800!1796515199.zip')
    }

    BeforeEach {
        Mock -ModuleName PS-DMARC Test-DmarcGraphModule { $true }
        Mock -ModuleName PS-DMARC Invoke-DmarcMgConnect { }
        Mock -ModuleName PS-DMARC Get-DmarcMgContext { New-GraphContext }
        Mock -ModuleName PS-DMARC Wait-DmarcRetry { }

        $script:Throttled = $false
        Mock -ModuleName PS-DMARC Invoke-DmarcMgRequest {
            switch -Wildcard ($Uri) {
                '*/mailFolders/inbox`?$select=id' { return New-GraphResponse -Body ([pscustomobject]@{ id = 'inbox' }) }
                '*/mailFolders/junkemail`?$select=id' { return New-GraphResponse -Body ([pscustomobject]@{ id = 'junk' }) }
                'v1.0/me*' { return New-GraphResponse -Body ([pscustomobject]@{ id = 'user-1'; userPrincipalName = 'tech@example.org' }) }
                'v1.0/servicePrincipals*' { return New-GraphResponse -StatusCode 403 }
                '*$skip=50' {
                    return New-GraphResponse -Body ([pscustomobject]@{ value = @([pscustomobject]@{ id = 'm2'; receivedDateTime = '2026-12-06T02:00:00Z'; hasAttachments = $false }) })
                }
                '*/mailFolders/inbox/messages*' {
                    if (-not $script:Throttled) { $script:Throttled = $true; return New-GraphResponse -StatusCode 429 -Headers @{ 'Retry-After' = '1' } }
                    return New-GraphResponse -Body ([pscustomobject]@{
                        value = @([pscustomobject]@{ id = 'm1'; receivedDateTime = '2026-12-06T01:00:00Z'; hasAttachments = $true })
                        '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/users/dmarc%40example.org/mailFolders/inbox/messages?$skip=50'
                    })
                }
                '*/mailFolders/junkemail/messages*' {
                    return New-GraphResponse -Body ([pscustomobject]@{ value = @([pscustomobject]@{ id = 'm3'; receivedDateTime = '2026-12-06T03:00:00Z'; hasAttachments = $true }) })
                }
                '*/messages/m1/attachments' {
                    return New-GraphResponse -Body ([pscustomobject]@{ value = @(
                        [pscustomobject]@{ '@odata.type' = '#microsoft.graph.fileAttachment'; id = 'a1'; name = 'report.xml.gz'; contentType = 'application/gzip'; size = 900; contentBytes = $script:Basic }
                        [pscustomobject]@{ '@odata.type' = '#microsoft.graph.fileAttachment'; id = 'a2'; name = 'logo.png'; contentType = 'image/png'; size = 10; contentBytes = 'AAAA' }
                    ) })
                }
                '*/messages/m3/attachments' {
                    return New-GraphResponse -Body ([pscustomobject]@{ value = @(
                        [pscustomobject]@{ '@odata.type' = '#microsoft.graph.fileAttachment'; id = 'a3'; name = 'legacy.zip'; contentType = 'application/zip'; size = 900; contentBytes = $script:Legacy }
                    ) })
                }
                default { throw "Unexpected Graph call: $Uri" }
            }
        }
    }

    It 'reads Inbox and Junk, pages, retries throttling and stores only report attachments' {
        $engagement = Join-Path $TestDrive 'mbx'
        $r = Get-DmarcAssessmentData -TenantId $script:Tenant -Mailbox 'dmarc@example.org' -OutputPath $engagement -WarningAction SilentlyContinue
        $r.Messages | Should -Be 3
        $r.NewEvidence | Should -Be 2
        $r.IgnoredAttachments | Should -Be 1
        $r.Reports | Should -Be 2
        Should -Invoke -ModuleName PS-DMARC Wait-DmarcRetry -Times 1 -Exactly

        $index = (Get-Content (Join-Path $engagement 'normalized' 'evidence.json') -Raw | ConvertFrom-Json).Entries
        $junk = $index | Where-Object { $_.Sources.Folder -contains 'JunkEmail' }
        $junk.Sources[0].MessageId | Should -Be 'm3'
        $junk.Sources[0].AttachmentId | Should -Be 'a3'
        $junk.Sources[0].Mailbox | Should -Be 'dmarc@example.org'
    }

    It 'filters by received date range' {
        $engagement = Join-Path $TestDrive 'range'
        $start = [datetime]::new(2026, 12, 1, 0, 0, 0, [DateTimeKind]::Utc)
        $null = Get-DmarcAssessmentData -TenantId $script:Tenant -Mailbox 'dmarc@example.org' -OutputPath $engagement -Start $start -End $start.AddDays(10) -WarningAction SilentlyContinue
        Should -Invoke -ModuleName PS-DMARC Invoke-DmarcMgRequest -ParameterFilter {
            $Uri -like '*inbox/messages*' -and [uri]::UnescapeDataString($Uri) -like '*receivedDateTime ge 2026-12-01T00:00:00Z and receivedDateTime lt 2026-12-11T00:00:00Z*'
        }
    }

    It 'is idempotent: a second run downloads nothing new' {
        $engagement = Join-Path $TestDrive 'twice'
        $null = Get-DmarcAssessmentData -TenantId $script:Tenant -Mailbox 'dmarc@example.org' -OutputPath $engagement -WarningAction SilentlyContinue
        $second = Get-DmarcAssessmentData -TenantId $script:Tenant -Mailbox 'dmarc@example.org' -OutputPath $engagement -WarningAction SilentlyContinue
        $second.NewEvidence | Should -Be 0
        $second.SkippedMessages | Should -Be 2
        $second.Reports | Should -Be 2
    }

    It 'records a consent baseline once, and warns when grants cannot be read' {
        $engagement = Join-Path $TestDrive 'consent'
        $null = Get-DmarcAssessmentData -TenantId $script:Tenant -Mailbox 'dmarc@example.org' -OutputPath $engagement -WarningVariable warnings -WarningAction SilentlyContinue
        $baseline = Get-Content (Join-Path $engagement 'consent-baseline.json') -Raw | ConvertFrom-Json
        $baseline.Status | Should -Be 'Unavailable'
        $baseline.TokenScopes | Should -Contain 'Mail.Read.Shared'
        $baseline.ClientAppId | Should -Be '14d82eec-204b-4c2f-b7e8-296a70dab67e'
        ($warnings -join ' ') | Should -Match 'Consent baseline incomplete'
        $first = (Get-Item (Join-Path $engagement 'consent-baseline.json')).LastWriteTimeUtc
        $null = Get-DmarcAssessmentData -TenantId $script:Tenant -Mailbox 'dmarc@example.org' -OutputPath $engagement -WarningAction SilentlyContinue
        (Get-Item (Join-Path $engagement 'consent-baseline.json')).LastWriteTimeUtc | Should -Be $first
    }

    It 'stops before retrieval on a tenant mismatch' {
        Mock -ModuleName PS-DMARC Get-DmarcMgContext { New-GraphContext -TenantId '22222222-2222-2222-2222-222222222222' }
        $engagement = Join-Path $TestDrive 'mismatch'
        { Get-DmarcAssessmentData -TenantId $script:Tenant -Mailbox 'dmarc@example.org' -OutputPath $engagement } | Should -Throw -ErrorId 'PSDmarc.TenantMismatch*'
        Should -Invoke -ModuleName PS-DMARC Invoke-DmarcMgRequest -Times 0 -Exactly
        Join-Path $engagement 'normalized' 'evidence.json' | Should -Not -Exist
    }
}

Describe 'Save-DmarcConsentBaseline' {
    It 'records existing grants for this user and for all principals' {
        Mock -ModuleName PS-DMARC Invoke-DmarcMgRequest {
            switch -Wildcard ($Uri) {
                'v1.0/me*' { New-GraphResponse -Body ([pscustomobject]@{ id = 'user-1' }) }
                'v1.0/servicePrincipals*' { New-GraphResponse -Body ([pscustomobject]@{ value = @([pscustomobject]@{ id = 'sp-1'; appId = '14d82eec-204b-4c2f-b7e8-296a70dab67e' }) }) }
                'v1.0/oauth2PermissionGrants*' {
                    New-GraphResponse -Body ([pscustomobject]@{ value = @(
                        [pscustomobject]@{ id = 'g1'; consentType = 'Principal'; principalId = 'user-1'; resourceId = 'r'; scope = 'Mail.Read.Shared' }
                        [pscustomobject]@{ id = 'g2'; consentType = 'Principal'; principalId = 'someone-else'; resourceId = 'r'; scope = 'User.Read' }
                        [pscustomobject]@{ id = 'g3'; consentType = 'AllPrincipals'; principalId = $null; resourceId = 'r'; scope = 'User.Read' }
                    ) })
                }
            }
        }
        $engagement = Join-Path $TestDrive 'baseline'
        InModuleScope PS-DMARC -Parameters @{ Engagement = $engagement } {
            param($Engagement)
            $layout = Get-DmarcEngagementLayout -Path $Engagement -Create
            $connection = [pscustomobject]@{ TenantId = 't'; Environment = 'Global'; Account = 'tech@example.org'; Scopes = @('Mail.Read.Shared') }
            $b = Save-DmarcConsentBaseline -Layout $layout -Connection $connection
            $b.Status | Should -Be 'Recorded'
            $b.ServicePrincipalId | Should -Be 'sp-1'
            $b.Grants.Id | Should -Be @('g1', 'g3')
        }
    }
}

Describe 'Get-DmarcAssessmentData -ArrivalCheck' {
    BeforeEach {
        Mock -ModuleName PS-DMARC Test-DmarcGraphModule { $true }
        Mock -ModuleName PS-DMARC Invoke-DmarcMgConnect { }
        Mock -ModuleName PS-DMARC Get-DmarcMgContext { New-GraphContext }
        Mock -ModuleName PS-DMARC Invoke-DmarcMgRequest {
            switch -Wildcard ($Uri) {
                '*mailFolders/inbox`?`$select=id' { New-GraphResponse -Body ([pscustomobject]@{ id = 'i' }); break }
                '*mailFolders/junkemail`?`$select=id' { New-GraphResponse -Body ([pscustomobject]@{ id = 'j' }); break }
                '*inbox/messages*' {
                    New-GraphResponse -Body ([pscustomobject]@{ value = @(
                        [pscustomobject]@{ id = '1'; hasAttachments = $true; subject = 'Report Domain: example.org Submitter: receiver.example.com Report-ID: <1>'; from = [pscustomobject]@{ emailAddress = [pscustomobject]@{ address = 'noreply@receiver.example.com' } } }
                        [pscustomobject]@{ id = '2'; hasAttachments = $true; subject = 'Report domain: example.org Submitter: mail.example.com Report-ID: 2'; from = [pscustomobject]@{ emailAddress = [pscustomobject]@{ address = 'dmarc@mail.example.com' } } }
                    ) })
                }
                '*junkemail/messages*' {
                    New-GraphResponse -Body ([pscustomobject]@{ value = @(
                        [pscustomobject]@{ id = '3'; hasAttachments = $true; subject = 'Report Domain: example.org Submitter: legacy-receiver.example.com Report-ID: 3'; from = [pscustomobject]@{ emailAddress = [pscustomobject]@{ address = 'dmarc@legacy-receiver.example.com' } } }
                    ) })
                }
            }
        }
    }

    It 'counts reports per domain, reporter and folder without downloading attachments' {
        $r = Get-DmarcAssessmentData -TenantId $script:Tenant -Mailbox 'dmarc@example.org' -ArrivalCheck -Domain example.org -WarningAction SilentlyContinue
        $r.Total | Should -Be 3
        $r.JunkEmail | Should -Be 1
        ($r.ByDomain | Where-Object Name -EQ 'example.org').Reports | Should -Be 3
        $r.ByReporter.Name | Should -Contain 'legacy-receiver.example.com'
        Should -Invoke -ModuleName PS-DMARC Invoke-DmarcMgRequest -Times 0 -Exactly -ParameterFilter { $Uri -like '*/attachments*' }
    }

    It 'warns about Junk Email and about domains with no reports' {
        $null = Get-DmarcAssessmentData -TenantId $script:Tenant -Mailbox 'dmarc@example.org' -ArrivalCheck -Domain example.org, example.net -WarningVariable w -WarningAction SilentlyContinue
        ($w -join "`n") | Should -Match 'Junk Email'
        ($w -join "`n") | Should -Match 'No reports yet for example.net'
        ($w -join "`n") | Should -Not -Match 'No reports yet for example.org'
    }
}
