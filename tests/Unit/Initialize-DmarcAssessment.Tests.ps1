BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'TestHelpers.ps1')
    Import-Module $script:ModuleManifest -Force
    $script:Tenant = [guid]'11111111-1111-1111-1111-111111111111'
}

Describe 'Initialize-DmarcAssessment' {
    BeforeAll {
        $script:Zone = @{
            '_dmarc.example.org|TXT' = @('v=DMARC1; p=quarantine; pct=50; rua=mailto:old@example.org')
            'example.org|TXT'        = @('v=spf1 include:_spf.example.com -all')
            '_spf.example.com|TXT'   = @('v=spf1 ip4:192.0.2.0/24 -all')
            '_dmarc.example.com|TXT' = @('v=DMARC1; p=none')
        }
    }

    Context 'DNS-only run' {
        BeforeAll {
            $script:Out = Join-Path $TestDrive 'init'
            Mock -ModuleName PS-DMARC Invoke-DmarcMgConnect { throw 'must not sign in' }
            $script:Result = Initialize-DmarcAssessment -TenantId $script:Tenant -Domain example.org, example.com -ParkedDomain example.net `
                -ReportAddress 'dmarc@example.org' -SkipSignIn -Resolver (New-FakeResolver $script:Zone) -OutputPath $script:Out
            $script:Records = $script:Result.ProposedRecords
        }

        It 'checks sending and parked domains' {
            $script:Result.Hygiene.Domain | Should -Be @('example.org', 'example.com', 'example.net')
            ($script:Result.Hygiene | Where-Object Domain -EQ 'example.net').Parked | Should -BeTrue
        }

        It 'keeps a stronger existing policy, adds the mailbox to rua and drops pct' {
            $r = $script:Records | Where-Object Name -EQ '_dmarc.example.org'
            $r.Value | Should -Be 'v=DMARC1; p=quarantine; rua=mailto:old@example.org,mailto:dmarc@example.org;'
            $r.Reason | Should -Match 'pct'
        }

        It 'proposes the _report._dmarc record for a domain on another organizational domain' {
            $r = $script:Records | Where-Object Name -EQ 'example.com._report._dmarc.example.org'
            $r.Value | Should -Be 'v=DMARC1'
            $script:Records.Name | Should -Not -Contain 'example.org._report._dmarc.example.org'
        }

        It 'proposes lockdown records for the parked domain' {
            $parked = $script:Records | Where-Object Zone -EQ 'example.net'
            $parked.Value | Should -Contain 'v=spf1 -all'
            $parked.Value | Should -Contain '0 .'
            ($parked | Where-Object Name -EQ '_dmarc.example.net').Value | Should -Match '^v=DMARC1; p=reject;'
        }

        It 'writes the proposals, checklist, hygiene, DNS snapshot and manifest' {
            foreach ($file in 'output/proposed-records.csv', 'output/proposed-records.json', 'output/collection-checklist.md', 'output/hygiene.json', 'dns/snapshot.json', 'manifest.json') {
                Join-Path $script:Out $file | Should -Exist
            }
            $checklist = Get-Content (Join-Path $script:Out 'output' 'collection-checklist.md') -Raw
            $checklist | Should -Match 'Junk Email'
            $checklist | Should -Match '30 days'
            $checklist | Should -Match 'dmarc@example.org'
            $checklist | Should -Match 'never changes DNS'
        }

        It 'never signs in with -SkipSignIn' {
            Should -Invoke -ModuleName PS-DMARC Invoke-DmarcMgConnect -Times 0 -Exactly
            $script:Result.SignedIn | Should -BeFalse
        }

        It 'can replay its own DNS snapshot offline' {
            $r = Test-DmarcDomainHygiene -Domain example.org -DnsSnapshotPath (Join-Path $script:Out 'dns' 'snapshot.json')
            $r.Spf.LookupCount | Should -Be 1
        }
    }

    It 'starts monitoring from scratch for a domain without DMARC' {
        $r = Initialize-DmarcAssessment -TenantId $script:Tenant -Domain example.org -ReportAddress 'dmarc@example.org' -SkipSignIn `
            -Resolver (New-FakeResolver @{}) -OutputPath (Join-Path $TestDrive 'fresh')
        ($r.ProposedRecords | Where-Object Name -EQ '_dmarc.example.org').Value | Should -Be 'v=DMARC1; p=none; rua=mailto:dmarc@example.org;'
    }

    It 'runs the sign-in guard and records the consent baseline unless told not to' {
        Mock -ModuleName PS-DMARC Connect-DmarcGraph { [pscustomobject]@{ TenantId = "$($script:Tenant)"; Environment = 'Global'; Account = 'tech@example.org'; Scopes = @('Mail.Read.Shared') } }
        Mock -ModuleName PS-DMARC Save-DmarcConsentBaseline { [pscustomobject]@{ Status = 'Recorded' } }
        $r = Initialize-DmarcAssessment -TenantId $script:Tenant -Domain example.org -ReportAddress 'dmarc@example.org' `
            -Resolver (New-FakeResolver @{}) -OutputPath (Join-Path $TestDrive 'signed')
        $r.SignedIn | Should -BeTrue
        $r.ConsentBaseline | Should -Be 'Recorded'
        Should -Invoke -ModuleName PS-DMARC Connect-DmarcGraph -Times 1 -Exactly -ParameterFilter { $Mailbox -eq 'dmarc@example.org' }
    }
}
