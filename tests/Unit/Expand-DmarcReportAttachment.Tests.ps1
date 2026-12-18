BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'TestHelpers.ps1')
    Import-Module $script:ModuleManifest -Force
}

Describe 'Expand-DmarcReportAttachment' {
    It 'passes plain XML through' {
        $bytes = [System.IO.File]::ReadAllBytes((Get-FixturePath 'aggregate/rfc9990-basic.xml'))
        InModuleScope PS-DMARC -Parameters @{ Bytes = $bytes } {
            param($Bytes)
            $r = Expand-DmarcReportAttachment -Bytes $Bytes -Name 'a.xml'
            $r.Status | Should -Be 'Ok'
            $r.Container | Should -Be 'Xml'
            $r.Documents | Should -HaveCount 1
        }
    }

    It 'unpacks <Container> by content, not by name' -ForEach @(
        @{ Container = 'Gzip'; Path = 'archives/receiver.example.com!example.org!1796428800!1796515199.xml.gz' }
        @{ Container = 'Zip';  Path = 'archives/legacy-receiver.example.com!example.org!1796428800!1796515199.zip' }
    ) {
        $bytes = [System.IO.File]::ReadAllBytes((Get-FixturePath $Path))
        InModuleScope PS-DMARC -Parameters @{ Bytes = $bytes; Container = $Container } {
            param($Bytes, $Container)
            $r = Expand-DmarcReportAttachment -Bytes $Bytes -Name 'misleading-name.txt'
            $r.Status | Should -Be 'Ok'
            $r.Container | Should -Be $Container
            [System.Text.Encoding]::UTF8.GetString($r.Documents[0].Bytes) | Should -Match '<feedback'
        }
    }

    It 'quarantines <Name>' -ForEach @(
        @{ Name = 'a zip bomb';            Path = 'hostile/zip-bomb.zip';          Reason = 'zip bomb' }
        @{ Name = 'a gzip bomb';           Path = 'hostile/gzip-bomb.xml.gz';      Reason = 'gzip bomb' }
        @{ Name = 'too many entries';      Path = 'hostile/too-many-entries.zip';  Reason = 'entries' }
        @{ Name = 'a nested archive';      Path = 'hostile/nested-archive.zip';    Reason = 'nested' }
        @{ Name = 'a truncated zip';       Path = 'hostile/truncated.zip';         Reason = 'corrupt' }
    ) {
        $bytes = [System.IO.File]::ReadAllBytes((Get-FixturePath $Path))
        InModuleScope PS-DMARC -Parameters @{ Bytes = $bytes; Reason = $Reason } {
            param($Bytes, $Reason)
            $r = Expand-DmarcReportAttachment -Bytes $Bytes
            $r.Status | Should -Be 'Quarantined'
            $r.Reason | Should -Match $Reason
            $r.Documents | Should -BeNullOrEmpty
        }
    }

    It 'quarantines an attachment over the size limit' {
        InModuleScope PS-DMARC {
            $r = Expand-DmarcReportAttachment -Bytes ([byte[]]::new(2048)) -MaxAttachmentBytes 1024
            $r.Status | Should -Be 'Quarantined'
            $r.Reason | Should -Match 'over the 1024-byte limit'
        }
    }

    It 'honours a lower decompressed-size limit' {
        $bytes = [System.IO.File]::ReadAllBytes((Get-FixturePath 'archives/receiver.example.com!example.org!1796428800!1796515199.xml.gz'))
        InModuleScope PS-DMARC -Parameters @{ Bytes = $bytes } {
            param($Bytes)
            (Expand-DmarcReportAttachment -Bytes $Bytes -MaxDecompressedBytes 100).Status | Should -Be 'Quarantined'
        }
    }

    It 'quarantines empty and unknown data' {
        InModuleScope PS-DMARC {
            (Expand-DmarcReportAttachment -Bytes ([byte[]]@())).Reason | Should -Match 'empty'
            (Expand-DmarcReportAttachment -Bytes ([System.Text.Encoding]::ASCII.GetBytes('hello'))).Reason | Should -Match 'Not XML'
        }
    }
}
