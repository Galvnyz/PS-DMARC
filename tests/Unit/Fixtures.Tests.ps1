# Guards the rule that fixtures are synthetic: only reserved domains and
# documentation IP ranges may appear.

BeforeDiscovery {
    $script:FixtureFiles = Get-ChildItem (Join-Path $PSScriptRoot '..' 'Fixtures') -Recurse -File -Include '*.xml', '*.json' |
        ForEach-Object { @{ Path = $_.FullName; Name = $_.Name; Hostile = ($_.Directory.Name -eq 'hostile') } }
}

Describe 'Fixture <Name>' -ForEach $script:FixtureFiles {
    BeforeAll {
        $script:Text = Get-Content -LiteralPath $Path -Raw
    }

    It 'uses only reserved example domains' {
        $domains = [regex]::Matches($script:Text, '(?i)\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b').Value |
            Where-Object { $_ -notmatch '^(urn|xml)' } |
            Sort-Object -Unique
        $bad = $domains | Where-Object { $_ -notmatch '(?i)(^|\.)example\.(org|net|com)$' }
        $bad | Should -BeNullOrEmpty
    }

    It 'uses only documentation IP ranges' {
        $ipv4 = [regex]::Matches($script:Text, '\b\d{1,3}(?:\.\d{1,3}){3}\b').Value
        $bad = $ipv4 | Where-Object { $_ -notmatch '^(192\.0\.2|198\.51\.100|203\.0\.113)\.' }
        $bad | Should -BeNullOrEmpty
    }

    # Hostile fixtures are meant to fail; their tests are in Expand-DmarcReportAttachment.Tests.ps1.
    It 'parses as XML with DTD processing prohibited' -Skip:($Name -notlike '*.xml' -or $Hostile) {
        $settings = [System.Xml.XmlReaderSettings]::new()
        $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
        $settings.XmlResolver = $null
        $reader = [System.Xml.XmlReader]::Create($Path, $settings)
        try { { while ($reader.Read()) { } } | Should -Not -Throw }
        finally { $reader.Dispose() }
    }
}
