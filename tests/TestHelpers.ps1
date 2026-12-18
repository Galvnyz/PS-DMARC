# Shared helpers for the Pester suite. Dot-source from BeforeAll.

$script:ModuleManifest = Join-Path $PSScriptRoot '..' 'src' 'PS-DMARC' 'PS-DMARC.psd1'

function New-FakeResolver {
    <#
        Returns a resolver script block backed by a hashtable of
        'name|TYPE' => string[]; unknown names return nothing (a void lookup).
    #>
    param([hashtable] $Zone)
    $data = $Zone.Clone()
    { param($Name, $Type) $data["$($Name.ToLowerInvariant())|$Type"] }.GetNewClosure()
}
