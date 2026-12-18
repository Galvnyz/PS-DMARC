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

$script:FixtureRoot = Join-Path $PSScriptRoot 'Fixtures'

function Get-FixturePath {
    param([Parameter(Mandatory)] [string] $RelativePath)
    Join-Path $script:FixtureRoot $RelativePath
}

function New-GraphResponse {
    <# A fake Invoke-DmarcMgRequest result. #>
    param([int] $StatusCode = 200, [object] $Body = $null, [hashtable] $Headers = @{})
    [pscustomobject]@{ StatusCode = $StatusCode; Headers = $Headers; Body = $Body }
}

function New-GraphContext {
    <# A fake Get-MgContext result. #>
    param(
        [string] $TenantId = '11111111-1111-1111-1111-111111111111',
        [string] $Environment = 'Global',
        [string] $Account = 'tech@example.org',
        [string] $AuthType = 'Delegated',
        [string[]] $Scopes = @('Mail.Read.Shared', 'openid', 'profile')
    )
    [pscustomobject]@{
        TenantId    = $TenantId
        Environment = $Environment
        Account     = $Account
        AuthType    = $AuthType
        Scopes      = $Scopes
        ClientId    = '14d82eec-204b-4c2f-b7e8-296a70dab67e'
    }
}

function ConvertTo-Base64File {
    param([Parameter(Mandatory)] [string] $Path)
    [System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes($Path))
}
