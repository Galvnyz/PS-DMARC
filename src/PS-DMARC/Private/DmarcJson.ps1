function Write-DmarcJson {
    <#
    .SYNOPSIS
        Writes an object as UTF-8 JSON (no BOM, LF line endings) for stable, diffable evidence files.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $Path,

        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $InputObject
    )

    $json = ConvertTo-Json -InputObject $InputObject -Depth 32
    $json = $json -replace "`r`n", "`n"
    $directory = Split-Path -Path $Path -Parent
    if ($directory -and -not (Test-Path -LiteralPath $directory)) {
        $null = New-Item -ItemType Directory -Path $directory -Force
    }
    [System.IO.File]::WriteAllText($Path, $json + "`n", [System.Text.UTF8Encoding]::new($false))
}

function Read-DmarcJson {
    <#
    .SYNOPSIS
        Reads a JSON evidence file. Dates stay strings so data round-trips exactly.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [string] $Path
    )

    $text = [System.IO.File]::ReadAllText($Path)
    ConvertFrom-Json -InputObject $text -Depth 64 -DateKind String -NoEnumerate
}
