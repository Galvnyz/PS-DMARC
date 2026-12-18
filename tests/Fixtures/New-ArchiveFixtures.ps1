<#
.SYNOPSIS
    Regenerates the binary (ZIP/GZIP) fixtures from the synthetic XML fixtures.

.DESCRIPTION
    Output is deterministic (fixed timestamps), so re-running only changes the
    files when the inputs change. Run from any folder:

        pwsh ./tests/Fixtures/New-ArchiveFixtures.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$fixed = [datetimeoffset]::new(2026, 12, 1, 0, 0, 0, [timespan]::Zero)

function New-Zip {
    param([string] $Path, [hashtable[]] $Entries)
    $stream = [System.IO.File]::Create($Path)
    try {
        $zip = [System.IO.Compression.ZipArchive]::new($stream, [System.IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($item in $Entries) {
                $entry = $zip.CreateEntry($item.Name, [System.IO.Compression.CompressionLevel]::SmallestSize)
                $entry.LastWriteTime = $fixed
                $out = $entry.Open()
                try {
                    if ($item.ContainsKey('Bytes')) { $out.Write($item.Bytes, 0, $item.Bytes.Length) }
                    else {
                        $zeros = [byte[]]::new(1MB)
                        for ($i = 0; $i -lt $item.ZeroMegabytes; $i++) { $out.Write($zeros, 0, $zeros.Length) }
                    }
                }
                finally { $out.Dispose() }
            }
        }
        finally { $zip.Dispose() }
    }
    finally { $stream.Dispose() }
}

function New-Gzip {
    param([string] $Path, [byte[]] $Bytes, [int] $ZeroMegabytes = 0)
    $stream = [System.IO.File]::Create($Path)
    try {
        $gzip = [System.IO.Compression.GZipStream]::new($stream, [System.IO.Compression.CompressionLevel]::SmallestSize)
        try {
            if ($Bytes) { $gzip.Write($Bytes, 0, $Bytes.Length) }
            $zeros = [byte[]]::new(1MB)
            for ($i = 0; $i -lt $ZeroMegabytes; $i++) { $gzip.Write($zeros, 0, $zeros.Length) }
        }
        finally { $gzip.Dispose() }
    }
    finally { $stream.Dispose() }
}

$basic  = [System.IO.File]::ReadAllBytes((Join-Path $root 'aggregate' 'rfc9990-basic.xml'))
$legacy = [System.IO.File]::ReadAllBytes((Join-Path $root 'aggregate' 'rfc7489-legacy.xml'))
$multi  = [System.IO.File]::ReadAllBytes((Join-Path $root 'aggregate' 'rfc9990-multirow.xml'))

# Wrapped versions of valid reports.
New-Gzip -Path (Join-Path $root 'archives' 'receiver.example.com!example.org!1796428800!1796515199.xml.gz') -Bytes $basic
New-Zip  -Path (Join-Path $root 'archives' 'legacy-receiver.example.com!example.org!1796428800!1796515199.zip') -Entries @(@{ Name = 'legacy-receiver.example.com!example.org!1796428800!1796515199.xml'; Bytes = $legacy })
New-Zip  -Path (Join-Path $root 'archives' 'mail.example.com!example.org!1796515200!1796601599.zip') -Entries @(@{ Name = 'mail.example.com!example.org!1796515200!1796601599.xml'; Bytes = $multi })

# Hostile archives.
New-Zip  -Path (Join-Path $root 'hostile' 'zip-bomb.zip') -Entries @(@{ Name = 'report.xml'; ZeroMegabytes = 64 })
New-Gzip -Path (Join-Path $root 'hostile' 'gzip-bomb.xml.gz') -ZeroMegabytes 64
New-Zip  -Path (Join-Path $root 'hostile' 'too-many-entries.zip') -Entries @(1..8 | ForEach-Object { @{ Name = "part$_.xml"; Bytes = $basic } })

$nestedInner = [System.IO.MemoryStream]::new()
$gz = [System.IO.Compression.GZipStream]::new($nestedInner, [System.IO.Compression.CompressionLevel]::SmallestSize, $true)
$gz.Write($basic, 0, $basic.Length); $gz.Dispose()
New-Zip -Path (Join-Path $root 'hostile' 'nested-archive.zip') -Entries @(@{ Name = 'report.xml.gz'; Bytes = $nestedInner.ToArray() })

# Truncated archives: valid headers, missing data.
$good = [System.IO.File]::ReadAllBytes((Join-Path $root 'archives' 'legacy-receiver.example.com!example.org!1796428800!1796515199.zip'))
[System.IO.File]::WriteAllBytes((Join-Path $root 'hostile' 'truncated.zip'), $good[0..([int]($good.Length / 2))])
$goodGz = [System.IO.File]::ReadAllBytes((Join-Path $root 'archives' 'receiver.example.com!example.org!1796428800!1796515199.xml.gz'))
[System.IO.File]::WriteAllBytes((Join-Path $root 'hostile' 'truncated.xml.gz'), $goodGz[0..([int]($goodGz.Length / 2))])

Get-ChildItem (Join-Path $root 'archives'), (Join-Path $root 'hostile') -File | Select-Object Name, Length
