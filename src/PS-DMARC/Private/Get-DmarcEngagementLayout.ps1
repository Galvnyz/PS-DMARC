function Get-DmarcEngagementLayout {
    <#
    .SYNOPSIS
        Returns (and optionally creates) the engagement folder layout.

    .DESCRIPTION
        One folder per engagement, kept in an approved encrypted location:

          raw/          original report attachment bytes, named <sha256>.<ext>
          quarantine/   files that failed safe unpacking or parsing, with a .reason.json
          normalized/   evidence.json (evidence index) and dataset.json (parsed reports)
          dns/          snapshot.json, every DNS answer used, for offline replay
          output/       report.html, CSV/JSON exports, proposed records, checklist
          manifests/    one manifest per run
          manifest.json the latest run's manifest
          consent-baseline.json  Graph consent state at first connection

        See docs/engagement-folder.md.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [string] $Path,

        [switch] $Create
    )

    if ($Create -and -not (Test-Path -LiteralPath $Path)) {
        $null = New-Item -ItemType Directory -Path $Path -Force
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        throw (New-DmarcError -ErrorId 'EngagementNotFound' -Message "Engagement folder '$Path' does not exist." -Category ObjectNotFound -TargetObject $Path)
    }

    $root = (Resolve-Path -LiteralPath $Path).ProviderPath
    $layout = [pscustomobject]@{
        Root            = $root
        Raw             = Join-Path $root 'raw'
        Quarantine      = Join-Path $root 'quarantine'
        Normalized      = Join-Path $root 'normalized'
        Dns             = Join-Path $root 'dns'
        Output          = Join-Path $root 'output'
        Manifests       = Join-Path $root 'manifests'
        EvidenceIndex   = Join-Path $root 'normalized' 'evidence.json'
        Dataset         = Join-Path $root 'normalized' 'dataset.json'
        DnsSnapshot     = Join-Path $root 'dns' 'snapshot.json'
        Manifest        = Join-Path $root 'manifest.json'
        ConsentBaseline = Join-Path $root 'consent-baseline.json'
    }

    if ($Create) {
        foreach ($folder in $layout.Raw, $layout.Quarantine, $layout.Normalized, $layout.Dns, $layout.Output, $layout.Manifests) {
            if (-not (Test-Path -LiteralPath $folder)) {
                $null = New-Item -ItemType Directory -Path $folder -Force
            }
        }
    }
    $layout
}
