function Import-DmarcDataset {
    <#
    .SYNOPSIS
        Loads the normalized dataset of an engagement, rebuilding it from raw evidence when needed.

    .DESCRIPTION
        Needs no network access. When normalized/dataset.json is missing,
        older than the evidence index, or -Rebuild is given, the dataset is
        rebuilt from the stored raw files.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Layout,

        [switch] $Rebuild
    )

    $stale = -not (Test-Path -LiteralPath $Layout.Dataset)
    if (-not $stale -and (Test-Path -LiteralPath $Layout.EvidenceIndex)) {
        $stale = (Get-Item -LiteralPath $Layout.EvidenceIndex).LastWriteTimeUtc -gt (Get-Item -LiteralPath $Layout.Dataset).LastWriteTimeUtc
    }
    if ($Rebuild -or $stale) {
        if (-not (Test-Path -LiteralPath $Layout.EvidenceIndex)) {
            throw (New-DmarcError -ErrorId 'NoEvidence' -Message "No evidence in $($Layout.Root). Run Get-DmarcAssessmentData first." -Category ObjectNotFound -TargetObject $Layout.Root)
        }
        return Update-DmarcDataset -Layout $Layout
    }

    $dataset = Read-DmarcJson -Path $Layout.Dataset
    if ($dataset.SchemaVersion -ne $script:PSDmarcConfig.DatasetSchemaVersion) {
        Write-Verbose "Dataset schema $($dataset.SchemaVersion) differs from $($script:PSDmarcConfig.DatasetSchemaVersion); rebuilding from raw evidence."
        return Update-DmarcDataset -Layout $Layout
    }
    $dataset
}
