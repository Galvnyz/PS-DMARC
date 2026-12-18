function ConvertFrom-DmarcAggregateReport {
    <#
    .SYNOPSIS
        Parses a DMARC aggregate report (RFC 9990 or legacy RFC 7489) into normalized objects.

    .DESCRIPTION
        Reads one aggregate report and returns a PSDmarc.AggregateReport with
        the report metadata, the published policy and one row per <record>.

        Both formats are supported:
          - RFC 9990, detected by the urn:ietf:params:xml:ns:dmarc-2.0
            namespace. Captures discovery_method (psl/treewalk), testing, np,
            psd and the DKIM selector.
          - RFC 7489 (legacy), with no namespace or the old draft namespace.
            Captures pct, which RFC 9989 has since removed.

        Input is handled as untrusted: -Path and -Content accept XML, ZIP or
        GZIP data and unpack it within size limits; XML is loaded with DTD
        processing prohibited and no external resolution. Invalid input throws
        an error with ID PSDmarc.InvalidReport.

        Message volumes are always weighted by each row's <count>.

    .PARAMETER Path
        Path to a report file (.xml, .zip, .gz).

    .PARAMETER Content
        Raw report bytes (XML, ZIP or GZIP).

    .PARAMETER Name
        A name for -Content, used in messages.

    .EXAMPLE
        ConvertFrom-DmarcAggregateReport -Path .\receiver.example.com!example.org!1796428800!1796515199.xml.gz

    .EXAMPLE
        Get-ChildItem .\reports -File | ConvertFrom-DmarcAggregateReport |
            ForEach-Object Rows | Measure-Object Count -Sum

    .OUTPUTS
        PSDmarc.AggregateReport
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType('PSDmarc.AggregateReport')]
    param(
        [Parameter(Mandatory, Position = 0, ParameterSetName = 'Path', ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [Alias('FullName', 'LiteralPath')]
        [string] $Path,

        [Parameter(Mandatory, ParameterSetName = 'Content')]
        [byte[]] $Content,

        [Parameter(ParameterSetName = 'Content')]
        [string] $Name = 'report'
    )

    process {
        if ($PSCmdlet.ParameterSetName -eq 'Path') {
            $resolved = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath
            $Content  = [System.IO.File]::ReadAllBytes($resolved)
            $Name     = [System.IO.Path]::GetFileName($resolved)
        }

        $expanded = Expand-DmarcReportAttachment -Bytes $Content -Name $Name
        if ($expanded.Status -ne 'Ok') {
            $PSCmdlet.WriteError((New-DmarcError -ErrorId 'InvalidReport' -Message "${Name}: $($expanded.Reason)" -Category InvalidData -TargetObject $Name))
            return
        }

        foreach ($document in $expanded.Documents) {
            try {
                ConvertFrom-DmarcAggregateXml -Bytes $document.Bytes -Name $document.Name
            }
            catch {
                $PSCmdlet.WriteError((New-DmarcError -ErrorId 'InvalidReport' -Message "$($document.Name): $(Get-DmarcExceptionMessage $_)" -Category InvalidData -TargetObject $Name))
            }
        }
    }
}
