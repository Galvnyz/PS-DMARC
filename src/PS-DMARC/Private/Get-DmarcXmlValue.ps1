function Get-DmarcXmlNode {
    <#
    .SYNOPSIS
        Selects child elements by a slash-separated path of local names, ignoring namespaces.

    .DESCRIPTION
        RFC 9990 reports use the urn:ietf:params:xml:ns:dmarc-2.0 namespace and
        RFC 7489 reports usually use none. Matching on local names lets one
        parser read both.
    #>
    [CmdletBinding()]
    [OutputType([System.Xml.XmlNode])]
    param(
        [Parameter(Mandatory)]
        [System.Xml.XmlNode] $Node,

        [Parameter(Mandatory)]
        [ValidatePattern('^[A-Za-z_][A-Za-z0-9_]*(/[A-Za-z_][A-Za-z0-9_]*)*$')]
        [string] $Path
    )

    $xpath = ($Path -split '/' | ForEach-Object { "*[local-name()='$_']" }) -join '/'
    $Node.SelectNodes($xpath)
}

function Get-DmarcXmlValue {
    <#
    .SYNOPSIS
        Returns the trimmed text of the first element at a local-name path, or $null.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [System.Xml.XmlNode] $Node,

        [Parameter(Mandatory)]
        [string] $Path
    )

    $found = Get-DmarcXmlNode -Node $Node -Path $Path | Select-Object -First 1
    if ($null -eq $found) { return $null }
    $text = $found.InnerText.Trim()
    if ($text) { $text } else { $null }
}
