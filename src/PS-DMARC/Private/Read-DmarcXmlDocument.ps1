function Read-DmarcXmlDocument {
    <#
    .SYNOPSIS
        Loads untrusted XML bytes into an XmlDocument, safely.

    .DESCRIPTION
        Aggregate reports come from third parties, so they are treated as
        hostile input:

          - DTD processing is prohibited, which blocks entity expansion
            ("billion laughs") and external entities (XXE).
          - No XmlResolver is set, so nothing outside the document is fetched.
          - The document size is capped.

        Throws on malformed or disallowed input; the caller isolates the file.
    #>
    [CmdletBinding()]
    [OutputType([System.Xml.XmlDocument])]
    param(
        [Parameter(Mandatory)]
        [byte[]] $Bytes,

        [long] $MaxCharacters = $script:PSDmarcConfig.MaxDecompressedBytes
    )

    $settings = [System.Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = $MaxCharacters
    $settings.MaxCharactersFromEntities = 0
    $settings.IgnoreComments = $true
    $settings.IgnoreProcessingInstructions = $true
    $settings.CloseInput = $true

    $stream = [System.IO.MemoryStream]::new($Bytes, $false)
    $reader = [System.Xml.XmlReader]::Create($stream, $settings)
    try {
        $document = [System.Xml.XmlDocument]::new()
        $document.XmlResolver = $null
        $document.Load($reader)
        # Return the document itself, not its enumerated child nodes.
        , $document
    }
    finally {
        $reader.Dispose()
    }
}
