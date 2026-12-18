function Resolve-DmarcDnsRecord {
    <#
    .SYNOPSIS
        Default DNS resolver used by the hygiene and SPF checks.

    .DESCRIPTION
        Returns record data as strings:
          - TXT: each record's strings joined without separators (RFC 7208 section 3.3)
          - MX:  "<preference> <exchange>", for example "0 ." for a null MX

        Uses Resolve-DnsName, which is available on Windows. On other platforms
        it warns and returns nothing until a cross-platform resolver is chosen.
        Every command that reaches DNS accepts a -Resolver script block with
        the same (Name, Type) signature, which is how tests and offline replays
        of a recorded DNS snapshot run deterministically.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string] $Name,

        [ValidateSet('TXT', 'MX')]
        [string] $Type = 'TXT'
    )

    if (-not (Get-Command -Name Resolve-DnsName -ErrorAction SilentlyContinue)) {
        Write-Warning "No DNS resolver available on this platform. Pass -Resolver to look up '$Name'."
        return
    }

    $answers = Resolve-DnsName -Name $Name -Type $Type -DnsOnly -ErrorAction SilentlyContinue |
        Where-Object { $_.Type -eq $Type }

    foreach ($answer in $answers) {
        switch ($Type) {
            'TXT' { -join $answer.Strings }
            'MX'  { '{0} {1}' -f $answer.Preference, $(if ($answer.NameExchange) { $answer.NameExchange } else { '.' }) }
        }
    }
}
