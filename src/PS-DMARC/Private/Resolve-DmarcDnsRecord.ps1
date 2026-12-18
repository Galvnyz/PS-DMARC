function Resolve-DmarcDnsRecord {
    <#
    .SYNOPSIS
        Default DNS resolver used by the hygiene and SPF checks.

    .DESCRIPTION
        Returns record data as strings:
          - TXT:   each record's strings joined without separators (RFC 7208 section 3.3)
          - MX:    "<preference> <exchange>", for example "0 ." for a null MX
          - PTR:   the host name, for a reverse name (x.x.x.x.in-addr.arpa / ip6.arpa)
          - CNAME: the target name
          - A, AAAA: the address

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

        [ValidateSet('TXT', 'MX', 'PTR', 'CNAME', 'A', 'AAAA')]
        [string] $Type = 'TXT'
    )

    if (-not (Get-Command -Name Resolve-DnsName -ErrorAction SilentlyContinue)) {
        if (-not $script:DnsResolverWarned) {
            Write-Warning 'Resolve-DnsName is not available on this platform, so live DNS lookups return nothing. Run on Windows, pass -Resolver, or replay a DNS snapshot.'
            $script:DnsResolverWarned = $true
        }
        return
    }

    $answers = Resolve-DnsName -Name $Name -Type $Type -DnsOnly -ErrorAction SilentlyContinue |
        Where-Object { $_.Type -eq $Type }

    foreach ($answer in $answers) {
        switch ($Type) {
            'TXT' { -join $answer.Strings }
            'MX'    { '{0} {1}' -f $answer.Preference, $(if ($answer.NameExchange) { $answer.NameExchange } else { '.' }) }
            'PTR'   { "$($answer.NameHost)".TrimEnd('.').ToLowerInvariant() }
            'CNAME' { "$($answer.NameHost)".TrimEnd('.').ToLowerInvariant() }
            'A'     { "$($answer.IPAddress)" }
            'AAAA'  { "$($answer.IPAddress)" }
        }
    }
}
