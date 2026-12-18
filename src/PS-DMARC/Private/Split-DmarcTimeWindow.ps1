function Split-DmarcTimeWindow {
    <#
    .SYNOPSIS
        Splits a date range into consecutive windows no longer than a maximum span.

    .DESCRIPTION
        Get-MessageTraceV2 covers 90 days, but each query spans at most 10 days
        and returns at most 5,000 rows with no paging. A 30- or 90-day trace
        must therefore be issued as several queries. This helper produces the
        windows; within a window the caller continues past 5,000 rows by
        re-querying with StartingRecipientAddress and EndDate taken from the
        last row returned.

        Windows are half-open: each one starts where the previous ended.

    .OUTPUTS
        PSCustomObject with Start and End (DateTime, UTC).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [datetime] $Start,

        [Parameter(Mandatory)]
        [datetime] $End,

        [ValidateRange(1, 90)]
        [int] $MaxDays = 10
    )

    $startUtc = $Start.ToUniversalTime()
    $endUtc   = $End.ToUniversalTime()

    if ($endUtc -le $startUtc) {
        throw [System.ArgumentException]::new('End must be later than Start.')
    }

    $cursor = $startUtc
    while ($cursor -lt $endUtc) {
        $next = $cursor.AddDays($MaxDays)
        if ($next -gt $endUtc) { $next = $endUtc }
        [pscustomobject]@{
            Start = $cursor
            End   = $next
        }
        $cursor = $next
    }
}
