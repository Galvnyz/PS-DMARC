function Get-DmarcConfidence {
    <#
    .SYNOPSIS
        Combines evidence into an attribution level for each candidate provider and picks one, or none.

    .DESCRIPTION
        Rules (docs/attribution-rules.md). Evidence is grouped into
        independent families: Network (published ranges, provider SPF ranges,
        RDAP), Ptr, Envelope (return path) and Dkim. Authorization hints (the
        organization's own SPF) do not count toward attribution.

          high    two or more families with at least one Strong item, or three or more families
          medium  one Strong item, or two families
          low     only Weak items, or Medium items from a single family
          unknown no evidence, or conflicting evidence

        Conflict: when a second provider also reaches medium or higher, or
        ties with the best candidate, the result is unknown and both are
        recorded. A match is never forced.
        Levels are rule-based and are not calibrated probabilities.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Evidence
    )

    $rank = @{ unknown = 0; low = 1; medium = 2; high = 3 }
    $candidates = foreach ($group in ($Evidence | Where-Object { $_.ProviderId -and $_.Family -ne 'Authorization' } | Group-Object ProviderId)) {
        $families = @($group.Group | Select-Object -ExpandProperty Family -Unique)
        $strong = @($group.Group | Where-Object Strength -EQ 'Strong').Count -gt 0
        $mediumFamilies = @($group.Group | Where-Object { $_.Strength -in 'Strong', 'Medium' } | Select-Object -ExpandProperty Family -Unique)
        $level = if (($families.Count -ge 2 -and $strong) -or $families.Count -ge 3) { 'high' }
                 elseif ($strong -or $mediumFamilies.Count -ge 2) { 'medium' }
                 else { 'low' }
        [pscustomobject]@{
            ProviderId = $group.Name
            Level      = $level
            Families   = $families
            Score      = $rank[$level] * 10 + $families.Count
        }
    }
    $candidates = @($candidates | Sort-Object -Property @{ Expression = 'Score'; Descending = $true }, ProviderId)

    $conflicts = [System.Collections.Generic.List[string]]::new()
    if ($candidates.Count -eq 0) {
        return [pscustomobject]@{ ProviderId = $null; Level = 'unknown'; Candidates = @(); Conflicts = @() }
    }
    $best = $candidates[0]
    $rivals = @($candidates | Select-Object -Skip 1 | Where-Object { $rank[$_.Level] -ge 2 -or $_.Score -eq $best.Score })
    if ($rivals.Count -gt 0 -and ($rank[$best.Level] -ge 2 -or @($rivals | Where-Object Score -EQ $best.Score).Count -gt 0)) {
        foreach ($rival in $rivals) {
            $conflicts.Add("Evidence points to both $($best.ProviderId) ($($best.Level)) and $($rival.ProviderId) ($($rival.Level)).")
        }
        return [pscustomobject]@{ ProviderId = $null; Level = 'unknown'; Candidates = $candidates; Conflicts = $conflicts.ToArray() }
    }

    [pscustomobject]@{
        ProviderId = $best.ProviderId
        Level      = $best.Level
        Candidates = $candidates
        Conflicts  = @()
    }
}
