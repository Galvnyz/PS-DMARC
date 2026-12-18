function Test-DmarcReadiness {
    <#
    .SYNOPSIS
        Explains whether a domain is ready for the next DMARC policy stage, and what blocks it.

    .DESCRIPTION
        A rule-based checklist over the saved engagement data:

          - the collection window covered normal sending cycles;
          - critical sending streams are confirmed by the organization;
          - every legitimate stream passes DMARC (aligned SPF or DKIM);
          - unexplained failures and conflicting evidence were reviewed;
          - current DNS is valid, including SPF lookup limits and rua verification;
          - the organization approved the change and has a rollback plan
            (recorded with Add-DmarcReadinessApproval).

        Returns a recommendation, the reasons and the exact proposed record
        for the next stage: none, then quarantine with t=y, quarantine, reject
        with t=y, reject. Staged rollouts use t=y (RFC 9989); pct is never
        proposed. Nothing is applied: a person always makes the decision.

    .PARAMETER InputPath
        Engagement folder with collected data.

    .PARAMETER Domain
        Domain (DMARC policy domain) to evaluate.

    .PARAMETER OverridePath
        Organization override file. Defaults to overrides.json in the engagement folder.

    .PARAMETER CatalogPath
        Extra local provider catalog files, as used for the report.

    .PARAMETER Offline
        Use only the recorded DNS snapshot and RDAP cache.

    .PARAMETER MinimumDays
        Minimum observation window. Default 30.

    .PARAMETER AlignedPassThreshold
        Percentage of a legitimate stream's messages that must pass DMARC. Default 98.

    .PARAMETER Resolver
        DNS resolver script block taking (Name, Type). Defaults to live DNS.

    .EXAMPLE
        Test-DmarcReadiness -InputPath D:\Engagements\example -Domain example.org -Offline

    .OUTPUTS
        PSDmarc.ReadinessResult
    #>
    [CmdletBinding()]
    [OutputType('PSDmarc.ReadinessResult')]
    param(
        [Parameter(Mandatory)]
        [string] $InputPath,

        [Parameter(Mandatory, ValueFromPipeline)]
        [ValidatePattern('^[A-Za-z0-9.-]+$')]
        [string[]] $Domain,

        [string] $OverridePath,

        [string[]] $CatalogPath,

        [switch] $Offline,

        [ValidateRange(1, 365)]
        [double] $MinimumDays = 30,

        [ValidateRange(50, 100)]
        [double] $AlignedPassThreshold = 98,

        [scriptblock] $Resolver = { param($Name, $Type) Resolve-DmarcDnsRecord -Name $Name -Type $Type }
    )

    begin {
        $domains = [System.Collections.Generic.List[string]]::new()
    }
    process {
        foreach ($d in $Domain) { $domains.Add($d) }
    }
    end {
        try {
            $layout = Get-DmarcEngagementLayout -Path $InputPath
            $result = Invoke-DmarcAssessmentAnalysis -Layout $layout -Offline:$Offline -Resolver $Resolver -OverridePath $OverridePath -CatalogPath $CatalogPath
            foreach ($d in $domains) {
                Get-DmarcReadiness -Domain $d -Result $result -MinimumDays $MinimumDays -AlignedPassThreshold $AlignedPassThreshold
            }
            Save-DmarcAnalysisCache -Layout $layout -Result $result
        }
        catch {
            $PSCmdlet.ThrowTerminatingError($_)
        }
    }
}
