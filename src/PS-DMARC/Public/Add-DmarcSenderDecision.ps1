function Add-DmarcSenderDecision {
    <#
    .SYNOPSIS
        Records an analyst decision about a sending stream in the organization's override file.

    .DESCRIPTION
        Overrides are kept apart from the shared provider catalog, per
        organization and domain. Each call appends a decision with the
        author, a timestamp and the rationale; nothing is edited or removed,
        so approvals, exceptions and revocations stay visible over time. The
        latest unexpired decision for a stream is the one applied.

        Target a stream by -StreamId (from the report), -ProviderId, -IpAddress or -Cidr.

    .PARAMETER Path
        Override file, or an engagement folder (uses <folder>/overrides.json). Created if missing.

    .PARAMETER Organization
        Organization name, required when the file is created.

    .PARAMETER Domain
        Header From domain the decision applies to, or * for all.

    .PARAMETER Label
        confirmed-legitimate, suspected-legitimate, confirmed-unauthorized or unknown.

    .PARAMETER Action
        approve (default), exception (legitimate but accepted as not aligned for now), revoke or note.

    .PARAMETER Rationale
        Why. Required.

    .PARAMETER Owner
        Business owner of the sending service.

    .PARAMETER Purpose
        What the service sends.

    .PARAMETER Expires
        Date after which the decision no longer applies (for time-limited exceptions).

    .PARAMETER Author
        Who decided. Defaults to the current user name.

    .EXAMPLE
        Add-DmarcSenderDecision -Path D:\Engagements\example -Domain example.org -ProviderId mailchimp -Label confirmed-legitimate -Owner 'Communications' -Purpose 'Newsletter' -Rationale 'Confirmed with the communications lead'

    .OUTPUTS
        The decision that was recorded.
    #>
    [CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Provider')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [string] $Organization,
        [Parameter(Mandatory)] [ValidatePattern('^(\*|[A-Za-z0-9.-]+)$')] [string] $Domain,
        [Parameter(Mandatory, ParameterSetName = 'Stream')] [ValidatePattern('^S-[0-9a-f]{8}$')] [string] $StreamId,
        [Parameter(Mandatory, ParameterSetName = 'Provider')] [ValidatePattern('^[a-z0-9][a-z0-9-]*$')] [string] $ProviderId,
        [Parameter(Mandatory, ParameterSetName = 'Ip')] [System.Net.IPAddress] $IpAddress,
        [Parameter(Mandatory, ParameterSetName = 'Cidr')] [ValidatePattern('^[0-9A-Fa-f:.]+/\d{1,3}$')] [string] $Cidr,
        [ValidateSet('confirmed-legitimate', 'suspected-legitimate', 'confirmed-unauthorized', 'unknown')] [string] $Label,
        [ValidateSet('approve', 'exception', 'revoke', 'note')] [string] $Action = 'approve',
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $Rationale,
        [string] $Owner,
        [string] $Purpose,
        [datetime] $Expires,
        [string] $Author = [Environment]::UserName
    )

    try {
        if ($Action -eq 'approve' -and -not $Label) {
            throw (New-DmarcError -ErrorId 'LabelRequired' -Message 'An approve decision needs -Label.' -Category InvalidArgument)
        }
        $file = Resolve-DmarcOverridePath -Path $Path
        $data = Read-DmarcOverrideDocument -Path $file -Organization $Organization

        $target = switch ($PSCmdlet.ParameterSetName) {
            'Stream'   { [ordered]@{ type = 'stream'; value = $StreamId } }
            'Provider' { [ordered]@{ type = 'provider'; value = $ProviderId } }
            'Ip'       { [ordered]@{ type = 'ip'; value = $IpAddress.ToString() } }
            'Cidr'     { [ordered]@{ type = 'cidr'; value = $Cidr } }
        }
        $now = [datetime]::UtcNow
        $decision = [ordered]@{
            id        = 'D-' + $now.ToString('yyyyMMddHHmmss', [cultureinfo]::InvariantCulture) + '-' + ([guid]::NewGuid().ToString('N').Substring(0, 6))
            domain    = $Domain.ToLowerInvariant()
            target    = $target
            label     = if ($Label) { $Label } else { $null }
            action    = $Action
            owner     = if ($Owner) { $Owner } else { $null }
            purpose   = if ($Purpose) { $Purpose } else { $null }
            rationale = $Rationale
            author    = $Author
            timestamp = $now.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
            expires   = if ($PSBoundParameters.ContainsKey('Expires')) { $Expires.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } else { $null }
        }
        $data.decisions = @($data.decisions) + [pscustomobject]$decision

        if ($PSCmdlet.ShouldProcess($file, "Record '$Action' decision for $($target.type) $($target.value)")) {
            Write-DmarcJson -Path $file -InputObject $data
            [pscustomobject]$decision
        }
    }
    catch {
        $PSCmdlet.ThrowTerminatingError($_)
    }
}
