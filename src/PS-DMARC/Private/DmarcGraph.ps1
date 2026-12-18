# Thin wrappers around Microsoft.Graph.Authentication. Everything that talks to
# Graph goes through these, so tests can mock them without the Graph module.

function Invoke-DmarcMgConnect {
    <#
    .SYNOPSIS
        Signs in to Microsoft Graph with delegated scopes in a process-scoped context.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [guid] $TenantId,

        [Parameter(Mandatory)]
        [string] $Environment,

        [Parameter(Mandatory)]
        [string[]] $Scopes
    )

    Connect-MgGraph -TenantId $TenantId.ToString() -Environment $Environment -ContextScope Process -Scopes $Scopes -NoWelcome -ErrorAction Stop
}

function Test-DmarcGraphModule {
    <#
    .SYNOPSIS
        Returns $true when Microsoft.Graph.Authentication's commands are available.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    [bool](Get-Command -Name Connect-MgGraph -ErrorAction SilentlyContinue)
}

function Get-DmarcMgContext {
    <#
    .SYNOPSIS
        Returns the current Microsoft Graph context (Get-MgContext).
    #>
    [CmdletBinding()]
    param()

    Get-MgContext
}

function Invoke-DmarcMgRequest {
    <#
    .SYNOPSIS
        Sends one Graph request and returns the status code, headers and body without throwing on HTTP errors.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [string] $Uri,

        [string] $Method = 'GET',

        # JSON request body, for PATCH.
        [string] $Body
    )

    $statusCode = $null
    $headers = $null
    $request = @{ Method = $Method; Uri = $Uri; OutputType = 'PSObject'; SkipHttpErrorCheck = $true; StatusCodeVariable = 'statusCode'; ResponseHeadersVariable = 'headers'; ErrorAction = 'Stop' }
    if ($Body) { $request.Body = $Body; $request.ContentType = 'application/json' }
    $body = Invoke-MgGraphRequest @request
    [pscustomobject]@{
        StatusCode = [int]$statusCode
        Headers    = $headers
        Body       = $body
    }
}

function Wait-DmarcRetry {
    <#
    .SYNOPSIS
        Sleeps before a retry. Separate so tests can skip the wait.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [double] $Seconds
    )

    Start-Sleep -Milliseconds ([int]([math]::Ceiling($Seconds * 1000)))
}

function Get-DmarcRetryDelay {
    <#
    .SYNOPSIS
        Works out how long to wait before retrying: Retry-After if the server sent it, else exponential back-off.
    #>
    [CmdletBinding()]
    [OutputType([double])]
    param(
        [object] $Headers,

        [Parameter(Mandatory)]
        [int] $Attempt
    )

    $retryAfter = $null
    if ($Headers) {
        foreach ($key in @($Headers.Keys)) {
            if ("$key" -ieq 'Retry-After') { $retryAfter = @($Headers[$key])[0] }
        }
    }
    $max = $script:PSDmarcConfig.GraphMaxRetryDelaySeconds
    $seconds = 0.0
    if ($retryAfter -and [double]::TryParse("$retryAfter", [System.Globalization.NumberStyles]::Float, [cultureinfo]::InvariantCulture, [ref]$seconds)) {
        return [math]::Min([math]::Max($seconds, 0), $max)
    }
    [math]::Min([math]::Pow(2, $Attempt), $max)
}

function Invoke-DmarcGraphRequest {
    <#
    .SYNOPSIS
        Sends a Graph request with retry on throttling and, with -All, follows @odata.nextLink paging.

    .DESCRIPTION
        429 (throttled), 503 and 504 are retried, honouring Retry-After and
        otherwise backing off exponentially, up to GraphMaxRetries attempts.
        401 and 403 stop with PSDmarc.GraphAccessDenied; 404 stops with
        PSDmarc.GraphNotFound; other errors stop with PSDmarc.GraphError.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [string] $Uri,

        # Return the items of every page (the 'value' arrays) instead of the body.
        [switch] $All,

        [ValidateSet('GET', 'PATCH', 'DELETE')]
        [string] $Method = 'GET',

        # Request body (serialized to JSON), for PATCH.
        [object] $Body
    )

    $mgParams = @{ Method = $Method }
    if ($null -ne $Body) { $mgParams.Body = ConvertTo-Json -InputObject $Body -Depth 8 -Compress }

    $next = $Uri
    while ($next) {
        $attempt = 0
        while ($true) {
            $response = Invoke-DmarcMgRequest -Uri $next @mgParams
            if ($response.StatusCode -in 429, 503, 504 -and $attempt -lt $script:PSDmarcConfig.GraphMaxRetries) {
                $attempt++
                $delay = Get-DmarcRetryDelay -Headers $response.Headers -Attempt $attempt
                Write-Verbose "Graph returned $($response.StatusCode); retry $attempt in $delay s."
                Wait-DmarcRetry -Seconds $delay
                continue
            }
            break
        }

        $status = $response.StatusCode
        if ($status -lt 200 -or $status -ge 300) {
            $detail = $null
            if ($response.Body -and $response.Body.PSObject.Properties['error']) { $detail = $response.Body.error.message }
            $errorId, $category, $message = switch ($status) {
                { $_ -in 401, 403 } { 'GraphAccessDenied', 'PermissionDenied', "Access denied ($status) for $next. The signed-in account may lack access to the mailbox, consent for $($script:PSDmarcConfig.GraphScope) may be missing, or the token expired. Sign in again with an account that can open the mailbox." }
                404 { 'GraphNotFound', 'ObjectNotFound', "Not found (404): $next. Check the mailbox address and that the account can open it." }
                { $_ -in 429, 503, 504 } { 'GraphThrottled', 'LimitsExceeded', "Graph kept throttling ($status) after $attempt retries: $next." }
                default { 'GraphError', 'InvalidResult', "Graph returned $status for $next." }
            }
            if ($detail) { $message += " Graph said: $detail" }
            throw (New-DmarcError -ErrorId $errorId -Message $message -Category $category -TargetObject $next)
        }

        if (-not $All) { return $response.Body }

        $body = $response.Body
        if ($body.PSObject.Properties['value']) {
            foreach ($item in @($body.value)) { $item }
        }
        $next = if ($body.PSObject.Properties['@odata.nextLink']) { $body.'@odata.nextLink' } else { $null }
    }
}

function Get-DmarcGraphEnvironment {
    <#
    .SYNOPSIS
        Maps a cloud name to the Microsoft Graph environment name and endpoint.

    .DESCRIPTION
        Commercial and GCC use the Global environment. GCC High uses USGov and
        DoD uses USGovDoD. See docs/sovereign-clouds.md; mappings are validated
        in the pilot before support is claimed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Global', 'USGov', 'USGovDoD')]
        [string] $Environment
    )

    $map = @{
        Global   = [pscustomobject]@{ Environment = 'Global';   GraphEndpoint = 'https://graph.microsoft.com';    Clouds = 'Commercial, GCC' }
        USGov    = [pscustomobject]@{ Environment = 'USGov';    GraphEndpoint = 'https://graph.microsoft.us';     Clouds = 'GCC High' }
        USGovDoD = [pscustomobject]@{ Environment = 'USGovDoD'; GraphEndpoint = 'https://dod-graph.microsoft.us'; Clouds = 'DoD' }
    }
    $map[$Environment]
}
