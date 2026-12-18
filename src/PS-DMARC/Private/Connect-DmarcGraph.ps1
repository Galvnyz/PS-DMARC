function Connect-DmarcGraph {
    <#
    .SYNOPSIS
        Signs in to Graph and stops unless tenant, cloud, identity, permission and mailbox all match.

    .DESCRIPTION
        The sign-in guard from the engineering plan (section 4):

          - Connect-MgGraph with an explicit -TenantId, -Environment,
            -ContextScope Process and only the delegated Mail.Read.Shared scope.
            No app-only permission, stored credential or app registration.
          - Stops with PSDmarc.NotSignedIn, PSDmarc.AppOnlyContext,
            PSDmarc.TenantMismatch, PSDmarc.EnvironmentMismatch,
            PSDmarc.AccountMismatch or PSDmarc.ScopeMissing when the context is
            not what the technician asked for.
          - Checks that the account can open the collection mailbox's Inbox and
            Junk Email folders before anything is retrieved.

    .OUTPUTS
        PSDmarc.GraphConnection
    #>
    [CmdletBinding()]
    [OutputType('PSDmarc.GraphConnection')]
    param(
        [Parameter(Mandatory)]
        [guid] $TenantId,

        [ValidateSet('Global', 'USGov', 'USGovDoD')]
        [string] $Environment = 'Global',

        # Expected technician account (UPN). When given, any other account stops the run.
        [string] $Account,

        # Collection mailbox to check. Not needed for close-out.
        [string] $Mailbox,

        # Delegated scopes to request. Defaults to Mail.Read.Shared.
        [string[]] $Scope = @($script:PSDmarcConfig.GraphScope)
    )

    if (-not (Test-DmarcGraphModule)) {
        throw (New-DmarcError -ErrorId 'GraphModuleMissing' -Category NotInstalled -Message 'Microsoft.Graph.Authentication is not installed. Run: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser')
    }

    Invoke-DmarcMgConnect -TenantId $TenantId -Environment $Environment -Scopes $Scope
    $context = Get-DmarcMgContext

    $fail = {
        param($Id, $Message, $Category = 'SecurityError')
        throw (New-DmarcError -ErrorId $Id -Message "$Message Nothing was retrieved." -Category $Category)
    }

    if (-not $context) {
        & $fail 'NotSignedIn' 'Sign-in did not produce a Graph context.' 'AuthenticationError'
    }
    if ("$($context.AuthType)" -ne 'Delegated') {
        & $fail 'AppOnlyContext' "The Graph context is '$($context.AuthType)'. PS-DMARC only uses delegated sign-in, never app-only permissions."
    }
    if ("$($context.TenantId)" -ne $TenantId.ToString()) {
        & $fail 'TenantMismatch' "Signed in to tenant $($context.TenantId), but -TenantId is $TenantId."
    }
    if ($context.PSObject.Properties['Environment'] -and $context.Environment -and "$($context.Environment)" -ne $Environment) {
        & $fail 'EnvironmentMismatch' "Signed in to the $($context.Environment) cloud, but -Environment is $Environment."
    }
    if ($Account -and "$($context.Account)" -ne $Account) {
        & $fail 'AccountMismatch' "Signed in as $($context.Account), but -Account is $Account."
    }
    $missing = @($Scope | Where-Object { @($context.Scopes) -notcontains $_ })
    if ($missing.Count -gt 0) {
        & $fail 'ScopeMissing' "The token does not include $($missing -join ', ') (scopes: $(@($context.Scopes) -join ', ')). An administrator may need to grant consent." 'PermissionDenied'
    }

    $folders = if ($Mailbox) { $script:PSDmarcConfig.CollectionFolders } else { @() }
    $escaped = [uri]::EscapeDataString("$Mailbox")
    foreach ($folder in $folders) {
        try {
            $null = Invoke-DmarcGraphRequest -Uri "v1.0/users/$escaped/mailFolders/$($folder.ToLowerInvariant())?`$select=id"
        }
        catch {
            throw (New-DmarcError -ErrorId 'MailboxAccessDenied' -Category PermissionDenied -TargetObject $Mailbox -Message (
                "$($context.Account) cannot open the $folder folder of $Mailbox. Grant the account Full Access (or folder Reviewer) on the collection mailbox, then retry. Nothing was retrieved. Detail: $($_.Exception.Message)"))
        }
    }

    [pscustomobject]@{
        PSTypeName  = 'PSDmarc.GraphConnection'
        TenantId    = $TenantId.ToString()
        Environment = $Environment
        Account     = "$($context.Account)"
        ClientId    = "$($context.ClientId)"
        Scopes      = @($context.Scopes)
        Mailbox     = $Mailbox
        CheckedAt   = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
    }
}
