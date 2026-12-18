@{
    Severity = @('Error', 'Warning')

    Rules = @{
        PSAvoidUsingCmdletAliases                      = @{ Enable = $true }
        PSAvoidUsingPositionalParameters               = @{ Enable = $true }
        PSUseDeclaredVarsMoreThanAssignments           = @{ Enable = $true }
        PSAvoidUsingInvokeExpression                   = @{ Enable = $true }
        PSAvoidUsingPlainTextForPassword               = @{ Enable = $true }
        PSAvoidUsingConvertToSecureStringWithPlainText = @{ Enable = $true }
        PSUseProcessBlockForPipelineCommand            = @{ Enable = $true }
    }

    ExcludeRules = @(
        # BOM encoding is a formatting preference, not a correctness issue
        'PSUseBOMForUnicodeEncodedFile'
        # Planned commands declare their parameters before they use them
        'PSReviewUnusedParameter'
        # New-* helpers only build proposed records in memory; nothing changes.
        # Commands that do change state (Remove-DmarcAssessmentAccess) still
        # declare SupportsShouldProcess.
        'PSUseShouldProcessForStateChangingFunctions'
        # Get-DmarcAssessmentData keeps the plan's command name
        'PSUseSingularNouns'
    )
}
