@{

    RootModule           = 'PS-DMARC.psm1'
    ModuleVersion        = '0.1.0'
    GUID                 = '6b1f3c1e-4c39-4a7e-9a52-2f0d8d6c7a41'
    Author               = 'Galvnyz'
    CompanyName          = 'Community'
    Copyright            = '(c) 2026 Galvnyz. All rights reserved.'
    Description          = 'Free DMARC assessment toolkit for Microsoft 365. Collect aggregate reports from a mailbox the organization owns, attribute senders offline and deterministically, check SPF and DMARC hygiene, and plan a safe path to enforcement. Never changes DNS.'

    PowerShellVersion    = '7.6'
    CompatiblePSEditions = @('Core')

    # Microsoft.Graph.Authentication (collection) and ExchangeOnlineManagement
    # (optional message trace) are checked at run time, so offline analysis and
    # hygiene checks work without them. Pin versions here once the pilot
    # validates them.
    RequiredModules      = @()

    FunctionsToExport    = @(
        'Initialize-DmarcAssessment'
        'Get-DmarcAssessmentData'
        'New-DmarcAssessmentReport'
        'Test-DmarcReadiness'
        'Test-DmarcDomainHygiene'
        'Remove-DmarcAssessmentAccess'
        'ConvertFrom-DmarcRecord'
    )
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()

    FileList             = @(
        'PS-DMARC.psd1'
        'PS-DMARC.psm1'
        'Public\ConvertFrom-DmarcRecord.ps1'
        'Public\Get-DmarcAssessmentData.ps1'
        'Public\Initialize-DmarcAssessment.ps1'
        'Public\New-DmarcAssessmentReport.ps1'
        'Public\Remove-DmarcAssessmentAccess.ps1'
        'Public\Test-DmarcDomainHygiene.ps1'
        'Public\Test-DmarcReadiness.ps1'
        'Private\Measure-SpfLookup.ps1'
        'Private\New-DmarcParkedDomainRecord.ps1'
        'Private\New-DmarcReportAuthorizationRecord.ps1'
        'Private\New-NotImplementedError.ps1'
        'Private\Resolve-DmarcDnsRecord.ps1'
        'Private\Split-DmarcTimeWindow.ps1'
        'data\provider-catalog.json'
    )

    PrivateData          = @{
        PSData = @{
            Tags         = @('DMARC', 'SPF', 'DKIM', 'Email', 'Security', 'Microsoft365', 'M365', 'ExchangeOnline', 'MicrosoftGraph', 'Assessment', 'PSEdition_Core')
            LicenseUri   = 'https://github.com/Galvnyz/PS-DMARC/blob/main/LICENSE'
            ProjectUri   = 'https://github.com/Galvnyz/PS-DMARC'
            ReleaseNotes = 'https://github.com/Galvnyz/PS-DMARC/blob/main/CHANGELOG.md'
            Prerelease   = 'alpha'
        }
    }
}
