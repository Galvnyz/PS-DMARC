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
        'Add-DmarcReadinessApproval'
        'Add-DmarcSenderDecision'
        'ConvertFrom-DmarcAggregateReport'
        'ConvertFrom-DmarcRecord'
        'Get-DmarcAssessmentData'
        'Initialize-DmarcAssessment'
        'New-DmarcAssessmentReport'
        'Remove-DmarcAssessmentAccess'
        'Test-DmarcDomainHygiene'
        'Test-DmarcReadiness'
    )
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()

    FileList             = @(
        'PS-DMARC.psd1'
        'PS-DMARC.psm1'
        'Private\Connect-DmarcGraph.ps1'
        'Private\ConvertFrom-DmarcAggregateXml.ps1'
        'Private\ConvertTo-DmarcHtmlReport.ps1'
        'Private\DmarcAttributionSignals.ps1'
        'Private\DmarcDnsSnapshot.ps1'
        'Private\DmarcEvidence.ps1'
        'Private\DmarcGraph.ps1'
        'Private\DmarcJson.ps1'
        'Private\DmarcNetwork.ps1'
        'Private\DmarcOverrides.ps1'
        'Private\DmarcRdap.ps1'
        'Private\Expand-DmarcReportAttachment.ps1'
        'Private\Get-DmarcAnalysis.ps1'
        'Private\Get-DmarcAttribution.ps1'
        'Private\Get-DmarcConfidence.ps1'
        'Private\Get-DmarcEngagementLayout.ps1'
        'Private\Get-DmarcExceptionMessage.ps1'
        'Private\Get-DmarcMailboxMessage.ps1'
        'Private\Get-DmarcModuleVersion.ps1'
        'Private\Get-DmarcOrganizationalDomain.ps1'
        'Private\Get-DmarcProviderCatalog.ps1'
        'Private\Get-DmarcReadiness.ps1'
        'Private\Get-DmarcReportArrival.ps1'
        'Private\Get-DmarcRowAlignment.ps1'
        'Private\Get-DmarcSha256.ps1'
        'Private\Get-DmarcXmlValue.ps1'
        'Private\Import-DmarcDataset.ps1'
        'Private\Invoke-DmarcAssessmentAnalysis.ps1'
        'Private\Measure-SpfLookup.ps1'
        'Private\New-DmarcCollectionChecklist.ps1'
        'Private\New-DmarcError.ps1'
        'Private\New-DmarcMonitoringRecord.ps1'
        'Private\New-DmarcParkedDomainRecord.ps1'
        'Private\New-DmarcReportAuthorizationRecord.ps1'
        'Private\New-NotImplementedError.ps1'
        'Private\Read-DmarcXmlDocument.ps1'
        'Private\Resolve-DmarcDnsRecord.ps1'
        'Private\Resolve-DmarcReportDuplicate.ps1'
        'Private\Save-DmarcConsentBaseline.ps1'
        'Private\Split-DmarcTimeWindow.ps1'
        'Private\Update-DmarcDataset.ps1'
        'Private\Write-DmarcManifest.ps1'
        'Public\Add-DmarcReadinessApproval.ps1'
        'Public\Add-DmarcSenderDecision.ps1'
        'Public\ConvertFrom-DmarcAggregateReport.ps1'
        'Public\ConvertFrom-DmarcRecord.ps1'
        'Public\Get-DmarcAssessmentData.ps1'
        'Public\Initialize-DmarcAssessment.ps1'
        'Public\New-DmarcAssessmentReport.ps1'
        'Public\Remove-DmarcAssessmentAccess.ps1'
        'Public\Test-DmarcDomainHygiene.ps1'
        'Public\Test-DmarcReadiness.ps1'
        'data\organization-overrides.schema.json'
        'data\provider-catalog.json'
        'data\provider-catalog.schema.json'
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
