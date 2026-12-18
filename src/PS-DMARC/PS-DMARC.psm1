#Requires -Version 7.6
Set-StrictMode -Version Latest

# Dot-source private helpers first, then public commands.
$private = @(Get-ChildItem -Path (Join-Path $PSScriptRoot 'Private') -Filter '*.ps1' -ErrorAction SilentlyContinue)
$public  = @(Get-ChildItem -Path (Join-Path $PSScriptRoot 'Public')  -Filter '*.ps1' -ErrorAction SilentlyContinue)

foreach ($file in @($private + $public)) {
    try {
        . $file.FullName
    }
    catch {
        throw "Failed to load $($file.FullName): $_"
    }
}

# Module-wide constants. Keep version-sensitive values here so they are
# recorded in the evidence manifest and easy to audit.
$script:PSDmarcConfig = [ordered]@{
    # Exchange Online Get-MessageTraceV2 limits: each query covers at most
    # 10 days and returns at most 5,000 rows, with no paging.
    MessageTraceMaxWindowDays = 10
    MessageTraceMaxRows       = 5000
    # RFC 7208 section 4.6.4: at most 10 DNS-querying mechanisms/modifiers.
    SpfDnsLookupLimit         = 10
    # Mail folders read by the collector. Junk is included because receivers'
    # report mail is often misfiled there.
    CollectionFolders         = @('Inbox', 'JunkEmail')

    # Version of the analysis rules (parsing, dedup, alignment, attribution,
    # readiness). Bump when a rule change can alter results for the same input,
    # so the manifest shows which rules produced a report.
    RulesetVersion            = '0.2.0'
    # Version of the normalized on-disk dataset (schemas/dmarc-dataset.schema.json).
    DatasetSchemaVersion      = '1.0'

    # Safe-unpacking limits for untrusted report attachments.
    MaxAttachmentBytes        = 10MB
    MaxDecompressedBytes      = 32MB
    MaxArchiveEntries         = 5

    # Graph: the delegated scope used for collection, and the first-party
    # "Microsoft Graph Command Line Tools" app that Connect-MgGraph signs in with.
    GraphScope                = 'Mail.Read.Shared'
    CloseOutScope             = 'DelegatedPermissionGrant.ReadWrite.All'
    GraphCliAppId             = '14d82eec-204b-4c2f-b7e8-296a70dab67e'
    GraphMaxRetries           = 6
    GraphMaxRetryDelaySeconds = 120

    # Default observation window, in days.
    ObservationDays           = 30

    # Readiness thresholds (docs/readiness-rules.md; proposed defaults, see issue #29).
    AlignedPassThreshold      = 98.0   # % of a legitimate stream's messages that must pass DMARC
    CriticalStreamPercent     = 1.0    # streams at or above this share of volume must be confirmed
    MaxUnexplainedFailPercent = 2.0    # % of all messages failing in unknown streams that is tolerated
    MinimumObservationDays    = 30
}

# RDAP registrant names that mean shared cloud or hosting infrastructure:
# a match is weak evidence because anyone can rent these networks.
$script:PSDmarcHostingNetworks = @(
    'AMAZON', 'AWS', 'GOOGLE CLOUD', 'GOOGLE LLC', 'MICROSOFT', 'AZURE', 'DIGITALOCEAN', 'OVH', 'HETZNER',
    'LINODE', 'AKAMAI', 'CLOUDFLARE', 'ORACLE', 'ALIBABA', 'VULTR', 'CHOOPA', 'SCALEWAY', 'CONTABO', 'IONOS'
)

Export-ModuleMember -Function $public.BaseName
