<#
.SYNOPSIS
    Pulls users from a specific OU and exports their identity attributes plus the
    CA signer name from any X509 entries in altSecurityIdentities to a CSV.

.DESCRIPTION
    Queries Active Directory for user objects under the supplied OU distinguished
    name and reports SamAccountName, Surname, GivenName, Title, and the issuing CA
    for each X509 mapping in altSecurityIdentities. Non-X509 mappings (Kerberos,
    UPN, etc.) are ignored.

    Only the CA signer name is reported, not the full mapping string. The signer is
    taken from the <I> (issuer) portion of the mapping, reduced to its CN value --
    e.g. 'X509:<I>DC=com,DC=contoso,CN=Contoso Issuing CA<S>...' reports
    'Contoso Issuing CA'. Mapping types with no issuer (<SKI>, <SHA1-PUKEY>,
    <RFC822>, subject-only) have no signer and are reported as '(no issuer)'.
    Use -FullIssuerDN to report the entire issuer DN instead of just the CN.

    Users may have more than one X509 mapping. By default the distinct signer names
    for a user are joined into a single cell using the -Delimiter separator. Use
    -ExpandRows to emit one row per mapping instead.

.PARAMETER SearchBase
    Distinguished name of the OU to target.
    Example: 'OU=Users,OU=Corp,DC=contoso,DC=com'

.PARAMETER Path
    Output CSV path. Defaults to .\ADUsers-AltSecurityIdentities-<timestamp>.csv

.PARAMETER SearchScope
    Subtree (default), OneLevel, or Base.

.PARAMETER OnlyWithX509
    Only include users that actually have at least one X509 mapping.

.PARAMETER ExpandRows
    Emit one row per X509 mapping rather than joining them into one cell.

.PARAMETER FullIssuerDN
    Report the complete issuer distinguished name instead of just the CN.

.PARAMETER Delimiter
    Separator used when joining multiple signer names. Default is ' | '.

.PARAMETER Server
    Optional domain controller or domain to query.

.PARAMETER Credential
    Optional alternate credentials.

.EXAMPLE
    .\Get-ADUserAltSecurityIdentities.ps1 -SearchBase 'OU=Staff,DC=contoso,DC=com'

.EXAMPLE
    .\Get-ADUserAltSecurityIdentities.ps1 -SearchBase 'OU=Staff,DC=contoso,DC=com' `
        -Path C:\Reports\x509.csv -OnlyWithX509 -ExpandRows
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$SearchBase,

    [string]$Path = ".\ADUsers-AltSecurityIdentities-$(Get-Date -Format 'yyyyMMdd-HHmmss').csv",

    [ValidateSet('Base', 'OneLevel', 'Subtree')]
    [string]$SearchScope = 'Subtree',

    [switch]$OnlyWithX509,

    [switch]$ExpandRows,

    [switch]$FullIssuerDN,

    [string]$Delimiter = ' | ',

    [string]$Server,

    [System.Management.Automation.PSCredential]$Credential
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module ActiveDirectory -ErrorAction Stop

function Get-X509SignerName {
    <#
        Extracts the issuing CA from a single altSecurityIdentities X509 mapping.

        Mapping forms that carry an issuer:
            X509:<I>issuerDN<S>subjectDN
            X509:<I>issuerDN<SR>serialNumber
        Forms with no issuer (<S> only, <SKI>, <SHA1-PUKEY>, <RFC822>) return
        '(no issuer)'.

        The issuer DN is written in reverse order, so the CA's CN is the last CN
        in the string.
    #>
    param(
        [string]$Mapping,
        [switch]$FullDN
    )

    $match = [regex]::Match($Mapping, '^X509:<I>(?<issuer>.*?)(?:<S>|<SR>|$)')
    if (-not $match.Success -or [string]::IsNullOrWhiteSpace($match.Groups['issuer'].Value)) {
        return '(no issuer)'
    }

    $issuer = $match.Groups['issuer'].Value.Trim()
    if ($FullDN) { return $issuer }

    # Pull CN values, honouring backslash-escaped commas inside an RDN.
    $cnMatches = [regex]::Matches($issuer, '(?:^|,)\s*CN=(?<cn>(?:[^,\\]|\\.)*)')
    if ($cnMatches.Count -eq 0) { return $issuer }

    # Reversed DN => the CA's own CN is the last one.
    $cn = $cnMatches[$cnMatches.Count - 1].Groups['cn'].Value
    return ($cn -replace '\\(.)', '$1').Trim()
}

# Splat optional connection parameters so they are only passed when supplied.
$adParams = @{
    Filter      = '*'
    SearchBase  = $SearchBase
    SearchScope = $SearchScope
    Properties  = @('SamAccountName', 'Surname', 'GivenName', 'Title', 'altSecurityIdentities')
}
if ($Server)     { $adParams['Server'] = $Server }
if ($Credential) { $adParams['Credential'] = $Credential }

# Validate the OU before enumerating so a typo fails fast with a clear message.
$ouCheckParams = @{ Identity = $SearchBase }
if ($Server)     { $ouCheckParams['Server'] = $Server }
if ($Credential) { $ouCheckParams['Credential'] = $Credential }
try {
    $null = Get-ADObject @ouCheckParams
}
catch {
    throw "Unable to locate the search base '$SearchBase'. Verify the distinguished name. $($_.Exception.Message)"
}

Write-Verbose "Querying users under $SearchBase ($SearchScope)..."
$users = Get-ADUser @adParams

$results = foreach ($user in $users) {

    # altSecurityIdentities is multi-valued; keep only X509 mappings
    # (X509:<I>...<S>..., X509:<SKI>..., X509:<SHA1-PUKEY>..., X509:<RFC822>..., etc.)
    $x509 = @()
    if ($user.altSecurityIdentities) {
        $x509 = @($user.altSecurityIdentities | Where-Object { $_ -like 'X509:*' })
    }

    if ($OnlyWithX509 -and $x509.Count -eq 0) { continue }

    $signers = @($x509 | ForEach-Object { Get-X509SignerName -Mapping $_ -FullDN:$FullIssuerDN })

    if ($ExpandRows -and $signers.Count -gt 0) {
        foreach ($signer in $signers) {
            [pscustomobject]@{
                Username    = $user.SamAccountName
                LastName    = $user.Surname
                FirstName   = $user.GivenName
                Title       = $user.Title
                CASigner    = $signer
                MappingCount = $x509.Count
            }
        }
    }
    else {
        # Collapse repeats so a user with several certs from one CA lists it once.
        [pscustomobject]@{
            Username    = $user.SamAccountName
            LastName    = $user.Surname
            FirstName   = $user.GivenName
            Title       = $user.Title
            CASigner    = (($signers | Select-Object -Unique) -join $Delimiter)
            MappingCount = $x509.Count
        }
    }
}

$results = @($results)

if ($results.Count -eq 0) {
    Write-Warning "No matching users found under '$SearchBase'."
}

# Resolve the output path and make sure the parent directory exists.
$resolvedPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
$parent = Split-Path -Path $resolvedPath -Parent
if ($parent -and -not (Test-Path -LiteralPath $parent)) {
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
}

$results |
    Sort-Object LastName, FirstName, Username |
    Export-Csv -LiteralPath $resolvedPath -NoTypeInformation -Encoding UTF8

Write-Host "Exported $($results.Count) row(s) for $($users.Count) user(s) to $resolvedPath"
