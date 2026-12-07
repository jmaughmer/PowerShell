#Requires -Version 5.1
<#
.SYNOPSIS
    Requests and exports SSL certificates from a Microsoft Active Directory
    Certificate Services (AD CS) Certificate Authority.

.DESCRIPTION
    Wraps certreq.exe to generate a CSR (with Subject Alternative Names),
    submit it to an enterprise CA, install the issued certificate into the
    LocalMachine\My store, and export it as a password-protected PFX.

    Supports:
      - A single certificate (-CommonName) or a batch from CSV (-CsvPath)
      - Additional SANs (DNS names or IP addresses, auto-detected; or use
        explicit prefixes such as dns=, ipaddress=, email=, upn=)
      - Running only the request phase (-Mode Request), only the
        retrieve/export phase (-Mode Export), or both (-Mode Full, default)
      - Templates that require CA manager approval: pending requests are
        recorded in a JSON tracking file with their Request ID. After the CA
        manager approves the request, re-run the script with -Mode Export to
        retrieve, install, and export the certificate.

    NOTE: Pending requests must be retrieved on the SAME machine that
    generated them, because the private key is held in the local machine's
    certificate request store until the issued certificate is accepted.

.PARAMETER CommonName
    Subject common name (and primary DNS SAN) for a single certificate,
    e.g. web01.contoso.com.

.PARAMETER AdditionalSANs
    Extra SAN entries for a single certificate. Bare values are treated as
    DNS names unless they parse as an IP address. Explicit prefixes
    (dns=, ipaddress=, email=, upn=, url=) are passed through as-is.

.PARAMETER FriendlyName
    Friendly name stored on the certificate. Defaults to the common name.

.PARAMETER CsvPath
    Path to a CSV with columns: CommonName, AdditionalSANs (semicolon
    separated, optional). Optional extra columns: Template (overrides
    -Template), FriendlyName. Subject fields (Country, State, City,
    Organization, Department) come from the script parameters and apply
    to every row.

.PARAMETER Mode
    Full    - request, install, and export (default)
    Request - submit the request only (records pending Request IDs)
    Export  - retrieve any pending requests, then export issued certs to PFX.
              With no -CommonName/-CsvPath, processes every unfinished entry
              in the tracking file.

.PARAMETER Template
    Certificate template common name. Default: WebServer.

.PARAMETER CA
    CA config string in the form "CAServerFQDN\CA Common Name".
    Auto-detected from Active Directory via certutil when omitted.

.PARAMETER KeyLength
    RSA key length: 2048 (default), 3072, or 4096.

.PARAMETER HashAlgorithm
    SHA256 (default), SHA384, or SHA512.

.PARAMETER ExportPath
    Folder for exported .pfx/.cer files. Created if missing.
    Default: .\ExportedCerts

.PARAMETER PfxPassword
    SecureString password for exported PFX files. Prompted for if omitted
    when an export will occur (unless -GeneratePassword is used).

.PARAMETER GeneratePassword
    Generate a cryptographically random password for each exported PFX
    instead of prompting for one. Every certificate gets its own unique
    password, shown in the run summary and included in the pipeline output
    objects (PfxPassword property) - record them securely, they are not
    saved anywhere else. Cannot be combined with -PfxPassword.

.PARAMETER PasswordLength
    Length of generated passwords (12-128). Default: 24.

.PARAMETER IncludeChain
    Include the full certificate chain in the exported PFX.

.PARAMETER PfxEncryption
    Encryption used for the exported PFX:
      AES256_SHA256  - AES-256 with SHA-256 (default; requires Windows
                       Server 2019 / Windows 10 1809 or later to export,
                       and a consumer that supports modern PFX encryption)
      TripleDES_SHA1 - legacy encryption for compatibility with older
                       systems and appliances
    If the local OS does not support selecting the algorithm, the script
    warns and falls back to the OS default (TripleDES_SHA1).

.PARAMETER TrackingFile
    JSON file used to track request IDs and status across runs.
    Default: .\CertRequestTracking.json

.PARAMETER Country
    Two-letter ISO country code for the subject (C=), e.g. US.

.PARAMETER State
    State or province for the subject (S=), e.g. Ohio.

.PARAMETER City
    City / locality for the subject (L=), e.g. Columbus.

.PARAMETER Organization
    Organization for the subject (O=), e.g. Contoso Ltd.

.PARAMETER Department
    Department / organizational unit for the subject (OU=), e.g. IT.

.EXAMPLE
    .\Request-Certificate.ps1 -CommonName web01.contoso.com -AdditionalSANs www.contoso.com,10.0.1.50 -Organization 'Contoso Ltd' -City Columbus -State Ohio -Country US

    Requests, installs, and exports a certificate with two extra SANs and a
    full subject DN.

.EXAMPLE
    .\Request-Certificate.ps1 -CsvPath .\certificates.csv -Mode Request -Template WebServerApproved

    Submits requests for every row in the CSV against a template that
    requires approval; pending Request IDs are saved to the tracking file.

.EXAMPLE
    .\Request-Certificate.ps1 -Mode Export

    After the CA manager approves the requests: retrieves every pending
    request in the tracking file, installs the certs, and exports PFX files.

.EXAMPLE
    .\Request-Certificate.ps1 -CommonName web01.contoso.com -Mode Export -IncludeChain

    Exports an already-installed certificate (newest match in
    LocalMachine\My) with its chain.

.EXAMPLE
    .\Request-Certificate.ps1 -CsvPath .\certificates.csv -GeneratePassword

    Requests and exports every certificate in the CSV, generating a unique
    random 24-character password for each PFX. Passwords appear in the run
    summary and on the output objects.
#>
[CmdletBinding(DefaultParameterSetName = 'Single')]
param(
    [Parameter(ParameterSetName = 'Single', Position = 0)]
    [string]$CommonName,

    [Parameter(ParameterSetName = 'Single')]
    [string[]]$AdditionalSANs = @(),

    [Parameter(ParameterSetName = 'Single')]
    [string]$FriendlyName,

    [Parameter(ParameterSetName = 'Csv', Mandatory)]
    [ValidateScript({ Test-Path $_ -PathType Leaf })]
    [string]$CsvPath,

    [ValidateSet('Full', 'Request', 'Export')]
    [string]$Mode = 'Full',

    [string]$Template = 'WebServer',

    [string]$CA,

    [ValidateSet(2048, 3072, 4096)]
    [int]$KeyLength = 2048,

    [ValidateSet('SHA256', 'SHA384', 'SHA512')]
    [string]$HashAlgorithm = 'SHA256',

    [string]$ExportPath = (Join-Path (Get-Location) 'ExportedCerts'),

    [SecureString]$PfxPassword,

    [switch]$GeneratePassword,

    [ValidateRange(12, 128)]
    [int]$PasswordLength = 24,

    [switch]$IncludeChain,

    [ValidateSet('AES256_SHA256', 'TripleDES_SHA1')]
    [string]$PfxEncryption = 'AES256_SHA256',

    [string]$TrackingFile = (Join-Path (Get-Location) 'CertRequestTracking.json'),

    [ValidatePattern('^[A-Za-z]{2}$')]
    [string]$Country,

    [string]$State,

    [string]$City,

    [string]$Organization,

    [string]$Department
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

#region Helper functions -----------------------------------------------------

function Write-Status {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('Info', 'Success', 'Warn', 'Fail')]
        [string]$Level = 'Info'
    )
    $prefix, $color = switch ($Level) {
        'Info'    { '[*]', 'Cyan' }
        'Success' { '[+]', 'Green' }
        'Warn'    { '[!]', 'Yellow' }
        'Fail'    { '[x]', 'Red' }
    }
    Write-Host "$prefix $Message" -ForegroundColor $color
}

function New-RandomPassword {
    # Cryptographically random password containing at least one lowercase,
    # uppercase, digit, and symbol. Visually ambiguous characters (O/0,
    # I/l/1) are excluded.
    param([int]$Length = 24)

    $sets = @(
        'abcdefghijkmnopqrstuvwxyz'
        'ABCDEFGHJKLMNPQRSTUVWXYZ'
        '23456789'
        '!@#$%&*()-_=+?'
    )
    $all = -join $sets
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $buffer = New-Object byte[] 4

    # Unbiased random index via rejection sampling.
    $randomIndex = {
        param([int]$Max)
        $limit = [uint32]::MaxValue - ([uint32]::MaxValue % [uint32]$Max)
        do {
            $rng.GetBytes($buffer)
            $value = [BitConverter]::ToUInt32($buffer, 0)
        } while ($value -ge $limit)
        [int]($value % [uint32]$Max)
    }

    try {
        # One guaranteed character from each class, the rest from the full set.
        $chars = @(foreach ($set in $sets) { $set[(& $randomIndex $set.Length)] })
        $chars += @(for ($i = $chars.Count; $i -lt $Length; $i++) { $all[(& $randomIndex $all.Length)] })

        # Fisher-Yates shuffle so the guaranteed classes aren't at fixed positions.
        for ($i = $chars.Count - 1; $i -gt 0; $i--) {
            $j = & $randomIndex ($i + 1)
            $chars[$i], $chars[$j] = $chars[$j], $chars[$i]
        }
        return -join $chars
    }
    finally {
        $rng.Dispose()
    }
}

function Test-IsAdmin {
    $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-EnterpriseCA {
    # Discover enterprise CAs published in AD. certutil -dump prints one or
    # more lines like:  Config: `ca01.contoso.com\Contoso-Issuing-CA'
    $output = certutil -dump 2>&1 | Out-String
    $configs = [regex]::Matches($output, 'Config:\s+[`"'']?([^`"''\r\n]+)') |
        ForEach-Object { $_.Groups[1].Value.Trim() } |
        Where-Object { $_ } |
        Select-Object -Unique

    if (-not $configs) {
        throw "Could not auto-detect a Certificate Authority. Specify one with -CA 'CAServerFQDN\CA Name'."
    }
    if (@($configs).Count -gt 1) {
        Write-Status "Multiple CAs found: $($configs -join ' | '). Using '$($configs[0])'. Override with -CA if needed." Warn
    }
    return @($configs)[0]
}

function ConvertTo-SanEntry {
    # Normalizes a SAN value into certreq {text} syntax.
    param([Parameter(Mandatory)][string]$Value)
    $v = $Value.Trim()
    if ($v -match '^(dns|ipaddress|email|upn|url|guid)=') { return $v }
    $ip = $null
    if ([System.Net.IPAddress]::TryParse($v, [ref]$ip)) { return "ipaddress=$v" }
    return "dns=$v"
}

function Format-RdnValue {
    # Escapes the RFC 4514 special characters so a distinguished name parses
    # correctly regardless of the punctuation in a subject value: \ " + , ; < >
    # and leading/trailing spaces, plus a leading '='.
    param([Parameter(Mandatory)][string]$Value)
    # NOTE: backslashes are literal in .NET replacement strings (only '$' is
    # special), so the replacement below really emits two backslashes per match.
    $v = $Value -replace '\\', '\\'
    $v = $v -replace '(["+,;<>])', '\$1'
    if ($v.StartsWith(' ')) { $v = '\ ' + $v.Substring(1) }
    if ($v.EndsWith(' '))   { $v = $v.Substring(0, $v.Length - 1) + '\ ' }
    if ($v.StartsWith('=')) { $v = '\=' + $v.Substring(1) }
    return $v
}

function New-RequestInf {
    param(
        [Parameter(Mandatory)][string]$Cn,
        [string[]]$SanEntries,
        [Parameter(Mandatory)][string]$TemplateName,
        [string]$Friendly,
        [int]$Bits,
        [string]$Hash,
        [string]$Suffix
    )

    $subject = "CN=$(Format-RdnValue $Cn)"
    if ($Suffix) { $subject += ",$Suffix" }
    if (-not $Friendly) { $Friendly = $Cn }

    $sanLines = @()
    for ($i = 0; $i -lt $SanEntries.Count; $i++) {
        $amp = if ($i -lt $SanEntries.Count - 1) { '&' } else { '' }
        $sanLines += "_continue_ = `"$($SanEntries[$i])$amp`""
    }

    $lines = @(
        '[Version]'
        'Signature="$Windows NT$"'
        ''
        '[NewRequest]'
        "Subject = `"$subject`""
        'KeySpec = 1'
        "KeyLength = $Bits"
        'Exportable = TRUE'
        'MachineKeySet = TRUE'
        'PrivateKeyArchive = FALSE'
        'UserProtected = FALSE'
        'UseExistingKeySet = FALSE'
        'ProviderName = "Microsoft RSA SChannel Cryptographic Provider"'
        'ProviderType = 12'
        'RequestType = PKCS10'
        'KeyUsage = 0xa0'
        "HashAlgorithm = $Hash"
        "FriendlyName = `"$Friendly`""
        ''
        '[EnhancedKeyUsageExtension]'
        'OID = 1.3.6.1.5.5.7.3.1'    # Server Authentication
        ''
        '[Extensions]'
        '2.5.29.17 = "{text}"'
    ) + $sanLines + @(
        ''
        '[RequestAttributes]'
        "CertificateTemplate = $TemplateName"
    )

    return ($lines -join "`r`n")
}

function Install-IssuedCertificate {
    # Accepts an issued .cer, binding it to the pending private key in the
    # machine store. Returns the thumbprint.
    param([Parameter(Mandatory)][string]$CerPath)

    $null = certreq -q -accept -machine $CerPath 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        throw "certreq -accept failed for '$CerPath' (exit $LASTEXITCODE)."
    }
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($CerPath)
    return $cert.Thumbprint
}

function Invoke-CertificateRequest {
    # Generates and submits a CSR. Returns a status object.
    param(
        [Parameter(Mandatory)][pscustomobject]$Target,
        [Parameter(Mandatory)][string]$CAConfig
    )

    $work = Join-Path $env:TEMP ("certreq_" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    $infPath = Join-Path $work 'request.inf'
    $reqPath = Join-Path $work 'request.req'
    $cerPath = Join-Path $work 'issued.cer'

    try {
        $sans = @("dns=$($Target.CommonName)") +
                @($Target.AdditionalSANs | Where-Object { $_ } | ForEach-Object { ConvertTo-SanEntry $_ }) |
                Select-Object -Unique

        $inf = New-RequestInf -Cn $Target.CommonName -SanEntries $sans `
            -TemplateName $Target.Template -Friendly $Target.FriendlyName `
            -Bits $KeyLength -Hash $HashAlgorithm -Suffix $SubjectSuffix
        # UTF-16LE (Unicode): certreq reads INF files with a BOM correctly, and
        # unlike ASCII it preserves non-ASCII FriendlyName / email SAN values.
        Set-Content -Path $infPath -Value $inf -Encoding Unicode

        Write-Status "Generating CSR for $($Target.CommonName) (SANs: $($sans -join ', '))"
        $out = certreq -f -q -new $infPath $reqPath 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) {
            throw "certreq -new failed: $($out.Trim())"
        }

        Write-Status "Submitting to CA '$CAConfig' using template '$($Target.Template)'"
        $out = certreq -f -q -submit -config $CAConfig $reqPath $cerPath 2>&1 | Out-String

        $requestId = $null
        if ($out -match 'RequestId:\s+(\d+)') { $requestId = [int]$Matches[1] }

        if ($out -match 'Taken Under Submission|pending') {
            Write-Status "Request is PENDING CA manager approval (RequestId $requestId). Re-run with -Mode Export after approval." Warn
            return [pscustomobject]@{
                CommonName = $Target.CommonName; Status = 'Pending'
                RequestId  = $requestId; Thumbprint = $null; Message = 'Awaiting CA approval'
            }
        }

        if (($LASTEXITCODE -eq 0) -and (Test-Path $cerPath)) {
            $thumbprint = Install-IssuedCertificate -CerPath $cerPath
            Write-Status "Issued and installed: $($Target.CommonName) [$thumbprint]" Success
            return [pscustomobject]@{
                CommonName = $Target.CommonName; Status = 'Issued'
                RequestId  = $requestId; Thumbprint = $thumbprint; Message = 'Installed in LocalMachine\My'
            }
        }

        throw "Submission failed: $($out.Trim())"
    }
    catch {
        Write-Status "Request failed for $($Target.CommonName): $($_.Exception.Message)" Fail
        return [pscustomobject]@{
            CommonName = $Target.CommonName; Status = 'Failed'
            RequestId  = $null; Thumbprint = $null; Message = $_.Exception.Message
        }
    }
    finally {
        Remove-Item -Path $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Complete-PendingRequest {
    # Attempts to retrieve a previously pending request from the CA.
    # Returns 'Issued' (with thumbprint), 'Pending', 'Denied', or 'Failed'.
    param(
        [Parameter(Mandatory)][int]$RequestId,
        [Parameter(Mandatory)][string]$CAConfig,
        [Parameter(Mandatory)][string]$Cn
    )

    $cerPath = Join-Path $env:TEMP ("certreq_" + [guid]::NewGuid().ToString('N') + '.cer')
    try {
        Write-Status "Checking RequestId $RequestId for $Cn on '$CAConfig'"
        $out = certreq -f -q -retrieve -config $CAConfig $RequestId $cerPath 2>&1 | Out-String

        if ($out -match 'Taken Under Submission|pending') {
            Write-Status "RequestId $RequestId is still awaiting approval." Warn
            return [pscustomobject]@{ Status = 'Pending'; Thumbprint = $null; Message = 'Still awaiting CA approval' }
        }
        if ($out -match 'denied') {
            Write-Status "RequestId $RequestId was DENIED by the CA." Fail
            return [pscustomobject]@{ Status = 'Denied'; Thumbprint = $null; Message = 'Request denied by CA manager' }
        }
        if (($LASTEXITCODE -eq 0) -and (Test-Path $cerPath)) {
            $thumbprint = Install-IssuedCertificate -CerPath $cerPath
            Write-Status "Approved and installed: $Cn [$thumbprint]" Success
            return [pscustomobject]@{ Status = 'Issued'; Thumbprint = $thumbprint; Message = 'Retrieved and installed' }
        }
        return [pscustomobject]@{ Status = 'Failed'; Thumbprint = $null; Message = "Retrieve failed: $($out.Trim())" }
    }
    catch {
        return [pscustomobject]@{ Status = 'Failed'; Thumbprint = $null; Message = $_.Exception.Message }
    }
    finally {
        Remove-Item -Path $cerPath -Force -ErrorAction SilentlyContinue
    }
}

function Export-CertificateToPfx {
    # Exports a cert from LocalMachine\My (by thumbprint, or newest CN match)
    # to a PFX (and companion .cer). Returns the PFX path.
    param(
        [string]$Thumbprint,
        [Parameter(Mandatory)][string]$Cn,
        [Parameter(Mandatory)][string]$Folder,
        [Parameter(Mandatory)][SecureString]$Password,
        [bool]$WithChain,
        [Parameter(Mandatory)][string]$Encryption
    )

    $cert = $null
    if ($Thumbprint) {
        $cert = Get-ChildItem -Path "Cert:\LocalMachine\My\$Thumbprint" -ErrorAction SilentlyContinue
    }
    if (-not $cert) {
        $cert = Get-ChildItem -Path 'Cert:\LocalMachine\My' |
            Where-Object { $_.HasPrivateKey -and ($_.Subject -match "^CN=$([regex]::Escape($Cn))(,|$)") } |
            Sort-Object NotBefore -Descending |
            Select-Object -First 1
    }
    if (-not $cert) {
        throw "No certificate with a private key found in LocalMachine\My for '$Cn'."
    }

    $safeName = ($Cn -replace '\*', 'wildcard') -replace '[^\w\.\-]', '_'
    $baseName = "{0}_{1}" -f $safeName, (Get-Date -Format 'yyyyMMdd')
    $pfxPath  = Join-Path $Folder "$baseName.pfx"
    $cerPath  = Join-Path $Folder "$baseName.cer"

    $chainOption = if ($WithChain) { 'BuildChain' } else { 'EndEntityCertOnly' }
    $exportArgs = @{
        Cert        = $cert
        FilePath    = $pfxPath
        Password    = $Password
        ChainOption = $chainOption
    }

    # -CryptoAlgorithmOption requires Windows Server 2019 / Windows 10 1809+.
    if ((Get-Command Export-PfxCertificate).Parameters.ContainsKey('CryptoAlgorithmOption')) {
        $exportArgs['CryptoAlgorithmOption'] = $Encryption
    }
    else {
        Write-Status "This OS does not support -CryptoAlgorithmOption; exporting with the OS default (TripleDES_SHA1) instead of $Encryption." Warn
        $Encryption = 'TripleDES_SHA1 (OS default)'
    }

    Export-PfxCertificate @exportArgs | Out-Null
    Export-Certificate -Cert $cert -FilePath $cerPath -Type CERT | Out-Null

    Write-Status "Exported: $pfxPath ($Encryption, thumbprint $($cert.Thumbprint), expires $($cert.NotAfter.ToString('yyyy-MM-dd')))" Success
    return $pfxPath
}

function Get-Tracking {
    if (Test-Path $TrackingFile) {
        $raw = Get-Content -Path $TrackingFile -Raw
        if (-not [string]::IsNullOrWhiteSpace($raw)) {
            $parsed = $raw | ConvertFrom-Json
            if ($null -ne $parsed) {
                return , @($parsed)
            }
        }
    }
    return , @()
}

function Save-Tracking {
    param([object[]]$Entries = @())
    if ($null -eq $Entries) { $Entries = @() }
    ConvertTo-Json -InputObject @($Entries) -Depth 4 | Set-Content -Path $TrackingFile -Encoding UTF8
}

#endregion -------------------------------------------------------------------

#region Validation and setup -------------------------------------------------

if (-not (Test-IsAdmin)) {
    throw 'This script must run in an elevated (Administrator) PowerShell session: machine-store key operations and private key export require it.'
}

if ($GeneratePassword -and $PfxPassword) {
    throw 'Use either -PfxPassword or -GeneratePassword, not both.'
}

# Build the subject DN suffix (appended after CN=) from the identity fields.
# Values are escaped per RFC 4514 (see Format-RdnValue) so the DN parses
# correctly regardless of the punctuation a Forest puts in those fields.
$SubjectSuffix = (@(
    if ($Department)   { "OU=$(Format-RdnValue $Department)" }
    if ($Organization) { "O=$(Format-RdnValue $Organization)" }
    if ($City)         { "L=$(Format-RdnValue $City)" }
    if ($State)        { "S=$(Format-RdnValue $State)" }
    if ($Country)      { "C=$($Country.ToUpper())" }
) -join ',')

# Build the list of certificate targets.
$targets = @()
switch ($PSCmdlet.ParameterSetName) {
    'Csv' {
        $rows = Import-Csv -Path $CsvPath
        if (-not $rows) { throw "CSV '$CsvPath' contains no rows." }
        if (-not ($rows[0].PSObject.Properties.Name -contains 'CommonName')) {
            throw "CSV must contain a 'CommonName' column. Optional columns: AdditionalSANs (semicolon separated), Template, FriendlyName."
        }
        foreach ($row in $rows) {
            if ([string]::IsNullOrWhiteSpace($row.CommonName)) { continue }
            $rowSans = @()
            if (($row.PSObject.Properties.Name -contains 'AdditionalSANs') -and $row.AdditionalSANs) {
                $rowSans = @($row.AdditionalSANs -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            }
            $rowTemplate = if (($row.PSObject.Properties.Name -contains 'Template') -and $row.Template) { $row.Template.Trim() } else { $Template }
            $rowFriendly = if (($row.PSObject.Properties.Name -contains 'FriendlyName') -and $row.FriendlyName) { $row.FriendlyName.Trim() } else { $row.CommonName.Trim() }
            $targets += [pscustomobject]@{
                CommonName     = $row.CommonName.Trim()
                AdditionalSANs = $rowSans
                Template       = $rowTemplate
                FriendlyName   = $rowFriendly
            }
        }
    }
    'Single' {
        if ($CommonName) {
            $targets += [pscustomobject]@{
                CommonName     = $CommonName.Trim()
                AdditionalSANs = @($AdditionalSANs | Where-Object { $_ })
                Template       = $Template
                FriendlyName   = if ($FriendlyName) { $FriendlyName } else { $CommonName.Trim() }
            }
        }
    }
}

if (-not $targets -and $Mode -ne 'Export') {
    throw 'Provide -CommonName or -CsvPath when requesting certificates. (-Mode Export alone processes pending entries from the tracking file.)'
}

$tracking = Get-Tracking

# In Export mode with no explicit targets, work through unfinished tracking entries.
$exportOnlyFromTracking = $false
if ($Mode -eq 'Export' -and -not $targets) {
    $exportOnlyFromTracking = $true
    $targets = @($tracking | Where-Object { $_.Status -in @('Pending', 'Issued') } | ForEach-Object {
        [pscustomobject]@{
            CommonName     = $_.CommonName
            AdditionalSANs = @()
            Template       = $_.Template
            FriendlyName   = $_.CommonName
        }
    })
    if (-not $targets) {
        Write-Status "No pending or unexported entries found in tracking file '$TrackingFile'. Nothing to do." Warn
        return
    }
    Write-Status "Processing $(@($targets).Count) entr$(if (@($targets).Count -eq 1) {'y'} else {'ies'}) from the tracking file."
}

# Resolve the CA (needed for submitting and for retrieving pending requests).
$needsCA = ($Mode -in @('Full', 'Request')) -or
           ($Mode -eq 'Export' -and @($tracking | Where-Object { $_.Status -eq 'Pending' }).Count -gt 0)
if ($needsCA -and -not $CA) {
    $CA = Get-EnterpriseCA
    Write-Status "Using CA: $CA"
}

# Prepare for exports.
if ($Mode -in @('Full', 'Export')) {
    if (-not (Test-Path $ExportPath)) {
        New-Item -ItemType Directory -Path $ExportPath -Force | Out-Null
    }
    if (-not $PfxPassword -and -not $GeneratePassword) {
        $PfxPassword = Read-Host -Prompt 'Enter password to protect exported PFX file(s)' -AsSecureString
    }
}

#endregion -------------------------------------------------------------------

#region Main processing ------------------------------------------------------

$results = @()

foreach ($target in $targets) {
    Write-Host ''
    Write-Status "=== $($target.CommonName) ==="
    $thumbprint    = $null
    $status        = $null
    $requestId     = $null
    $pfxPath       = $null
    $message       = ''
    $plainPassword = $null

    # --- Request phase ---
    if ($Mode -in @('Full', 'Request')) {
        $reqResult  = Invoke-CertificateRequest -Target $target -CAConfig $CA
        $status     = $reqResult.Status
        $requestId  = $reqResult.RequestId
        $thumbprint = $reqResult.Thumbprint
        $message    = $reqResult.Message

        if ($status -in @('Pending', 'Issued')) {
            $tracking += [pscustomobject]@{
                CommonName  = $target.CommonName
                Template    = $target.Template
                RequestId   = $requestId
                CA          = $CA
                Status      = $status
                Thumbprint  = $thumbprint
                Computer    = $env:COMPUTERNAME
                RequestedOn = (Get-Date).ToString('s')
            }
        }
    }

    # --- Retrieve/export phase ---
    if ($Mode -eq 'Export') {
        # Find the most recent tracking entry for this CN, if any.
        $entry = $tracking |
            Where-Object { $_.CommonName -eq $target.CommonName -and $_.Status -in @('Pending', 'Issued') } |
            Sort-Object RequestedOn -Descending |
            Select-Object -First 1

        if ($entry -and $entry.Status -eq 'Pending') {
            if ($entry.Computer -and $entry.Computer -ne $env:COMPUTERNAME) {
                Write-Status "RequestId $($entry.RequestId) was generated on '$($entry.Computer)'; it must be retrieved there (the private key lives on that machine)." Fail
                $status  = 'WrongMachine'
                $message = "Retrieve on $($entry.Computer)"
            }
            else {
                $entryCA   = if ($entry.CA) { $entry.CA } else { $CA }
                $retrieval = Complete-PendingRequest -RequestId $entry.RequestId -CAConfig $entryCA -Cn $target.CommonName
                $status     = $retrieval.Status
                $thumbprint = $retrieval.Thumbprint
                $message    = $retrieval.Message
                $requestId  = $entry.RequestId
                $entry.Status = $retrieval.Status
                if ($thumbprint) { $entry.Thumbprint = $thumbprint }
            }
        }
        elseif ($entry) {
            $status     = $entry.Status
            $thumbprint = $entry.Thumbprint
            $requestId  = $entry.RequestId
        }
        else {
            # No tracking entry - fall back to whatever is already installed.
            $status = 'Issued'
        }
    }

    if ($Mode -in @('Full', 'Export') -and $status -eq 'Issued') {
        try {
            $exportPassword = $PfxPassword
            if ($GeneratePassword) {
                $plainPassword  = New-RandomPassword -Length $PasswordLength
                $exportPassword = ConvertTo-SecureString -String $plainPassword -AsPlainText -Force
            }
            $pfxPath = Export-CertificateToPfx -Thumbprint $thumbprint -Cn $target.CommonName `
                -Folder $ExportPath -Password $exportPassword -WithChain $IncludeChain.IsPresent `
                -Encryption $PfxEncryption
            $status  = 'Exported'
            $message = $pfxPath

            $entry = $tracking |
                Where-Object { $_.CommonName -eq $target.CommonName -and $_.RequestId -eq $requestId } |
                Select-Object -First 1
            if ($entry) { $entry.Status = 'Exported' }
        }
        catch {
            Write-Status $_.Exception.Message Fail
            $status  = 'ExportFailed'
            $message = $_.Exception.Message
        }
    }

    $results += [pscustomobject]@{
        CommonName  = $target.CommonName
        Template    = $target.Template
        Status      = $status
        RequestId   = $requestId
        Thumbprint  = $thumbprint
        PfxPassword = $plainPassword
        Detail      = $message
    }
}

Save-Tracking -Entries $tracking

#endregion -------------------------------------------------------------------

Write-Host ''
Write-Status '=== Summary ==='
$summaryColumns = @('CommonName', 'Template', 'Status', 'RequestId', 'Thumbprint')
if ($GeneratePassword) { $summaryColumns += 'PfxPassword' }
$summaryColumns += 'Detail'
$results | Format-Table $summaryColumns -AutoSize

if ($GeneratePassword -and @($results | Where-Object { $_.PfxPassword }).Count -gt 0) {
    Write-Status 'Generated PFX passwords are shown above and on the output objects - store them securely now; they are not saved anywhere else.' Warn
}

$pendingCount = @($results | Where-Object { $_.Status -eq 'Pending' }).Count
if ($pendingCount -gt 0) {
    Write-Host ''
    Write-Status "$pendingCount request(s) are awaiting CA manager approval. Request IDs are saved in '$TrackingFile'." Warn
    Write-Status "After approval, run:  .\Request-Certificate.ps1 -Mode Export" Warn
}

$results
