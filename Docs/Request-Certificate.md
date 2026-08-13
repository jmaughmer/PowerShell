# Request-Certificate.ps1

A PowerShell script that requests and exports SSL/TLS certificates from a Microsoft Active Directory Certificate Services (AD CS) enterprise Certificate Authority.

The script wraps the built-in `certreq.exe` utility to generate a certificate signing request (with Subject Alternative Names), submit it to the CA, install the issued certificate into the local machine store, and export it as a password-protected PFX file — for a single certificate or a whole batch from a CSV file. Templates that require CA manager approval are fully supported through a request-tracking workflow.

## Features

- **Single or batch requests** — request one certificate by name, or many from a CSV file
- **Subject Alternative Names** — DNS names and IP addresses are auto-detected; explicit prefixes (`dns=`, `ipaddress=`, `email=`, `upn=`, `url=`) are also accepted
- **Full subject DN support** — Country, State, City, Organization, and Department fields
- **Separate request and export phases** — run just the request, just the export, or both
- **Approval-required templates** — pending requests are tracked by Request ID in a JSON file and can be retrieved, installed, and exported after the CA manager approves them
- **Modern PFX encryption** — exports default to AES256-SHA256, with a TripleDES-SHA1 option for legacy consumers
- **Random password generation** — optionally generate a unique cryptographically random password per exported PFX instead of supplying one
- **CA auto-detection** — the enterprise CA is discovered from Active Directory automatically, or can be specified explicitly

## Requirements

- Windows Server 2016+ or Windows 10+ (AES256-SHA256 PFX export requires Windows Server 2019 / Windows 10 1809 or later; older builds fall back to the OS default with a warning)
- Windows PowerShell 5.1 or PowerShell 7+
- An **elevated (Administrator)** session — machine-store key operations and private key export require it
- Domain-joined machine with network access to an AD CS enterprise CA
- Enroll permission on the certificate template being used

No RSAT or extra modules are needed; the script uses `certreq.exe`, `certutil.exe`, and the built-in PKI cmdlets.

## Quick start

```powershell
# Request, install, and export a single certificate with extra SANs
.\Request-Certificate.ps1 -CommonName web01.contoso.com -AdditionalSANs www.contoso.com,10.0.1.50

# Batch request from a CSV with full subject details
.\Request-Certificate.ps1 -CsvPath .\certificates.csv `
    -Organization 'Contoso Ltd' -Department 'IT' `
    -City Columbus -State Ohio -Country US
```

Exported files are written to `.\ExportedCerts` by default: a `.pfx` (private key, password-protected) and a companion `.cer` (public certificate) per name, e.g. `web01.contoso.com_20260716.pfx`.

## Modes

The `-Mode` parameter controls which phases run:

| Mode | What it does |
|------|--------------|
| `Full` (default) | Request, install, and export in one pass |
| `Request` | Generate and submit the CSR only. Issued certificates are installed; pending ones are recorded in the tracking file |
| `Export` | Retrieve any pending requests, install them, and export to PFX. Also exports certificates already installed in `LocalMachine\My`. With no `-CommonName` or `-CsvPath`, processes **every** unfinished entry in the tracking file |

## Working with approval-required templates

Some certificate templates are configured to require CA certificate manager approval. The workflow:

1. **Submit the requests.** The CA responds "Taken Under Submission" and the script records the Request ID, CA, and originating computer in the tracking file (`CertRequestTracking.json` by default):

   ```powershell
   .\Request-Certificate.ps1 -CsvPath .\certificates.csv -Template WebServerApproved -Mode Request
   ```

2. **The CA manager approves the requests** in the Certification Authority console (`certsrv.msc` → Pending Requests).

3. **Retrieve and export.** Run the script again in Export mode — with no other arguments it works through every unfinished entry in the tracking file:

   ```powershell
   .\Request-Certificate.ps1 -Mode Export
   ```

   Requests that are still pending are reported and left in the tracking file; denied requests are flagged.

> **Important:** a pending request must be retrieved on the **same machine** that generated it — the private key is held in that machine's request store until the issued certificate is accepted. The script records the computer name and warns if you try to retrieve elsewhere.

## CSV file format

The CSV needs a `CommonName` column; `AdditionalSANs` is optional. Multiple SANs are separated by **semicolons**.

```csv
CommonName,AdditionalSANs
web01.contoso.com,www.contoso.com;web01;10.0.1.50
app.contoso.com,app;portal.contoso.com
*.dev.contoso.com,
```

| Column | Required | Description |
|--------|----------|-------------|
| `CommonName` | Yes | Subject common name. Always included as a DNS SAN automatically |
| `AdditionalSANs` | No | Extra SAN entries, semicolon-separated. Bare values are treated as DNS names unless they parse as an IP address (which becomes an `ipaddress=` SAN). Explicit prefixes (`dns=`, `ipaddress=`, `email=`, `upn=`, `url=`) are passed through as-is |
| `Template` | No | Overrides the `-Template` parameter for that row |
| `FriendlyName` | No | Friendly name stored on the certificate; defaults to the common name |

Subject identity fields (Country, State, City, Organization, Department) are supplied as script parameters and apply to every row. Blank rows and rows with an empty `CommonName` are skipped.

A ready-to-edit sample is included as [certificates.sample.csv](certificates.sample.csv).

## Parameters

| Parameter | Default | Description |
|-----------|---------|-------------|
| `-CommonName` | — | Subject CN for a single certificate (also its primary DNS SAN) |
| `-AdditionalSANs` | — | Extra SAN entries for a single certificate (array) |
| `-FriendlyName` | CN | Friendly name for a single certificate |
| `-CsvPath` | — | Path to the batch CSV (mutually exclusive with `-CommonName`) |
| `-Mode` | `Full` | `Full`, `Request`, or `Export` |
| `-Template` | `WebServer` | Certificate template common name |
| `-CA` | auto-detect | CA config string, `"CAServerFQDN\CA Common Name"` |
| `-KeyLength` | `2048` | RSA key length: 2048, 3072, or 4096 |
| `-HashAlgorithm` | `SHA256` | SHA256, SHA384, or SHA512 |
| `-ExportPath` | `.\ExportedCerts` | Output folder for `.pfx`/`.cer` files (created if missing) |
| `-PfxPassword` | prompted | SecureString password protecting exported PFX files (not valid with `-GeneratePassword`) |
| `-GeneratePassword` | off | Generate a unique cryptographically random password for each exported PFX. Passwords are shown in the run summary and on the output objects (`PfxPassword` property) — they are not saved anywhere else |
| `-PasswordLength` | `24` | Length of generated passwords (12–128) |
| `-IncludeChain` | off | Include the full certificate chain in the PFX |
| `-PfxEncryption` | `AES256_SHA256` | PFX encryption: `AES256_SHA256` or `TripleDES_SHA1` (for legacy systems that cannot import AES-256 PFX files) |
| `-TrackingFile` | `.\CertRequestTracking.json` | JSON file tracking request IDs and status across runs |
| `-Country` | — | Subject `C=`, two-letter ISO code |
| `-State` | — | Subject `S=` |
| `-City` | — | Subject `L=` |
| `-Organization` | — | Subject `O=` |
| `-Department` | — | Subject `OU=` |

## More examples

```powershell
# Request only, against an approval-required template
.\Request-Certificate.ps1 -CommonName app.contoso.com -Template WebServerApproved -Mode Request

# Export an already-installed certificate (newest CN match in LocalMachine\My) with its chain
.\Request-Certificate.ps1 -CommonName web01.contoso.com -Mode Export -IncludeChain

# 4096-bit key, explicit CA, legacy PFX encryption for an old load balancer
.\Request-Certificate.ps1 -CommonName lb01.contoso.com `
    -CA 'ca01.contoso.com\Contoso-Issuing-CA' `
    -KeyLength 4096 -PfxEncryption TripleDES_SHA1

# Non-interactive export password (e.g. from a secret store)
$pw = ConvertTo-SecureString (Get-Secret -Name PfxExportPw -AsPlainText) -AsPlainText -Force
.\Request-Certificate.ps1 -CsvPath .\certificates.csv -PfxPassword $pw

# Generate a unique random 32-character password per PFX and capture them
$results = .\Request-Certificate.ps1 -CsvPath .\certificates.csv -GeneratePassword -PasswordLength 32
$results | Select-Object CommonName, PfxPassword
```

## The tracking file

`CertRequestTracking.json` records every submitted request:

```json
[
  {
    "CommonName": "app.contoso.com",
    "Template": "WebServerApproved",
    "RequestId": 4711,
    "CA": "ca01.contoso.com\\Contoso-Issuing-CA",
    "Status": "Pending",
    "Thumbprint": null,
    "Computer": "MGMT01",
    "RequestedOn": "2026-07-16T09:30:00"
  }
]
```

`Status` moves through `Pending` → `Issued` → `Exported` (or `Denied`/`Failed`). The file is safe to commit alongside your CSV if you want an audit trail — it contains no key material.

## Notes and troubleshooting

- **Subject fields ignored by the CA?** Many enterprise templates are set to *Build from Active Directory* or to override supplied RDNs. Only templates configured to *Supply in the request* honor the Country/State/City/Organization/Department values.
- **"Denied by Policy Module"** usually means the account lacks Enroll permission on the template, or the template is not published on the CA.
- **CA auto-detection** picks the first enterprise CA published in AD and warns if several are found — pass `-CA` explicitly in multi-CA environments.
- Private keys are generated **exportable** in the machine store; treat exported PFX files and their password accordingly. Do not commit PFX files to source control.
- **Generated passwords are displayed in the console** (and appear in PowerShell transcripts, if enabled). Record them in a password manager immediately — the script does not store them.

## License

MIT
