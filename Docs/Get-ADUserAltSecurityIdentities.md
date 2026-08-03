# Get-ADUserAltSecurityIdentities.ps1

A PowerShell script that queries Active Directory for user accounts and reports the issuing Certificate Authority (CA) from any X509 certificate mappings stored in `altSecurityIdentities`, exported to CSV.

The script is designed for certificate-based authentication audits: it shows you which CA issued the smart-card or certificate mappings for each user, without requiring any PKI tooling beyond the ActiveDirectory module.

## Features

- **OU-scoped query** — targets exactly the OU you specify; scope is configurable (Subtree, OneLevel, Base)
- **X509-only filtering** — non-X509 mappings (Kerberos, UPN, RFC822, etc.) are silently skipped
- **CA signer extraction** — reports the CN of the issuing CA from each `<I>` (issuer) field; use `-FullIssuerDN` for the full DN
- **Multi-mapping users** — multiple X509 mappings are joined into one cell by default; use `-ExpandRows` to emit one row per mapping
- **Duplicate suppression** — when collapsing rows, repeated CA names for the same user are deduplicated
- **Filter to mapped users** — `-OnlyWithX509` skips users with no X509 mappings
- **Auto-created output path** — the output directory is created automatically if it does not exist
- **Alternate credentials and DC targeting** — optional `-Credential` and `-Server` parameters

## Requirements

- Windows PowerShell 5.1 or PowerShell 7+
- RSAT: Active Directory Domain Services and Lightweight Directory Services Tools (provides the `ActiveDirectory` module)
- Read access to the target OU and the `altSecurityIdentities` attribute

## Quick start

```powershell
# Export all users in an OU with their CA signer name(s)
.\Get-ADUserAltSecurityIdentities.ps1 -SearchBase 'OU=Staff,DC=contoso,DC=com'

# Only users with X509 mappings, one row per mapping, full issuer DN
.\Get-ADUserAltSecurityIdentities.ps1 -SearchBase 'OU=Staff,DC=contoso,DC=com' `
    -Path C:\Reports\x509.csv -OnlyWithX509 -ExpandRows -FullIssuerDN
```

The output CSV contains: `Username`, `LastName`, `FirstName`, `Title`, `CASigner`, `MappingCount`.

## Parameters

| Parameter | Default | Description |
|-----------|---------|-------------|
| `-SearchBase` | **(required)** | Distinguished name of the OU to query |
| `-Path` | `.\ADUsers-AltSecurityIdentities-<timestamp>.csv` | Output CSV path; the parent directory is created if missing |
| `-SearchScope` | `Subtree` | `Subtree`, `OneLevel`, or `Base` |
| `-OnlyWithX509` | off | Omit users with no X509 mappings from the output |
| `-ExpandRows` | off | Emit one row per X509 mapping instead of joining them into a single cell |
| `-FullIssuerDN` | off | Report the complete issuer distinguished name instead of just the CN |
| `-Delimiter` | ` \| ` | Separator used when joining multiple CA names into one cell |
| `-Server` | — | Domain controller FQDN or domain name to query |
| `-Credential` | — | Alternate credentials (`PSCredential`) |

## Output columns

| Column | Description |
|--------|-------------|
| `Username` | `sAMAccountName` |
| `LastName` | Surname |
| `FirstName` | Given name |
| `Title` | Job title |
| `CASigner` | Issuing CA name(s) from X509 mappings. `(no issuer)` for issuer-less mapping types (`<SKI>`, `<SHA1-PUKEY>`, `<RFC822>`, subject-only). Empty string when the user has no X509 mappings (only possible without `-OnlyWithX509`) |
| `MappingCount` | Number of X509 entries in `altSecurityIdentities` for that user |

## CA signer extraction logic

`altSecurityIdentities` entries can take several forms. Only entries beginning with `X509:` are processed:

| Mapping form | Has issuer? | Example `CASigner` |
|---|---|---|
| `X509:<I>issuerDN<S>subjectDN` | Yes | `Contoso Issuing CA` |
| `X509:<I>issuerDN<SR>serialNumber` | Yes | `Contoso Issuing CA` |
| `X509:<S>subjectDN` | No | `(no issuer)` |
| `X509:<SKI>keyIdentifier` | No | `(no issuer)` |
| `X509:<SHA1-PUKEY>hash` | No | `(no issuer)` |
| `X509:<RFC822>emailAddress` | No | `(no issuer)` |

Because the issuer DN is stored in reversed RDN order, the CA's own `CN` value is the **last** `CN` component in the string. The script extracts that value and handles backslash-escaped commas inside RDN values.

Use `-FullIssuerDN` to get the raw issuer DN (e.g. `DC=com,DC=contoso,CN=Contoso Issuing CA`) instead.

## More examples

```powershell
# Query a specific DC with alternate credentials
.\Get-ADUserAltSecurityIdentities.ps1 `
    -SearchBase 'OU=Contractors,DC=contoso,DC=com' `
    -Server dc01.contoso.com `
    -Credential (Get-Credential)

# One level deep only; pipe-delimited output
.\Get-ADUserAltSecurityIdentities.ps1 `
    -SearchBase 'OU=Staff,DC=contoso,DC=com' `
    -SearchScope OneLevel `
    -Delimiter '; '

# Expand rows and report the full issuer DN for detailed CA audit
.\Get-ADUserAltSecurityIdentities.ps1 `
    -SearchBase 'OU=Users,DC=corp,DC=example,DC=com' `
    -OnlyWithX509 -ExpandRows -FullIssuerDN `
    -Path C:\Audit\x509-mappings.csv
```

## Notes

- The script validates the `-SearchBase` OU before querying users; a typo in the DN produces a clear error rather than a silent empty result.
- Output rows are sorted by `LastName`, then `FirstName`, then `Username`.
- The `ActiveDirectory` module must be available. Install it via **RSAT** (`Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0`) or via Server Manager on Windows Server.

## License

MIT
