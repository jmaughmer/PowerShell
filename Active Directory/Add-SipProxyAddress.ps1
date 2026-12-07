#Requires -Version 5.1
#Requires -Modules ActiveDirectory

<#
.SYNOPSIS
    Finds Active Directory user accounts missing a SIP: entry in the proxyAddresses
    attribute and adds one, for Skype for Business connectivity.

.DESCRIPTION
    Scans one or more OUs (default: the entire domain) for enabled, non-service
    user accounts that are enabled for Skype for Business (msRTCSIP-UserEnabled
    is present and TRUE) but have no SIP: proxy address. For each candidate the
    script derives a
    SIP address (default order: existing msRTCSIP-PrimaryUserAddress, then primary
    SMTP address, then the mail attribute, then userPrincipalName), verifies the
    address is not already in use anywhere in the domain, and adds "SIP:<address>"
    to proxyAddresses.

    Safety features:
      * -DryRun (or -WhatIf) reports what would change without modifying AD.
      * Duplicate protection: never adds a second SIP: entry to an account, and never
        assigns a SIP address that already exists on another object (user, contact,
        or group) in the domain. Values assigned during the run are also reserved so
        two candidates cannot receive the same address.
      * Skype-enablement gate: only accounts with msRTCSIP-UserEnabled = TRUE
        are evaluated; accounts where it is FALSE or absent are ignored, as are
        AD-disabled accounts.
      * Service-account filtering by sAMAccountName wildcard patterns and/or
        membership of a designated AD group. Disabled accounts and critical system
        objects (krbtgt, built-in Administrator, etc.) are always excluded.
      * -TargetOU/-ExcludeOU and -TargetUser/-ExcludeUser (wildcard) scoping;
        -MaxChanges as a per-run change cap.
      * All reads and writes are pinned to a single domain controller (the PDC
        emulator unless -Server is specified) to avoid replication inconsistencies.
      * A CSV audit report of every account processed, including all skips and the
        reason for each, is produced on every run (including dry runs).

.PARAMETER TargetOU
    One or more OU distinguished names to search (subtree). Defaults to the domain
    root, i.e. the entire domain.

.PARAMETER ExcludeOU
    One or more OU distinguished names to exclude. Any account whose DN sits under
    one of these OUs (at any depth) is skipped and reported as SkippedExcludedOU.

.PARAMETER TargetUser
    One or more sAMAccountName wildcard patterns; when specified, only matching
    accounts are processed (e.g. '*2' for all names ending in 2, 'jdoe' for a
    single user). Patterns using only the * wildcard are applied server-side in
    the LDAP query, so non-matching accounts are never retrieved; patterns
    containing ? or [ ] ranges are matched client-side, with non-matching
    accounts reported as SkippedNotTargeted.

.PARAMETER ExcludeUser
    One or more sAMAccountName wildcard patterns to exclude; matching accounts
    are skipped and reported as SkippedExcludedUser. Exclusion wins over
    -TargetUser.

.PARAMETER SipSource
    Which attribute to derive the SIP address from:
      Auto (default)     - msRTCSIP-PrimaryUserAddress, then primary SMTP, then
                           mail, then userPrincipalName; first non-empty wins.
      MsRtcSip           - msRTCSIP-PrimaryUserAddress only.
      PrimarySmtp        - the uppercase SMTP: entry in proxyAddresses only.
      Mail               - the mail attribute only.
      UserPrincipalName  - the UPN only.
    Accounts where the chosen source is empty are skipped as SkippedNoSource.

.PARAMETER SipDomainOverride
    Optional. Replaces the domain portion of the derived address, e.g.
    -SipDomainOverride 'sip.contoso.com' turns jdoe@contoso.com into
    SIP:jdoe@sip.contoso.com.

.PARAMETER ServiceAccountNamePattern
    Wildcard patterns matched (case-insensitively) against sAMAccountName; matching
    accounts are treated as service accounts and skipped. Defaults cover common
    service-account and Exchange system-account naming conventions. Pass @() to
    disable pattern-based filtering.

.PARAMETER ServiceAccountGroup
    Optional. Name/DN of an AD group; members (including nested members) are treated
    as service accounts and skipped.

.PARAMETER DryRun
    Report-only mode. Everything is evaluated and reported exactly as a live run,
    but no changes are written to AD. (-WhatIf behaves the same way.)

.PARAMETER MaxChanges
    Cap on the number of accounts modified (or, in a dry run, reported as WouldAdd)
    in a single execution. 0 (default) = unlimited. Useful for phased rollouts.

.PARAMETER ReportPath
    Path for the CSV audit report. Defaults to SipProxyReport-<timestamp>.csv in the
    current directory.

.PARAMETER Server
    Domain controller to pin all reads and writes to. Defaults to the domain's PDC
    emulator.

.EXAMPLE
    .\Add-SipProxyAddress.ps1 -DryRun -Verbose
    Report-only run against the whole domain; review the CSV before a live run.

.EXAMPLE
    .\Add-SipProxyAddress.ps1 -TargetUser '*2' -ExcludeUser 'test*' -DryRun
    Dry run scoped to account names ending in '2', excluding test accounts.

.EXAMPLE
    .\Add-SipProxyAddress.ps1 -TargetOU 'OU=Pilot,OU=Corp Users,DC=contoso,DC=com' -MaxChanges 25
    Live pilot run limited to 25 changes.

.EXAMPLE
    .\Add-SipProxyAddress.ps1 -TargetOU 'OU=Corp Users,DC=contoso,DC=com' `
        -ExcludeOU 'OU=Service Accounts,DC=contoso,DC=com','OU=Shared Mailboxes,DC=contoso,DC=com'
    Live run over Corp Users, carving out two OUs.

.NOTES
    Version 1.3 (2026-08-13). Design details, runbook, and rollback procedure:
    SIP-ProxyAddress-Remediation-TDD.md (kept alongside this script).
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Position = 0)]
    [string[]]$TargetOU,

    [string[]]$ExcludeOU,

    [string[]]$TargetUser,

    [string[]]$ExcludeUser,

    [ValidateSet('Auto', 'MsRtcSip', 'PrimarySmtp', 'Mail', 'UserPrincipalName')]
    [string]$SipSource = 'Auto',

    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}$')]
    [string]$SipDomainOverride,

    [string[]]$ServiceAccountNamePattern = @(
        'svc*', 'srv*', 'sa-*', 'sa_*', '*-svc', '*_svc', '*-svc-*',
        'HealthMailbox*', 'SM_*', 'DiscoverySearchMailbox*',
        'FederatedEmail*', 'SystemMailbox*', 'Migration*',
        'MSOL_*', 'AAD_*'
    ),

    [string]$ServiceAccountGroup,

    [switch]$DryRun,

    [ValidateRange(0, [int]::MaxValue)]
    [int]$MaxChanges = 0,

    [string]$ReportPath,

    [string]$Server
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

#region Helper functions -----------------------------------------------------

$results = New-Object System.Collections.Generic.List[object]

function Get-UserPropertyValue {
    # Strict-mode-safe access to a possibly-absent AD attribute: Get-ADUser and
    # Get-ADObject omit NoteProperties whose attribute has no value, and under
    # Set-StrictMode a missing property reference is fatal.
    param($User, [Parameter(Mandatory)][string]$Name)
    if ($User.PSObject.Properties.Name -contains $Name) { return $User.$Name }
    return $null
}

function Add-Result {
    param(
        $User,
        [string]$Status,
        [string]$SipProxyValue = '',
        [string]$Source = '',
        [string]$Detail = ''
    )
    $results.Add([pscustomobject]@{
        SamAccountName    = $User.SamAccountName
        DisplayName       = Get-UserPropertyValue -User $User -Name 'displayName'
        UserPrincipalName = $User.UserPrincipalName
        DistinguishedName = $User.DistinguishedName
        Status            = $Status
        SipProxyValue     = $SipProxyValue
        Source            = $Source
        Detail            = $Detail
    })
}

function Test-InExcludedOU {
    param([string]$DistinguishedName)
    foreach ($ou in $ExcludeOU) {
        if ($DistinguishedName.EndsWith(",$ou", [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

function Test-UserNameFilter {
    # Returns a skip status for the -TargetUser/-ExcludeUser filters, or $null to proceed.
    param($User)
    foreach ($pattern in $ExcludeUser) {
        if ($User.SamAccountName -like $pattern) {
            return [pscustomobject]@{
                Status = 'SkippedExcludedUser'
                Detail = "sAMAccountName matches exclude pattern '$pattern'"
            }
        }
    }
    if ($TargetUser) {
        foreach ($pattern in $TargetUser) {
            if ($User.SamAccountName -like $pattern) { return $null }
        }
        return [pscustomobject]@{
            Status = 'SkippedNotTargeted'
            Detail = 'sAMAccountName matches no -TargetUser pattern'
        }
    }
    return $null
}

function ConvertTo-LdapWildcard {
    # Escapes LDAP filter metacharacters in a wildcard pattern while keeping '*'.
    param([string]$Pattern)
    ($Pattern -replace '\\', '\5c') -replace '\(', '\28' -replace '\)', '\29'
}

function Test-ServiceAccount {
    # Returns a reason string if the account is a service account, otherwise $null.
    param($User)
    foreach ($pattern in $ServiceAccountNamePattern) {
        if ($User.SamAccountName -like $pattern) {
            return "sAMAccountName matches pattern '$pattern'"
        }
    }
    if ($script:ServiceGroupMemberDNs.Count -gt 0 -and
        $script:ServiceGroupMemberDNs.ContainsKey($User.DistinguishedName)) {
        return "member of group '$ServiceAccountGroup'"
    }
    return $null
}

function Get-DerivedSipAddress {
    # Returns @{ Address = <string or $null>; Source = <string> }
    param($User)

    $order = if ($SipSource -eq 'Auto') {
        @('MsRtcSip', 'PrimarySmtp', 'Mail', 'UserPrincipalName')
    }
    else {
        @($SipSource)
    }

    $address = $null
    $source  = $null

    foreach ($src in $order) {
        switch ($src) {
            'MsRtcSip' {
                if ($script:RtcAttributeInSchema) {
                    $rtc = Get-UserPropertyValue -User $User -Name 'msRTCSIP-PrimaryUserAddress'
                    # Forests vary: Enable/Set-CsUser may store the address bare
                    # (jdoe@contoso.com) rather than SIP-prefixed. Accept both; the
                    # downstream address validation catches anything malformed.
                    if ($rtc -and $rtc -match '^(?:sip:)?(.+)$') {
                        $address = $Matches[1]
                        $source  = 'msRTCSIP-PrimaryUserAddress'
                    }
                }
            }
            'PrimarySmtp' {
                # Primary SMTP address = the case-sensitive uppercase 'SMTP:' entry.
                $primary = @(Get-UserPropertyValue -User $User -Name 'proxyAddresses') |
                    Where-Object { $_ -clike 'SMTP:*' } | Select-Object -First 1
                if ($primary) {
                    $address = $primary.Substring(5)
                    $source  = 'primary SMTP address'
                }
            }
            'Mail' {
                $mail = Get-UserPropertyValue -User $User -Name 'mail'
                if ($mail) {
                    $address = $mail
                    $source  = 'mail attribute'
                }
            }
            'UserPrincipalName' {
                if ($User.UserPrincipalName) {
                    $address = $User.UserPrincipalName
                    $source  = 'userPrincipalName'
                }
            }
        }
        if ($address) { break }
    }

    if ($address) {
        $address = $address.Trim()
        if ($SipDomainOverride) {
            $address = '{0}@{1}' -f ($address -split '@')[0], $SipDomainOverride
        }
    }

    [pscustomobject]@{ Address = $address; Source = $source }
}

#endregion

#region Initialisation -------------------------------------------------------

$reportOnly = [bool]($DryRun -or $WhatIfPreference)

Write-Host ''
if ($reportOnly) {
    Write-Host '*** DRY RUN - no changes will be made ***' -ForegroundColor Yellow
}
else {
    Write-Host '*** LIVE RUN - proxyAddresses will be modified ***' -ForegroundColor Red
}

# Pin every read and write to one DC so the duplicate index, the candidate query
# and the writes all see a consistent view of the directory.
if (-not $Server) {
    $Server = (Get-ADDomain).PDCEmulator
    Write-Verbose "No -Server specified; pinning all operations to PDC emulator '$Server'."
}
$domain   = Get-ADDomain -Server $Server
$domainDN = $domain.DistinguishedName

if (-not $TargetOU) { $TargetOU = @($domainDN) }
$TargetOU = @($TargetOU | ForEach-Object { $_.Trim() })
if ($ExcludeOU) { $ExcludeOU = @($ExcludeOU | ForEach-Object { $_.Trim() }) }

foreach ($ou in (@($TargetOU) + @($ExcludeOU) | Where-Object { $_ -and $_ -ne $domainDN })) {
    try { $null = Get-ADObject -Identity $ou -Server $Server }
    catch { throw "Target/Exclude OU not found in AD: '$ou'" }
}

if (-not $ReportPath) {
    $stamp      = Get-Date -Format 'yyyyMMdd-HHmmss'
    $ReportPath = Join-Path (Get-Location) "SipProxyReport-$stamp.csv"
}

$rootDse = Get-ADRootDSE -Server $Server
function Test-SchemaAttribute {
    param([string]$LdapDisplayName)
    [bool](Get-ADObject -Server $Server -SearchBase $rootDse.schemaNamingContext `
            -SearchScope OneLevel -LDAPFilter "(lDAPDisplayName=$LdapDisplayName)")
}

# The msRTCSIP-* attributes only exist once the schema has been extended for
# Lync/Skype for Business; detect so 'Auto' degrades gracefully in labs.
$script:RtcAttributeInSchema = Test-SchemaAttribute 'msRTCSIP-PrimaryUserAddress'

if ($SipSource -eq 'MsRtcSip' -and -not $script:RtcAttributeInSchema) {
    throw "SipSource 'MsRtcSip' requested but msRTCSIP-PrimaryUserAddress is not in the AD schema."
}
if ($SipSource -eq 'Auto' -and -not $script:RtcAttributeInSchema) {
    Write-Warning 'msRTCSIP-PrimaryUserAddress not found in schema; Auto derivation will use SMTP/mail/UPN only.'
}

$userProps = @('proxyAddresses', 'mail', 'displayName')
if ($script:RtcAttributeInSchema) { $userProps += 'msRTCSIP-PrimaryUserAddress' }

# The Skype-enablement gate is mandatory: candidates must have
# msRTCSIP-UserEnabled = TRUE, so the attribute must exist in the schema.
if (-not (Test-SchemaAttribute 'msRTCSIP-UserEnabled')) {
    throw ('msRTCSIP-UserEnabled is not in the AD schema (Lync/Skype for Business ' +
           'schema extensions missing); the Skype-enablement gate cannot be evaluated.')
}
$userProps += 'msRTCSIP-UserEnabled'

$script:ServiceGroupMemberDNs = @{}
if ($ServiceAccountGroup) {
    try {
        Get-ADGroupMember -Identity $ServiceAccountGroup -Recursive -Server $Server |
            ForEach-Object { $script:ServiceGroupMemberDNs[$_.DistinguishedName] = $true }
        Write-Verbose ("Loaded {0} member(s) of service-account group '{1}'." -f `
            $script:ServiceGroupMemberDNs.Count, $ServiceAccountGroup)
    }
    catch {
        throw "Could not enumerate service-account group '$ServiceAccountGroup': $($_.Exception.Message)"
    }
}

#endregion

#region Build domain-wide index of existing SIP addresses --------------------

# AD does not enforce uniqueness of proxyAddresses values, so build our own index
# of every SIP address already present on any object (users, contacts, groups).
Write-Verbose 'Building domain-wide index of existing SIP addresses...'
$existingSip = @{}   # key = lowercase address (no prefix), value = owning DN
Get-ADObject -LDAPFilter '(|(proxyAddresses=SIP:*)(proxyAddresses=sip:*))' `
        -SearchBase $domainDN -Properties proxyAddresses -Server $Server |
    ForEach-Object {
        $dn = $_.DistinguishedName
        foreach ($value in $_.proxyAddresses) {
            if ($value -match '^sip:(.+)$') {
                $key = $Matches[1].Trim().ToLowerInvariant()
                if (-not $existingSip.ContainsKey($key)) { $existingSip[$key] = $dn }
            }
        }
    }
Write-Verbose ("Indexed {0} existing SIP address(es)." -f $existingSip.Count)

#endregion

#region Find candidate accounts ----------------------------------------------

# objectCategory=person + objectClass=user  -> real user objects only (no
# computers, no MSAs/gMSAs). isCriticalSystemObject excludes krbtgt, built-in
# Administrator, Guest, etc. msRTCSIP-UserEnabled=TRUE is the Skype-enablement
# gate: accounts where it is FALSE or absent are ignored entirely, and
# AD-disabled accounts are always excluded.
$ldapParts = @(
    '(objectCategory=person)'
    '(objectClass=user)'
    '(!(isCriticalSystemObject=TRUE))'
    '(msRTCSIP-UserEnabled=TRUE)'
    '(!(proxyAddresses=SIP:*))'
    '(!(proxyAddresses=sip:*))'
    '(!(userAccountControl:1.2.840.113556.1.4.803:=2))'
)
# When every -TargetUser pattern uses only '*' wildcards, apply the targeting
# server-side so non-matching accounts are never retrieved. Patterns with '?'
# or '[ ]' ranges are matched client-side instead (see Test-UserNameFilter).
if ($TargetUser -and -not ($TargetUser -match '[?\[\]]')) {
    $clauses = ($TargetUser | ForEach-Object {
        '(sAMAccountName={0})' -f (ConvertTo-LdapWildcard -Pattern $_)
    }) -join ''
    $ldapParts += "(|$clauses)"
}
$ldapFilter = '(&{0})' -f ($ldapParts -join '')

$candidates = @{}   # keyed by objectGUID to dedupe overlapping search bases
foreach ($base in $TargetOU) {
    Write-Verbose "Searching '$base'..."
    Get-ADUser -LDAPFilter $ldapFilter -SearchBase $base -SearchScope Subtree `
            -Properties $userProps -Server $Server |
        ForEach-Object { $candidates[$_.ObjectGUID] = $_ }
}
Write-Host ("Candidate accounts found (no SIP: proxy address): {0}" -f $candidates.Count)

#endregion

#region Process candidates ---------------------------------------------------

$changes = 0
$i       = 0
$total   = $candidates.Count

foreach ($user in ($candidates.Values | Sort-Object DistinguishedName)) {
    $i++
    if (($i % 25) -eq 0 -or $i -eq $total) {
        Write-Progress -Activity 'Processing candidate accounts' `
            -Status "$i of $total" -PercentComplete (100 * $i / $total)
    }

    if (Test-InExcludedOU -DistinguishedName $user.DistinguishedName) {
        Add-Result -User $user -Status 'SkippedExcludedOU' -Detail 'Account is in an excluded OU.'
        continue
    }

    $nameFilter = Test-UserNameFilter -User $user
    if ($nameFilter) {
        Add-Result -User $user -Status $nameFilter.Status -Detail $nameFilter.Detail
        continue
    }

    $svcReason = Test-ServiceAccount -User $user
    if ($svcReason) {
        Add-Result -User $user -Status 'SkippedServiceAccount' -Detail $svcReason
        continue
    }

    # Defensive re-check of the Skype-enablement gate applied in the LDAP filter.
    if ((Get-UserPropertyValue -User $user -Name 'msRTCSIP-UserEnabled') -ne $true) {
        Add-Result -User $user -Status 'SkippedNotSfbEnabled' `
            -Detail 'msRTCSIP-UserEnabled is not TRUE on the retrieved object.'
        continue
    }

    # Defensive re-check (catches unusual prefix casing the LDAP filter may miss).
    $existingSipEntry = @(Get-UserPropertyValue -User $user -Name 'proxyAddresses') |
        Where-Object { $_ -match '^sip:' } | Select-Object -First 1
    if ($existingSipEntry) {
        Add-Result -User $user -Status 'SkippedAlreadyHasSip' -SipProxyValue $existingSipEntry `
            -Detail 'Account already has a SIP: proxy address.'
        continue
    }

    $derived = Get-DerivedSipAddress -User $user
    if (-not $derived.Address) {
        Add-Result -User $user -Status 'SkippedNoSource' `
            -Detail "No usable address source on the account (SipSource=$SipSource)."
        continue
    }

    $address = $derived.Address
    if ($address -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') {
        Add-Result -User $user -Status 'SkippedInvalidAddress' -SipProxyValue "SIP:$address" `
            -Source $derived.Source -Detail 'Derived value is not a valid user@domain address.'
        continue
    }

    $key = $address.ToLowerInvariant()
    if ($existingSip.ContainsKey($key)) {
        Add-Result -User $user -Status 'ConflictDuplicateSip' -SipProxyValue "SIP:$address" `
            -Source $derived.Source `
            -Detail ("SIP address already in use by: {0}" -f $existingSip[$key])
        continue
    }

    if ($MaxChanges -gt 0 -and $changes -ge $MaxChanges) {
        Add-Result -User $user -Status 'SkippedChangeCap' -SipProxyValue "SIP:$address" `
            -Source $derived.Source -Detail "MaxChanges limit of $MaxChanges reached."
        continue
    }

    $newValue = "SIP:$address"

    if ($reportOnly) {
        $existingSip[$key] = $user.DistinguishedName   # reserve: no in-run duplicates
        Add-Result -User $user -Status 'WouldAdd' -SipProxyValue $newValue `
            -Source $derived.Source -Detail 'Dry run - no change made.'
        $changes++
    }
    elseif ($PSCmdlet.ShouldProcess($user.DistinguishedName, "Add proxy address '$newValue'")) {
        try {
            Set-ADUser -Identity $user.DistinguishedName -Add @{ proxyAddresses = $newValue } -Server $Server
            $existingSip[$key] = $user.DistinguishedName   # reserve only on success
            Add-Result -User $user -Status 'Added' -SipProxyValue $newValue `
                -Source $derived.Source -Detail "Written to $Server."
            $changes++
        }
        catch {
            Add-Result -User $user -Status 'Error' -SipProxyValue $newValue `
                -Source $derived.Source -Detail $_.Exception.Message
        }
    }
    else {
        Add-Result -User $user -Status 'SkippedByOperator' -SipProxyValue $newValue `
            -Source $derived.Source -Detail 'Declined at confirmation prompt.'
    }
}
Write-Progress -Activity 'Processing candidate accounts' -Completed

#endregion

#region Summary and report ---------------------------------------------------

Write-Host ''
Write-Host '================ Summary ================'
Write-Host ("Mode              : {0}" -f $(if ($reportOnly) { 'DRY RUN (no changes made)' } else { 'LIVE' }))
Write-Host ("Domain controller : {0}" -f $Server)
Write-Host ("Search base(s)    : {0}" -f ($TargetOU -join '; '))
if ($ExcludeOU) {
    Write-Host ("Excluded OU(s)    : {0}" -f ($ExcludeOU -join '; '))
}
Write-Host ("Candidates        : {0}" -f $total)

$results | Group-Object Status | Sort-Object Name | ForEach-Object {
    Write-Host ("  {0,-24} {1,6}" -f $_.Name, $_.Count)
}

if ($results.Count -gt 0) {
    $results | Sort-Object Status, SamAccountName |
        Export-Csv -Path $ReportPath -NoTypeInformation -Encoding UTF8
    Write-Host ("Report            : {0}" -f (Resolve-Path $ReportPath))
}
else {
    Write-Host 'No candidate accounts found - nothing to report.'
}

#endregion
