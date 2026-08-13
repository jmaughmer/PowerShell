# Technical Design Document — SIP Proxy Address Remediation

| | |
|---|---|
| **Document** | SIP-ProxyAddress-Remediation-TDD |
| **Version** | 1.3 (Draft) |
| **Date** | 2026-08-13 |
| **Owner** | Justin Maughmer |
| **Artifact** | `Add-SipProxyAddress.ps1` |

---

## 1. Purpose

Skype for Business (SfB) connectivity requires each enabled user to carry a `SIP:` entry in the multi-valued `proxyAddresses` attribute of their Active Directory account. Accounts missing this entry experience address book, Exchange integration, and federation problems.

This document describes the design of `Add-SipProxyAddress.ps1`, a PowerShell script that:

1. Finds real user accounts (not service accounts) that are enabled for Skype for Business (`msRTCSIP-UserEnabled` = TRUE) and are missing a `SIP:` proxy address.
2. Derives the correct SIP address for each account.
3. Adds the entry — with a **dry-run mode**, **OU targeting/exclusion**, a **Skype-enablement gate**, and **guarantees against duplicate SIP entries**.
4. Produces a full CSV audit trail on every run.

## 2. Background

- `proxyAddresses` is a multi-valued attribute holding entries such as `SMTP:user@contoso.com` (uppercase prefix = primary), `smtp:alias@contoso.com`, and `SIP:user@contoso.com`.
- The SfB sign-in address itself is stored in `msRTCSIP-PrimaryUserAddress` (managed by SfB when a user is enabled with `Enable-CsUser`). The `SIP:` proxy address should **match** that sign-in address; where the account is not yet SfB-enabled, it should match the primary SMTP address per Microsoft best practice.
- When a user is enabled for SfB (`Enable-CsUser`), the management tools set `msRTCSIP-UserEnabled = TRUE` on the account. This attribute is the authoritative marker of a valid Skype user: FALSE means explicitly SfB-disabled, absent means never enabled.
- **AD does not enforce uniqueness** of `proxyAddresses` values across objects, so the script must enforce it itself.
- `proxyAddresses` synchronizes to Entra ID via Entra Connect, so changes propagate beyond on-premises AD — another reason dry-run comes first.

## 3. Scope

**In scope**

- Enabled user accounts with `msRTCSIP-UserEnabled = TRUE` (`objectCategory=person`, `objectClass=user`) in one AD domain per run.
- Adding exactly one `SIP:` entry per qualifying account.
- Reporting on every account evaluated, including all skip reasons.

**Out of scope**

- Enabling users for SfB (`msRTCSIP-*` attributes are owned by the SfB management tools).
- Modifying or removing any existing `proxyAddresses` values.
- Contacts, groups, shared/resource mailbox objects, computers, MSAs/gMSAs.
- Multi-domain forests in a single run (run the script once per domain — see §11).

## 4. Requirements

| ID | Requirement |
|----|-------------|
| FR-1 | Find user accounts with no `SIP:` entry in `proxyAddresses`. |
| FR-2 | Add `SIP:<address>` to qualifying accounts. |
| FR-3 | Provide a dry-run option that changes nothing but reports identically to a live run. |
| FR-4 | Never create a duplicate `SIP:` entry on any account, and never assign a SIP address already in use by another object. |
| FR-5 | Support targeting specific OUs and excluding specific OUs. |
| FR-6 | Filter out service accounts so only real users are checked or modified. |
| FR-7 | Only evaluate users whose `msRTCSIP-UserEnabled` attribute exists and is TRUE; SfB-disabled (FALSE or absent) and AD-disabled users are ignored. |
| FR-8 | Target or exclude specific user names with wildcard support (e.g. `*2` for all names ending in 2). |
| NFR-1 | Every run produces a CSV audit report with a per-account status and reason. |
| NFR-2 | All reads and writes pinned to a single DC for a consistent directory view. |
| NFR-3 | Per-account error handling — one failed write must not abort the run. |
| NFR-4 | Support phased rollout (change cap, pilot OUs, per-change confirmation). |

## 5. Solution Design

### 5.1 Components

A single script, `Add-SipProxyAddress.ps1`, requiring Windows PowerShell 5.1+ (or PowerShell 7) and the RSAT **ActiveDirectory** module. No other dependencies; no state is kept between runs other than the CSV reports.

### 5.2 Execution flow

```mermaid
flowchart TD
    A[Start] --> B[Pin all operations to one DC<br/>PDC emulator unless -Server given]
    B --> C[Validate Target and Exclude OUs exist]
    C --> D[Build domain-wide index of every<br/>existing SIP address on any object]
    D --> E[Query candidates per Target OU:<br/>person + user, not critical system object,<br/>enabled, msRTCSIP-UserEnabled=TRUE,<br/>no sip: proxy entry]
    E --> F{For each candidate}
    F --> G{In excluded OU?}
    G -- Yes --> S1[SkippedExcludedOU]
    G -- No --> G2{Passes -TargetUser /<br/>-ExcludeUser name filters?}
    G2 -- No --> S7[SkippedExcludedUser /<br/>SkippedNotTargeted]
    G2 -- Yes --> H{Service account?<br/>name pattern or group}
    H -- Yes --> S2[SkippedServiceAccount]
    H -- No --> I{Already has SIP entry?<br/>defensive re-check}
    I -- Yes --> S3[SkippedAlreadyHasSip]
    I -- No --> J[Derive SIP address<br/>msRTCSIP → SMTP → mail → UPN]
    J --> K{Source found and<br/>valid user@domain?}
    K -- No --> S4[SkippedNoSource /<br/>SkippedInvalidAddress]
    K -- Yes --> L{Address already in use<br/>anywhere in domain?}
    L -- Yes --> S5[ConflictDuplicateSip]
    L -- No --> M{Dry run?}
    M -- Yes --> W[WouldAdd - reserve address]
    M -- No --> N[Set-ADUser -Add<br/>SIP:address - reserve address]
    N --> O[Added / Error]
    S1 & S2 & S3 & S4 & S5 & S7 & W & O --> R[Export CSV report<br/>+ console summary]
```

### 5.3 Domain controller pinning

The duplicate index, the candidate query, and every write go to the **same DC** — the PDC emulator by default, or the DC named in `-Server`. This removes the race where the index is read from one DC while writes land on another that hasn't replicated yet. (NFR-2)

### 5.4 Candidate selection

Candidates are found with a server-side LDAP filter, so only relevant objects cross the wire:

```
(&(objectCategory=person)(objectClass=user)
  (!(isCriticalSystemObject=TRUE))
  (msRTCSIP-UserEnabled=TRUE)
  (!(proxyAddresses=SIP:*))(!(proxyAddresses=sip:*))
  (!(userAccountControl:1.2.840.113556.1.4.803:=2)))
```

- `objectCategory=person` + `objectClass=user` returns only real user objects — computers, MSAs, and gMSAs are structurally excluded.
- `isCriticalSystemObject` excludes `krbtgt`, the built-in Administrator/Guest, and similar system principals.
- `(msRTCSIP-UserEnabled=TRUE)` is the Skype-enablement gate (§5.7): it matches only when the attribute exists **and** is TRUE, so accounts that are SfB-disabled (FALSE) or never SfB-enabled (absent) are ignored entirely — neither retrieved nor reported.
- The bitwise-AND rule on `userAccountControl` bit `0x2` always excludes AD-disabled accounts — disabled users are never evaluated.
- Results from multiple `-TargetOU` search bases are de-duplicated by `objectGUID`, so overlapping OUs are safe.

### 5.5 Scope targeting and exclusion (OUs and user names)

OU scoping:

- `-TargetOU` — one or more OU DNs used as subtree search bases. Default: the domain root (whole domain).
- `-ExcludeOU` — one or more OU DNs. An account is excluded when its DN ends with `,<excluded OU DN>` (case-insensitive), i.e. it sits anywhere under that OU. Exclusion wins over targeting.
- Both lists are validated against AD at startup; a typo in an OU DN fails the run immediately rather than silently scanning nothing.
- Excluded accounts still appear in the report (`SkippedExcludedOU`) for auditability.

User-name scoping (wildcards matched case-insensitively against `sAMAccountName`):

- `-TargetUser` — one or more wildcard patterns (e.g. `*2` = all names ending in 2); when given, only matching accounts are processed. Patterns that use only the `*` wildcard are pushed into the server-side LDAP query (with LDAP metacharacters escaped), so non-matching accounts are never retrieved or reported; patterns containing `?` or `[ ]` ranges are matched client-side, and non-matching accounts appear as `SkippedNotTargeted`.
- `-ExcludeUser` — wildcard patterns to exclude; always evaluated client-side and reported as `SkippedExcludedUser`. Exclusion wins over targeting.

### 5.6 Service-account filtering (FR-6)

Service accounts are identified by two mechanisms, both reported with the matched reason:

1. **Name patterns** (`-ServiceAccountNamePattern`) — case-insensitive wildcards against `sAMAccountName`. Defaults: `svc*`, `srv*`, `sa-*`, `sa_*`, `*-svc`, `*_svc`, `*-svc-*`, plus Exchange system accounts (`HealthMailbox*`, `SM_*`, `DiscoverySearchMailbox*`, `FederatedEmail*`, `SystemMailbox*`, `Migration*`) and directory-sync accounts (`MSOL_*`, `AAD_*`). The list is fully replaceable per run; pass `@()` to disable.
2. **Group membership** (`-ServiceAccountGroup`) — members (nested included) of a designated group are skipped. This is the recommended *authoritative* mechanism where such a group exists, since naming conventions drift.

Additional structural filters: AD-disabled accounts (always), accounts not SfB-enabled (§5.7), critical system objects, and non-person objects (§5.4). Keeping service accounts in a dedicated OU and passing it to `-ExcludeOU` is a third, equally valid control.

### 5.7 Skype-enablement gate (FR-7)

Eligibility is determined by the `msRTCSIP-UserEnabled` attribute — a boolean set by the SfB management tools when a user is enabled with `Enable-CsUser`:

- Only accounts where the attribute **exists and is TRUE** are evaluated.
- FALSE (explicitly SfB-disabled) or absent (never SfB-enabled) → the account is ignored. The gate is applied server-side in the LDAP query, so these accounts are neither retrieved nor reported.
- AD-disabled accounts are always ignored via the `userAccountControl` clause (§5.4).
- A defensive client-side re-check runs immediately before modification (`SkippedNotSfbEnabled` if the retrieved object does not show TRUE), mirroring the duplicate-protection layering.
- Startup fails fast if `msRTCSIP-UserEnabled` is not in the schema (Lync/SfB schema extensions missing), since the gate cannot be evaluated without it.

Design note: because every candidate is already SfB-enabled, `msRTCSIP-PrimaryUserAddress` is normally populated, so the `Auto` derivation (§5.8) will almost always take the sign-in address directly — guaranteeing the new proxy entry matches it.

### 5.8 SIP address derivation

Controlled by `-SipSource`; default `Auto` tries, in order, and takes the first non-empty value:

| Order | Source | Rationale |
|-------|--------|-----------|
| 1 | `msRTCSIP-PrimaryUserAddress` | If the account is already SfB-enabled, this **is** the sign-in address — the proxy entry must match it exactly. |
| 2 | Primary SMTP (`SMTP:` entry, case-sensitive uppercase) | Microsoft best practice: SIP address = primary email address. |
| 3 | `mail` attribute | Fallback for accounts without Exchange proxy entries. |
| 4 | `userPrincipalName` | Last resort; only appropriate where UPN = email address. |

Notes:

- The script detects at startup whether the schema contains `msRTCSIP-PrimaryUserAddress` (i.e. has been extended for Lync/SfB) and degrades gracefully if not.
- `-SipDomainOverride` can rewrite the domain portion (e.g. force `@sip.contoso.com`).
- Derived values must match `user@domain.tld` (`^[^@\s]+@[^@\s]+\.[^@\s]+$`); anything else is skipped as `SkippedInvalidAddress`, never written.
- Accounts with no usable source (typically mailbox-less accounts — often service accounts that slipped past naming filters) are skipped as `SkippedNoSource`.

### 5.9 Duplicate prevention (FR-4) — defense in depth

| Layer | Mechanism |
|-------|-----------|
| 1 | LDAP pre-filter excludes any account that already has a `sip:`/`SIP:` proxy entry. |
| 2 | Per-account defensive re-check with a case-insensitive match immediately before change, catching unusual prefix casing (`Sip:`) the LDAP filter could miss. |
| 3 | Domain-wide index: before the run, every existing SIP address on **any** object (users, contacts, groups) is indexed; a proposed address that collides is reported as `ConflictDuplicateSip` and **not** written. Required because AD itself does not enforce proxy-address uniqueness. |
| 4 | In-run reservation: each address assigned (or dry-run-assigned) is added to the index, so two candidates that derive the same address (e.g. duplicate `mail` values) cannot both receive it. |

The write itself uses `Set-ADUser -Add`, which appends a value and never replaces or removes existing `proxyAddresses` entries.

### 5.10 Change application and safety

- **Dry run** — `-DryRun` (or the standard `-WhatIf`) runs the entire pipeline, including duplicate detection and reporting, with statuses of `WouldAdd`; nothing is written. The dry-run report is byte-for-byte comparable to a subsequent live report.
- **ShouldProcess** — the script declares `SupportsShouldProcess`; `-Confirm` prompts per account (with Yes-to-All available).
- **Change cap** — `-MaxChanges N` stops modifying after N changes (remaining candidates report `SkippedChangeCap`), supporting change-control-friendly phased rollouts.
- **Per-account error handling** — each write is wrapped in try/catch; a failure records status `Error` with the exception message and the run continues.

### 5.11 Reporting

Every run exports a CSV (`-ReportPath`, default `SipProxyReport-<timestamp>.csv`) with columns: `SamAccountName`, `DisplayName`, `UserPrincipalName`, `DistinguishedName`, `Status`, `SipProxyValue`, `Source`, `Detail`. Statuses:

| Status | Meaning |
|--------|---------|
| `Added` | SIP proxy address written to AD. |
| `WouldAdd` | Dry run — would have been written. |
| `Error` | Write attempted and failed; see `Detail`. |
| `ConflictDuplicateSip` | Proposed address already in use; `Detail` names the owning object. |
| `SkippedAlreadyHasSip` | Account already has a SIP entry (defensive re-check). |
| `SkippedServiceAccount` | Matched a name pattern or the service-account group. |
| `SkippedNotSfbEnabled` | Defensive re-check: retrieved object does not show `msRTCSIP-UserEnabled = TRUE` (§5.7). |
| `SkippedExcludedOU` | Account sits under an `-ExcludeOU` path. |
| `SkippedExcludedUser` | Matched an `-ExcludeUser` name pattern. |
| `SkippedNotTargeted` | Matched no `-TargetUser` pattern (client-side matching only; see §5.5). |
| `SkippedNoSource` | No usable attribute to derive an address from. |
| `SkippedInvalidAddress` | Derived value not a valid `user@domain` address. |
| `SkippedChangeCap` | `-MaxChanges` limit reached. |
| `SkippedByOperator` | Declined at a `-Confirm` prompt. |

The console shows a mode banner (DRY RUN vs LIVE), the pinned DC, scope, and a per-status count summary.

## 6. Parameter reference

| Parameter | Type | Default | Purpose |
|-----------|------|---------|---------|
| `-TargetOU` | string[] | domain root | OU DN(s) to search (subtree). |
| `-ExcludeOU` | string[] | — | OU DN(s) to exclude (any depth). |
| `-TargetUser` | string[] | — | sAMAccountName wildcard(s) to target, e.g. `*2` (§5.5). |
| `-ExcludeUser` | string[] | — | sAMAccountName wildcard(s) to exclude; wins over targeting. |
| `-SipSource` | enum | `Auto` | `Auto` \| `MsRtcSip` \| `PrimarySmtp` \| `Mail` \| `UserPrincipalName`. |
| `-SipDomainOverride` | string | — | Force the domain portion of the SIP address. |
| `-ServiceAccountNamePattern` | string[] | see §5.6 | Wildcards against `sAMAccountName`. |
| `-ServiceAccountGroup` | string | — | Group whose members are excluded. |
| `-DryRun` | switch | off | Report-only mode (equivalent to `-WhatIf`). |
| `-MaxChanges` | int | 0 (unlimited) | Cap on modifications per run. |
| `-ReportPath` | string | timestamped CSV in CWD | Audit report location. |
| `-Server` | string | PDC emulator | DC to pin all operations to. |
| `-WhatIf` / `-Confirm` | switch | — | Standard ShouldProcess behavior. |

## 7. Prerequisites and permissions

- Windows PowerShell 5.1+ (or PowerShell 7) with the RSAT ActiveDirectory module, on a domain-joined admin host.
- The executing account needs **write access to `proxyAddresses`** on the target user objects — via delegation of that property write, or an appropriate admin role per org policy. Read access to the whole domain is needed for the duplicate index.
- Change-control approval for the live run; coordinate with the Exchange team (see §11).

## 8. Runbook — phased rollout

1. **Dry run, whole domain** — quantify the gap and review every derived address and conflict:

    ```powershell
    .\Add-SipProxyAddress.ps1 -DryRun -Verbose
    ```

2. **Review the CSV** — check `WouldAdd` rows for correct addresses; investigate every `ConflictDuplicateSip`; confirm `SkippedServiceAccount` catches match expectations (tune patterns/group if not).
3. **Pilot, capped** — a small OU with a change cap, then validate SfB/address-book behavior for those users:

    ```powershell
    .\Add-SipProxyAddress.ps1 -TargetOU 'OU=Pilot,OU=Corp Users,DC=contoso,DC=com' -MaxChanges 25
    ```

4. **Full run** with agreed scope and exclusions:

    ```powershell
    .\Add-SipProxyAddress.ps1 -TargetOU 'OU=Corp Users,DC=contoso,DC=com' `
        -ExcludeOU 'OU=Service Accounts,DC=contoso,DC=com','OU=Shared Mailboxes,DC=contoso,DC=com' `
        -ServiceAccountGroup 'GRP-Service-Accounts'
    ```

5. **Verify** — re-run step 1; candidate count should be ~0 apart from known skips. Archive the CSVs with the change record.
6. **Steady state (optional)** — schedule the dry run weekly and alert on non-zero `WouldAdd` counts to catch new accounts missed by provisioning.

## 9. Rollback

The report is the rollback plan: every `Added` row records the exact value written. To reverse a run (preview first with `-WhatIf`, then remove it):

```powershell
$dc = '<the DC used for the original run>'   # shown in the run summary
Import-Csv .\SipProxyReport-YYYYMMDD-HHmmss.csv |
    Where-Object { $_.Status -eq 'Added' } |
    ForEach-Object {
        Set-ADUser -Identity $_.DistinguishedName -Remove @{ proxyAddresses = $_.SipProxyValue } -Server $dc -WhatIf
    }
```

`-Remove` deletes only the named value; all other proxy addresses are untouched.

## 10. Risks and mitigations

| Risk | Mitigation |
|------|------------|
| Wrong SIP address derived for some users | Dry-run-first runbook; derivation order prefers the authoritative `msRTCSIP` value; format validation; CSV review gate. |
| Service account modified despite filters | Layered filtering (patterns + group + OU exclusion + structural filters); `SkippedNoSource` naturally catches mailbox-less accounts; report review. |
| Duplicate SIP address created | Four-layer duplicate defense (§5.9); append-only writes. |
| Replication race between read and write | Single-DC pinning (§5.3). |
| Large blast radius on first run | `-MaxChanges`, pilot OU phase, `-Confirm` available. |
| Changes ripple to Entra ID / Exchange | Coordinate with messaging team; rollback procedure (§9) restores prior state. |

## 11. Assumptions and limitations

- **Single domain per run.** The duplicate index is built from the domain partition. In a multi-domain forest, run per domain; if SIP namespaces overlap across domains, extend the index to query the global catalog (proxyAddresses is in the GC partial attribute set).
- **SfB enablement is separate.** The script maintains the `proxyAddresses` `SIP:` entry only; enabling users for SfB (`msRTCSIP-*`) remains with the SfB management tools. Because eligibility is gated on `msRTCSIP-UserEnabled`, newly provisioned users become candidates only after `Enable-CsUser` has run.
- **Exchange coexistence.** In on-prem Exchange environments `proxyAddresses` is largely managed by Exchange. Standard email address policies do not remove SIP entries, but if any recipient policy defines SIP address templates, reconcile with the messaging team before running.
- **Service-account detection is heuristic** where no authoritative group/OU exists; the default name patterns must be reviewed against local naming conventions before the first live run.
- The script never modifies existing proxy addresses (including malformed ones); it only appends.

## 12. Test plan (lab)

| # | Case | Expected |
|---|------|----------|
| 1 | User with primary SMTP, no SIP — dry run | `WouldAdd` with `SIP:` = primary SMTP; no AD change. |
| 2 | Same user — live run | `Added`; attribute verified via `Get-ADUser -Properties proxyAddresses`. |
| 3 | SfB-enabled user (`msRTCSIP-PrimaryUserAddress` set, differs from SMTP) | SIP derived from `msRTCSIP` value. |
| 4 | User already holding `SIP:`/`sip:`/`Sip:` entry | Skipped; no second entry in any casing scenario. |
| 5 | Two users deriving the identical address | First gets it; second reports `ConflictDuplicateSip`. |
| 6 | Address already on a contact object | `ConflictDuplicateSip` naming the contact. |
| 7 | User under an `-ExcludeOU` path (nested) | `SkippedExcludedOU`. |
| 8 | `svc-backup` account inside a targeted OU | `SkippedServiceAccount` (pattern). |
| 9 | Member of `-ServiceAccountGroup` via nested group | `SkippedServiceAccount` (group). |
| 10 | Account with no SMTP/mail/UPN-derivable address | `SkippedNoSource`. |
| 11 | `-MaxChanges 2` with 5 candidates | 2 `Added`, 3 `SkippedChangeCap`. |
| 12 | AD-disabled account with `msRTCSIP-UserEnabled=TRUE` | Ignored — not retrieved, not in the report. |
| 13 | Live run then rollback (§9) | proxyAddresses restored to pre-run state. |
| 14 | Dry run vs live run reports on identical data | Identical rows apart from `WouldAdd` vs `Added`. |
| 15 | Nonexistent OU DN passed | Run fails fast with a clear error before any query. |
| 16 | User with `msRTCSIP-UserEnabled=TRUE`, no SIP | Processed normally (`WouldAdd`/`Added`). |
| 17 | User where `msRTCSIP-UserEnabled` is absent | Ignored — not retrieved, not in the report. |
| 18 | User with `msRTCSIP-UserEnabled=FALSE` | Ignored — not retrieved, not in the report. |
| 19 | Forest without the Lync/SfB schema extensions | Run fails fast at startup with a clear error. |
| 20 | `-TargetUser '*2'` against mixed account names | Only names ending in `2` processed; server-side narrowing keeps others out of the report. |
| 21 | `-ExcludeUser 'jdoe*'` while `-TargetUser 'jdoe2'` also matches | Exclusion wins: `SkippedExcludedUser`. |
| 22 | Account named `app-svc-web1` | `SkippedServiceAccount` via default `*-svc-*` pattern. |
