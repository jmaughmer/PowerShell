# PowerShell

Handy PowerShell scripts with per-script documentation in the Docs folder.

## Scripts

- [Active Directory/Get-ADUserAltSecurityIdentities.ps1](Active%20Directory/Get-ADUserAltSecurityIdentities.ps1) - queries AD users in an OU and exports their X509 certificate mapping issuers (altSecurityIdentities) to CSV.
- [Active Directory/Add-SipProxyAddress.ps1](Active%20Directory/Add-SipProxyAddress.ps1) - identifies eligible Skype for Business users missing a SIP proxy address and adds it with dry-run, scoping, duplicate protection, and CSV auditing.
- [Certificates/Request-Certificate.ps1](Certificates/Request-Certificate.ps1) - requests, installs, and exports SSL/TLS certificates from AD CS.

## Documentation

- [Docs/Get-ADUserAltSecurityIdentities.md](Docs/Get-ADUserAltSecurityIdentities.md) - full usage guide, parameters, output columns, and examples for Get-ADUserAltSecurityIdentities.ps1.
- [Docs/Request-Certificate.md](Docs/Request-Certificate.md) - full usage guide, parameters, CSV format, and troubleshooting for Request-Certificate.ps1.
- [Docs/SIP-ProxyAddress-Remediation-TDD.md](Docs/SIP-ProxyAddress-Remediation-TDD.md) - technical design, requirements, rollout runbook, rollback procedure, and lab test plan for Add-SipProxyAddress.ps1.
