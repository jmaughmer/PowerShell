#Requires -Version 5.1
<#
    Pester 5 tests for Active Directory/Get-ADUserAltSecurityIdentities.ps1.
    Run from the repository root:  Invoke-Pester ./Tests
    Requires Pester 5:             Install-Module Pester -MinimumVersion 5.0.0
#>

BeforeAll {
    . "$PSScriptRoot/Helpers.ps1"
    $adScript = "$PSScriptRoot/../Active Directory/Get-ADUserAltSecurityIdentities.ps1"
    foreach ($sb in (Get-ScriptFunctionDefinition -Path $adScript)) { . $sb }
}

Describe 'Get-X509SignerName' {

    It 'extracts the CA CN from an <I>...<S> mapping' {
        Get-X509SignerName -Mapping 'X509:<I>DC=com,DC=contoso,CN=Contoso Issuing CA<S>DC=com,DC=contoso,CN=recipient' |
            Should -Be 'Contoso Issuing CA'
    }

    It 'extracts the CA CN from an <I>...<SR> mapping' {
        Get-X509SignerName -Mapping 'X509:<I>C=US,O=Contoso,CN=Contoso Issuing CA<SR>1A2B3C' |
            Should -Be 'Contoso Issuing CA'
    }

    It 'returns (no issuer) for mappings that carry no issuer' {
        Get-X509SignerName -Mapping 'X509:<S>DC=com,CN=user'                | Should -Be '(no issuer)'
        Get-X509SignerName -Mapping 'X509:<SKI>0123abcd'                    | Should -Be '(no issuer)'
        Get-X509SignerName -Mapping 'X509:<SHA1-PUKEY>deadbeef'             | Should -Be '(no issuer)'
        Get-X509SignerName -Mapping 'X509:<RFC822>user@contoso.com'         | Should -Be '(no issuer)'
        Get-X509SignerName -Mapping 'X509:'                                 | Should -Be '(no issuer)'
    }

    It 'honours backslash-escaped commas inside an RDN' {
        Get-X509SignerName -Mapping 'X509:<I>C=US, O=Contoso\, Inc., CN=Contoso Issuing CA<S>DC=com,CN=user' |
            Should -Be 'Contoso Issuing CA'
    }

    It 'returns the full issuer DN with -FullDN' {
        Get-X509SignerName -Mapping 'X509:<I>DC=com,DC=contoso,CN=Contoso Issuing CA<S>DC=com,CN=user' -FullDN |
            Should -Be 'DC=com,DC=contoso,CN=Contoso Issuing CA'
    }

    It 'handles a mapping that ends right after the issuer' {
        Get-X509SignerName -Mapping 'X509:<I>CN=Contoso Issuing CA' | Should -Be 'Contoso Issuing CA'
    }

    It 'unescapes backslash escapes in the reported CN' {
        Get-X509SignerName -Mapping 'X509:<I>CN=Contoso\, Inc\. Issuing CA<S>x' |
            Should -Be 'Contoso, Inc. Issuing CA'
    }
}
