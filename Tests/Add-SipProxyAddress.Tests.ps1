#Requires -Version 5.1
<#
    Pester 5 tests for Active Directory/Add-SipProxyAddress.ps1.
    Run from the repository root:  Invoke-Pester ./Tests
    Requires Pester 5:             Install-Module Pester -MinimumVersion 5.0.0
#>

BeforeAll {
    . "$PSScriptRoot/Helpers.ps1"
    $sipScript = "$PSScriptRoot/../Active Directory/Add-SipProxyAddress.ps1"
    foreach ($sb in (Get-ScriptFunctionDefinition -Path $sipScript)) { . $sb }

    # Pester 6 runs test files in separate discovery/run phases, so top-level
    # helpers must be defined inside BeforeAll to be visible in It blocks.

    # Builds a fake Get-ADUser result object. Only the properties a test supplies
    # are attached, so absent-attribute handling can be exercised directly.
    function New-TestUser {
        param(
            [string]$Sam = 'jdoe',
            [string]$Rtc,
            [string[]]$ProxyAddresses,
            [string]$Mail,
            [string]$Upn
        )
        $u = [pscustomobject]@{
            SamAccountName    = $Sam
            UserPrincipalName = if ($Upn) { $Upn } else { "$Sam@contoso.com" }
            DistinguishedName = "CN=$Sam,OU=Users,DC=contoso,DC=com"
        }
        if ($null -ne $Rtc)            { $u | Add-Member -NotePropertyName 'msRTCSIP-PrimaryUserAddress' -NotePropertyValue $Rtc }
        if ($null -ne $ProxyAddresses) { $u | Add-Member -NotePropertyName 'proxyAddresses' -NotePropertyValue $ProxyAddresses }
        if ($null -ne $Mail)           { $u | Add-Member -NotePropertyName 'mail' -NotePropertyValue $Mail }
        return $u
    }
}

Describe 'ConvertTo-LdapWildcard' {

    It 'escapes backslashes first (so later escapes are not double-escaped)' {
        ConvertTo-LdapWildcard -Pattern 'a\b' | Should -Be 'a\5cb'
    }

    It 'escapes parentheses' {
        ConvertTo-LdapWildcard -Pattern '(a)' | Should -Be '\28a\29'
    }

    It 'keeps the asterisk wildcard intact' {
        ConvertTo-LdapWildcard -Pattern 'svc*' | Should -Be 'svc*'
    }

    It 'handles combined metacharacters' {
        ConvertTo-LdapWildcard -Pattern 'svc*(test)' | Should -Be 'svc*\28test\29'
    }
}

Describe 'Test-InExcludedOU' {

    BeforeAll {
        $ExcludeOU = @('OU=Temp,DC=contoso,DC=com')
    }

    It 'matches DNs under an excluded OU at any depth' {
        Test-InExcludedOU -DistinguishedName 'CN=user,OU=Sub,OU=Temp,DC=contoso,DC=com' | Should -BeTrue
    }

    It 'does not match DNs elsewhere' {
        Test-InExcludedOU -DistinguishedName 'CN=user,OU=Staff,DC=contoso,DC=com' | Should -BeFalse
    }

    It 'compares case-insensitively' {
        Test-InExcludedOU -DistinguishedName 'CN=user,OU=TEMP,DC=contoso,DC=com' | Should -BeTrue
    }
}

Describe 'Test-UserNameFilter' {

    BeforeAll {
        $TargetUser = @('jdoe', 'ja*')
        $ExcludeUser = @('test*')
    }

    It 'skips excluded accounts even when they also match a target pattern' {
        $r = Test-UserNameFilter -User (New-TestUser -Sam 'testjdoe')
        $r.Status | Should -Be 'SkippedExcludedUser'
    }

    It 'skips accounts matching no target pattern' {
        $r = Test-UserNameFilter -User (New-TestUser -Sam 'asmith')
        $r.Status | Should -Be 'SkippedNotTargeted'
    }

    It 'lets targeted, non-excluded accounts proceed' {
        Test-UserNameFilter -User (New-TestUser -Sam 'jdoe')    | Should -BeNullOrEmpty
        Test-UserNameFilter -User (New-TestUser -Sam 'janed')   | Should -BeNullOrEmpty
    }

    It 'proceeds for every account when no -TargetUser is given' {
        $TargetUser = @()
        Test-UserNameFilter -User (New-TestUser -Sam 'anyone') | Should -BeNullOrEmpty
    }
}

Describe 'Test-ServiceAccount' {

    BeforeAll {
        $ServiceAccountNamePattern = @('svc*', 'HealthMailbox*')
        $ServiceAccountGroup = 'Service Accounts'
        $script:ServiceGroupMemberDNs = @{
            'CN=robot,OU=Service Accounts,DC=contoso,DC=com' = $true
        }
    }

    It 'flags accounts matching a service-account name pattern' {
        $r = Test-ServiceAccount -User (New-TestUser -Sam 'svc-sql01')
        $r | Should -Be "sAMAccountName matches pattern 'svc*'"
    }

    It 'flags members of the service-account group' {
        $u = New-TestUser -Sam 'robot'
        $u.DistinguishedName = 'CN=robot,OU=Service Accounts,DC=contoso,DC=com'
        Test-ServiceAccount -User $u | Should -Be "member of group 'Service Accounts'"
    }

    It 'lets normal accounts through' {
        Test-ServiceAccount -User (New-TestUser -Sam 'jdoe') | Should -BeNullOrEmpty
    }
}

Describe 'Get-DerivedSipAddress (Auto)' {

    BeforeAll {
        $SipSource = 'Auto'
        $SipDomainOverride = $null
        $script:RtcAttributeInSchema = $true
    }

    It 'accepts a bare msRTCSIP-PrimaryUserAddress with no sip: prefix' {
        # Regression: forests vary; Set-CsUser may store the bare address.
        $r = Get-DerivedSipAddress -User (New-TestUser -Rtc 'jdoe@contoso.com')
        $r.Address | Should -Be 'jdoe@contoso.com'
        $r.Source  | Should -Be 'msRTCSIP-PrimaryUserAddress'
    }

    It 'strips an existing sip: prefix' {
        $r = Get-DerivedSipAddress -User (New-TestUser -Rtc 'sip:jdoe@contoso.com')
        $r.Address | Should -Be 'jdoe@contoso.com'
        $r.Source  | Should -Be 'msRTCSIP-PrimaryUserAddress'
    }

    It 'prefers msRTCSIP-PrimaryUserAddress over other sources in Auto mode' {
        $u = New-TestUser -Rtc 'sip:jdoe@contoso.com' `
            -ProxyAddresses @('SMTP:other@contoso.com', 'smtp:other@contoso.com') `
            -Mail 'other@contoso.com'
        $r = Get-DerivedSipAddress -User $u
        $r.Address | Should -Be 'jdoe@contoso.com'
    }

    It 'falls back to the primary SMTP address when the RTC attribute is empty' {
        $u = New-TestUser -ProxyAddresses @('SMTP:jdoe@contoso.com', 'smtp:jdoe@alt.contoso.com')
        $r = Get-DerivedSipAddress -User $u
        $r.Address | Should -Be 'jdoe@contoso.com'
        $r.Source  | Should -Be 'primary SMTP address'
    }

    It 'falls back to mail, then UPN' {
        $r = Get-DerivedSipAddress -User (New-TestUser -Mail 'jdoe@contoso.com')
        $r.Address | Should -Be 'jdoe@contoso.com'
        $r.Source  | Should -Be 'mail attribute'

        $r = Get-DerivedSipAddress -User (New-TestUser -Upn 'jdoe@contoso.com')
        $r.Address | Should -Be 'jdoe@contoso.com'
        $r.Source  | Should -Be 'userPrincipalName'
    }

    It 'returns a null address when no source is populated' {
        # New-TestUser always assigns a default UPN, so build a bare object:
        # no RTC attribute, no proxy addresses, no mail, no UPN.
        $bare = [pscustomobject]@{
            SamAccountName    = 'jdoe'
            UserPrincipalName = $null
            DistinguishedName = 'CN=jdoe,OU=Users,DC=contoso,DC=com'
        }
        $r = Get-DerivedSipAddress -User $bare
        $r.Address | Should -BeNullOrEmpty
        $r.Source  | Should -BeNullOrEmpty
    }
}

Describe 'Get-DerivedSipAddress (explicit sources and overrides)' {

    BeforeAll {
        $SipSource = 'MsRtcSip'
        $SipDomainOverride = 'sip.contoso.com'
        $script:RtcAttributeInSchema = $true
    }

    It 'uses only the requested source' {
        $u = New-TestUser -Rtc 'sip:jdoe@contoso.com' -Mail 'jdoe@mail.contoso.com'
        $r = Get-DerivedSipAddress -User $u
        $r.Address | Should -Be 'jdoe@sip.contoso.com'
        $r.Source  | Should -Be 'msRTCSIP-PrimaryUserAddress'
    }

    It 'does not fall through to mail when the requested source is empty' {
        $r = Get-DerivedSipAddress -User (New-TestUser -Mail 'jdoe@mail.contoso.com')
        $r.Address | Should -BeNullOrEmpty
    }

    It 'replaces only the domain part with -SipDomainOverride' {
        $u = New-TestUser -Rtc 'sip:jdoe@contoso.com'
        $r = Get-DerivedSipAddress -User $u
        $r.Address | Should -Be 'jdoe@sip.contoso.com'
    }
}

Describe 'Get-UserPropertyValue' {

    It 'returns the value when the property exists' {
        $u = New-TestUser -Mail 'jdoe@contoso.com'
        Get-UserPropertyValue -User $u -Name 'mail' | Should -Be 'jdoe@contoso.com'
    }

    It 'returns null for absent properties instead of throwing under strict mode' {
        Set-StrictMode -Version Latest
        $u = [pscustomobject]@{ SamAccountName = 'jdoe' }
        { Get-UserPropertyValue -User $u -Name 'mail' } | Should -Not -Throw
        Get-UserPropertyValue -User $u -Name 'mail' | Should -BeNullOrEmpty
    }
}
