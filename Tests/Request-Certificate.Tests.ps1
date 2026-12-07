#Requires -Version 5.1
<#
    Pester 5 tests for Certificates/Request-Certificate.ps1.
    Run from the repository root:  Invoke-Pester ./Tests
    Requires Pester 5:             Install-Module Pester -MinimumVersion 5.0.0
#>

BeforeAll {
    . "$PSScriptRoot/Helpers.ps1"
    $certScript = "$PSScriptRoot/../Certificates/Request-Certificate.ps1"
    foreach ($sb in (Get-ScriptFunctionDefinition -Path $certScript)) { . $sb }
}

Describe 'Format-RdnValue' {

    It 'escapes commas' {
        Format-RdnValue -Value 'Contoso, Ltd' | Should -Be 'Contoso\, Ltd'
    }

    It 'escapes double quotes' {
        Format-RdnValue -Value 'The "Big" Co' | Should -Be 'The \"Big\" Co'
    }

    It 'escapes plus, semicolon, and angle brackets' {
        Format-RdnValue -Value 'a+b;c<d>e' | Should -Be 'a\+b\;c\<d\>e'
    }

    It 'doubles backslashes' {
        Format-RdnValue -Value 'a\b' | Should -Be 'a\\b'
    }

    It 'escapes leading and trailing spaces' {
        Format-RdnValue -Value ' x ' | Should -Be '\ x\ '
    }

    It 'escapes a leading equals sign' {
        Format-RdnValue -Value '=key' | Should -Be '\=key'
    }

    It 'leaves plain values untouched' {
        Format-RdnValue -Value 'Contoso Ltd' | Should -Be 'Contoso Ltd'
    }
}

Describe 'ConvertTo-SanEntry' {

    It 'treats bare hostnames as DNS names' {
        ConvertTo-SanEntry -Value 'www.contoso.com' | Should -Be 'dns=www.contoso.com'
    }

    It 'treats bare IP addresses as ipaddress entries' {
        ConvertTo-SanEntry -Value '10.0.1.50' | Should -Be 'ipaddress=10.0.1.50'
    }

    It 'passes explicit prefixed values through unchanged' {
        ConvertTo-SanEntry -Value 'email=user@contoso.com' | Should -Be 'email=user@contoso.com'
        ConvertTo-SanEntry -Value 'upn=user@contoso.com'   | Should -Be 'upn=user@contoso.com'
    }

    It 'trims surrounding whitespace' {
        ConvertTo-SanEntry -Value '  web01.contoso.com  ' | Should -Be 'dns=web01.contoso.com'
    }
}

Describe 'New-RandomPassword' {

    It 'honours the requested length' {
        (New-RandomPassword -Length 12).Length  | Should -Be 12
        (New-RandomPassword -Length 24).Length  | Should -Be 24
        (New-RandomPassword -Length 128).Length | Should -Be 128
    }

    It 'contains at least one character from every class' {
        $pw = New-RandomPassword -Length 24
        $pw -match '[a-z]'          | Should -BeTrue
        $pw -match '[A-Z]'          | Should -BeTrue
        $pw -match '[0-9]'          | Should -BeTrue
        $pw -match '[!@#$%&*()_=+\-?]' | Should -BeTrue
    }

    It 'excludes visually ambiguous characters (O/0, I/l/1)' {
        # -cmatch: the allowed lowercase o/i must not satisfy the class.
        $pw = New-RandomPassword -Length 128
        $pw -cmatch '[O0Il1]' | Should -BeFalse
    }

    It 'produces different passwords on successive calls' {
        (New-RandomPassword -Length 24) | Should -Not -Be (New-RandomPassword -Length 24)
    }
}

Describe 'New-RequestInf' {

    BeforeAll {
        $script:Inf = New-RequestInf -Cn 'web01.contoso.com' `
            -SanEntries @('dns=web01.contoso.com', 'dns=www.contoso.com', 'ipaddress=10.0.1.50') `
            -TemplateName 'WebServer' -Bits 2048 -Hash 'SHA256' -Suffix 'O=Contoso\, Ltd'
    }

    It 'writes the subject with CN and suffix' {
        $script:Inf.Contains('Subject = "CN=web01.contoso.com,O=Contoso\, Ltd"') | Should -BeTrue
    }

    It 'writes one SAN line per entry, chained with ampersands' {
        $script:Inf.Contains('_continue_ = "dns=web01.contoso.com&"') | Should -BeTrue
        $script:Inf.Contains('_continue_ = "dns=www.contoso.com&"')   | Should -BeTrue
        # Last entry carries no continuation ampersand.
        $script:Inf.Contains('_continue_ = "ipaddress=10.0.1.50"')    | Should -BeTrue
    }

    It 'requests the template as PKCS10 with the given key parameters' {
        $script:Inf.Contains('CertificateTemplate = WebServer') | Should -BeTrue
        $script:Inf.Contains('RequestType = PKCS10')            | Should -BeTrue
        $script:Inf.Contains('KeyLength = 2048')                | Should -BeTrue
        $script:Inf.Contains('HashAlgorithm = SHA256')          | Should -BeTrue
    }

    It 'defaults the friendly name to the common name' {
        $script:Inf.Contains('FriendlyName = "web01.contoso.com"') | Should -BeTrue
    }
}

Describe 'Get-Tracking / Save-Tracking round-trip' {

    BeforeAll {
        $script:TrackingFile = Join-Path ([System.IO.Path]::GetTempPath()) `
            ("pester-tracking-" + [guid]::NewGuid().ToString('N') + ".json")
    }

    AfterAll {
        Remove-Item -LiteralPath $script:TrackingFile -Force -ErrorAction SilentlyContinue
    }

    It 'returns an empty collection when no tracking file exists' {
        # Get-Tracking emits a single array item (the ,@() idiom), so assign
        # first and count the array - exactly how the script consumes it.
        $tracking = Get-Tracking
        @($tracking).Count | Should -Be 0
    }

    It 'unrolls a single-entry JSON file into a one-element array (not nested)' {
        $entry = [pscustomobject]@{
            CommonName = 'web01.contoso.com'; Template = 'WebServer'
            Status = 'Pending'; RequestId = 42
        }
        Save-Tracking -Entries @($entry)

        $tracking = Get-Tracking
        @($tracking).Count | Should -Be 1
        # The b82a5dd regression: a bare ConvertFrom-Json result used to arrive
        # wrapped, so $tracking[0] was an array instead of the entry object.
        $tracking[0] | Should -BeOfType ([System.Management.Automation.PSCustomObject])
        $tracking[0].CommonName | Should -Be 'web01.contoso.com'
        $tracking[0].Status     | Should -Be 'Pending'
        $tracking[0].RequestId  | Should -Be 42
    }

    It 'preserves multiple entries in order' {
        $entries = @(
            [pscustomobject]@{ CommonName = 'a.contoso.com'; Status = 'Issued' }
            [pscustomobject]@{ CommonName = 'b.contoso.com'; Status = 'Exported' }
        )
        Save-Tracking -Entries $entries

        $tracking = Get-Tracking
        @($tracking).Count | Should -Be 2
        @($tracking | ForEach-Object { $_.CommonName }) | Should -Be @('a.contoso.com', 'b.contoso.com')
    }

    It 'treats null input as empty' {
        Save-Tracking -Entries $null
        $tracking = Get-Tracking
        @($tracking).Count | Should -Be 0
    }
}
