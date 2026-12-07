# Shared test helper: extracts function definitions from a script file so pure
# helpers can be unit-tested without executing the script body (AD queries,
# certreq calls, credential prompts, etc.).

function Get-ScriptFunctionDefinition {
    <#
        .SYNOPSIS
            Parses a script file and returns one scriptblock per function
            definition it contains. Dot-source the returned scriptblocks to
            define the functions in the caller's scope.
        .EXAMPLE
            foreach ($sb in (Get-ScriptFunctionDefinition -Path ./MyScript.ps1)) { . $sb }
    #>
    [OutputType([scriptblock])]
    param(
        [Parameter(Mandatory)][string]$Path
    )

    $resolved = @(
        Resolve-Path -LiteralPath $Path -ErrorAction Stop |
            ForEach-Object { $_.ProviderPath }
    )
    if (-not $resolved -or -not $resolved[0]) { throw "Script not found: '$Path'." }

    $tokens      = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile(
        $resolved[0], [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count) {
        throw ("Parse errors in '{0}': {1}" -f $Path,
            (($parseErrors | ForEach-Object { $_.Message }) -join '; '))
    }

    $ast.FindAll(
        { param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] },
        $true) |
        ForEach-Object { [scriptblock]::Create($_.Extent.Text) }
}
